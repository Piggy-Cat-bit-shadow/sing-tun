package tun

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync"
	"syscall"
	"unsafe"

	"github.com/sagernet/sing-tun/gtcpip/header"
	rawfile "github.com/sagernet/sing-tun/internal/rawfile_darwin"
	"github.com/sagernet/sing-tun/internal/stopfd_darwin"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/shell"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

var _ DarwinTUN = (*NativeTun)(nil)

const PacketOffset = 4

type NativeTun struct {
	tunFd               int
	tunFile             *os.File
	batchSize           int
	iovecs              []iovecBuffer
	iovecsOutput        []iovecBuffer
	iovecsOutputDefault []unix.Iovec
	msgHdrs             []rawfile.MsgHdrX
	msgHdrsOutput       []rawfile.MsgHdrX
	buffers             []*buf.Buffer
	stopFd              stopfd.StopFD
	readAccess          sync.Mutex
	readPoller          *rawfile.Poller
	// batchOnce guards the batch machinery (iovecs, iovecsOutput, msgHdrs, msgHdrsOutput).
	// It is allocated on first use rather than in New, because the DEFAULT Darwin stack - the
	// Go stack in stack_go_io_darwin.go - drives the tun through its own kqueue + recvmsg_x
	// loop over rawFileDescriptor() and never calls BatchRead/BatchWrite. In that configuration
	// the arrays were dead weight: batchSize slots at 512 KiB / MTU, i.e. 130 slots at the NE
	// MTU of 4064, each slot costing an iovecBuffer plus its own two-element []unix.Iovec
	// (40 + 32 bytes) and a rawfile.MsgHdrX (56 bytes), for both directions. The system stack
	// (stack_system.go) and the mixed stack (stack_mixed.go) do call these, so the machinery
	// cannot be removed - only deferred.
	batchOnce    sync.Once
	writeAccess  sync.Mutex
	updateAccess sync.Mutex
	closed       bool
	options      Options
	// routes is every route this device installed, kept so unsetRoutes removes exactly those
	// instead of rebuilding the range set from options. Upstream introduced the record; the
	// fork keeps its batchOnce/handedOver fields around it.
	routes   []darwinRoute
	sendMsgX bool
	// handedOver is the device-layer configuration decision for a descriptor the platform
	// handed over (Options.FileDescriptor). The engine's start path consults the same record
	// through enableMaxPendingPackets, so a batch-sizing option this descriptor refused once is
	// not requested a second time. See configureHandedOver.
	handedOver handedOverConfig
}

type darwinRoute struct {
	destination    netip.Prefix
	gateway        netip.Addr
	interfaceIndex int
	scoped         bool
	// gatewayLink preserves a link-layer gateway (for example route.LinkAddr with Name and
	// hardware address). originalMessage is the parsed RIB entry kept for rollback so the full
	// sockaddr encoding and flags can be written back unchanged.
	gatewayLink     *route.LinkAddr
	originalMessage *route.RouteMessage
}

type iovecBuffer struct {
	mtu    int
	buffer *buf.Buffer
	iovecs []unix.Iovec
}

func newIovecBuffer(mtu int) iovecBuffer {
	return iovecBuffer{
		mtu:    mtu,
		iovecs: make([]unix.Iovec, 2),
	}
}

func (b *iovecBuffer) nextIovecs(frontHeadroom int, rearHeadroom int) []unix.Iovec {
	if b.iovecs[0].Len == 0 {
		headBuffer := make([]byte, PacketOffset)
		b.iovecs[0].Base = &headBuffer[0]
		b.iovecs[0].SetLen(PacketOffset)
	}
	bufferSize := frontHeadroom + b.mtu + rearHeadroom
	if b.buffer != nil && (b.buffer.Start() != frontHeadroom || b.buffer.Cap() != bufferSize) {
		b.buffer.Release()
		b.buffer = nil
	}
	if b.buffer == nil {
		b.buffer = buf.NewSize(bufferSize)
		b.buffer.Resize(frontHeadroom, 0)
		b.iovecs[1] = b.buffer.Iovec(b.mtu)
	}
	return b.iovecs
}

func (b *iovecBuffer) nextIovecsOutput(buffer *buf.Buffer) []unix.Iovec {
	switch header.IPVersion(buffer.Bytes()) {
	case header.IPv4Version:
		b.iovecs[0] = packetHeaderVec4
	case header.IPv6Version:
		b.iovecs[0] = packetHeaderVec6
	}
	b.iovecs[1] = buffer.Iovec(buffer.Len())
	return b.iovecs
}

func (t *NativeTun) Name() (string, error) {
	return utunName(t.tunFd)
}

func utunName(fd int) (string, error) {
	return unix.GetsockoptString(
		fd,
		2, /* #define SYSPROTO_CONTROL 2 */
		2, /* #define UTUN_OPT_IFNAME 2 */
	)
}

func New(options Options) (Tun, error) {
	var tunFd int
	var handedOver handedOverConfig
	batchSize := ((512 * 1024) / int(options.MTU)) + 1
	if options.FileDescriptor == 0 {
		ifIndex := -1
		if options.Name != "" {
			_, err := fmt.Sscanf(options.Name, "utun%d", &ifIndex)
			if err != nil {
				return nil, E.New("bad tun name: ", options.Name)
			}
		}

		var err error
		tunFd, err = unix.Socket(unix.AF_SYSTEM, unix.SOCK_DGRAM, 2)
		if err != nil {
			return nil, err
		}

		options.Name, err = create(tunFd, ifIndex, options)
		if err != nil {
			unix.Close(tunFd)
			return nil, err
		}
		err = configure(tunFd, options.EXP_MultiPendingPackets, int(options.MTU))
		if err != nil {
			unix.Close(tunFd)
			return nil, err
		}
		// The descriptor is ours: the configuration either asked for batch sizing and got it,
		// or the caller never asked for it. Nothing was refused, so the engine may re-apply the
		// option exactly as before.
		handedOver = handedOverConfig{
			requested: options.EXP_MultiPendingPackets,
			granted:   options.EXP_MultiPendingPackets,
		}
	} else {
		tunFd = options.FileDescriptor
		// A handed-over descriptor is not necessarily a utun control socket: a PacketFlow
		// bridge hands over an AF_UNIX/SOCK_DGRAM socketpair, which accepts the non-blocking
		// flag but refuses SO_RCVBUF sizing and UTUN_OPT_MAX_PENDING_PACKETS. Degrade to the
		// plain configuration once, record the decision for the engine's start path, and keep
		// the first error if even the plain configuration fails.
		var err error
		handedOver, err = configureHandedOver(
			options.EXP_MultiPendingPackets,
			func() error {
				return configure(tunFd, true, int(options.MTU))
			},
			func() error {
				return configure(tunFd, false, int(options.MTU))
			},
			options.Logger,
		)
		if err != nil {
			return nil, err
		}
	}
	nativeTun := &NativeTun{
		tunFd:      tunFd,
		tunFile:    os.NewFile(uintptr(tunFd), "utun"),
		options:    options,
		batchSize:  batchSize,
		stopFd:     common.Must1(stopfd.New()),
		sendMsgX:   options.EXP_SendMsgX,
		handedOver: handedOver,
	}
	nativeTun.readPoller = common.Must1(rawfile.NewPoller(nativeTun.stopFd.ReadFD, tunFd))
	return nativeTun, nil
}

func (t *NativeTun) Start() error {
	t.updateAccess.Lock()
	defer t.updateAccess.Unlock()
	if t.options.EXP_ExternalConfiguration {
		return nil
	}
	t.options.InterfaceMonitor.RegisterMyInterface(t.options.Name)
	return t.updateRoutes()
}

func (t *NativeTun) Close() error {
	t.updateAccess.Lock()
	defer t.updateAccess.Unlock()
	t.stopFd.Stop()
	t.readAccess.Lock()
	defer t.readAccess.Unlock()
	t.writeAccess.Lock()
	defer t.writeAccess.Unlock()
	t.closed = true
	var err error
	if !t.options.EXP_ExternalConfiguration {
		defer flushDNSCache()
		err = removeDarwinRoutes(t.routes)
	}
	err = E.Errors(err, t.tunFile.Close(), t.readPoller.Close())
	t.stopFd.Close()
	return err
}

func (t *NativeTun) Read(p []byte) (n int, err error) {
	return t.tunFile.Read(p)
}

func (t *NativeTun) Write(p []byte) (n int, err error) {
	return t.tunFile.Write(p)
}

var (
	packetHeader4    = []byte{0x00, 0x00, 0x00, unix.AF_INET}
	packetHeader6    = []byte{0x00, 0x00, 0x00, unix.AF_INET6}
	packetHeaderVec4 = unix.Iovec{Base: &packetHeader4[0]}
	packetHeaderVec6 = unix.Iovec{Base: &packetHeader6[0]}
)

func init() {
	packetHeaderVec4.SetLen(4)
	packetHeaderVec6.SetLen(4)
}

const utunControlName = "com.apple.net.utun_control"

const (
	SIOCDIFADDR_IN6       = 2166384921 // netinet6/in6_var.h
	SIOCAIFADDR_IN6       = 2155899162 // netinet6/in6_var.h
	IN6_IFF_NODAD         = 0x0020     // netinet6/in6_var.h
	IN6_IFF_SECURED       = 0x0400     // netinet6/in6_var.h
	ND6_INFINITE_LIFETIME = 0xFFFFFFFF // netinet6/nd6.h
)

type ifAliasReq struct {
	Name    [unix.IFNAMSIZ]byte
	Addr    unix.RawSockaddrInet4
	Dstaddr unix.RawSockaddrInet4
	Mask    unix.RawSockaddrInet4
}

type ifAliasReq6 struct {
	Name     [16]byte
	Addr     unix.RawSockaddrInet6
	Dstaddr  unix.RawSockaddrInet6
	Mask     unix.RawSockaddrInet6
	Flags    uint32
	Lifetime addrLifetime6
}

type addrLifetime6 struct {
	Expire    float64
	Preferred float64
	Vltime    uint32
	Pltime    uint32
}

type ifReq6 struct {
	Name [unix.IFNAMSIZ]byte
	Addr unix.RawSockaddrInet6
	_    [288 - unix.IFNAMSIZ - unix.SizeofSockaddrInet6]byte
}

func create(tunFd int, ifIndex int, options Options) (string, error) {
	ctlInfo := &unix.CtlInfo{}
	copy(ctlInfo.Name[:], utunControlName)
	err := unix.IoctlCtlInfo(tunFd, ctlInfo)
	if err != nil {
		return "", os.NewSyscallError("IoctlCtlInfo", err)
	}
	err = unix.Connect(tunFd, &unix.SockaddrCtl{
		ID:   ctlInfo.Id,
		Unit: uint32(ifIndex + 1),
	})
	if err != nil {
		return "", os.NewSyscallError("Connect", err)
	}
	options.Name, err = utunName(tunFd)
	if err != nil {
		return "", err
	}
	err = useSocket(unix.AF_INET, unix.SOCK_DGRAM, 0, func(socketFd int) error {
		var ifr unix.IfreqMTU
		copy(ifr.Name[:], options.Name)
		ifr.MTU = int32(options.MTU)
		return unix.IoctlSetIfreqMTU(socketFd, &ifr)
	})
	if err != nil {
		return "", os.NewSyscallError("IoctlSetIfreqMTU", err)
	}
	if !options.EXP_ExternalConfiguration {
		err = updateAddresses(&Options{}, &options)
	}
	return options.Name, err
}

func updateAddresses(previous, next *Options) error {
	for _, address := range difference(previous.Inet4Address, next.Inet4Address) {
		var request struct {
			Name [unix.IFNAMSIZ]byte
			Addr unix.RawSockaddrInet4
		}
		copy(request.Name[:], next.Name)
		request.Addr = unix.RawSockaddrInet4{Len: unix.SizeofSockaddrInet4, Family: unix.AF_INET, Addr: address.Addr().As4()}
		err := addressIoctl(unix.AF_INET, unix.SIOCDIFADDR, unsafe.Pointer(&request))
		if err != nil {
			return E.Cause(err, "remove address ", address)
		}
	}
	for _, address := range difference(previous.Inet6Address, next.Inet6Address) {
		var request ifReq6
		copy(request.Name[:], next.Name)
		request.Addr = unix.RawSockaddrInet6{Len: unix.SizeofSockaddrInet6, Family: unix.AF_INET6, Addr: address.Addr().As16()}
		err := addressIoctl(unix.AF_INET6, SIOCDIFADDR_IN6, unsafe.Pointer(&request))
		if err != nil {
			return E.Cause(err, "remove address ", address)
		}
	}
	for _, address := range difference(next.Inet4Address, previous.Inet4Address) {
		var request ifAliasReq
		copy(request.Name[:], next.Name)
		request.Addr = unix.RawSockaddrInet4{Len: unix.SizeofSockaddrInet4, Family: unix.AF_INET, Addr: address.Addr().As4()}
		request.Dstaddr = request.Addr
		request.Mask = unix.RawSockaddrInet4{Len: unix.SizeofSockaddrInet4, Family: unix.AF_INET, Addr: [4]byte(net.CIDRMask(address.Bits(), 32))}
		err := addressIoctl(unix.AF_INET, unix.SIOCAIFADDR, unsafe.Pointer(&request))
		if err != nil {
			return E.Cause(err, "add address ", address)
		}
	}
	for _, address := range difference(next.Inet6Address, previous.Inet6Address) {
		var request ifAliasReq6
		copy(request.Name[:], next.Name)
		request.Addr = unix.RawSockaddrInet6{Len: unix.SizeofSockaddrInet6, Family: unix.AF_INET6, Addr: address.Addr().As16()}
		request.Mask = unix.RawSockaddrInet6{Len: unix.SizeofSockaddrInet6, Family: unix.AF_INET6, Addr: [16]byte(net.CIDRMask(address.Bits(), 128))}
		request.Flags = IN6_IFF_NODAD | IN6_IFF_SECURED
		request.Lifetime = addrLifetime6{Vltime: ND6_INFINITE_LIFETIME, Pltime: ND6_INFINITE_LIFETIME}
		err := addressIoctl(unix.AF_INET6, SIOCAIFADDR_IN6, unsafe.Pointer(&request))
		if err != nil {
			return E.Cause(err, "add address ", address)
		}
	}
	return nil
}

func addressIoctl(family int, command uintptr, request unsafe.Pointer) error {
	return useSocket(family, unix.SOCK_DGRAM, 0, func(socketFd int) error {
		_, _, errno := unix.Syscall(syscall.SYS_IOCTL, uintptr(socketFd), command, uintptr(request))
		if errno != 0 {
			return os.NewSyscallError("ioctl", errno)
		}
		return nil
	})
}

const (
	utunReceiveBufferTarget  = 8 << 20
	utunReceiveBufferMinimum = 1 << 20
	utunReceiveBufferDefault = 512 << 10
	utunMaxPendingPackets    = 64
)

func configure(tunFd int, multiPendingPackets bool, mtu int) error {
	err := unix.SetNonblock(tunFd, true)
	if err != nil {
		return os.NewSyscallError("SetNonblock", err)
	}
	if !multiPendingPackets {
		return nil
	}
	// The utun control socket drops outbound packets with ENOBUFS once the queued bytes reach
	// SO_RCVBUF (kern_control.c ctl_rcvbspace; sbspace counts bytes only for SB_KCTL, default
	// 512 KB), whereas reaching UTUN_OPT_MAX_PENDING_PACKETS pauses the interface until the
	// socket is read (if_utun.c utun_start / utun_ctl_rcvd). SO_RCVBUF is clamped to
	// kern.ipc.maxsockbuf by sbreserve.
	receiveBuffer := raiseReceiveBuffer(tunFd)
	pending := receiveBuffer / 8 * 7 / (mtu + PacketOffset)
	pending = max(min(pending, utunMaxPendingPackets), 1)
	const UTUN_OPT_MAX_PENDING_PACKETS = 16
	err = unix.SetsockoptInt(tunFd, 2, UTUN_OPT_MAX_PENDING_PACKETS, pending)
	if err != nil {
		return os.NewSyscallError("SetsockoptInt UTUN_OPT_MAX_PENDING_PACKETS", err)
	}
	return nil
}

func raiseReceiveBuffer(tunFd int) int {
	for size := utunReceiveBufferTarget; size >= utunReceiveBufferMinimum; size /= 2 {
		err := unix.SetsockoptInt(tunFd, unix.SOL_SOCKET, unix.SO_RCVBUF, size)
		if err == nil {
			break
		}
	}
	current, err := unix.GetsockoptInt(tunFd, unix.SOL_SOCKET, unix.SO_RCVBUF)
	if err != nil || current <= 0 {
		return utunReceiveBufferDefault
	}
	return current
}

func (t *NativeTun) rawFileDescriptor() int {
	return t.tunFd
}

// os.NewFile registers a non-blocking descriptor with the runtime poller, which then wakes an
// idle thread for every packet the engine loop is already waiting for on its own kqueue.
func (t *NativeTun) detachRuntimePoller() error {
	duplicated, err := unix.FcntlInt(uintptr(t.tunFd), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return err
	}
	previous := t.tunFile
	t.tunFd = duplicated
	t.tunFile = newUnpolledFile(duplicated, "utun")
	return previous.Close()
}

func (t *NativeTun) transmitAccess() *sync.Mutex {
	return &t.writeAccess
}

func (t *NativeTun) enableMaxPendingPackets() error {
	// The device layer already decided, for THIS descriptor, whether the batch-sizing options
	// are available (see handedOverConfig): re-applying them when they were refused would turn
	// a degraded startup into a failed one, and applying them when the caller never asked would
	// override its choice.
	if !t.handedOver.pendingPacketsEnabled() {
		return nil
	}
	return configure(t.tunFd, true, int(t.options.MTU))
}

// ensureBatch materialises the batch machinery on first use. See the batchOnce field for why it
// is deferred. It is idempotent and safe to call from both the read and the write path.
func (t *NativeTun) ensureBatch() {
	t.batchOnce.Do(func() {
		t.iovecs = make([]iovecBuffer, t.batchSize)
		t.iovecsOutput = make([]iovecBuffer, t.batchSize)
		t.msgHdrs = make([]rawfile.MsgHdrX, t.batchSize)
		t.msgHdrsOutput = make([]rawfile.MsgHdrX, t.batchSize)
		for i := range t.batchSize {
			t.iovecs[i] = newIovecBuffer(int(t.options.MTU))
			t.iovecsOutput[i] = newIovecBuffer(int(t.options.MTU))
		}
	})
}

func (t *NativeTun) BatchRead(frontHeadroom int, rearHeadroom int) ([]*buf.Buffer, error) {
	t.ensureBatch()
	t.readAccess.Lock()
	defer t.readAccess.Unlock()
	if t.closed {
		return nil, os.ErrClosed
	}
	for i := 0; i < t.batchSize; i++ {
		iovecs := t.iovecs[i].nextIovecs(frontHeadroom, rearHeadroom)
		// Cannot clear only the length field. Older versions of the darwin kernel will check whether other data is empty.
		// https://github.com/Darm64/XNU/blob/xnu-2782.40.9/bsd/kern/uipc_syscalls.c#L2026-L2048
		t.msgHdrs[i] = rawfile.MsgHdrX{}
		t.msgHdrs[i].Msg.Iov = &iovecs[0]
		t.msgHdrs[i].Msg.Iovlen = 2
	}
	n, errno := rawfile.BlockingRecvMMsgUntilStopped(t.readPoller, t.tunFd, t.msgHdrs)
	if errno != 0 {
		for k := range n {
			t.iovecs[k].buffer.Release()
			t.iovecs[k].buffer = nil
		}
		t.buffers = t.buffers[:0]
		return nil, errno
	}
	if n < 0 {
		return nil, os.ErrClosed
	}
	if n < 1 {
		return nil, nil
	}
	buffers := t.buffers
	for k := range n {
		buffer := t.iovecs[k].buffer
		t.iovecs[k].buffer = nil
		buffer.Truncate(int(t.msgHdrs[k].DataLen) - PacketOffset)
		buffers = append(buffers, buffer)
	}
	t.buffers = buffers[:0]
	return buffers, nil
}

func (t *NativeTun) BatchWrite(buffers []*buf.Buffer) error {
	t.writeAccess.Lock()
	defer t.writeAccess.Unlock()
	if t.closed {
		return os.ErrClosed
	}
	for len(buffers) > 0 {
		chunk := buffers
		if len(chunk) > t.batchSize {
			chunk = chunk[:t.batchSize]
		}
		buffers = buffers[len(chunk):]
		err := t.batchWriteChunk(chunk)
		if err != nil {
			return err
		}
	}
	return nil
}

func (t *NativeTun) batchWriteChunk(buffers []*buf.Buffer) error {
	t.ensureBatch()
	if !t.sendMsgX {
		for i, buffer := range buffers {
			t.iovecsOutput[i].nextIovecsOutput(buffer)
		}
		for i := range buffers {
			errno := rawfile.NonBlockingWriteIovec(t.tunFd, t.iovecsOutput[i].iovecs)
			if errno != 0 {
				return errno
			}
		}
	} else {
		for i, buffer := range buffers {
			iovecs := t.iovecsOutput[i].nextIovecsOutput(buffer)
			t.msgHdrsOutput[i] = rawfile.MsgHdrX{}
			t.msgHdrsOutput[i].Msg.Iov = &iovecs[0]
			t.msgHdrsOutput[i].Msg.Iovlen = 2
		}
		var n int
		for n != len(buffers) {
			sent, errno := rawfile.NonBlockingSendMMsg(t.tunFd, t.msgHdrsOutput[n:len(buffers)])
			if errno != 0 {
				return errno
			}
			n += sent
		}
	}
	return nil
}

func (t *NativeTun) TXChecksumOffload() bool {
	return false
}

func (t *NativeTun) UpdateOptions(tunOptions Options) error {
	t.updateAccess.Lock()
	defer t.updateAccess.Unlock()
	if t.options.FileDescriptor != 0 || t.options.EXP_ExternalConfiguration {
		return nil
	}
	previous := t.options
	var undo optionUpdateUndo
	addressUndo, err := updateDarwinAddressesTracked(&previous, &tunOptions)
	if err != nil {
		if addressUndo != nil {
			if restoreErr := addressUndo(); restoreErr != nil {
				return undo.rollback(E.Errors(err, restoreErr))
			}
		}
		return undo.rollback(err)
	}
	undo.push(addressUndo)
	if err = t.updateRoutesFor(tunOptions, &undo); err != nil {
		return undo.rollback(err)
	}
	t.options = tunOptions
	return nil
}

func (t *NativeTun) updateRoutes() error {
	return t.updateRoutesFor(t.options, nil)
}

func (t *NativeTun) updateRoutesFor(options Options, undo *optionUpdateUndo) error {
	if options.FileDescriptor != 0 {
		return nil
	}
	routeRanges, err := options.BuildAutoRouteRanges(false)
	if err != nil {
		return err
	}
	var routes []darwinRoute
	if len(routeRanges) > 0 {
		tunInterface, err := darwinInterfaceByName(options.Name)
		if err != nil {
			return E.Cause(err, "find tun interface")
		}
		gateway4, gateway6 := options.Inet4GatewayAddr(), options.Inet6GatewayAddr()
		routes = common.Map(common.Uniq(routeRanges), func(destination netip.Prefix) darwinRoute {
			gateway := gateway4
			if destination.Addr().Is6() {
				gateway = gateway6
			}
			return darwinRoute{destination: destination, gateway: gateway, interfaceIndex: tunInterface.Index, scoped: options.InterfaceScope}
		})
	}
	oldRoutes := append([]darwinRoute(nil), t.routes...)
	removed := difference(oldRoutes, routes)
	added := difference(routes, oldRoutes)
	if undo != nil {
		snapshot := append([]darwinRoute(nil), oldRoutes...)
		undo.push(func() error {
			t.routes = snapshot
			return nil
		})
	}
	for _, entry := range removed {
		err = darwinRouteExec(entry, unix.RTM_DELETE)
		if err != nil && !errors.Is(err, unix.ESRCH) {
			return E.Cause(err, "delete route: ", entry.destination)
		}
		if err == nil && undo != nil {
			removedEntry := entry
			undo.push(func() error {
				restoreErr := darwinRouteExec(removedEntry, unix.RTM_ADD)
				if restoreErr != nil && !errors.Is(restoreErr, unix.EEXIST) {
					return E.Cause(restoreErr, "rollback add route: ", removedEntry.destination)
				}
				return nil
			})
		}
	}
	t.routes = difference(oldRoutes, removed)
	for _, entry := range added {
		err = darwinRouteExec(entry, unix.RTM_ADD)
		var changedFrom *darwinRoute
		if errors.Is(err, unix.EEXIST) {
			// Replace the existing route atomically. The old delete-then-add replacement lost the
			// existing route when the re-add failed and had no rollback record for it. RTM_CHANGE
			// leaves the existing route untouched if the kernel rejects the change.
			if undo != nil {
				previousRoute, found, lookupErr := darwinRouteLookup(entry)
				if lookupErr != nil {
					return E.Cause(lookupErr, "look up route before change: ", entry.destination)
				}
				if !found {
					return E.Cause(unix.EEXIST, "existing route disappeared before change: ", entry.destination)
				}
				changedFrom = &previousRoute
			}
			err = darwinRouteExec(entry, unix.RTM_CHANGE)
			if errors.Is(err, unix.ESRCH) {
				// The existing route disappeared between ADD and CHANGE; add it fresh.
				changedFrom = nil
				err = darwinRouteExec(entry, unix.RTM_ADD)
			}
		}
		if err != nil {
			return E.Cause(err, "add route: ", entry.destination)
		}
		if undo != nil {
			if changedFrom != nil {
				originalRoute := *changedFrom
				undo.push(func() error {
					restoreErr := darwinRouteExec(originalRoute, unix.RTM_CHANGE)
					if errors.Is(restoreErr, unix.ESRCH) {
						restoreErr = darwinRouteExec(originalRoute, unix.RTM_ADD)
						if restoreErr != nil && !errors.Is(restoreErr, unix.EEXIST) {
							return E.Cause(restoreErr, "rollback add changed route: ", originalRoute.destination)
						}
						return nil
					}
					if restoreErr != nil {
						return E.Cause(restoreErr, "rollback change route: ", originalRoute.destination)
					}
					return nil
				})
			} else {
				addedEntry := entry
				undo.push(func() error {
					restoreErr := darwinRouteExec(addedEntry, unix.RTM_DELETE)
					if restoreErr != nil && !errors.Is(restoreErr, unix.ESRCH) {
						return E.Cause(restoreErr, "rollback delete route: ", addedEntry.destination)
					}
					return nil
				})
			}
		}
		t.routes = append(t.routes, entry)
	}
	if len(removed)+len(added) > 0 {
		darwinFlushDNSCache()
	}
	return nil
}

func removeDarwinRoutes(routes []darwinRoute) error {
	var err error
	for _, entry := range routes {
		deleteErr := entry.exec(unix.RTM_DELETE)
		if deleteErr != nil && !errors.Is(deleteErr, unix.ESRCH) {
			err = E.Errors(err, E.Cause(deleteErr, "delete route: ", entry.destination))
		}
	}
	return err
}

func useSocket(domain, typ, proto int, block func(socketFd int) error) error {
	socketFd, err := unix.Socket(domain, typ, proto)
	if err != nil {
		return err
	}
	defer unix.Close(socketFd)
	return block(socketFd)
}

func (r darwinRoute) exec(rtmType int) error {
	routeMessage, err := r.routeMessage(rtmType)
	if err != nil {
		return err
	}
	request, err := routeMessage.Marshal()
	if err != nil {
		return err
	}
	return useSocket(unix.AF_ROUTE, unix.SOCK_RAW, 0, func(socketFd int) error {
		return common.Error(unix.Write(socketFd, request))
	})
}

// routeMessage builds the wire message for one route operation. A route read from the RIB and
// kept for rollback is emitted from its original parsed message so a link-layer gateway and all
// its sockaddr bytes/name, as well as the original flags, are not lost when reversing RTM_CHANGE.
func (r darwinRoute) routeMessage(rtmType int) (*route.RouteMessage, error) {
	if r.originalMessage != nil {
		message := *r.originalMessage
		message.Type = rtmType
		message.Seq = 1
		message.ID = 0
		message.Err = nil
		return &message, nil
	}
	routeMessage := route.RouteMessage{
		Type:    rtmType,
		Version: unix.RTM_VERSION,
		Flags:   unix.RTF_STATIC,
		Seq:     1,
		Addrs:   make([]route.Addr, syscall.RTAX_NETMASK+1),
	}
	if rtmType == unix.RTM_ADD || rtmType == unix.RTM_CHANGE {
		routeMessage.Flags |= unix.RTF_UP
	}
	if r.scoped {
		routeMessage.Flags |= unix.RTF_IFSCOPE
		routeMessage.Index = r.interfaceIndex
	}
	if r.gatewayLink != nil {
		linkGateway := *r.gatewayLink
		linkGateway.Addr = append([]byte(nil), r.gatewayLink.Addr...)
		routeMessage.Addrs[syscall.RTAX_GATEWAY] = &linkGateway
	} else if r.gateway.IsValid() && !r.gateway.IsUnspecified() {
		routeMessage.Flags |= unix.RTF_GATEWAY
		if r.gateway.Is4() {
			routeMessage.Addrs[syscall.RTAX_GATEWAY] = &route.Inet4Addr{IP: r.gateway.As4()}
		} else {
			routeMessage.Addrs[syscall.RTAX_GATEWAY] = &route.Inet6Addr{IP: r.gateway.As16()}
		}
	} else {
		routeMessage.Addrs[syscall.RTAX_GATEWAY] = &route.LinkAddr{Index: r.interfaceIndex}
	}
	if r.destination.Addr().Is4() {
		routeMessage.Addrs[syscall.RTAX_DST] = &route.Inet4Addr{IP: r.destination.Addr().As4()}
		routeMessage.Addrs[syscall.RTAX_NETMASK] = &route.Inet4Addr{IP: [4]byte(net.CIDRMask(r.destination.Bits(), 32))}
	} else {
		routeMessage.Addrs[syscall.RTAX_DST] = &route.Inet6Addr{IP: r.destination.Addr().As16()}
		routeMessage.Addrs[syscall.RTAX_NETMASK] = &route.Inet6Addr{IP: [16]byte(net.CIDRMask(r.destination.Bits(), 128))}
	}
	return &routeMessage, nil
}

func flushDNSCache() {
	go shell.Exec("dscacheutil", "-flushcache").Run()
}

package tun

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"github.com/sagernet/netlink"
	"github.com/sagernet/sing-tun/gtcpip/checksum"
	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/rw"
	"github.com/sagernet/sing/common/shell"
	"github.com/sagernet/sing/common/x/list"

	"go4.org/netipx"
	"golang.org/x/sys/unix"
)

var _ LinuxTUN = (*NativeTun)(nil)

type NativeTun struct {
	tunFd               int
	tunFile             *os.File
	iovecsOutputDefault []unix.Iovec
	interfaceCallback   *list.Element[DefaultInterfaceUpdateCallback]
	options             Options
	readAccess          sync.Mutex
	writeAccess         sync.Mutex
	vnetHdr             bool
	multiQueue          bool
	readBuffer          []byte
	readRawConn         syscall.RawConn
	pendingPayload      []byte
	pendingOptions      GSOOptions
	pendingSegment      int
	vnetHdrWriteBuf     []byte
	gsoToWrite          []int
	tcpGROTable         *tcpGROTable
	udpGROTable         *udpGROTable
	gro                 groDisablementFlags
	txChecksumOffload   bool
	updateAccess        sync.Mutex
	// owner is the FRA_PROTOCOL / route protocol tag of every policy object this instance
	// installed. It is allocated when the device is created and never guessed from a priority.
	owner         uint8
	ownerReleased bool
	started       bool
}

func New(options Options) (Tun, error) {
	if options.FileDescriptor == 0 {
		return execInNetworkNamespace(options.NetNs, func() (Tun, error) {
			tunFd, multiQueue, err := open(options.Name, options.GSO, options.MultiQueue)
			if err != nil {
				return nil, E.Cause(err, "open tun")
			}
			tunLink, err := netlink.LinkByName(options.Name)
			if err != nil {
				return nil, E.Errors(err, unix.Close(tunFd))
			}
			nativeTun := &NativeTun{
				tunFd:      tunFd,
				tunFile:    os.NewFile(uintptr(tunFd), "tun"),
				options:    options,
				multiQueue: multiQueue,
			}
			err = nativeTun.configure(tunLink)
			if err != nil {
				return nil, E.Errors(err, unix.Close(tunFd))
			}
			if !options.EXP_ExternalConfiguration {
				owner, ownerErr := acquireLinuxOwner()
				if ownerErr != nil {
					return nil, E.Errors(ownerErr, unix.Close(tunFd))
				}
				nativeTun.owner = owner
			}
			return nativeTun, nil
		})
	}
	// The VNET_HDR check is only meaningful when the caller asked for GSO: upstream makes it fatal
	// here because the alternative was a panic, but an inherited descriptor that is not a TUN at
	// all (libbox's handover fixtures use a socketpair) must still open, and the fork's contract has
	// always been "no GSO requested, no offload probing". Only ask when offload was requested.
	var (
		vnetHdrEnabled bool
		err            error
	)
	if options.GSO {
		vnetHdrEnabled, err = checkVNETHDREnabled(options.FileDescriptor)
		if err != nil {
			return nil, E.Cause(err, "check IFF_VNET_HDR enabled")
		}
	}
	err = unix.SetNonblock(options.FileDescriptor, true)
	if err != nil {
		return nil, E.Cause(err, "set nonblock")
	}
	nativeTun := &NativeTun{
		tunFd:   options.FileDescriptor,
		tunFile: os.NewFile(uintptr(options.FileDescriptor), "tun"),
		options: options,
	}
	if vnetHdrEnabled {
		err = nativeTun.enableGSO()
		if err != nil {
			if options.Logger != nil {
				options.Logger.Warn(err)
			}
		}
	}
	return nativeTun, nil
}

var controlPath string

func init() {
	const defaultTunPath = "/dev/net/tun"
	const androidTunPath = "/dev/tun"
	if rw.IsFile(androidTunPath) {
		controlPath = androidTunPath
	} else {
		controlPath = defaultTunPath
	}
}

// A persistent device created without IFF_MULTI_QUEUE refuses the flag with EINVAL
// (tun_set_iff), so the plain flags are retried and such a device stays single-queue.
func open(name string, vnetHdr bool, multiQueue bool) (int, bool, error) {
	flags := unix.IFF_TUN | unix.IFF_NO_PI
	if vnetHdr {
		flags |= unix.IFF_VNET_HDR
	}
	if multiQueue {
		fd, err := openTun(name, flags|unix.IFF_MULTI_QUEUE)
		if err == nil {
			return fd, true, nil
		}
		if !errors.Is(err, unix.EINVAL) {
			return -1, false, err
		}
	}
	fd, err := openTun(name, flags)
	if err != nil {
		return -1, false, err
	}
	return fd, false, nil
}

func openTun(name string, flags int) (int, error) {
	fd, err := unix.Open(controlPath, unix.O_RDWR, 0)
	if err != nil {
		return -1, E.Cause(err, "open ", controlPath)
	}
	ifr, err := unix.NewIfreq(name)
	if err != nil {
		unix.Close(fd)
		return -1, E.Cause(err, "create ifreq")
	}
	ifr.SetUint16(uint16(flags))
	err = unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr)
	if err != nil {
		unix.Close(fd)
		return -1, E.Cause(err, "TUNSETIFF")
	}
	err = unix.SetNonblock(fd, true)
	if err != nil {
		unix.Close(fd)
		return -1, E.Cause(err, "set nonblock")
	}
	return fd, nil
}

func (t *NativeTun) openQueue() (int, error) {
	if !t.multiQueue {
		return -1, E.New("tun device is not multi-queue")
	}
	flags := unix.IFF_TUN | unix.IFF_NO_PI | unix.IFF_MULTI_QUEUE
	if t.options.GSO {
		flags |= unix.IFF_VNET_HDR
	}
	var fd int
	err := runInNetworkNamespace(t.options.NetNs, func() error {
		var openErr error
		fd, openErr = openTun(t.options.Name, flags)
		return openErr
	})
	if err != nil {
		return -1, err
	}
	return fd, nil
}

func (t *NativeTun) configure(tunLink netlink.Link) error {
	err := netlink.LinkSetMTU(tunLink, int(t.options.MTU))
	if errors.Is(err, unix.EPERM) {
		return nil
	} else if err != nil {
		return E.Cause(err, "set mtu")
	}
	if !t.options.EXP_ExternalConfiguration {
		err = updateAddresses(tunLink, nil, slices.Concat(t.options.Inet4Address, t.options.Inet6Address))
		if err != nil {
			return err
		}
	}

	if t.options.GSO {
		vnetHdrEnabled, vnetErr := checkVNETHDREnabled(t.tunFd)
		if vnetErr != nil {
			if t.options.Logger != nil {
				t.options.Logger.Warn(E.Cause(vnetErr, "enable offload: check IFF_VNET_HDR enabled"))
			}
		} else if !vnetHdrEnabled {
			if t.options.Logger != nil {
				t.options.Logger.Warn("enable offload: IFF_VNET_HDR not enabled")
			}
		} else if vnetErr = t.enableGSO(); vnetErr != nil {
			if t.options.Logger != nil {
				t.options.Logger.Warn(vnetErr)
			}
		}
	}

	var rxChecksumOffload bool
	rxChecksumOffload, err = checkChecksumOffload(t.options.Name, unix.ETHTOOL_GRXCSUM)
	if err == nil && !rxChecksumOffload {
		_ = setChecksumOffload(t.options.Name, unix.ETHTOOL_SRXCSUM)
	}

	if t.options._TXChecksumOffload {
		var txChecksumOffload bool
		txChecksumOffload, err = checkChecksumOffload(t.options.Name, unix.ETHTOOL_GTXCSUM)
		if err != nil {
			return E.Cause(err, "check tx checksum offload")
		}
		if !txChecksumOffload {
			err = setChecksumOffload(t.options.Name, unix.ETHTOOL_STXCSUM)
			if err != nil {
				return E.Cause(err, "set tx checksum offload")
			}
		}
		t.txChecksumOffload = true
	}

	return nil
}

func (t *NativeTun) enableGSO() error {
	readRawConn, err := t.tunFile.SyscallConn()
	if err != nil {
		return E.Cause(err, "enable offload: get raw conn")
	}
	t.readRawConn = readRawConn
	t.vnetHdr = true
	t.tcpGROTable = newTCPGROTable()
	t.udpGROTable = newUDPGROTable()
	err = setTCPOffload(t.tunFd)
	if err != nil {
		if !(errors.Is(err, unix.EPERM) && t.options.FileDescriptor != 0) {
			if t.options.Logger != nil {
				t.options.Logger.Warn(E.Cause(err, "enable offload: set tcp offload"))
			}
			t.gro.disableTCPGRO()
			t.gro.disableUDPGRO()
		}
	} else {
		err = setUDPOffload(t.tunFd)
		if err != nil {
			if t.options.Logger != nil {
				t.options.Logger.Warn(E.Cause(err, "enable offload: set udp offload"))
			}
			t.gro.disableUDPGRO()
		}
	}
	return nil
}

func (t *NativeTun) probeTCPGRO() error {
	probeAddr := netip.AddrFrom4([4]byte{127, 0, 0, 1})
	if len(t.options.Inet4Address) > 0 {
		probeAddr = t.options.Inet4Address[0].Addr()
	}
	ipPort := netip.AddrPortFrom(probeAddr, 0)
	fingerprint := []byte("sing-tun-probe-tun-gro")
	segmentSize := len(fingerprint)
	iphLen := 20
	tcphLen := 20
	totalLen := iphLen + tcphLen + segmentSize
	bufs := make([][]byte, 2)
	for i := range bufs {
		bufs[i] = make([]byte, virtioNetHdrLen+totalLen, virtioNetHdrLen+(totalLen*2))
		ipv4H := header.IPv4(bufs[i][virtioNetHdrLen:])
		ipv4H.Encode(&header.IPv4Fields{
			SrcAddr:  ipPort.Addr(),
			DstAddr:  ipPort.Addr(),
			Protocol: unix.IPPROTO_TCP,
			// Use a zero value TTL as best effort means to reduce chance of
			// probe packet leaking further than it needs to.
			TTL:         0,
			TotalLength: uint16(totalLen),
		})
		tcpH := header.TCP(bufs[i][virtioNetHdrLen+iphLen:])
		tcpH.Encode(&header.TCPFields{
			SrcPort:    ipPort.Port(),
			DstPort:    ipPort.Port(),
			SeqNum:     1 + uint32(i*segmentSize),
			AckNum:     1,
			DataOffset: 20,
			Flags:      header.TCPFlagAck,
			WindowSize: 3000,
		})
		copy(bufs[i][virtioNetHdrLen+iphLen+tcphLen:], fingerprint)
		ipv4H.SetChecksum(^ipv4H.CalculateChecksum())
		pseudoCsum := header.PseudoHeaderChecksum(unix.IPPROTO_TCP, ipv4H.SourceAddressSlice(), ipv4H.DestinationAddressSlice(), uint16(tcphLen+segmentSize))
		pseudoCsum = checksum.Checksum(bufs[i][virtioNetHdrLen+iphLen+tcphLen:], pseudoCsum)
		tcpH.SetChecksum(^tcpH.CalculateChecksum(pseudoCsum))
	}
	_, err := t.BatchWrite(bufs, virtioNetHdrLen)
	if err != nil {
		return E.Cause(err, "batch write")
	}
	return nil
}

func (t *NativeTun) Name() (string, error) {
	var ifr [unix.IFNAMSIZ + 64]byte
	_, _, errno := unix.Syscall(
		unix.SYS_IOCTL,
		uintptr(t.tunFd),
		uintptr(unix.TUNGETIFF),
		uintptr(unsafe.Pointer(&ifr[0])),
	)
	if errno != 0 {
		return "", os.NewSyscallError("ioctl TUNGETIFF", errno)
	}
	return unix.ByteSliceToString(ifr[:]), nil
}

func (t *NativeTun) Start() error {
	t.updateAccess.Lock()
	defer t.updateAccess.Unlock()
	if t.ownerReleased {
		return os.ErrClosed
	}
	if t.options.FileDescriptor == 0 {
		if !t.options.EXP_ExternalConfiguration && t.options.NetNs == "" {
			if t.options.InterfaceMonitor != nil {
				t.options.InterfaceMonitor.RegisterMyInterface(t.options.Name)
			}
		}
		err := runInNetworkNamespace(t.options.NetNs, t.start)
		if err != nil {
			return err
		}
	}
	// The kernel rejects writes with EIO while the device is not up (tun_get_user),
	// so the probe must run after LinkSetUp.
	if t.vnetHdr && t.gro.canTCPGRO() {
		err := t.probeTCPGRO()
		if err != nil {
			t.gro.disableTCPGRO()
			t.gro.disableUDPGRO()
			if t.options.Logger != nil {
				t.options.Logger.Warn(E.Cause(err, "disabled TUN TCP & UDP GRO due to GRO probe error"))
			}
		}
	}
	return nil
}

func (t *NativeTun) start() error {
	if t.started {
		return nil
	}
	if t.ownerReleased {
		return os.ErrClosed
	}
	tunLink, err := linuxLinkByName(t.options.Name)
	if err != nil {
		return E.Cause(err, "find tun interface")
	}

	err = netlink.LinkSetUp(tunLink)
	if err != nil {
		return E.Cause(err, "set tun up")
	}

	if t.options.EXP_ExternalConfiguration {
		return nil
	}

	// The kernel uses max(all, interface) as the effective rp_filter value, so
	// writing loose mode here relaxes an inherited strict mode but tightens a
	// disabled one, where loose mode still drops replies whose source has no
	// route on any interface.
	rpFilter := 0
	for _, procPath := range []string{
		"/proc/sys/net/ipv4/conf/all/rp_filter",
		"/proc/sys/net/ipv4/conf/" + t.options.Name + "/rp_filter",
	} {
		content, readErr := os.ReadFile(procPath)
		if readErr != nil {
			continue
		}
		value, parseErr := strconv.Atoi(strings.TrimSpace(string(content)))
		if parseErr != nil {
			continue
		}
		rpFilter = max(rpFilter, value)
	}
	if rpFilter == 1 {
		_ = os.WriteFile("/proc/sys/net/ipv4/conf/"+t.options.Name+"/rp_filter", []byte("2"), 0o644)
	}

	if t.options.IPRoute2TableIndex == 0 {
		t.options.IPRoute2TableIndex = chooseRouteTableIndex()
	}

	routes, err := t.options.routes(tunLink)
	if err != nil {
		return E.Cause(err, "build routes")
	}
	addedRoutes, err := addRoutes(routes, t.owner)
	if err != nil {
		return E.Cause(err, "set routes")
	}
	rollbackRoutes := func() error {
		return removeRoutesOwned(addedRoutes, t.owner)
	}

	err = t.unsetRules()
	if err != nil {
		return E.Errors(E.Cause(err, "cleanup rules"), rollbackRoutes())
	}
	err = addRules(t.options.rules(), t.owner)
	if err != nil {
		return E.Errors(E.Cause(err, "set rules"), t.unsetRules(), rollbackRoutes())
	}

	if t.options.DNSModeOrDefault() != DNSModeDisabled && t.options.NetNs == "" {
		err = t.setSearchDomainForSystemdResolved()
		if err != nil {
			return E.Errors(E.Cause(err, "set search domain"), t.unsetRules(), rollbackRoutes())
		}
	}

	if t.options.AutoRoute && runtime.GOOS == "android" {
		t.interfaceCallback = t.options.InterfaceMonitor.RegisterCallback(t.routeUpdate)
	}
	t.started = true
	return nil
}

func (t *NativeTun) Close() error {
	t.updateAccess.Lock()
	defer t.updateAccess.Unlock()
	if t.interfaceCallback != nil {
		t.options.InterfaceMonitor.UnregisterCallback(t.interfaceCallback)
	}
	if t.options.FileDescriptor != 0 || t.options.EXP_ExternalConfiguration {
		err := common.Close(common.PtrOrNil(t.tunFile))
		if err == nil {
			t.started = false
			t.ownerReleased = true
		}
		return err
	}
	if t.ownerReleased {
		return common.Close(common.PtrOrNil(t.tunFile))
	}
	if t.options.DNSModeOrDefault() != DNSModeDisabled && t.options.NetNs == "" {
		t.unsetSearchDomainForSystemdResolved()
	}
	closeErr := runInNetworkNamespace(t.options.NetNs, func() error {
		tunLink, err := linuxLinkByName(t.options.Name)
		if err != nil {
			return E.Errors(E.Cause(err, "find tun interface"), t.unsetRules())
		}
		ownedRoutes, err := installedOwnedRoutes(tunLink.Attrs().Index, t.options.IPRoute2TableIndex, t.owner)
		addresses := slices.Concat(t.options.Inet4Address, t.options.Inet6Address)
		return E.Errors(t.unsetRules(), err, removeRoutesOwned(ownedRoutes, t.owner), updateAddresses(tunLink, addresses, nil))
	})
	t.started = false
	fileErr := common.Close(common.PtrOrNil(t.tunFile))
	if closeErr == nil {
		releaseLinuxOwner(t.owner)
		t.ownerReleased = true
	}
	return E.Errors(closeErr, fileErr)
}

func (t *NativeTun) Read(p []byte) (n int, err error) {
	if !t.vnetHdr {
		return t.tunFile.Read(p)
	}
	var sizes [1]int
	_, err = t.BatchRead([][]byte{p}, 0, sizes[:])
	return sizes[0], err
}

func parseVirtioRead(in []byte) ([]byte, GSOOptions, error) {
	var hdr virtioNetHdr
	err := hdr.decode(in)
	if err != nil {
		return nil, GSOOptions{}, err
	}
	in = in[virtioNetHdrLen:]

	options, err := hdr.toGSOOptions()
	if err != nil {
		return nil, GSOOptions{}, err
	}

	// Don't trust HdrLen from the kernel as it can be equal to the length
	// of the entire first packet when the kernel is handling it as part of a
	// FORWARD path. Instead, parse the transport header length and add it onto
	// CsumStart, which is synonymous for IP header length.
	if options.GSOType == GSOUDPL4 {
		options.HdrLen = options.CsumStart + 8
	} else if options.GSOType != GSONone {
		if len(in) <= int(options.CsumStart+12) {
			return nil, GSOOptions{}, errors.New("packet is too short")
		}

		tcpHLen := uint16(in[options.CsumStart+12] >> 4 * 4)
		if tcpHLen < 20 || tcpHLen > 60 {
			// A TCP header must be between 20 and 60 bytes in length.
			return nil, GSOOptions{}, fmt.Errorf("tcp header len is invalid: %d", tcpHLen)
		}
		options.HdrLen = options.CsumStart + tcpHLen
	}

	return in, options, nil
}

func (t *NativeTun) Write(p []byte) (n int, err error) {
	if t.vnetHdr {
		_, err = t.BatchWrite([][]byte{p}, virtioNetHdrLen)
		if err != nil {
			return
		}
		n = len(p)
		return
	}
	return t.tunFile.Write(p)
}

func (t *NativeTun) FrontHeadroom() int {
	if t.vnetHdr {
		return virtioNetHdrLen
	}
	return 0
}

func (t *NativeTun) BatchSize() int {
	if !t.vnetHdr {
		return 1
	}
	/* // Not works on some devices: https://github.com/SagerNet/sing-box/issues/1605
	batchSize := int(gsoMaxSize/t.options.MTU) * 2
	if batchSize > idealBatchSize {
		batchSize = idealBatchSize
	}
	return batchSize*/
	return idealBatchSize
}

func (t *NativeTun) BatchRead(buffers [][]byte, offset int, readN []int) (int, error) {
	t.readAccess.Lock()
	defer t.readAccess.Unlock()
	if t.readBuffer == nil {
		t.readBuffer = make([]byte, virtioNetHdrLen+gsoMaxSize)
	}
	var used int
	for used < len(buffers) {
		// A frame with more segments than this batch can hold is only partly consumed: the
		// remainder stays in pendingPayload and continues at pendingSegment on the next call.
		// Hoisting it out of the caller's batch instead (the previous behaviour) dropped every
		// segment past the batch for good.
		if t.pendingPayload == nil {
			var (
				readLength int
				err        error
			)
			if used == 0 {
				readLength, err = t.tunFile.Read(t.readBuffer)
				if err != nil {
					return 0, err
				}
			} else {
				readLength, err = t.readNonblocking(t.readBuffer)
				if err != nil || readLength == 0 {
					break
				}
			}
			t.pendingPayload, t.pendingOptions, err = parseVirtioRead(t.readBuffer[:readLength])
			if err != nil {
				continue
			}
			t.pendingSegment = 0
		}
		count, err := GSOSplit(t.pendingPayload, t.pendingOptions, t.pendingSegment, buffers[used:], readN[used:], offset)
		used += count
		if errors.Is(err, ErrTooManySegments) {
			t.pendingSegment += count
			break
		}
		t.pendingPayload = nil
	}
	return used, nil
}

func (t *NativeTun) readNonblocking(buffer []byte) (int, error) {
	var (
		readLength int
		readErr    error
	)
	controlErr := t.readRawConn.Read(func(fd uintptr) bool {
		readLength, readErr = syscall.Read(int(fd), buffer)
		return true
	})
	if controlErr != nil {
		return 0, controlErr
	}
	if readErr != nil {
		if readErr == syscall.EAGAIN {
			return 0, nil
		}
		return 0, readErr
	}
	return readLength, nil
}

func (t *NativeTun) BatchWrite(buffers [][]byte, offset int) (int, error) {
	t.writeAccess.Lock()
	defer func() {
		if t.vnetHdr {
			t.tcpGROTable.reset()
			t.udpGROTable.reset()
		}
		t.writeAccess.Unlock()
	}()
	var (
		errs  error
		total int
	)
	t.gsoToWrite = t.gsoToWrite[:0]
	if t.vnetHdr {
		err := handleGRO(buffers, offset, t.tcpGROTable, t.udpGROTable, t.gro, &t.gsoToWrite)
		if err != nil {
			return 0, err
		}
		offset -= virtioNetHdrLen
	} else {
		for i := range buffers {
			t.gsoToWrite = append(t.gsoToWrite, i)
		}
	}
	for _, toWrite := range t.gsoToWrite {
		n, err := t.tunFile.Write(buffers[toWrite][offset:])
		if errors.Is(err, syscall.EBADFD) {
			return total, os.ErrClosed
		}
		if err != nil {
			errs = errors.Join(errs, err)
		} else {
			total += n
		}
	}
	return total, errs
}

func (t *NativeTun) TXChecksumOffload() bool {
	return t.txChecksumOffload
}

func (t *NativeTun) rawFileDescriptor() int {
	return t.tunFd
}

// os.NewFile registers a non-blocking descriptor with the runtime poller, which then wakes an
// idle thread for every packet the engine loop is already waiting for on its own epoll.
func (t *NativeTun) detachRuntimePoller() error {
	duplicated, err := unix.FcntlInt(uintptr(t.tunFd), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return err
	}
	previous := t.tunFile
	t.tunFd = duplicated
	t.tunFile = newUnpolledFile(duplicated, "tun")
	t.readRawConn, err = t.tunFile.SyscallConn()
	return E.Errors(err, previous.Close())
}

func (t *NativeTun) vnetHeaderEnabled() (bool, error) {
	return checkVNETHDREnabled(t.tunFd)
}

func prefixToIPNet(prefix netip.Prefix) *net.IPNet {
	return &net.IPNet{
		IP:   prefix.Addr().AsSlice(),
		Mask: net.CIDRMask(prefix.Bits(), prefix.Addr().BitLen()),
	}
}

func updateAddresses(tunLink netlink.Link, previous, addresses []netip.Prefix) error {
	removed := difference(previous, addresses)
	for _, address := range removed {
		err := linuxAddrDel(tunLink, &netlink.Addr{IPNet: prefixToIPNet(address)})
		if err != nil && !errors.Is(err, unix.EADDRNOTAVAIL) {
			return E.Cause(err, "delete address ", address)
		}
	}
	if len(removed) > 0 && len(addresses) > 0 {
		// Linux can remove secondary IPv4 addresses together with the primary address of a subnet.
		installed, err := linuxAddrList(tunLink, netlink.FAMILY_ALL)
		if err != nil {
			return E.Cause(err, "list addresses")
		}
		previous = common.Map(installed, func(it netlink.Addr) netip.Prefix {
			prefix, _ := netipx.FromStdIPNet(it.IPNet)
			return prefix
		})
	}
	for _, address := range difference(addresses, previous) {
		err := linuxAddrAdd(tunLink, linuxLinkAddress(address))
		if err != nil && !errors.Is(err, unix.EEXIST) {
			return E.Cause(err, "add address ", address)
		}
	}
	return nil
}

func (t *NativeTun) UpdateOptions(tunOptions Options) error {
	t.updateAccess.Lock()
	defer t.updateAccess.Unlock()
	if t.ownerReleased {
		return os.ErrClosed
	}
	if t.options.FileDescriptor > 0 {
		return nil
	} else if t.options.EXP_ExternalConfiguration {
		t.options = tunOptions
		return nil
	}
	if tunOptions.IPRoute2TableIndex == 0 {
		tunOptions.IPRoute2TableIndex = t.options.IPRoute2TableIndex
	}
	return runInNetworkNamespace(t.options.NetNs, func() error {
		tunLink, err := linuxLinkByName(t.options.Name)
		if err != nil {
			return E.Cause(err, "find tun interface")
		}
		if err = applyLinuxOptionsUpdate(tunLink, t.options, tunOptions, t.owner); err != nil {
			// The transaction rolled its completed steps back on failure; t.options still describes
			// the previous state and a same-value retry replays the whole transition.
			return err
		}
		t.options = tunOptions
		return nil
	})
}

type linuxRoute struct {
	destination netip.Prefix
	gateway     netip.Addr
	linkIndex   int
	table       int
}

func (r linuxRoute) netlinkRoute() *netlink.Route {
	return &netlink.Route{
		Dst:       prefixToIPNet(r.destination),
		Gw:        r.gateway.AsSlice(),
		LinkIndex: r.linkIndex,
		Table:     r.table,
	}
}

func (r linuxRoute) netlinkRouteOwned(owner uint8) *netlink.Route {
	route := r.netlinkRoute()
	route.Protocol = netlink.RouteProtocol(owner)
	return route
}

func installedRoutes(tunLink netlink.Link, table int) ([]linuxRoute, error) {
	filter := &netlink.Route{Table: table, LinkIndex: tunLink.Attrs().Index}
	routes, err := linuxRouteListFiltered(netlink.FAMILY_ALL, filter, netlink.RT_FILTER_TABLE|netlink.RT_FILTER_OIF)
	if err != nil {
		return nil, E.Cause(err, "list routes")
	}
	return common.Map(routes, func(it netlink.Route) linuxRoute {
		if it.Dst == nil {
			it.Dst = defaultDestination(it.Family)
		}
		destination, _ := netipx.FromStdIPNet(it.Dst)
		gateway, _ := netipx.FromStdIP(it.Gw)
		return linuxRoute{destination: destination, gateway: gateway, linkIndex: it.LinkIndex, table: it.Table}
	}), nil
}

// installedOwnedRoutes returns only the routes carrying this TUN's originator protocol. Route
// protocol is Linux's per-route originator metadata (the same field iproute2 calls proto); it is
// not part of route lookup. It lets cleanup distinguish a route this instance added from an
// identical pre-existing route, including after options updates that changed the desired set.
func installedOwnedRoutes(linkIndex, table int, owner uint8) ([]linuxRoute, error) {
	if owner == 0 {
		return nil, nil
	}
	filter := &netlink.Route{Table: table, LinkIndex: linkIndex}
	routes, err := linuxRouteListFiltered(netlink.FAMILY_ALL, filter, netlink.RT_FILTER_TABLE|netlink.RT_FILTER_OIF)
	if err != nil {
		return nil, E.Cause(err, "list owned routes")
	}
	var owned []linuxRoute
	for _, it := range routes {
		if uint8(it.Protocol) != owner {
			continue
		}
		if it.Dst == nil {
			it.Dst = defaultDestination(it.Family)
		}
		destination, _ := netipx.FromStdIPNet(it.Dst)
		gateway, _ := netipx.FromStdIP(it.Gw)
		owned = append(owned, linuxRoute{
			destination: destination,
			gateway:     gateway,
			linkIndex:   it.LinkIndex,
			table:       it.Table,
		})
	}
	return owned, nil
}

func (o *Options) routes(tunLink netlink.Link) ([]linuxRoute, error) {
	routeRanges, err := o.BuildAutoRouteRanges(false)
	if err != nil {
		return nil, E.Cause(err, "build auto route ranges")
	}
	// An IPv6 address without auto route still needs the default route in this tun's own table:
	// the rule created for it sends every IPv6 packet to that table, and a table with only the
	// interface's own prefix would blackhole everything else. It is scoped to the table, so a
	// second TUN with its own table is unaffected.
	if !o.AutoRoute && len(o.Inet6Address) > 0 && len(o.Inet6RouteAddress) == 0 {
		routeRanges = append(routeRanges, netip.PrefixFrom(netip.IPv6Unspecified(), 0))
	}
	// Do not create gateway on linux by default
	gateway4, gateway6 := o.Inet4GatewayAddr(), o.Inet6GatewayAddr()
	return common.Map(routeRanges, func(it netip.Prefix) linuxRoute {
		gateway := gateway4
		if it.Addr().Is6() {
			gateway = gateway6
		}
		if gateway.IsUnspecified() {
			gateway = netip.Addr{}
		}
		return linuxRoute{destination: it, gateway: gateway, linkIndex: tunLink.Attrs().Index, table: o.IPRoute2TableIndex}
	}), nil
}

// nextIndex6 returns the priority for the IPv6 rule that sends traffic for this tun into its own
// route table. The rule must stay below every rule the instance did not create (so an existing
// lower-priority rule keeps winning) but above the auto-redirect rules this package owns, which
// are the ones it must never shadow.
//
// The previous implementation decremented past the lowest rule in the system and recorded the
// result in ruleIndex6. That ignored redirectRouteRulePriority, so a fresh instance could insert
// itself in front of the redirect rules, and it made cleanup depend on process-local state: a
// restart deleted rules by a priority the new process did not own.
func nextIndex6() int {
	ruleList, err := netlink.RuleList(netlink.FAMILY_V6)
	if err != nil {
		return -1
	}
	return nextIPv6RulePriority(ruleList)
}

// nextIPv6RulePriority is the pure part of nextIndex6, so the multi-instance behaviour can be
// tested without a live rule table.
func nextIPv6RulePriority(rules []netlink.Rule) int {
	var minIndex int
	for index := range rules {
		priority := rules[index].Priority
		if priority > redirectRouteRulePriority && (minIndex == 0 || priority < minIndex) {
			minIndex = priority
		}
	}
	return max(minIndex-1, redirectRouteRulePriority+1)
}

// ipv6Rule builds the no-auto-route IPv6 rule. Its identity is the pair (output interface, table):
// two TUN instances differ in both, so neither can shadow the other's rule. The priority only
// orders this rule against rules it did not create.
func (t *NativeTun) ipv6Rule(priority int) *netlink.Rule {
	rule := netlink.NewRule()
	rule.Priority = priority
	rule.Table = t.options.IPRoute2TableIndex
	rule.Family = unix.AF_INET6
	rule.OifName = t.options.Name
	return rule
}

// ipv6RuleDelete is the identity cleanup uses. It deliberately does not include the priority: the
// priority is derived from the live rule table and may change between the create and the delete.
func (t *NativeTun) ipv6RuleDelete() *netlink.Rule {
	rule := netlink.NewRule()
	rule.Family = unix.AF_INET6
	rule.OifName = t.options.Name
	rule.Table = t.options.IPRoute2TableIndex
	return rule
}

func (o *Options) rules() []*netlink.Rule {
	if !o.AutoRoute {
		if len(o.Inet6Address) > 0 {
			it := netlink.NewRule()
			it.Table = o.IPRoute2TableIndex
			it.Family = unix.AF_INET6
			it.OifName = o.Name
			return []*netlink.Rule{it}
		}
		return nil
	}

	p4 := len(o.Inet4Address) > 0
	p6 := len(o.Inet6Address) > 0
	if !p4 && !p6 {
		return nil
	}

	var rules []*netlink.Rule
	var it *netlink.Rule

	excludeRanges := o.ExcludedRanges()

	ruleStart := o.IPRoute2RuleIndex
	priority := ruleStart
	priority6 := priority

	if o.AutoRedirectMarkMode {
		inputMark := effectiveMark(o.AutoRedirectInputMark, DefaultAutoRedirectInputMark)
		outputMark := effectiveMark(o.AutoRedirectOutputMark, DefaultAutoRedirectOutputMark)
		resetMark := effectiveMark(o.AutoRedirectResetMark, DefaultAutoRedirectResetMark)
		tproxyMark := effectiveMark(o.AutoRedirectTProxyMark, DefaultAutoRedirectTProxyMark)
		markMask := int(inputMark | outputMark | resetMark | tproxyMark)
		inputMarkMask := markMask
		if o.AutoRedirectInputMarkMask != 0 {
			inputMarkMask = int(o.AutoRedirectInputMarkMask)
		}
		if p4 {
			it = netlink.NewRule()
			it.Priority = priority
			it.Mark = outputMark
			it.MarkSet = true
			it.Mask = markMask
			it.Goto = priority + 2
			it.Family = unix.AF_INET
			rules = append(rules, it)
			priority++

			it = netlink.NewRule()
			it.Priority = priority
			it.Mark = inputMark
			it.MarkSet = true
			it.Mask = inputMarkMask
			it.Table = o.IPRoute2TableIndex
			it.Family = unix.AF_INET
			rules = append(rules, it)
			priority++

			it = netlink.NewRule()
			it.Priority = priority
			it.Family = unix.AF_INET
			rules = append(rules, it)
		}
		if p6 {
			it = netlink.NewRule()
			it.Priority = priority6
			it.Mark = outputMark
			it.MarkSet = true
			it.Mask = markMask
			it.Goto = priority6 + 2
			it.Family = unix.AF_INET6
			rules = append(rules, it)
			priority6++

			it = netlink.NewRule()
			it.Priority = priority6
			it.Mark = inputMark
			it.MarkSet = true
			it.Mask = inputMarkMask
			it.Table = o.IPRoute2TableIndex
			it.Family = unix.AF_INET6
			rules = append(rules, it)
			priority6++

			it = netlink.NewRule()
			it.Priority = priority6
			it.Family = unix.AF_INET6
			rules = append(rules, it)
		}
		if p4 {
			it = netlink.NewRule()
			it.Priority = o.IPRoute2AutoRedirectFallbackRuleIndex
			it.Mark = outputMark
			it.MarkSet = true
			it.Mask = markMask
			it.Invert = true
			it.Table = o.IPRoute2TableIndex
			it.Family = unix.AF_INET
			rules = append(rules, it)
		}
		if p6 {
			it = netlink.NewRule()
			it.Priority = o.IPRoute2AutoRedirectFallbackRuleIndex
			it.Mark = outputMark
			it.MarkSet = true
			it.Mask = markMask
			it.Invert = true
			it.Table = o.IPRoute2TableIndex
			it.Family = unix.AF_INET6
			rules = append(rules, it)
		}
		return rules
	}

	nopPriority := ruleStart + 10
	for _, excludeRange := range excludeRanges {
		if p4 {
			it = netlink.NewRule()
			it.Priority = priority
			it.UIDRange = netlink.NewRuleUIDRange(excludeRange.Start, excludeRange.End)
			it.Goto = nopPriority
			it.Family = unix.AF_INET
			rules = append(rules, it)
		}
		if p6 {
			it = netlink.NewRule()
			it.Priority = priority6
			it.UIDRange = netlink.NewRuleUIDRange(excludeRange.Start, excludeRange.End)
			it.Goto = nopPriority
			it.Family = unix.AF_INET6
			rules = append(rules, it)
		}
	}
	if len(excludeRanges) > 0 {
		if p4 {
			priority++
		}
		if p6 {
			priority6++
		}
	}
	if len(o.IncludeInterface) > 0 {
		matchPriority := priority + 2
		matchPriority6 := priority6 + 2
		for _, includeInterface := range o.IncludeInterface {
			if p4 {
				it = netlink.NewRule()
				it.Priority = priority
				it.IifName = includeInterface
				it.Goto = matchPriority
				it.Family = unix.AF_INET
				rules = append(rules, it)
			}
			if p6 {
				it = netlink.NewRule()
				it.Priority = priority6
				it.IifName = includeInterface
				it.Goto = matchPriority6
				it.Family = unix.AF_INET6
				rules = append(rules, it)
			}
		}
		if p4 {
			priority++
		}
		if p6 {
			priority6++
		}
		if p4 {
			it = netlink.NewRule()
			it.Priority = priority
			it.Family = unix.AF_INET
			it.Goto = nopPriority
			rules = append(rules, it)
			priority++

			it = netlink.NewRule()
			it.Priority = matchPriority
			it.Family = unix.AF_INET
			rules = append(rules, it)
			priority++
		}
		if p6 {
			it = netlink.NewRule()
			it.Priority = priority6
			it.Family = unix.AF_INET6
			it.Goto = nopPriority
			rules = append(rules, it)
			priority6++

			it = netlink.NewRule()
			it.Priority = matchPriority6
			it.Family = unix.AF_INET6
			rules = append(rules, it)
			priority6++
		}
	} else if len(o.ExcludeInterface) > 0 {
		for _, excludeInterface := range o.ExcludeInterface {
			if p4 {
				it = netlink.NewRule()
				it.Priority = priority
				it.IifName = excludeInterface
				it.Goto = nopPriority
				it.Family = unix.AF_INET
				rules = append(rules, it)
			}
			if p6 {
				it = netlink.NewRule()
				it.Priority = priority6
				it.IifName = excludeInterface
				it.Goto = nopPriority
				it.Family = unix.AF_INET6
				rules = append(rules, it)
			}
		}

		if p4 {
			priority++
		}
		if p6 {
			priority6++
		}
	}

	if runtime.GOOS == "android" && o.InterfaceMonitor.AndroidVPNEnabled() {
		const protectedFromVPN = 0x20000
		if p4 {
			it = netlink.NewRule()
			if o.InterfaceMonitor.OverrideAndroidVPN() {
				it.Mark = protectedFromVPN
				it.MarkSet = true
			}
			it.Mask = protectedFromVPN
			it.Priority = priority
			it.Family = unix.AF_INET
			it.Goto = nopPriority
			rules = append(rules, it)
			priority++
		}
		if p6 {
			it = netlink.NewRule()
			if o.InterfaceMonitor.OverrideAndroidVPN() {
				it.Mark = protectedFromVPN
				it.MarkSet = true
			}
			it.Mask = protectedFromVPN
			it.Family = unix.AF_INET6
			it.Priority = priority6
			it.Goto = nopPriority
			rules = append(rules, it)
			priority6++
		}
	}

	if o.StrictRoute {
		if !p4 {
			it = netlink.NewRule()
			it.Priority = priority
			it.Family = unix.AF_INET
			it.Type = unix.FR_ACT_UNREACHABLE
			rules = append(rules, it)
			priority++
		}
		if !p6 {
			it = netlink.NewRule()
			it.Priority = priority6
			it.Family = unix.AF_INET6
			it.Type = unix.FR_ACT_UNREACHABLE
			rules = append(rules, it)
			priority6++
		}
	}

	inet4Prefixes := common.Uniq(common.Map(o.Inet4Address, netip.Prefix.Masked))
	if runtime.GOOS != "android" {
		if p4 {
			for _, prefix := range inet4Prefixes {
				it = netlink.NewRule()
				it.Priority = priority
				it.Dst = prefix
				it.Table = o.IPRoute2TableIndex
				it.Family = unix.AF_INET
				rules = append(rules, it)
			}
			priority++

			it = netlink.NewRule()
			it.Priority = priority
			it.Table = o.IPRoute2TableIndex
			it.SuppressPrefixlen = 0
			it.Family = unix.AF_INET
			rules = append(rules, it)
			priority++
		}
		if p6 {
			it = netlink.NewRule()
			it.Priority = priority6
			it.Table = o.IPRoute2TableIndex
			it.SuppressPrefixlen = 0
			it.Family = unix.AF_INET6
			rules = append(rules, it)
			priority6++
		}
		if p4 {
			it = netlink.NewRule()
			it.Priority = priority
			it.Invert = true
			it.Dport = netlink.NewRulePortRange(53, 53)
			it.Table = unix.RT_TABLE_MAIN
			it.SuppressPrefixlen = 0
			it.Family = unix.AF_INET
			rules = append(rules, it)
		}
		if p6 {
			it = netlink.NewRule()
			it.Priority = priority6
			it.Invert = true
			it.Dport = netlink.NewRulePortRange(53, 53)
			it.Table = unix.RT_TABLE_MAIN
			it.SuppressPrefixlen = 0
			it.Family = unix.AF_INET6
			rules = append(rules, it)
		}
	}
	if p4 {
		it = netlink.NewRule()
		it.Priority = priority
		it.IifName = o.Name
		it.Goto = nopPriority
		it.Family = unix.AF_INET
		rules = append(rules, it)
		priority++

		it = netlink.NewRule()
		it.Priority = priority
		it.Invert = true
		it.IifName = "lo"
		it.Table = o.IPRoute2TableIndex
		it.Family = unix.AF_INET
		rules = append(rules, it)

		it = netlink.NewRule()
		it.Priority = priority
		it.IifName = "lo"
		it.Src = netip.PrefixFrom(netip.IPv4Unspecified(), 32)
		it.Table = o.IPRoute2TableIndex
		it.Family = unix.AF_INET
		rules = append(rules, it)

		for _, prefix := range inet4Prefixes {
			it = netlink.NewRule()
			it.Priority = priority
			it.IifName = "lo"
			it.Src = prefix
			it.Table = o.IPRoute2TableIndex
			it.Family = unix.AF_INET
			rules = append(rules, it)
		}
		// priority++
	}
	if p6 {
		it = netlink.NewRule()
		it.Priority = priority6
		it.IifName = o.Name
		it.Goto = nopPriority
		it.Family = unix.AF_INET6
		rules = append(rules, it)
		priority6++

		for _, prefix := range common.Uniq(common.Map(o.Inet6Address, netip.Prefix.Masked)) {
			it = netlink.NewRule()
			it.Priority = priority6
			it.IifName = "lo"
			it.Src = prefix
			it.Table = o.IPRoute2TableIndex
			it.Family = unix.AF_INET6
			rules = append(rules, it)
		}
		priority6++

		it = netlink.NewRule()
		it.Priority = priority6
		it.IifName = "lo"
		it.Src = netip.PrefixFrom(netip.IPv6Unspecified(), 1)
		it.Goto = nopPriority
		it.Family = unix.AF_INET6
		rules = append(rules, it)

		it = netlink.NewRule()
		it.Priority = priority6
		it.IifName = "lo"
		it.Src = netip.PrefixFrom(netip.AddrFrom16([16]byte{0: 128}), 1)
		it.Goto = nopPriority
		it.Family = unix.AF_INET6
		rules = append(rules, it)
		priority6++

		it = netlink.NewRule()
		it.Priority = priority6
		it.Table = o.IPRoute2TableIndex
		it.Family = unix.AF_INET6
		rules = append(rules, it)
		// priority6++
	}
	if p4 {
		it = netlink.NewRule()
		it.Priority = nopPriority
		it.Family = unix.AF_INET
		rules = append(rules, it)
	}
	if p6 {
		it = netlink.NewRule()
		it.Priority = nopPriority
		it.Family = unix.AF_INET6
		rules = append(rules, it)
	}
	return rules
}

func addRoutes(routes []linuxRoute, owner uint8) ([]linuxRoute, error) {
	var added []linuxRoute
	for _, route := range routes {
		err := linuxRouteAdd(route.netlinkRouteOwned(owner))
		if err != nil {
			if linuxAlreadyExists(err) {
				// Another owner's route with this exact key is not ours to replace or delete.
				// The same error from a route that already carries our protocol is a repeated
				// add after a partial failure, which is already at the desired state.
				existing, listErr := installedOwnedRoutes(route.linkIndex, route.table, owner)
				if listErr == nil && slices.Contains(existing, route) {
					continue
				}
			}
			rollbackErr := removeRoutesOwned(added, owner)
			return added, E.Errors(E.Cause(err, "add route ", route.destination), rollbackErr)
		}
		added = append(added, route)
	}
	return added, nil
}

func removeRoutes(routes []linuxRoute) error {
	var err error
	for _, route := range routes {
		deleteErr := linuxRouteDel(route.netlinkRoute())
		if deleteErr != nil {
			err = E.Errors(err, E.Cause(deleteErr, "delete route ", route.destination))
		}
	}
	return err
}

func removeRoutesOwned(routes []linuxRoute, owner uint8) error {
	var err error
	for _, route := range routes {
		deleteErr := linuxRouteDel(route.netlinkRouteOwned(owner))
		if deleteErr != nil && !linuxMissing(deleteErr) {
			err = E.Errors(err, E.Cause(deleteErr, "delete route ", route.destination))
		}
	}
	return err
}

func ruleDifference(rules, excluded []*netlink.Rule) []*netlink.Rule {
	return common.Filter(rules, func(rule *netlink.Rule) bool {
		return !slices.ContainsFunc(excluded, func(other *netlink.Rule) bool {
			return reflect.DeepEqual(rule, other)
		})
	})
}

func addRules(rules []*netlink.Rule, owner uint8) error {
	for i, rule := range rules {
		_, err := addLinuxRule(rule, owner)
		if err != nil {
			return E.Cause(err, "add rule ", i, "/", len(rules))
		}
	}
	return nil
}

func (t *NativeTun) unsetRules() error {
	if t.options.FileDescriptor > 0 {
		return nil
	}
	if t.owner == 0 || t.ownerReleased {
		return nil
	}
	// Rules are owned by the FRA_PROTOCOL tag allocated to this TUN, not by a priority range.
	// Priority is ordering, and several of the rules that must be cleaned up (including rules
	// that carry no table or interface name) share a priority with unrelated programs and with
	// another TUN instance. List by ownership and delete each rule's complete identity.
	ruleList, err := linuxRuleList(netlink.FAMILY_ALL)
	if err != nil {
		return E.Cause(err, "list rules")
	}
	var errs error
	for _, ownedRule := range ruleList {
		if ownedRule.Owner != t.owner {
			continue
		}
		ruleToDel := ownedRule.Rule
		err = linuxRuleDel(&ruleToDel, ownedRule.Owner)
		if err != nil && !linuxMissing(err) {
			errs = E.Errors(errs, E.Cause(err, "unset rule ", ruleToDel.Priority, " for ", ruleToDel.Family))
		}
	}
	return errs
}

func (t *NativeTun) resetRules() error {
	if err := t.unsetRules(); err != nil {
		return err
	}
	return addRules(t.options.rules(), t.owner)
}

func (t *NativeTun) routeUpdate(_ *control.Interface, flags int) {
	if flags&FlagAndroidVPNUpdate == 0 {
		return
	}
	err := t.resetRules()
	if err != nil {
		if t.options.Logger != nil {
			t.options.Logger.Error(E.Cause(err, "reset route"))
		}
	}
}

func (t *NativeTun) setSearchDomainForSystemdResolved() error {
	ctlPath, err := exec.LookPath("resolvectl")
	if err != nil {
		return nil
	}
	dnsAddress, err := t.options.DNSServerAddress()
	if err != nil {
		return err
	}
	go func() {
		_ = shell.Exec(ctlPath, "dnsovertls", t.options.Name, "no").Run()
		_ = shell.Exec(ctlPath, "domain", t.options.Name, "~.").Run()
		_ = shell.Exec(ctlPath, "default-route", t.options.Name, "true").Run()
		_ = shell.Exec(ctlPath, append([]string{"dns", t.options.Name}, common.Map(dnsAddress, netip.Addr.String)...)...).Run()
	}()
	return nil
}

func (t *NativeTun) FlushDNSCache() {
	if t.options.FileDescriptor != 0 || t.options.EXP_ExternalConfiguration || t.options.DNSModeOrDefault() == DNSModeDisabled || t.options.NetNs != "" {
		return
	}
	ctlPath, err := exec.LookPath("resolvectl")
	if err != nil {
		return
	}
	// systemd-resolved flushes the cache of a link only when the link switches its current DNS server
	// (link_set_dns_server in resolved-link.c), which a network change never causes for the TUN link.
	go shell.Exec(ctlPath, "flush-caches").Run()
}

func (t *NativeTun) unsetSearchDomainForSystemdResolved() {
	ctlPath, err := exec.LookPath("resolvectl")
	if err != nil {
		return
	}
	_ = shell.Exec(ctlPath, "revert", t.options.Name).Run()
}

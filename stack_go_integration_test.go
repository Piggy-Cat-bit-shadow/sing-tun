//go:build (linux && !android) || (darwin && !ios) || windows

package tun

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"github.com/sagernet/sing-tun/gtcpip/checksum"
	"github.com/sagernet/sing-tun/gtcpip/header"
	"io"
	"net"
	"net/netip"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type kernelStackConfig struct {
	stackFactory func(StackOptions) (Stack, error)
	congestion   string
	prepareStack func(*Go)
	mtu          uint32
	gso          bool
	multiQueue   bool
	memoryLink   bool
	// memoryCapabilities is what the memory device declares for the AAR-style offload paths: the
	// device header it wants in front of every packet, and whether it computes checksums and accepts
	// several segments per frame.
	memoryCapabilities MemoryTunCapabilities
	// memoryOutboundFrame, when set, is called with every frame the memory device hands to the bridge,
	// before it is forwarded to the kernel device. It is how a test observes what the stack itself
	// put on the wire.
	memoryOutboundFrame func([]byte)
	noHandler           bool
	// afterDevice runs once the platform device exists and before it starts. A test that drives the device's inbound
	// ring (the read-pool cases) installs its seams here, so the first window is measured with them in place.
	afterDevice func(Tun)
	// memoryPressure is what the stack reports as the system's pressure. Tests that check a pressure-driven release
	// set it; otherwise the stack sees none.
	memoryPressure       func() MemoryPressure
	prepare              func(*testing.T, *Options)
	configure            func(*testing.T, Options)
	ctx                  context.Context
	handshake            func(*GoConn) error
	udpMapping           NATMapping
	udpFiltering         NATFiltering
	dialer               net.Dialer
	socketBuffer         int
	upstreamSocketBuffer int
}

type kernelAccept struct {
	conn *GoConn
	err  error
}

type kernelStackFixture struct {
	stack *Go
	// device is the platform device the fixture opened. Some cases have to reach the device itself - the read
	// pool tests drive its inbound ring - and keeping the handle here is cheaper than a second constructor.
	device               Tun
	memoryTun            *MemoryTun
	bridge               *memoryBridge
	options              Options
	access               sync.Mutex
	tcp                  map[uint16]chan kernelAccept
	udp                  map[uint16]chan N.PacketConn
	port                 atomic.Uint32
	dialer               net.Dialer
	socketBuffer         int
	upstreamSocketBuffer int
	handshake            func(*GoConn) error
}

var kernelInterfaceSequence atomic.Uint32

func newKernelStackFixture(t *testing.T, config kernelStackConfig) *kernelStackFixture {
	t.Helper()
	index := kernelInterfaceSequence.Add(1)
	if index >= 1<<14 {
		t.Fatal("test interface address range exhausted")
	}
	fixture := &kernelStackFixture{
		tcp:                  make(map[uint16]chan kernelAccept),
		udp:                  make(map[uint16]chan N.PacketConn),
		dialer:               config.dialer,
		socketBuffer:         config.socketBuffer,
		upstreamSocketBuffer: config.upstreamSocketBuffer,
		handshake:            config.handshake,
		options: Options{
			MTU:                       config.mtu,
			GSO:                       config.gso,
			MultiQueue:                config.multiQueue,
			Inet4Address:              []netip.Prefix{netip.PrefixFrom(netip.AddrFrom4([4]byte{198, 18 + byte(index>>13), byte(index >> 5), byte(index<<3) | 1}), 29)},
			Inet6Address:              []netip.Prefix{netip.MustParsePrefix(fmt.Sprintf("fd73:ab91:%x::1/64", index))},
			EXP_ExternalConfiguration: true,
			EXP_MultiPendingPackets:   true,
			Logger:                    logger.NOP(),
		},
	}
	if fixture.dialer.Timeout == 0 {
		fixture.dialer.Timeout = 3 * time.Second
	}
	if runtime.GOOS != "darwin" {
		fixture.options.Name = fmt.Sprintf("gotest%d", index)
	}
	if runtime.GOOS == "windows" {
		// Wintun adapters persist after the process that created them, and a name that only counts within this process
		// collides with a previous run's adapter ("Cannot create a file when that file already exists") - the fixture
		// would then measure whatever the old adapter still held. The process id makes the name unique per run.
		fixture.options.Name = fmt.Sprintf("dshtun%d-%d", os.Getpid(), index)
	}
	if config.prepare != nil {
		config.prepare(t, &fixture.options)
	}
	device, err := New(fixture.options)
	if err != nil {
		t.Fatal(err)
	}
	fixture.device = device
	if config.afterDevice != nil {
		config.afterDevice(device)
	}
	t.Cleanup(func() { device.Close() })
	fixture.options.Name, err = device.Name()
	if err != nil {
		t.Fatal(err)
	}
	configureKernelInterface(t, device, fixture.options)
	if config.configure != nil {
		config.configure(t, fixture.options)
	}
	err = device.Start()
	if err != nil {
		t.Fatal(err)
	}
	if config.ctx == nil {
		config.ctx = context.Background()
	}
	var stackTun Tun
	stackTun = device
	if config.memoryLink {
		fixture.bridge = newMemoryBridgeWithCapabilities(t, device, int(fixture.options.MTU),
			config.memoryCapabilities, config.memoryOutboundFrame)
		fixture.memoryTun = fixture.bridge.memoryTun
		stackTun = fixture.memoryTun
	}
	var handler Handler = fixture
	if config.noHandler {
		handler = nil
	}
	stackOptions := StackOptions{
		Context: config.ctx, Tun: stackTun, TunOptions: fixture.options,
		Handler: handler, Logger: logger.NOP(), UDPTimeout: time.Minute, ICMPTimeout: time.Minute,
		UDPMapping: config.udpMapping, UDPFiltering: config.udpFiltering,
		TCPCongestionControl: config.congestion, MemoryPressure: config.memoryPressure,
	}
	var stack Stack
	if config.stackFactory != nil {
		stack, err = config.stackFactory(stackOptions)
		if err != nil {
			t.Fatal(err)
		}
		fixture.stack, _ = stack.(*Go)
	} else {
		fixture.stack, err = NewGo(stackOptions)
		if err != nil {
			t.Fatal(err)
		}
		stack = fixture.stack
	}
	if config.prepareStack != nil {
		if fixture.stack == nil {
			t.Fatal("prepareStack requires the Go stack")
		}
		config.prepareStack(fixture.stack)
	}
	err = stack.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stack.Close() })
	return fixture
}

type memoryBridge struct {
	// observeOutbound records every frame the memory device produced, when a test asked for it.
	observeOutbound func([]byte)

	device           Tun
	memoryTun        *MemoryTun
	inbound          bridgeGate
	outbound         bridgeGate
	outboundLargest  atomic.Int64
	outboundDrop     atomic.Int32
	observerAccess   sync.Mutex
	inboundObserver  func(packet []byte)
	outboundObserver func(packet []byte)
	outboundFilter   func(packet []byte) bool
	done             chan struct{}
}

type bridgeGate struct {
	access sync.Mutex
	resume *sync.Cond
	paused bool
}

func (g *bridgeGate) pass() {
	g.access.Lock()
	for g.paused {
		g.resume.Wait()
	}
	g.access.Unlock()
}

func (g *bridgeGate) pause(paused bool) {
	g.access.Lock()
	g.paused = paused
	g.access.Unlock()
	g.resume.Broadcast()
}

func newMemoryBridge(t *testing.T, device Tun, mtu int) *memoryBridge {
	return newMemoryBridgeWithCapabilities(t, device, mtu, MemoryTunCapabilities{}, nil)
}

func newMemoryBridgeWithCapabilities(t *testing.T, device Tun, mtu int, capabilities MemoryTunCapabilities,
	observe func([]byte)) *memoryBridge {
	bridge := &memoryBridge{device: device, done: make(chan struct{}), observeOutbound: observe}
	bridge.inbound.resume = sync.NewCond(&bridge.inbound.access)
	bridge.outbound.resume = sync.NewCond(&bridge.outbound.access)
	bridge.memoryTun = NewMemoryTun(MemoryTunOptions{
		MTU: mtu, Capabilities: capabilities, Outbound: bridge.writeOutbound,
	})
	t.Cleanup(func() { bridge.memoryTun.Close() })
	go bridge.pumpInbound()
	t.Cleanup(func() {
		close(bridge.done)
		bridge.inbound.pause(false)
		bridge.outbound.pause(false)
	})
	return bridge
}

func (b *memoryBridge) pumpInbound() {
	storage := make([]byte, 65536+PacketOffset)
	for {
		n, err := b.device.Read(storage)
		if err != nil {
			return
		}
		if n <= PacketOffset {
			continue
		}
		b.inbound.pass()
		select {
		case <-b.done:
			return
		default:
		}
		b.observerAccess.Lock()
		observer := b.inboundObserver
		b.observerAccess.Unlock()
		if observer != nil {
			observer(storage[PacketOffset:n])
		}
		packet := storage[PacketOffset:n]
		if header := b.memoryTun.Capabilities().DeviceHeader; header > 0 {
			// Inbound too: a device that declares a header frames every packet it delivers, so the
			// bridge has to add one on the way in or the stack skips the first bytes of the packet.
			framed := make([]byte, header+len(packet))
			copy(framed[header:], packet)
			packet = framed
		}
		_, err = b.memoryTun.WritePackets([][]byte{packet})
		if err != nil {
			return
		}
	}
}

func (b *memoryBridge) writeOutbound(packets []*buf.Buffer) {
	defer buf.ReleaseMulti(packets)
	for _, packet := range packets {
		frame := bytes.Clone(packet.Bytes())
		if b.observeOutbound != nil {
			b.observeOutbound(bytes.Clone(frame))
		}
		// This bridge emulates a device that DOES offload, because the memory device declares it. A
		// kernel TUN does not: it has no virtio header, no GSO and no checksum offload. So the bridge
		// has to do what the kernel TUN cannot - split the aggregate, complete the checksum, and
		// rewrite the IP lengths - or the peer sees malformed frames and the connection never
		// completes. Frames produced without offload pass straight through.
		frames := b.completeOffload(frame)
		b.outbound.pass()
		for _, framed := range frames {
			frame := make([]byte, PacketOffset+len(framed))
			copy(frame[PacketOffset:], framed)
			if err := b.forwardOutbound(frame); err != nil {
				return
			}
		}
	}
}

// completeOffload turns one frame the memory device produced into the frames a plain kernel TUN can
// accept: the device header is removed, a GSO aggregate is split at its gso size, and each resulting
// segment gets its IP length and transport checksum recomputed. A frame with no header and no offload
// flags is returned unchanged, so the control that declares nothing measures a straight path.
func (b *memoryBridge) completeOffload(frame []byte) [][]byte {
	width := b.memoryTun.Capabilities().DeviceHeader
	if width == 0 || len(frame) <= width {
		return [][]byte{frame}
	}
	deviceHeader := frame[:width]
	payload := frame[width:]
	var (
		needsChecksum  bool
		gsoType        uint8
		gsoSize        uint16
		checksumStart  uint16
		checksumOffset uint16
	)
	if width >= memoryTunVirtioHeaderLen {
		needsChecksum = deviceHeader[0]&memoryTunVirtioFlagNeedsCsum != 0
		gsoType = deviceHeader[1]
		gsoSize = uint16(deviceHeader[4]) | uint16(deviceHeader[5])<<8
		checksumStart = uint16(deviceHeader[6]) | uint16(deviceHeader[7])<<8
		checksumOffset = uint16(deviceHeader[8]) | uint16(deviceHeader[9])<<8
	}
	split := func(segment []byte) []byte {
		out := bytes.Clone(segment)
		ip := header.IPv4(out)
		if len(out) >= header.IPv4MinimumSize && ip.IsValid(len(out)) {
			ip.SetTotalLength(uint16(len(out)))
			ip.SetChecksum(0)
			ip.SetChecksum(^ip.CalculateChecksum())
			if needsChecksum && int(checksumStart) >= header.IPv4MinimumSize && len(out) > int(checksumStart) {
				tcp := header.TCP(out[checksumStart:])
				if len(tcp) >= header.TCPMinimumSize {
					pseudo := header.PseudoHeaderChecksum(header.TCPProtocolNumber,
						ip.SourceAddressSlice(), ip.DestinationAddressSlice(), uint16(len(tcp)))
					tcp.SetChecksum(0)
					tcp.SetChecksum(^checksum.Checksum(tcp, pseudo))
					_ = checksumOffset
				}
			}
		}
		return out
	}
	if gsoType != 0 && gsoSize > 0 && int(gsoSize) < len(payload) {
		var segments [][]byte
		for offset := 0; offset < len(payload); offset += int(gsoSize) {
			end := min(offset+int(gsoSize), len(payload))
			segments = append(segments, split(payload[offset:end]))
		}
		return segments
	}
	return [][]byte{split(payload)}
}

func (b *memoryBridge) forwardOutbound(frame []byte) error {
	packet := frame[PacketOffset:]
	if b.outboundDrop.Load() > 0 && b.outboundDrop.Add(-1) >= 0 {
		return nil
	}
	b.observerAccess.Lock()
	observer := b.outboundObserver
	filter := b.outboundFilter
	b.observerAccess.Unlock()
	if filter != nil && !filter(packet) {
		return nil
	}
	if observer != nil {
		observer(packet)
	}
	for {
		largest := b.outboundLargest.Load()
		if int64(len(packet)) <= largest || b.outboundLargest.CompareAndSwap(largest, int64(len(packet))) {
			break
		}
	}
	PacketFillHeader(frame, header.IPVersion(packet))
	_, err := b.device.Write(frame)
	return err
}

func (b *memoryBridge) pauseOutbound(paused bool) {
	b.outbound.pause(paused)
}

func (b *memoryBridge) pauseInbound(paused bool) {
	b.inbound.pause(paused)
}

func (b *memoryBridge) observe(inbound func(packet []byte), outbound func(packet []byte)) {
	b.observerAccess.Lock()
	b.inboundObserver = inbound
	b.outboundObserver = outbound
	b.observerAccess.Unlock()
}

func (b *memoryBridge) filterOutbound(filter func(packet []byte) bool) {
	b.observerAccess.Lock()
	b.outboundFilter = filter
	b.observerAccess.Unlock()
}

func (f *kernelStackFixture) kernelAddress(ipv6 bool) netip.Addr {
	if ipv6 {
		return f.options.Inet6Address[0].Addr()
	}
	return f.options.Inet4Address[0].Addr()
}

func (f *kernelStackFixture) JudgeFlow(uint8, netip.AddrPort, netip.AddrPort, []byte) FlowVerdict {
	return FlowVerdict{Action: ActionAccept}
}

func (f *kernelStackFixture) NewDNSPacket([]byte, M.Socksaddr, M.Socksaddr, N.PacketWriter) {}

func (f *kernelStackFixture) NewConnectionEx(_ context.Context, conn net.Conn, _, destination M.Socksaddr, _ N.CloseHandlerFunc) {
	f.access.Lock()
	accepted := f.tcp[destination.Port]
	f.access.Unlock()
	if accepted == nil {
		conn.Close()
		return
	}
	goConn := conn.(*GoConn)
	goConn.SetDeadline(time.Now().Add(10 * time.Second))
	var err error
	if f.handshake != nil {
		err = f.handshake(goConn)
	} else {
		err = goConn.HandshakeSuccess()
	}
	accepted <- kernelAccept{conn: goConn, err: err}
}

func (f *kernelStackFixture) NewPacketConnectionEx(_ context.Context, conn N.PacketConn, _, destination M.Socksaddr, _ N.CloseHandlerFunc) {
	f.access.Lock()
	accepted := f.udp[destination.Port]
	f.access.Unlock()
	if accepted == nil {
		conn.Close()
		return
	}
	accepted <- conn
}

func (f *kernelStackFixture) address(ipv6 bool, port uint16) string {
	return netip.AddrPortFrom(f.kernelAddress(ipv6).Next(), port).String()
}

func (f *kernelStackFixture) pair(t *testing.T, ipv6 bool) (*net.TCPConn, *GoConn) {
	t.Helper()
	port := uint16(20000 + f.port.Add(1))
	accepted := make(chan kernelAccept, 1)
	f.access.Lock()
	f.tcp[port] = accepted
	f.access.Unlock()
	conn, err := f.dialer.Dial("tcp", f.address(ipv6, port))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	if f.socketBuffer > 0 {
		err = conn.(*net.TCPConn).SetReadBuffer(f.socketBuffer)
		if err != nil {
			t.Fatal(err)
		}
		err = conn.(*net.TCPConn).SetWriteBuffer(f.socketBuffer)
		if err != nil {
			t.Fatal(err)
		}
	}
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	select {
	case result := <-accepted:
		if result.err != nil {
			t.Fatal(result.err)
		}
		t.Cleanup(func() { result.conn.Close() })
		return conn.(*net.TCPConn), result.conn
	case <-time.After(3 * time.Second):
		t.Fatal("Go connection handshake did not complete")
		return nil, nil
	}
}

type kernelSocket struct {
	*net.TCPConn
	access sync.Mutex
	owner  io.Closer
	closed bool
}

func (s *kernelSocket) Attach(owner io.Closer) (io.Closer, bool) {
	s.access.Lock()
	defer s.access.Unlock()
	if s.closed || s.owner != nil {
		return nil, false
	}
	s.owner = owner
	return s.TCPConn, true
}

func (s *kernelSocket) Detach() {
	s.access.Lock()
	s.owner = nil
	closed := s.closed
	s.access.Unlock()
	if closed {
		s.TCPConn.Close()
	}
}

func (s *kernelSocket) Close() error {
	s.access.Lock()
	s.closed = true
	owner := s.owner
	s.access.Unlock()
	if owner != nil {
		return owner.Close()
	}
	return s.TCPConn.Close()
}

func (f *kernelStackFixture) splicePair(t *testing.T, ipv6 bool) (*net.TCPConn, *net.TCPConn, *atomic.Int64, *atomic.Int64) {
	t.Helper()
	client, goConn := f.pair(t, ipv6)
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	remote, err := net.DialTCP("tcp4", nil, listener.Addr().(*net.TCPAddr))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { remote.Close() })
	peer, err := listener.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { peer.Close() })
	if f.upstreamSocketBuffer > 0 {
		for _, socket := range []*net.TCPConn{remote, peer} {
			err = socket.SetReadBuffer(f.upstreamSocketBuffer)
			if err != nil {
				t.Fatal(err)
			}
			err = socket.SetWriteBuffer(f.upstreamSocketBuffer)
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	peer.SetDeadline(time.Now().Add(10 * time.Second))
	upload := new(atomic.Int64)
	download := new(atomic.Int64)
	spliced := goConn.Splice(&kernelSocket{TCPConn: remote}, SpliceOptions{
		ReadCounters:  []N.CountFunc{func(n int64) { upload.Add(n) }},
		WriteCounters: []N.CountFunc{func(n int64) { download.Add(n) }},
		OnClose:       func(error) { remote.Close() },
	})
	if !spliced {
		t.Fatal("splice refused")
	}
	return client, peer, upload, download
}

func kernelPayload(size int, seed uint32) []byte {
	data := make([]byte, size)
	for index := range data {
		seed ^= seed << 13
		seed ^= seed >> 17
		seed ^= seed << 5
		data[index] = byte(seed)
	}
	return data
}

func kernelTransfer(sender net.Conn, receiver net.Conn, payload []byte, buffered bool) error {
	written := make(chan error, 1)
	go func() {
		var err error
		if buffered {
			writer := sender.(N.ExtendedWriter)
			for offset := 0; offset < len(payload); {
				length := min(len(payload)-offset, 32749)
				buffer := buf.NewSize(length + 128)
				buffer.Resize(128, 0)
				common.Must1(buffer.Write(payload[offset : offset+length]))
				err = writer.WriteBuffer(buffer)
				if err != nil {
					break
				}
				offset += length
			}
		} else {
			_, err = sender.Write(payload)
		}
		if err == nil {
			err = N.CloseWrite(sender)
		}
		written <- err
	}()
	data, err := io.ReadAll(io.LimitReader(receiver, int64(len(payload)+1)))
	if err != nil {
		return err
	}
	if !bytes.Equal(data, payload) {
		return E.New("payload mismatch: received ", len(data), " bytes, wanted ", len(payload))
	}
	return <-written
}

func TestGoKernelStream(t *testing.T) {
	previous := runtime.GOMAXPROCS(4)
	defer runtime.GOMAXPROCS(previous)
	configs := []kernelStackConfig{{mtu: 1500}, {mtu: 9000}, {mtu: 65535}}
	if runtime.GOOS == "linux" {
		configs = append(configs, kernelStackConfig{mtu: 1500, gso: true}, kernelStackConfig{mtu: 1500, multiQueue: true}, kernelStackConfig{mtu: 1500, gso: true, multiQueue: true})
	}
	if runtime.GOOS != "windows" {
		configs = append(configs, kernelStackConfig{mtu: 1500, memoryLink: true}, kernelStackConfig{mtu: 9000, memoryLink: true})
	}
	for _, config := range configs {
		t.Run(fmt.Sprintf("mtu=%d/gso=%v/mq=%v/memory=%v", config.mtu, config.gso, config.multiQueue, config.memoryLink), func(configurationTest *testing.T) {
			fixture := newKernelStackFixture(configurationTest, config)
			for _, ipv6 := range []bool{false, true} {
				configurationTest.Run(fmt.Sprintf("ipv6=%v", ipv6), func(addressTest *testing.T) {
					addressTest.Parallel()
					for _, splice := range []bool{false, true} {
						if splice && config.memoryLink {
							continue
						}
						addressTest.Run(fmt.Sprintf("duplex/splice=%v", splice), func(scenarioTest *testing.T) {
							scenarioTest.Parallel()
							var client, server net.Conn
							var upload, download *atomic.Int64
							if splice {
								client, server, upload, download = fixture.splicePair(scenarioTest, ipv6)
							} else {
								client, server = fixture.pair(scenarioTest, ipv6)
							}
							payload := kernelPayload(4<<20, 71)
							response := kernelPayload(4<<20, 97)
							result := make(chan error, 1)
							go func() { result <- kernelTransfer(client, server, payload, false) }()
							err := kernelTransfer(server, client, response, !splice)
							if err != nil {
								scenarioTest.Error("download:", err)
							}
							err = <-result
							if err != nil {
								scenarioTest.Error("upload:", err)
							}
							if splice && (upload.Load() != int64(len(payload)) || download.Load() != int64(len(response))) {
								scenarioTest.Errorf("counts upload=%d download=%d", upload.Load(), download.Load())
							}
						})
					}
					addressTest.Run("wait_read_buffer", func(scenarioTest *testing.T) {
						scenarioTest.Parallel()
						client, server := fixture.pair(scenarioTest, ipv6)
						server.InitializeReadWaiter(N.ReadWaitOptions{FrontHeadroom: 91, RearHeadroom: 73})
						payload := kernelPayload(256<<10, 17)
						written := make(chan error, 1)
						go func() {
							_, writeErr := client.Write(payload)
							if writeErr == nil {
								writeErr = client.CloseWrite()
							}
							written <- writeErr
						}()
						var data []byte
						for {
							buffer, readErr := server.WaitReadBuffer()
							if readErr == io.EOF {
								break
							}
							if readErr != nil {
								scenarioTest.Fatal(readErr)
							}
							data = append(data, buffer.Bytes()...)
							buffer.ExtendHeader(91)
							buffer.Extend(73)
							buffer.Release()
						}
						if !bytes.Equal(data, payload) {
							scenarioTest.Fatalf("read waiter received %d/%d", len(data), len(payload))
						}
						writeErr := <-written
						if writeErr != nil {
							scenarioTest.Fatal(writeErr)
						}
					})
				})
			}
		})
	}
}

func TestGoKernelFlowControl(t *testing.T) {
	previous := runtime.GOMAXPROCS(4)
	defer runtime.GOMAXPROCS(previous)
	configs := []kernelStackConfig{{mtu: 1500}, {mtu: 9000}, {mtu: 65535}}
	if runtime.GOOS == "linux" {
		configs = append(configs, kernelStackConfig{mtu: 1500, gso: true, multiQueue: true}, kernelStackConfig{mtu: 9000, gso: true, multiQueue: true})
	}
	for _, config := range configs {
		t.Run(fmt.Sprintf("mtu=%d/gso=%v/mq=%v", config.mtu, config.gso, config.multiQueue), func(configTest *testing.T) {
			config.socketBuffer = 128 << 10
			config.upstreamSocketBuffer = 128 << 10
			// The peer's window is fixed before the handshake; see kernelTestDialer.
			config.dialer = kernelTestDialer()
			fixture := newKernelStackFixture(configTest, config)
			for _, ipv6 := range []bool{false, true} {
				for _, mode := range []string{"write", "buffer", "splice"} {
					configTest.Run(fmt.Sprintf("ipv6=%v/mode=%s", ipv6, mode), func(test *testing.T) {
						test.Parallel()
						size := 4 << 20
						if runtime.GOOS == "windows" && mode == "splice" {
							size = 16 << 20
						}
						kernelBackpressure(test, fixture, ipv6, mode, size)
					})
				}
			}
		})
	}
}

func kernelBackpressure(t *testing.T, fixture *kernelStackFixture, ipv6 bool, mode string, size int) {
	t.Helper()
	var client, server net.Conn
	if mode == "splice" {
		client, server, _, _ = fixture.splicePair(t, ipv6)
	} else {
		client, server = fixture.pair(t, ipv6)
	}
	err := client.(*net.TCPConn).SetReadBuffer(4096)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("flow %s -> %s", client.LocalAddr(), client.RemoteAddr())
	deadline := time.Now().Add(10 * time.Second)
	client.SetDeadline(deadline)
	server.SetDeadline(deadline)
	upload := kernelPayload(size, 113)
	download := kernelPayload(size, 127)
	var uploadAccepted, downloadAccepted atomic.Int64
	written := make(chan error, 2)
	go func() { written <- kernelFlowWrite(client, upload, false, &uploadAccepted) }()
	go func() { written <- kernelFlowWrite(server, download, mode == "buffer", &downloadAccepted) }()
	// The condition this case needs is "both writers are blocked", not "100 ms have passed". The
	// fixed sleep assumed the peer could not absorb the payload; on Windows the host's socket
	// buffers absorbed a 4 MiB upload before the check, and the case failed for a reason that was
	// not a missing backpressure. Wait until neither counter has moved for three samples instead.
	var lastUpload, lastDownload int64
	stalled := 0
	stallDeadline := time.Now().Add(5 * time.Second)
	for stalled < 3 {
		if time.Now().After(stallDeadline) {
			t.Fatalf("the writers did not stall: upload=%d/%d download=%d/%d", uploadAccepted.Load(), len(upload), downloadAccepted.Load(), len(download))
		}
		time.Sleep(20 * time.Millisecond)
		uploaded, downloaded := uploadAccepted.Load(), downloadAccepted.Load()
		if uploaded == int64(len(upload)) || downloaded == int64(len(download)) {
			t.Fatalf("stalled readers did not backpressure both writers: upload=%d download=%d", uploaded, downloaded)
		}
		if uploaded == lastUpload && downloaded == lastDownload {
			stalled++
		} else {
			stalled = 0
			lastUpload, lastDownload = uploaded, downloaded
		}
	}
	read := make(chan error, 2)
	go func() { read <- kernelFlowRead(server, upload, mode == "buffer") }()
	go func() { read <- kernelFlowRead(client, download, false) }()
	for range 2 {
		err = <-read
		if err != nil {
			t.Error(err)
		}
	}
	for range 2 {
		err = <-written
		if err != nil {
			t.Error(err)
		}
	}
}

func kernelFlowWrite(conn net.Conn, payload []byte, buffered bool, accepted *atomic.Int64) error {
	for offset := 0; offset < len(payload); {
		length := min(32749, len(payload)-offset)
		var n int
		var err error
		if buffered {
			buffer := buf.NewSize(length + 128)
			buffer.Resize(128, 0)
			common.Must1(buffer.Write(payload[offset : offset+length]))
			err = conn.(N.ExtendedWriter).WriteBuffer(buffer)
			if err == nil {
				n = length
			}
		} else {
			n, err = conn.Write(payload[offset : offset+length])
		}
		offset += n
		accepted.Add(int64(n))
		if err != nil {
			return E.Cause(err, "write flow after ", offset, " bytes")
		}
	}
	return N.CloseWrite(conn)
}

func kernelFlowRead(conn net.Conn, payload []byte, buffered bool) error {
	var waiter N.ReadWaiter
	if buffered {
		var created bool
		waiter, created = bufio.CreateReadWaiter(conn)
		if !created {
			return E.New("flow connection has no read waiter")
		}
		waiter.InitializeReadWaiter(N.ReadWaitOptions{MTU: 4093, FrontHeadroom: 91, RearHeadroom: 73})
	}
	storage := make([]byte, 16381)
	sizes := [...]int{1, 127, 4093, len(storage)}
	paused := 0
	for offset, index := 0, 0; ; index++ {
		if offset/65536 > paused && paused < 4 && offset < len(payload) {
			paused = offset / 65536
			time.Sleep(25 * time.Millisecond)
		}
		var data []byte
		var buffer *buf.Buffer
		var err error
		if buffered {
			buffer, err = waiter.WaitReadBuffer()
			if buffer != nil {
				data = buffer.Bytes()
			}
		} else {
			var n int
			n, err = conn.Read(storage[:sizes[index%len(sizes)]])
			data = storage[:n]
		}
		end := offset + len(data)
		matches := end <= len(payload) && bytes.Equal(data, payload[offset:min(end, len(payload))])
		if buffer != nil {
			buffer.ExtendHeader(91)
			buffer.Extend(73)
			buffer.Release()
		}
		if !matches {
			return E.New("flow mismatch at byte ", offset)
		}
		offset = end
		if err == io.EOF && offset == len(payload) {
			return nil
		}
		if err != nil {
			return E.Cause(err, "read flow after ", offset, "/", len(payload), " bytes")
		}
	}
}

func TestGoKernelSequenceWrap(t *testing.T) {
	previous := runtime.GOMAXPROCS(4)
	t.Cleanup(func() { runtime.GOMAXPROCS(previous) })
	fixture := newKernelStackFixture(t, kernelStackConfig{mtu: 9000, gso: runtime.GOOS == "linux"})
	for _, ipv6 := range []bool{false, true} {
		for _, mode := range []string{"write", "buffer", "splice"} {
			t.Run(fmt.Sprintf("ipv6=%v/mode=%s", ipv6, mode), func(test *testing.T) {
				// Run the cases one at a time. Each case moves 4 GiB in both
				// directions; under the race detector six parallel cases need more
				// aggregate throughput than four Ps can deliver, so the per-case
				// deadline would fail before a wrap bug could show. Sequentially each
				// case keeps the whole GOMAXPROCS budget and finishes in 24-31 s
				// alone, or up to about a minute with the rest of the suite on a
				// loaded host, so two minutes keeps the liveness bound instead of
				// making the case a machine-speed gate.
				var client, server net.Conn
				if mode == "splice" {
					client, server, _, _ = fixture.splicePair(test, ipv6)
				} else {
					client, server = fixture.pair(test, ipv6)
				}
				deadline := time.Now().Add(2 * time.Minute)
				client.SetDeadline(deadline)
				server.SetDeadline(deadline)
				completed := make(chan error, 1)
				go func() { completed <- kernelWrapTransfer(client, server, false) }()
				err := kernelWrapTransfer(server, client, mode == "buffer")
				if err != nil {
					test.Error("download:", err)
				}
				err = <-completed
				if err != nil {
					test.Error("upload:", err)
				}
			})
		}
	}
}

func kernelWrapTransfer(sender net.Conn, receiver net.Conn, buffered bool) error {
	const total = uint64(1)<<32 | 123
	const blockSize = 32768
	pattern := kernelPayload(blockSize, 53)
	completed := make(chan error, 1)
	go func() {
		block := bytes.Clone(pattern)
		for offset := uint64(0); offset < total; {
			length := min(uint64(blockSize), total-offset)
			binary.BigEndian.PutUint64(block, offset)
			var err error
			if buffered {
				buffer := buf.NewSize(int(length) + 128)
				buffer.Resize(128, 0)
				common.Must1(buffer.Write(block[:length]))
				err = sender.(N.ExtendedWriter).WriteBuffer(buffer)
			} else {
				_, err = sender.Write(block[:length])
			}
			if err != nil {
				completed <- err
				return
			}
			offset += length
		}
		completed <- N.CloseWrite(sender)
	}()
	block := make([]byte, blockSize)
	for offset := uint64(0); offset < total; {
		length := min(uint64(blockSize), total-offset)
		_, err := io.ReadFull(receiver, block[:length])
		if err != nil {
			return E.Cause(err, "read sequence offset ", offset)
		}
		if binary.BigEndian.Uint64(block) != offset || !bytes.Equal(block[8:length], pattern[8:length]) {
			return E.New("sequence data mismatch at ", offset)
		}
		offset += length
	}
	_, err := receiver.Read(block[:1])
	if err != io.EOF {
		return E.New("sequence stream end: ", err)
	}
	return <-completed
}

package tun

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/sagernet/sing-tun/gtcpip"
	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

var ErrIncludeAllNetworks = E.New("`system` and `mixed` stack are not available when `includeAllNetworks` is enabled. See https://github.com/SagerNet/sing-tun/issues/25")

// tcpNATIdleTimeout bounds how long an OPEN TCP session's mapping survives without traffic.
//
// It is deliberately NOT the UDP timeout. A TCP mapping has to outlive the silent periods a
// healthy connection has - an SSH session between commands, a pooled database connection, a long
// poll - and the protocol already carries its own termination: FIN/RST moves the session into the
// closing state, where tcpClosingTimeout (10 s) reaps it. Building the TCP NATs with the UDP
// timeout (five minutes by default) deleted the mapping of a LIVE connection, so its next packet
// was classified as a new flow and the stream died.
//
// Two hours is a safety net for an abandoned HALF-OPEN entry (a peer that vanished without a FIN),
// not a policy: nftables keeps established conntrack entries for a day, Windows for two hours.
// Nothing legitimate is cut at two hours of complete silence, and a pathological entry cannot live
// forever.
const tcpNATIdleTimeout = 2 * time.Hour

// newSystemTCPNat builds a TCP NAT with the TCP idle timeout. Both address families go through it so
// the value cannot drift back to the UDP timeout at one call site and not the other.
func newSystemTCPNat(ctx context.Context) *TCPNat { return NewNat(ctx, tcpNATIdleTimeout) }

type System struct {
	ctx                  context.Context
	tun                  Tun
	tunName              string
	netNs                string
	mtu                  int
	handler              Handler
	logger               logger.Logger
	inet4Prefixes        []netip.Prefix
	inet6Prefixes        []netip.Prefix
	inet4Address         netip.Addr
	inet4NextAddress     netip.Addr
	inet6Address         netip.Addr
	inet6NextAddress     netip.Addr
	broadcastAddr        netip.Addr
	inet4LoopbackAddress []netip.Addr
	inet6LoopbackAddress []netip.Addr
	udpTimeout           time.Duration
	icmpTimeout          time.Duration
	tcpListener          net.Listener
	tcpListener6         net.Listener
	tcpPort              uint16
	tcpPort6             uint16
	tcpNat4              *TCPNat
	tcpNat6              *TCPNat
	// listenerAccess serialises access to the TCP listener fields above between Close, the accept
	// loop's recovery path and the dispatch path that reads the listener port.
	listenerAccess sync.Mutex
	// listenConfig is what the accept loop needs to recreate a listener after an unexpected
	// failure. It is recorded by start() because it is exactly the configuration it bound with.
	//
	// It is recorded ONCE, before either family is bound, because the configuration is not
	// family-specific: the network name and the address are per-family arguments to the bind, and
	// they are passed to acceptLoop and recoverListener separately. Recording it inside the IPv4
	// branch - which is what this did - left an IPv6-only stack with no configuration to re-bind
	// with, so recoverListener returned "no listen configuration recorded" and the accept loop
	// terminated permanently. The listener's port is what every new SYN is rewritten onto, so the
	// stack then kept rewriting connections onto a dead port while UDP and QUIC carried on working.
	//
	// Only read under listenerAccess, in recoverListener; written here, before any listener exists.
	listenConfig *net.ListenConfig
	// closing is set before the listeners are closed, so the accept loop can tell an orderly
	// shutdown apart from an unexpected failure and never re-creates a listener after Close.
	closing atomic.Bool
	// lifecycleAccess serialises Start and Close, so the admission check and the generation a
	// successful Start published are one critical section. Without it a Start could pass the
	// closing check, be preempted while Close tore down everything that existed, and then
	// publish a fresh generation into an already closed stack. started is guarded by it.
	lifecycleAccess sync.Mutex
	started         bool
	closed          bool
	// recoveredListeners counts accept-loop recoveries. A non-zero value means something is
	// still closing the listener from outside this stack; it exists as telemetry, not as state
	// the loop consumes.
	recoveredListeners atomic.Uint64
	// recreateListener replaces the accept loop's listener-bind step. It is nil in production
	// (the bind is used directly) and only set by tests that need to drive a bind failure.
	recreateListener func() (net.Listener, error)
	// listenListener replaces the initial bind step for tests that need to make one family's
	// startup bind fail. Production leaves it nil.
	listenListener func(network string, address string) (net.Listener, error)
	// startUDPNat replaces the UDP NAT's Start step for tests that need the last fallible start
	// step to fail after both listeners were already bound. Production leaves it nil.
	startUDPNat   func(udpNat *UDPNat) error
	udpNat        *UDPNat
	udpNATOptions UDPNatOptions
	dispatcher    *ForwardDispatcher
	dispatchStage *ForwardStage
	// processAccess serialises the packet loop with resumeJudged: a judgement completes on its own
	// goroutine and has to re-enter the stack's packet path, which is not concurrency-safe. The
	// loop holds it across process+Flush, so a resumed packet is ordered after the frame that was
	// being processed, never in the middle of it.
	processAccess       sync.Mutex
	bindInterface       bool
	interfaceFinder     control.InterfaceFinder
	frontHeadroom       int
	txChecksumOffload   bool
	multiPendingPackets bool
	// identification numbers the IPv4 headers of synthesized UDP replies: a constant ID would
	// make the peer reassemble unrelated replies as one datagram.
	identification atomic.Uint32
}

type Session struct {
	SourceAddress      netip.Addr
	DestinationAddress netip.Addr
	SourcePort         uint16
	DestinationPort    uint16
}

func NewSystem(options StackOptions) (Stack, error) {
	stack := &System{
		ctx:                  options.Context,
		tun:                  options.Tun,
		tunName:              options.TunOptions.Name,
		netNs:                options.TunOptions.NetNs,
		mtu:                  int(options.TunOptions.MTU),
		inet4LoopbackAddress: options.TunOptions.Inet4LoopbackAddress,
		inet6LoopbackAddress: options.TunOptions.Inet6LoopbackAddress,
		udpTimeout:           options.UDPTimeout,
		icmpTimeout:          options.ICMPTimeout,
		handler:              options.Handler,
		logger:               options.Logger,
		inet4Prefixes:        options.TunOptions.Inet4Address,
		inet6Prefixes:        options.TunOptions.Inet6Address,
		broadcastAddr:        BroadcastAddr(options.TunOptions.Inet4Address),
		udpNATOptions: UDPNatOptions{
			Timeout:             options.UDPTimeout,
			Mapping:             options.UDPMapping,
			Filtering:           options.UDPFiltering,
			MaxSize:             options.UDPNATMax,
			PacketQueueCapacity: options.UDPNatPacketQueueCapacity,
			InterfaceFinder:     options.InterfaceFinder,
		},
		bindInterface:       options.ForwarderBindInterface,
		interfaceFinder:     options.InterfaceFinder,
		multiPendingPackets: options.TunOptions.EXP_MultiPendingPackets,
	}
	if len(options.TunOptions.Inet4Address) > 0 {
		if !HasNextAddress(options.TunOptions.Inet4Address[0], 1) {
			return nil, E.New("need one more IPv4 address in first prefix for system stack")
		}
		stack.inet4Address = options.TunOptions.Inet4Address[0].Addr()
		stack.inet4NextAddress = stack.inet4Address.Next()
	}
	if len(options.TunOptions.Inet6Address) > 0 {
		if !HasNextAddress(options.TunOptions.Inet6Address[0], 1) {
			return nil, E.New("need one more IPv6 address in first prefix for system stack")
		}
		stack.inet6Address = options.TunOptions.Inet6Address[0].Addr()
		stack.inet6NextAddress = stack.inet6Address.Next()
	}
	if !stack.inet4NextAddress.IsValid() && !stack.inet6NextAddress.IsValid() {
		return nil, E.New("missing interface address")
	}
	return stack, nil
}

func (s *System) ResetNetwork() {
	s.lifecycleAccess.Lock()
	defer s.lifecycleAccess.Unlock()
	if s.udpNat != nil {
		s.udpNat.Purge()
	}
	s.dispatcher.ResetNetwork()
}

func (s *System) Close() error {
	s.lifecycleAccess.Lock()
	defer s.lifecycleAccess.Unlock()
	if s.closed {
		// Close is idempotent: the first call owns the generation and the second observes that
		// there is nothing left to release instead of reporting the already-closed listener as an
		// error.
		return nil
	}
	s.closed = true
	// The flag goes up before any listener is closed, so an accept loop that wakes up between the
	// close and its own exit sees "closing" and exits quietly instead of treating the close as a
	// failure and re-creating the listener. Without it, shutdown races the recovery path and the
	// stack can come back to life while the tunnel is going down.
	s.closing.Store(true)
	s.started = false
	// Take the generation out of the published fields before releasing anything. Close is
	// idempotent and safe before Start: every snapshot below may be nil, and each teardown step
	// is nil-safe. The snapshot is the only owner after the fields are cleared, so no teardown
	// path can be reached twice or race a later reader of a stale field.
	dispatcher := s.dispatcher
	udpNat := s.udpNat
	tcpNat4 := s.tcpNat4
	tcpNat6 := s.tcpNat6
	s.listenerAccess.Lock()
	tcpListener := s.tcpListener
	tcpListener6 := s.tcpListener6
	s.listenConfig = nil
	s.listenerAccess.Unlock()
	dispatcher.Close()
	if udpNat != nil {
		_ = udpNat.Close()
	}
	if tcpNat4 != nil {
		_ = tcpNat4.Close()
	}
	if tcpNat6 != nil {
		_ = tcpNat6.Close()
	}
	return common.Close(
		tcpListener,
		tcpListener6,
	)
}

// RecoveredListeners reports how many times the TCP accept loop has re-created its listener after
// an unexpected failure. Zero is the healthy value; every increment means something outside this
// stack closed a listener it did not own.
func (s *System) RecoveredListeners() uint64 {
	return s.recoveredListeners.Load()
}

// tcpListenerPort reports the port new TCP flows are currently rewritten onto.
//
// The dispatch path reads this while the accept loop's recovery path writes it, so the read is
// taken under the same lock the write uses. It is one uncontended lock per new TCP flow, not per
// packet.
func (s *System) tcpListenerPort(recoveryIPv6 bool) uint16 {
	s.listenerAccess.Lock()
	defer s.listenerAccess.Unlock()
	if recoveryIPv6 {
		return s.tcpPort6
	}
	return s.tcpPort
}

func (s *System) Start() error {
	s.lifecycleAccess.Lock()
	defer s.lifecycleAccess.Unlock()
	if s.closing.Load() {
		// Close won. Refuse before any resource is created, so a closed stack cannot come back
		// to life with a second generation while its closing bit still says it is shutting down.
		return os.ErrClosed
	}
	if s.started {
		// A duplicate Start is a no-op, not a second generation that would overwrite the first
		// generation's listener and UDP NAT and leave both alive with no owner.
		return nil
	}
	if err := s.startLocked(); err != nil {
		return err
	}
	s.started = true
	go s.tunLoop()
	return nil
}

// systemListenConfig is the accept configuration for every TCP flow the system stack proxies.
//
// The zero net.ListenConfig enables keepalive with Go's default 15-second idle, so every accepted
// tunnelled connection would send ten probes (75s interval, count 9) before Go's default gives up -
// a battery and traffic cost on an idle tunnel, and it fires for every flow the system stack holds
// open. The system stack is a proxy, not a server: the application keeps its own liveness policy,
// and the kernel's two-hour idle with the standard probe spacing is the intended fallback.
func systemListenConfig() net.ListenConfig {
	return net.ListenConfig{
		KeepAliveConfig: net.KeepAliveConfig{
			Enable:   true,
			Idle:     2 * time.Hour,
			Interval: 75 * time.Second,
			Count:    9,
		},
	}
}

// start publishes one System generation without starting the System tun loop. It is shared by
// Start and by Mixed, which runs its own packet path and goroutines. It has the same admission
// contract as Start: a duplicate call is a no-op and a closed stack refuses to start.
func (s *System) start() error {
	s.lifecycleAccess.Lock()
	defer s.lifecycleAccess.Unlock()
	if s.closing.Load() {
		return os.ErrClosed
	}
	if s.started {
		return nil
	}
	if err := s.startLocked(); err != nil {
		return err
	}
	s.started = true
	return nil
}

func (s *System) startLocked() error {
	if err := s.ctx.Err(); err != nil {
		return err
	}
	_ = fixWindowsFirewall()
	listener := systemListenConfig()
	if s.bindInterface {
		listener.Control = control.Append(listener.Control, func(network, address string, conn syscall.RawConn) error {
			bindErr := control.BindToInterface0(s.interfaceFinder, conn, network, address, s.tunName, -1, true)
			if bindErr != nil {
				s.logger.Warn("bind forwarder to interface: ", bindErr)
			}
			return nil
		})
	}
	var (
		tcpListener4 net.Listener
		tcpListener6 net.Listener
		err          error
	)
	// Bind both families before publishing either listener or starting any accept loop. A failed
	// Start must not leave the first family's listener and goroutine behind: previously the IPv6
	// bind error returned with the IPv4 listener still accepting and its port still published.
	// Keeping the bound listeners local until every fallible start step has succeeded makes the
	// failure path a plain close of what was acquired, and leaves the stack retryable.
	closeBound := func() {
		_ = common.Close(tcpListener6, tcpListener4)
	}
	listenTCP := func(network string, address string) (net.Listener, error) {
		if s.listenListener != nil {
			return s.listenListener(network, address)
		}
		return listenNetworkNamespace(s.ctx, s.netNs, listener, network, address)
	}
	if s.inet4NextAddress.IsValid() {
		network := "tcp4"
		address := net.JoinHostPort(s.inet4Address.String(), "0")
		for attempt := 0; attempt < 3; attempt++ {
			tcpListener4, err = listenTCP(network, address)
			if !retryableListenError(err) {
				break
			}
			if attempt == 2 {
				break
			}
			if err = waitSystemListenRetry(s.ctx); err != nil {
				break
			}
		}
		if err != nil {
			closeBound()
			return err
		}
	}
	if s.inet6NextAddress.IsValid() {
		network := "tcp6"
		address := net.JoinHostPort(s.inet6Address.String(), "0")
		for attempt := 0; attempt < 3; attempt++ {
			tcpListener6, err = listenTCP(network, address)
			if !retryableListenError(err) {
				break
			}
			if attempt == 2 {
				break
			}
			if err = waitSystemListenRetry(s.ctx); err != nil {
				break
			}
		}
		if err != nil {
			closeBound()
			return err
		}
	}
	udpNATOptions := s.udpNATOptions
	udpNATOptions.Handler = s.handler
	udpNATOptions.Prepare = s.preparePacketConnection
	udpNat := NewUDPNat(udpNATOptions)
	startUDPNat := s.startUDPNat
	if startUDPNat == nil {
		startUDPNat = func(udpNat *UDPNat) error { return udpNat.Start() }
	}
	err = startUDPNat(udpNat)
	if err != nil {
		_ = udpNat.Close()
		closeBound()
		return err
	}
	// Everything that can fail is done. Publish all resources before launching any goroutine: an
	// accept loop or packet loop must never observe a half-built generation.
	//
	// The bind configuration is family-independent, so it is recorded once for BOTH families
	// rather than inside the IPv4 branch. An IPv6-only stack otherwise has nothing to re-bind with
	// and cannot recover its accept loop; see the field comment. It is published only after every
	// fallible step succeeded, so a failed Start does not leave a listener configuration behind.
	s.listenConfig = &listener
	if tcpListener4 != nil {
		s.tcpListener = tcpListener4
		s.tcpPort = M.SocksaddrFromNet(tcpListener4.Addr()).Port
		s.tcpNat4 = newSystemTCPNat(s.ctx)
	}
	if tcpListener6 != nil {
		s.tcpListener6 = tcpListener6
		s.tcpPort6 = M.SocksaddrFromNet(tcpListener6.Addr()).Port
		s.tcpNat6 = newSystemTCPNat(s.ctx)
	}
	s.udpNat = udpNat
	if linuxTUN, isLinuxTUN := s.tun.(LinuxTUN); isLinuxTUN {
		s.frontHeadroom = linuxTUN.FrontHeadroom()
		s.txChecksumOffload = linuxTUN.TXChecksumOffload()
	}
	if s.handler != nil {
		s.dispatcher = NewForwardDispatcher(s.handler, newSystemWriteback(s.tun, s.frontHeadroom), s.logger, s.udpNATOptions, s.icmpTimeout)
		s.dispatchStage = s.dispatcher.NewStage(nil, func() { s.resumeJudged(s.processPacket) })
	}
	if tcpListener4 != nil {
		go s.acceptLoop(tcpListener4, s.tcpNat4, "tcp4", net.JoinHostPort(s.inet4Address.String(), "0"))
	}
	if tcpListener6 != nil {
		go s.acceptLoop(tcpListener6, s.tcpNat6, "tcp6", net.JoinHostPort(s.inet6Address.String(), "0"))
	}
	return nil
}

// waitSystemListenRetry is the bounded bind-retry delay, cancellable with the stack context so a
// Start that is being abandoned does not keep a goroutine (and its timer) asleep for a second.
func waitSystemListenRetry(ctx context.Context) error {
	timer := time.NewTimer(time.Second)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// resumeJudged applies completed flow judgements on the packet loop's own goroutine. It holds
// processAccess for the same reason the loop does: the packets it hands to processPacket travel the
// same path a read frame would, and they must not interleave with one.
//
// A packet that processPacket declines to write back but that the judgement did not install a flow
// for is dropped here; that is the same outcome it had before the dispatcher consumed it.
func (s *System) resumeJudged(process func(packet []byte) bool) {
	s.processAccess.Lock()
	defer s.processAccess.Unlock()
	if s.dispatchStage == nil {
		return
	}
	writeback := s.dispatchStage.writeback
	headroom := writeback.ReturnHeadroom()
	var writeBuffers [][]byte
	s.dispatchStage.ResumeJudged(func(packet []byte, _ ForwardFrameMeta) {
		buffer := make([]byte, headroom+len(packet))
		copy(buffer[headroom:], packet)
		if process(buffer[headroom:]) {
			writeBuffers = append(writeBuffers, buffer)
		}
	})
	if len(writeBuffers) > 0 {
		err := writeback.WriteReturnPackets(writeBuffers)
		if err != nil {
			s.logger.Trace(E.Cause(err, "write packet"))
		}
	}
	s.dispatchStage.Flush()
}

func (s *System) tunLoop() {
	if winTun, isWinTun := s.tun.(WinTun); isWinTun {
		s.wintunLoop(winTun)
		return
	}
	if linuxTUN, isLinuxTUN := s.tun.(LinuxTUN); isLinuxTUN {
		batchSize := linuxTUN.BatchSize()
		if batchSize > 1 {
			s.batchLoopLinux(linuxTUN, batchSize)
			return
		}
	}
	if darwinTUN, isDarwinTUN := s.tun.(DarwinTUN); isDarwinTUN && s.multiPendingPackets {
		s.batchLoopDarwin(darwinTUN)
		return
	}
	packetBuffer := make([]byte, s.mtu+PacketOffset)
	var readRetry ReadRetry
	for {
		n, err := s.tun.Read(packetBuffer)
		if err != nil {
			if IsRecoverableReadError(err) {
				s.logger.Debug(E.Cause(err, "read packet"))
				readRetry.Wait()
				continue
			}
			if !E.IsClosed(err) {
				s.logger.Error(E.Cause(err, "read packet"))
			}
			return
		}
		readRetry.Reset()
		if n-PacketOffset < header.IPv4MinimumSize {
			continue
		}
		rawPacket := packetBuffer[:n]
		packet := packetBuffer[PacketOffset:n]
		s.processAccess.Lock()
		if s.processPacket(packet) {
			_, err = s.tun.Write(rawPacket)
			if err != nil {
				s.logger.Trace(E.Cause(err, "write packet"))
			}
		}
		s.dispatchStage.Flush()
		s.processAccess.Unlock()
	}
}

func (s *System) wintunLoop(winTun WinTun) {
	for {
		packet, release, err := winTun.ReadPacket()
		if err != nil {
			return
		}
		if len(packet) < header.IPv4MinimumSize {
			release()
			continue
		}
		s.processAccess.Lock()
		if s.processPacket(packet) {
			_, err = winTun.Write(packet)
			if err != nil {
				s.logger.Trace(E.Cause(err, "write packet"))
			}
		}
		s.dispatchStage.Flush()
		s.processAccess.Unlock()
		release()
	}
}

func (s *System) batchLoopLinux(linuxTUN LinuxTUN, batchSize int) {
	packetBuffers := make([][]byte, batchSize)
	writeBuffers := make([][]byte, 0, batchSize)
	packetSizes := make([]int, batchSize)
	for i := range packetBuffers {
		packetBuffers[i] = make([]byte, s.mtu+s.frontHeadroom)
	}
	var readRetry ReadRetry
	for {
		n, err := linuxTUN.BatchRead(packetBuffers, s.frontHeadroom, packetSizes)
		if err != nil {
			if !IsRecoverableReadError(err) {
				if !E.IsClosed(err) {
					s.logger.Error(E.Cause(err, "batch read packet"))
				}
				return
			}
			s.logger.Debug(E.Cause(err, "batch read packet"))
			readRetry.Wait()
		} else {
			readRetry.Reset()
		}
		if n == 0 {
			continue
		}
		s.processAccess.Lock()
		for i := range n {
			packetSize := packetSizes[i]
			if packetSize < header.IPv4MinimumSize {
				continue
			}
			packetBuffer := packetBuffers[i]
			packet := packetBuffer[s.frontHeadroom : s.frontHeadroom+packetSize]
			if s.processPacket(packet) {
				writeBuffers = append(writeBuffers, packetBuffer[:s.frontHeadroom+packetSize])
			}
		}
		if len(writeBuffers) > 0 {
			_, err = linuxTUN.BatchWrite(writeBuffers, s.frontHeadroom)
			if err != nil {
				s.logger.Trace(E.Cause(err, "batch write packet"))
			}
			writeBuffers = writeBuffers[:0]
		}
		s.dispatchStage.Flush()
		s.processAccess.Unlock()
	}
}

func (s *System) batchLoopDarwin(darwinTUN DarwinTUN) {
	var writeBuffers []*buf.Buffer
	var releaseBuffers []*buf.Buffer
	var readRetry ReadRetry
	for {
		buffers, err := darwinTUN.BatchRead(0, 0)
		if err != nil {
			if !IsRecoverableReadError(err) {
				if !E.IsClosed(err) && !errors.Is(err, syscall.EBADF) {
					s.logger.Error(E.Cause(err, "batch read packet"))
				}
				return
			}
			s.logger.Debug(E.Cause(err, "batch read packet"))
			readRetry.Wait()
		} else {
			readRetry.Reset()
		}
		if len(buffers) == 0 {
			continue
		}
		writeBuffers = writeBuffers[:0]
		releaseBuffers = releaseBuffers[:0]
		s.processAccess.Lock()
		for _, buffer := range buffers {
			packetSize := buffer.Len()
			if packetSize < header.IPv4MinimumSize {
				buffer.Release()
				continue
			}
			if s.processPacket(buffer.Bytes()) {
				writeBuffers = append(writeBuffers, buffer)
			} else {
				releaseBuffers = append(releaseBuffers, buffer)
			}
		}
		if len(writeBuffers) > 0 {
			err = darwinTUN.BatchWrite(writeBuffers)
			if err != nil {
				s.logger.Trace(E.Cause(err, "batch write packet"))
			}
			buf.ReleaseMulti(writeBuffers)
		}
		s.dispatchStage.Flush()
		s.processAccess.Unlock()
		buf.ReleaseMulti(releaseBuffers)
	}
}

func (s *System) processPacket(packet []byte) bool {
	var (
		writeBack bool
		err       error
	)
	switch ipVersion := header.IPVersion(packet); ipVersion {
	case header.IPv4Version:
		writeBack, err = s.processIPv4(packet)
	case header.IPv6Version:
		writeBack, err = s.processIPv6(packet)
	default:
		err = E.New("ip: unknown version: ", ipVersion)
	}
	if err != nil {
		s.logger.Trace(err)
		return false
	}
	return writeBack
}

// acceptRecoveryDelays is the backoff between attempts to re-bind a listener after an unexpected
// accept failure. It is a var so tests can shrink the sequence.
var acceptRecoveryDelays = []time.Duration{
	10 * time.Millisecond,
	25 * time.Millisecond,
	50 * time.Millisecond,
	100 * time.Millisecond,
	250 * time.Millisecond,
	time.Second,
}

// acceptRecoveryDelay returns the wait before re-binding attempt number attempt (zero-based).
// The last entry is the cap, so a listener that cannot be re-bound retries once a second instead
// of spinning.
func acceptRecoveryDelay(attempt int) time.Duration {
	if attempt >= len(acceptRecoveryDelays) {
		return acceptRecoveryDelays[len(acceptRecoveryDelays)-1]
	}
	return acceptRecoveryDelays[attempt]
}

// acceptLoop accepts TCP from the tun-side listener until the stack is closed.
//
// # Why it does not simply return on an accept error
//
// The listener is bound to the stack's own address and its port is what tunLoop rewrites every new
// SYN onto. If the loop gives up, nothing clears that port: the stack keeps rewriting new
// connections onto a port nobody is listening on, the OS answers RST, and the RST is translated
// back to the application. Every new TCP connection then fails instantly until the tunnel is
// rebuilt, while existing connections, UDP and QUIC carry on working - which is why this presents
// as "the browser is dead but Telegram is fine" rather than as a stack failure.
//
// The listener can be closed from outside this stack (the fd space is shared with the embedding
// application, and a fast restart is the observed trigger), so the error is not necessarily a
// signal that the stack is finished. An error that is not an orderly shutdown is therefore
// treated as recoverable: log it, re-bind the listener, publish the new port and carry on.
//
// An unbounded `continue` on the same listener would be a hot spin, and re-accepting on a listener
// whose error is permanent would never succeed, so recovery re-binds instead of retrying, with a
// bounded backoff between attempts, and gives up (terminating the loop, which is no worse than the
// behaviour this replaces) only when the bind keeps failing.
func (s *System) acceptLoop(listener net.Listener, tcpNat *TCPNat, network string, address string) {
	for {
		if s.closing.Load() {
			// Close is in progress or finished. Whatever happened to the listener, this loop no
			// longer owns it and must not re-create it.
			return
		}
		conn, err := listener.Accept()
		if err != nil {
			if s.closing.Load() || s.ctx.Err() != nil {
				// Orderly shutdown is decided by the stack's own state, not by the error value.
				// A foreign close of the listener reports the same net.ErrClosed (a real
				// net.Listener always wraps net.ErrClosed), so matching that error here would
				// permanently kill the accept loop on an external close.
				return
			}
			recovered, recoveryErr := s.recoverListener(listener, network, address)
			if recoveryErr != nil {
				if s.closing.Load() || s.ctx.Err() != nil {
					return
				}
				s.logger.Error("system stack: tcp", network, " listener failed and could not be ",
					"restored on ", address, ": ", recoveryErr)
				return
			}
			s.logger.Warn("system stack: tcp listener ", address, " failed (", err,
				"), continuing on port ", recovered)
			listener = recovered
			continue
		}
		connPort := M.SocksaddrFromNet(conn.RemoteAddr()).Port
		// The handshake reached the stack, so this is the reverse side of the session: a SYN here
		// is not a new forward connection and must not revive a closed mapping.
		session := tcpNat.LookupBack(connPort, 0)
		if session == nil {
			s.logger.Trace(E.New("unknown session with port ", connPort))
			_ = conn.Close()
			continue
		}
		goDispatch(func() {
			s.handler.NewConnectionEx(s.ctx, conn, M.SocksaddrFromNetIP(session.Source), M.SocksaddrFromNetIP(session.Destination), nil)
		})
	}
}

// recoverListener re-binds the listener after an unexpected accept failure and publishes the new
// port, returning the listener to accept on next.
func (s *System) recoverListener(broken net.Listener, network string, address string) (net.Listener, error) {
	// Close the listener we cannot accept on. A listener that was closed from outside reports
	// net.ErrClosed here, which is expected and not an error.
	_ = broken.Close()
	s.listenerAccess.Lock()
	create := s.recreateListener
	listenConfig := s.listenConfig
	s.listenerAccess.Unlock()
	if create == nil {
		create = func() (net.Listener, error) {
			if listenConfig == nil {
				return nil, E.New("no listen configuration recorded for ", network, " ", address)
			}
			return listenNetworkNamespace(s.ctx, s.netNs, *listenConfig, network, address)
		}
	}
	for attempt := 0; ; attempt++ {
		if s.closing.Load() {
			return nil, net.ErrClosed
		}
		if ctxErr := s.ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		listener, err := create()
		if err == nil {
			s.listenerAccess.Lock()
			// Close and recovery publish under the same lock. If Close won while create was
			// blocked, this listener never becomes observable and is closed on the spot; if this
			// publish won, Close's own critical section observes and closes it.
			if s.closing.Load() || s.ctx.Err() != nil {
				s.listenerAccess.Unlock()
				_ = listener.Close()
				if s.closing.Load() {
					return nil, net.ErrClosed
				}
				return nil, s.ctx.Err()
			}
			if network == "tcp6" {
				s.tcpListener6 = listener
				s.tcpPort6 = M.SocksaddrFromNet(listener.Addr()).Port
			} else {
				s.tcpListener = listener
				s.tcpPort = M.SocksaddrFromNet(listener.Addr()).Port
			}
			s.listenerAccess.Unlock()
			s.recoveredListeners.Add(1)
			return listener, nil
		}
		s.logger.Debug("system stack: re-bind tcp ", address, " attempt ", attempt+1, ": ", err)
		timer := time.NewTimer(acceptRecoveryDelay(attempt))
		select {
		case <-timer.C:
		case <-s.ctx.Done():
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			return nil, s.ctx.Err()
		}
	}
}

func (s *System) dispatchIPv4(ipHdr header.IPv4, destination netip.Addr) bool {
	switch ipHdr.TransportProtocol() {
	case header.TCPProtocolNumber:
		if slices.Contains(s.inet4LoopbackAddress, destination) {
			return false
		}
		if ipHdr.SourceAddr() == s.inet4Address &&
			ipHdr.FragmentOffset() == 0 &&
			len(ipHdr.Payload()) >= header.TCPMinimumSize &&
			header.TCP(ipHdr.Payload()).SourcePort() == s.tcpListenerPort(false) {
			return false
		}
	case header.ICMPv4ProtocolNumber:
		if destination == s.inet4Address {
			return false
		}
	}
	return s.dispatchStage.Dispatch(ipHdr)
}

func (s *System) dispatchIPv6(ipHdr header.IPv6, destination netip.Addr) bool {
	switch ipHdr.TransportProtocol() {
	case header.TCPProtocolNumber:
		if slices.Contains(s.inet6LoopbackAddress, destination) {
			return false
		}
		if ipHdr.SourceAddr() == s.inet6Address &&
			len(ipHdr.Payload()) >= header.TCPMinimumSize &&
			header.TCP(ipHdr.Payload()).SourcePort() == s.tcpListenerPort(true) {
			return false
		}
	case header.ICMPv6ProtocolNumber:
		if destination == s.inet6Address {
			return false
		}
	}
	return s.dispatchStage.Dispatch(ipHdr)
}

func (s *System) processIPv4(ipHdr header.IPv4) (writeBack bool, err error) {
	if !ipHdr.IsValid(len(ipHdr)) {
		return false, E.New("ipv4: invalid packet")
	}
	ipHdr = ipHdr[:ipHdr.TotalLength()]
	destination := ipHdr.DestinationAddr()
	if destination == s.broadcastAddr || !destination.IsGlobalUnicast() {
		return
	}
	if s.dispatchIPv4(ipHdr, destination) {
		return false, nil
	}
	writeBack = true
	switch ipHdr.TransportProtocol() {
	case header.TCPProtocolNumber:
		writeBack, err = s.processIPv4TCP(ipHdr, ipHdr.Payload())
	case header.UDPProtocolNumber:
		writeBack = false
		err = s.processIPv4UDP(ipHdr, ipHdr.Payload())
	case header.ICMPv4ProtocolNumber:
		writeBack, err = s.processIPv4ICMP(ipHdr, ipHdr.Payload())
	}
	if err != nil {
		writeBack = false
	}
	return
}

func (s *System) processIPv6(ipHdr header.IPv6) (writeBack bool, err error) {
	if !ipHdr.IsValid(len(ipHdr)) {
		return false, E.New("ipv6: invalid packet")
	}
	ipHdr = ipHdr[:header.IPv6MinimumSize+int(ipHdr.PayloadLength())]
	destination := ipHdr.DestinationAddr()
	if !destination.IsGlobalUnicast() {
		return
	}
	if s.dispatchIPv6(ipHdr, destination) {
		return false, nil
	}
	writeBack = true
	switch ipHdr.TransportProtocol() {
	case header.TCPProtocolNumber:
		writeBack, err = s.processIPv6TCP(ipHdr, ipHdr.Payload())
	case header.UDPProtocolNumber:
		writeBack = false
		err = s.processIPv6UDP(ipHdr, ipHdr.Payload())
	case header.ICMPv6ProtocolNumber:
		writeBack, err = s.processIPv6ICMP(ipHdr, ipHdr.Payload())
	}
	if err != nil {
		writeBack = false
	}
	return
}

func (s *System) processIPv4TCP(ipHdr header.IPv4, tcpHdr header.TCP) (bool, error) {
	if s.tcpNat4 == nil {
		return false, nil
	}
	if ipHdr.IsFragment() {
		return false, E.New("ipv4: tcp: fragment dropped")
	}
	if len(tcpHdr) < header.TCPMinimumSize || int(tcpHdr.DataOffset()) < header.TCPMinimumSize || int(tcpHdr.DataOffset()) > len(tcpHdr) {
		return false, E.New("ipv4: tcp: invalid packet")
	}
	source := netip.AddrPortFrom(ipHdr.SourceAddr(), tcpHdr.SourcePort())
	destination := netip.AddrPortFrom(ipHdr.DestinationAddr(), tcpHdr.DestinationPort())
	if !destination.Addr().IsGlobalUnicast() {
		return false, nil
	} else if source.Addr() == s.inet4Address && source.Port() == s.tcpListenerPort(false) {
		session := s.tcpNat4.LookupBack(destination.Port(), tcpHdr.Flags())
		if session == nil {
			return false, E.New("ipv4: tcp: session not found: ", destination.Port())
		}
		rewriteIPv4TCP(ipHdr, tcpHdr, s.txChecksumOffload,
			session.Destination.Addr(), session.Destination.Port(), true,
			session.Source.Addr(), session.Source.Port(), true)
	} else {
		var loopback bool
		for _, inet4LoopbackAddress := range s.inet4LoopbackAddress {
			if destination.Addr() == inet4LoopbackAddress {
				rewriteIPv4TCP(ipHdr, tcpHdr, s.txChecksumOffload,
					inet4LoopbackAddress, 0, false,
					source.Addr(), 0, false)
				loopback = true
				break
			}
		}
		if !loopback {
			natPort := s.tcpNat4.Lookup(source, destination, tcpHdr.Flags())
			if natPort == 0 {
				return false, E.New("ipv4: tcp: NAT port space exhausted")
			}
			rewriteIPv4TCP(ipHdr, tcpHdr, s.txChecksumOffload,
				s.inet4NextAddress, natPort, true,
				s.inet4Address, s.tcpListenerPort(false), true)
		}
	}
	return true, nil
}

func (s *System) processIPv6TCP(ipHdr header.IPv6, tcpHdr header.TCP) (bool, error) {
	if s.tcpNat6 == nil {
		return false, nil
	}
	if len(tcpHdr) < header.TCPMinimumSize || int(tcpHdr.DataOffset()) < header.TCPMinimumSize || int(tcpHdr.DataOffset()) > len(tcpHdr) {
		return false, E.New("ipv6: tcp: invalid packet")
	}
	source := netip.AddrPortFrom(ipHdr.SourceAddr(), tcpHdr.SourcePort())
	destination := netip.AddrPortFrom(ipHdr.DestinationAddr(), tcpHdr.DestinationPort())
	if !destination.Addr().IsGlobalUnicast() {
		return false, nil
	} else if source.Addr() == s.inet6Address && source.Port() == s.tcpListenerPort(true) {
		session := s.tcpNat6.LookupBack(destination.Port(), tcpHdr.Flags())
		if session == nil {
			return false, E.New("ipv6: tcp: session not found: ", destination.Port())
		}
		rewriteIPv6TCP(ipHdr, tcpHdr, s.txChecksumOffload,
			session.Destination.Addr(), session.Destination.Port(), true,
			session.Source.Addr(), session.Source.Port(), true)
	} else {
		var loopback bool
		for _, inet6LoopbackAddress := range s.inet6LoopbackAddress {
			if destination.Addr() == inet6LoopbackAddress {
				rewriteIPv6TCP(ipHdr, tcpHdr, s.txChecksumOffload,
					inet6LoopbackAddress, 0, false,
					source.Addr(), 0, false)
				loopback = true
				break
			}
		}
		if !loopback {
			natPort := s.tcpNat6.Lookup(source, destination, tcpHdr.Flags())
			if natPort == 0 {
				return false, E.New("ipv6: tcp: NAT port space exhausted")
			}
			rewriteIPv6TCP(ipHdr, tcpHdr, s.txChecksumOffload,
				s.inet6NextAddress, natPort, true,
				s.inet6Address, s.tcpListenerPort(true), true)
		}
	}
	return true, nil
}

func rewriteIPv4TCP(ipHdr header.IPv4, tcpHdr header.TCP, txChecksumOffload bool,
	newSource netip.Addr, newSourcePort uint16, rewriteSourcePort bool,
	newDestination netip.Addr, newDestinationPort uint16, rewriteDestinationPort bool,
) {
	oldSource := ipHdr.SourceAddress()
	oldDestination := ipHdr.DestinationAddress()
	newSourceAddr := tcpip.AddrFrom4(newSource.As4())
	newDestinationAddr := tcpip.AddrFrom4(newDestination.As4())
	if newSourceAddr != oldSource {
		ipHdr.SetSourceAddressWithChecksumUpdate(newSourceAddr)
		if !txChecksumOffload {
			tcpHdr.UpdateChecksumPseudoHeaderAddress(oldSource, newSourceAddr, true)
		}
	}
	if newDestinationAddr != oldDestination {
		ipHdr.SetDestinationAddressWithChecksumUpdate(newDestinationAddr)
		if !txChecksumOffload {
			tcpHdr.UpdateChecksumPseudoHeaderAddress(oldDestination, newDestinationAddr, true)
		}
	}
	if txChecksumOffload {
		if rewriteSourcePort {
			tcpHdr.SetSourcePort(newSourcePort)
		}
		if rewriteDestinationPort {
			tcpHdr.SetDestinationPort(newDestinationPort)
		}
		tcpHdr.SetChecksum(0)
	} else {
		if rewriteSourcePort {
			tcpHdr.SetSourcePortWithChecksumUpdate(newSourcePort)
		}
		if rewriteDestinationPort {
			tcpHdr.SetDestinationPortWithChecksumUpdate(newDestinationPort)
		}
	}
}

func rewriteIPv6TCP(ipHdr header.IPv6, tcpHdr header.TCP, txChecksumOffload bool,
	newSource netip.Addr, newSourcePort uint16, rewriteSourcePort bool,
	newDestination netip.Addr, newDestinationPort uint16, rewriteDestinationPort bool,
) {
	oldSource := ipHdr.SourceAddress()
	oldDestination := ipHdr.DestinationAddress()
	newSourceAddr := tcpip.AddrFrom16(newSource.As16())
	newDestinationAddr := tcpip.AddrFrom16(newDestination.As16())
	if newSourceAddr != oldSource {
		ipHdr.SetSourceAddress(newSourceAddr)
		if !txChecksumOffload {
			tcpHdr.UpdateChecksumPseudoHeaderAddress(oldSource, newSourceAddr, true)
		}
	}
	if newDestinationAddr != oldDestination {
		ipHdr.SetDestinationAddress(newDestinationAddr)
		if !txChecksumOffload {
			tcpHdr.UpdateChecksumPseudoHeaderAddress(oldDestination, newDestinationAddr, true)
		}
	}
	if txChecksumOffload {
		if rewriteSourcePort {
			tcpHdr.SetSourcePort(newSourcePort)
		}
		if rewriteDestinationPort {
			tcpHdr.SetDestinationPort(newDestinationPort)
		}
		tcpHdr.SetChecksum(0)
	} else {
		if rewriteSourcePort {
			tcpHdr.SetSourcePortWithChecksumUpdate(newSourcePort)
		}
		if rewriteDestinationPort {
			tcpHdr.SetDestinationPortWithChecksumUpdate(newDestinationPort)
		}
	}
}

func (s *System) processIPv4UDP(ipHdr header.IPv4, udpHdr header.UDP) error {
	if ipHdr.IsFragment() {
		return E.New("ipv4: fragment dropped")
	}
	if len(udpHdr) < header.UDPMinimumSize {
		return E.New("ipv4: udp: header truncated: ", len(udpHdr), " bytes")
	}
	if !udpHdr.IsValid(len(udpHdr)) {
		return E.New("ipv4: udp: invalid length ", udpHdr.Length(), " for ", len(udpHdr), " IP payload bytes")
	}
	source := M.SocksaddrFrom(ipHdr.SourceAddr(), udpHdr.SourcePort())
	destination := M.SocksaddrFrom(ipHdr.DestinationAddr(), udpHdr.DestinationPort())
	if !destination.Addr.IsGlobalUnicast() {
		return nil
	}
	s.udpNat.NewPacket([][]byte{udpHdr.Payload()}, source, destination, nil)
	return nil
}

func (s *System) processIPv6UDP(ipHdr header.IPv6, udpHdr header.UDP) error {
	if len(udpHdr) < header.UDPMinimumSize {
		return E.New("ipv6: udp: header truncated: ", len(udpHdr), " bytes")
	}
	if !udpHdr.IsValid(len(udpHdr)) {
		return E.New("ipv6: udp: invalid length ", udpHdr.Length(), " for ", len(udpHdr), " IP payload bytes")
	}
	source := M.SocksaddrFrom(ipHdr.SourceAddr(), udpHdr.SourcePort())
	destination := M.SocksaddrFrom(ipHdr.DestinationAddr(), udpHdr.DestinationPort())
	if !destination.Addr.IsGlobalUnicast() {
		return nil
	}
	s.udpNat.NewPacket([][]byte{udpHdr.Payload()}, source, destination, nil)
	return nil
}

func (s *System) preparePacketConnection(source M.Socksaddr, destination M.Socksaddr, userData any) (bool, context.Context, N.PacketWriter, N.CloseHandlerFunc) {
	var writer N.PacketWriter
	if source.IsIPv4() {
		// The reply header is built from the client's address instead of copying the request's:
		// a copied header carries the request's options and its own length, which is not the
		// reply's header length, and the ID has to be per reply.
		replyHeader := make([]byte, header.IPv4MinimumSize+header.UDPMinimumSize)
		header.IPv4(replyHeader).Encode(&header.IPv4Fields{
			TTL:      synthesizedTTL,
			Protocol: uint8(header.UDPProtocolNumber),
			DstAddr:  source.Addr,
		})
		header.UDP(replyHeader[header.IPv4MinimumSize:]).SetDestinationPort(source.Port)
		writer = &systemUDPPacketWriter4{
			s.tun,
			s.frontHeadroom + PacketOffset,
			replyHeader,
			&s.identification,
			s.txChecksumOffload,
		}
	} else {
		replyHeader := make([]byte, header.IPv6MinimumSize+header.UDPMinimumSize)
		header.IPv6(replyHeader).Encode(&header.IPv6Fields{
			TransportProtocol: header.UDPProtocolNumber,
			HopLimit:          synthesizedTTL,
			DstAddr:           source.Addr,
		})
		header.UDP(replyHeader[header.IPv6MinimumSize:]).SetDestinationPort(source.Port)
		writer = &systemUDPPacketWriter6{
			s.tun,
			s.frontHeadroom + PacketOffset,
			replyHeader,
			s.txChecksumOffload,
		}
	}
	return true, s.ctx, writer, nil
}

func (s *System) processIPv4ICMP(ipHdr header.IPv4, icmpHdr header.ICMPv4) (bool, error) {
	if ipHdr.IsFragment() {
		return false, E.New("ipv4: icmp: fragment dropped")
	}
	if len(icmpHdr) < header.ICMPv4MinimumSize {
		return false, E.New("ipv4: icmp: invalid packet")
	}
	return rewriteEchoReplyIPv4(ipHdr, icmpHdr), nil
}

func (s *System) processIPv6ICMP(ipHdr header.IPv6, icmpHdr header.ICMPv6) (bool, error) {
	if len(icmpHdr) < header.ICMPv6MinimumSize {
		return false, E.New("ipv6: icmp: invalid packet")
	}
	return rewriteEchoReplyIPv6(ipHdr, icmpHdr), nil
}

func rewriteEchoReplyIPv4(ipHdr header.IPv4, icmpHdr header.ICMPv4) bool {
	if icmpHdr.Type() != header.ICMPv4Echo || icmpHdr.Code() != 0 {
		return false
	}
	icmpHdr.SetType(header.ICMPv4EchoReply)
	sourceAddress := ipHdr.SourceAddr()
	ipHdr.SetSourceAddr(ipHdr.DestinationAddr())
	ipHdr.SetDestinationAddr(sourceAddress)
	icmpHdr.SetChecksum(header.ICMPv4Checksum(icmpHdr, 0))
	ipHdr.SetChecksum(^ipHdr.CalculateChecksum())
	return true
}

func rewriteEchoReplyIPv6(ipHdr header.IPv6, icmpHdr header.ICMPv6) bool {
	if icmpHdr.Type() != header.ICMPv6EchoRequest || icmpHdr.Code() != 0 {
		return false
	}
	icmpHdr.SetType(header.ICMPv6EchoReply)
	sourceAddress := ipHdr.SourceAddr()
	ipHdr.SetSourceAddr(ipHdr.DestinationAddr())
	ipHdr.SetDestinationAddr(sourceAddress)
	icmpHdr.SetChecksum(header.ICMPv6Checksum(header.ICMPv6ChecksumParams{
		Header: icmpHdr,
		Src:    ipHdr.SourceAddressSlice(),
		Dst:    ipHdr.DestinationAddressSlice(),
	}))
	return true
}

type systemUDPPacketWriter4 struct {
	tun               Tun
	frontHeadroom     int
	header            []byte
	identification    *atomic.Uint32
	txChecksumOffload bool
}

func (w *systemUDPPacketWriter4) FrontHeadroom() int {
	return w.frontHeadroom + len(w.header)
}

func (w *systemUDPPacketWriter4) preparePacket(buffer *buf.Buffer, destination M.Socksaddr) *buf.Buffer {
	payloadLen := buffer.Len()
	// The reply buffer may come from a downstream writer that only reserved its own headroom. The
	// IP and UDP headers have to be prepended here, so a buffer without room for them is copied
	// with the headroom this writer asks for instead of panicking in ExtendHeader.
	buffer = (N.ReadWaitOptions{FrontHeadroom: w.FrontHeadroom()}).Copy(buffer)
	copy(buffer.ExtendHeader(len(w.header)), w.header)
	ipHdr := header.IPv4(buffer.Bytes())
	ipHdr.SetTotalLength(uint16(buffer.Len()))
	ipHdr.SetID(uint16(w.identification.Add(1)))
	ipHdr.SetSourceAddr(destination.Addr)
	udpHdr := header.UDP(ipHdr.Payload())
	udpHdr.SetSourcePort(destination.Port)
	udpHdr.SetLength(uint16(payloadLen + header.UDPMinimumSize))
	if !w.txChecksumOffload {
		udpHdr.SetChecksumFromPayload(ipHdr.SourceAddressSlice(), ipHdr.DestinationAddressSlice())
	} else {
		udpHdr.SetChecksum(0)
	}
	ipHdr.SetChecksum(^ipHdr.CalculateChecksum())
	return buffer
}

func (w *systemUDPPacketWriter4) prepareWritePacket(buffer *buf.Buffer, destination M.Socksaddr) *buf.Buffer {
	buffer = w.preparePacket(buffer, destination)
	if PacketOffset > 0 {
		PacketFillHeader(buffer.ExtendHeader(PacketOffset), header.IPv4Version)
	}
	if remainingHeadroom := w.frontHeadroom - PacketOffset; remainingHeadroom > 0 {
		buffer.Advance(-remainingHeadroom)
	}
	return buffer
}

func (w *systemUDPPacketWriter4) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	buffer = w.prepareWritePacket(buffer, destination)
	defer buffer.Release()
	return common.Error(w.tun.Write(buffer.Bytes()))
}

func (w *systemUDPPacketWriter4) CreatePacketBatchWriter() (N.PacketBatchWriter, bool) {
	switch w.tun.(type) {
	case LinuxTUN, DarwinTUN:
		return w, true
	default:
		return nil, false
	}
}

func (w *systemUDPPacketWriter4) WritePacketBatch(buffers []*buf.Buffer, destinations []M.Socksaddr) error {
	if len(buffers) == 0 || len(buffers) != len(destinations) {
		buf.ReleaseMulti(buffers)
		return os.ErrInvalid
	}
	defer func() {
		buf.ReleaseMulti(buffers)
	}()
	switch tunInterface := w.tun.(type) {
	case LinuxTUN:
		packets := make([][]byte, len(buffers))
		for index, buffer := range buffers {
			buffer = w.preparePacket(buffer, destinations[index])
			buffer.Advance(-w.frontHeadroom)
			buffers[index] = buffer
			packets[index] = buffer.Bytes()
		}
		return common.Error(tunInterface.BatchWrite(packets, w.frontHeadroom))
	case DarwinTUN:
		for index, buffer := range buffers {
			buffers[index] = w.preparePacket(buffer, destinations[index])
		}
		return tunInterface.BatchWrite(buffers)
	default:
		return os.ErrInvalid
	}
}

type systemUDPPacketWriter6 struct {
	tun               Tun
	frontHeadroom     int
	header            []byte
	txChecksumOffload bool
}

func (w *systemUDPPacketWriter6) FrontHeadroom() int {
	return w.frontHeadroom + len(w.header)
}

func (w *systemUDPPacketWriter6) preparePacket(buffer *buf.Buffer, destination M.Socksaddr) *buf.Buffer {
	payloadLen := buffer.Len()
	// Same ownership rule as the IPv4 writer: a buffer without the front headroom for the IP and
	// UDP headers is copied, not extended in place.
	buffer = (N.ReadWaitOptions{FrontHeadroom: w.FrontHeadroom()}).Copy(buffer)
	copy(buffer.ExtendHeader(len(w.header)), w.header)
	ipHdr := header.IPv6(buffer.Bytes())
	udpLen := uint16(header.UDPMinimumSize + payloadLen)
	ipHdr.SetPayloadLength(udpLen)
	ipHdr.SetSourceAddr(destination.Addr)
	udpHdr := header.UDP(ipHdr.Payload())
	udpHdr.SetSourcePort(destination.Port)
	udpHdr.SetLength(udpLen)
	if !w.txChecksumOffload {
		udpHdr.SetChecksumFromPayload(ipHdr.SourceAddressSlice(), ipHdr.DestinationAddressSlice())
	} else {
		udpHdr.SetChecksum(0)
	}
	return buffer
}

func (w *systemUDPPacketWriter6) prepareWritePacket(buffer *buf.Buffer, destination M.Socksaddr) *buf.Buffer {
	buffer = w.preparePacket(buffer, destination)
	if PacketOffset > 0 {
		PacketFillHeader(buffer.ExtendHeader(PacketOffset), header.IPv6Version)
	}
	if remainingHeadroom := w.frontHeadroom - PacketOffset; remainingHeadroom > 0 {
		buffer.Advance(-remainingHeadroom)
	}
	return buffer
}

func (w *systemUDPPacketWriter6) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	buffer = w.prepareWritePacket(buffer, destination)
	defer buffer.Release()
	return common.Error(w.tun.Write(buffer.Bytes()))
}

func (w *systemUDPPacketWriter6) CreatePacketBatchWriter() (N.PacketBatchWriter, bool) {
	switch w.tun.(type) {
	case LinuxTUN, DarwinTUN:
		return w, true
	default:
		return nil, false
	}
}

func (w *systemUDPPacketWriter6) WritePacketBatch(buffers []*buf.Buffer, destinations []M.Socksaddr) error {
	if len(buffers) == 0 || len(buffers) != len(destinations) {
		buf.ReleaseMulti(buffers)
		return os.ErrInvalid
	}
	defer func() {
		buf.ReleaseMulti(buffers)
	}()
	switch tunInterface := w.tun.(type) {
	case LinuxTUN:
		packets := make([][]byte, len(buffers))
		for index, buffer := range buffers {
			buffer = w.preparePacket(buffer, destinations[index])
			buffer.Advance(-w.frontHeadroom)
			buffers[index] = buffer
			packets[index] = buffer.Bytes()
		}
		return common.Error(tunInterface.BatchWrite(packets, w.frontHeadroom))
	case DarwinTUN:
		for index, buffer := range buffers {
			buffers[index] = w.preparePacket(buffer, destinations[index])
		}
		return tunInterface.BatchWrite(buffers)
	default:
		return os.ErrInvalid
	}
}

func newSystemWriteback(tunInterface Tun, frontHeadroom int) ForwardWriteback {
	if linuxTUN, isLinuxTUN := tunInterface.(LinuxTUN); isLinuxTUN {
		return &systemWritebackLinux{linuxTUN: linuxTUN, frontHeadroom: frontHeadroom}
	}
	if darwinTUN, isDarwinTUN := tunInterface.(DarwinTUN); isDarwinTUN {
		return &systemWritebackDarwin{darwinTUN: darwinTUN, frontHeadroom: frontHeadroom}
	}
	return &systemWriteback{tun: tunInterface, frontHeadroom: frontHeadroom}
}

type systemWritebackLinux struct {
	linuxTUN      LinuxTUN
	frontHeadroom int
}

func (w *systemWritebackLinux) ReturnHeadroom() int {
	return w.frontHeadroom + PacketOffset
}

func (w *systemWritebackLinux) WriteReturnPackets(packets [][]byte) error {
	return common.Error(w.linuxTUN.BatchWrite(packets, w.frontHeadroom))
}

type systemWritebackDarwin struct {
	darwinTUN     DarwinTUN
	frontHeadroom int
}

func (w *systemWritebackDarwin) ReturnHeadroom() int {
	return w.frontHeadroom + PacketOffset
}

func (w *systemWritebackDarwin) WriteReturnPackets(packets [][]byte) error {
	buffers := make([]*buf.Buffer, 0, len(packets))
	for _, packet := range packets {
		buffers = append(buffers, buf.As(packet[PacketOffset:]))
	}
	return w.darwinTUN.BatchWrite(buffers)
}

type systemWriteback struct {
	tun           Tun
	frontHeadroom int
}

func (w *systemWriteback) ReturnHeadroom() int {
	return w.frontHeadroom + PacketOffset
}

func (w *systemWriteback) WriteReturnPackets(packets [][]byte) error {
	var writeErrors []error
	for _, packet := range packets {
		if PacketOffset > 0 {
			PacketFillHeader(packet, header.IPVersion(packet[PacketOffset:]))
		}
		_, err := w.tun.Write(packet)
		if err != nil {
			writeErrors = append(writeErrors, err)
		}
	}
	return E.Errors(writeErrors...)
}

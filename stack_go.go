package tun

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/auth"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
)

type Go struct {
	ctx                    context.Context
	tun                    Tun
	mtu                    int
	handler                Handler
	logger                 logger.Logger
	broadcastAddr          netip.Addr
	inet4LoopbackAddress   []netip.Addr
	inet6LoopbackAddress   []netip.Addr
	icmpTimeout            time.Duration
	udpNATOptions          UDPNatOptions
	memoryPressure         func() MemoryPressure
	udpNats                []*UDPNat
	fragmentIdentification atomic.Uint32
	dispatcher             *ForwardDispatcher
	inet4Address           netip.Addr
	inet6Address           netip.Addr
	// returnPath is the return path the dispatcher attached when this stack was registered as a
	// routed port. The dispatcher attaches it once from natFor, so it is nil until a flow is routed
	// into the stack and nil again after DetachReturn.
	returnPath   atomic.Pointer[Return]
	directory    goFlowDirectory
	congestion   *goCongestionOps
	queueFactory func(stack *Go) ([]goPlatformIO, error)
	// access is the publish lock: Start, Close, ResetNetwork and selectEngine take it. It guards
	// started and every resource Start publishes, so a reader that holds it sees either nothing or a
	// complete publish.
	access sync.Mutex
	// started records that Start published successfully. Start owns it: it is written only by Start,
	// only while access is held, and only after the resources are published and the engines are
	// running. closed is the opposite bit and is owned by Close; when both are set, closed wins.
	started          bool
	engines          []*goEngine
	closed           atomic.Bool
	validateChecksum bool
	forwardMulticast bool
	forwardLoopback  bool
	// tunFailureHandler is the embedding application's sink for the first unexpected engine
	// exit of this stack, captured from the context at construction. tunFailureOnce is what
	// makes that notification per stack rather than per engine: every engine reads the same
	// device, so the first engine that dies from a device error describes the whole stack and
	// the others must not report the same failure again. See TunFailureHandler.
	tunFailureHandler TunFailureHandler
	tunFailureOnce    sync.Once
	// memoryControl is the optional, versioned owner-side control surface. Its zero risk is
	// additive: ordinary stacks that never publish a directive execute the same paths as before.
	memoryControl   *goMemoryControl
	flowMapRebuilds atomic.Uint64
}

func NewGo(options StackOptions) (*Go, error) {
	congestion, err := goLookupCongestionControl(options.TCPCongestionControl)
	if err != nil {
		return nil, err
	}
	// The handler is captured once, here, and never re-read: a stack keeps reporting to the
	// sink it was built with, so a later context change cannot redirect an already-running
	// generation. A context without one (every non-platform caller, and every test that does
	// not opt in) keeps the old silent-exit behaviour.
	tunFailureHandler, _ := TunFailureHandlerFromContext(options.Context)
	stack := &Go{
		congestion:           congestion,
		queueFactory:         newGoPlatformQueues,
		ctx:                  options.Context,
		tun:                  options.Tun,
		mtu:                  int(options.TunOptions.MTU),
		handler:              options.Handler,
		logger:               options.Logger,
		broadcastAddr:        BroadcastAddr(options.TunOptions.Inet4Address),
		forwardMulticast:     options.ForwardMulticast,
		forwardLoopback:      options.ForwardLoopback,
		inet4LoopbackAddress: options.TunOptions.Inet4LoopbackAddress,
		inet6LoopbackAddress: options.TunOptions.Inet6LoopbackAddress,
		icmpTimeout:          options.ICMPTimeout,
		udpNATOptions: UDPNatOptions{
			Timeout:             options.UDPTimeout,
			Mapping:             options.UDPMapping,
			Filtering:           options.UDPFiltering,
			MaxSize:             options.UDPNATMax,
			PacketQueueCapacity: options.UDPNatPacketQueueCapacity,
			InterfaceFinder:     options.InterfaceFinder,
		},
		memoryPressure: options.MemoryPressure,
		memoryControl:  newGoMemoryControl(),
		directory: goFlowDirectory{
			flows:      make(map[flowKey]*GoConn),
			udpSockets: make(map[netip.AddrPort]*GoUDPConn),
			listeners:  make(map[netip.AddrPort]*GoListener),
			tcpLocals:  make(map[netip.AddrPort]uint32),
			reserved:   make(map[goPortKey]struct{}),
		},
	}
	memoryTun, isMemoryTun := options.Tun.(*MemoryTun)
	if isMemoryTun {
		if _, loaded := stack.handler.(UserHandler); loaded {
			stack.ctx = auth.ContextWithUser(stack.ctx, "")
		}
		stack.validateChecksum = true
		stack.queueFactory = func(current *Go) ([]goPlatformIO, error) {
			return []goPlatformIO{&goMemoryIO{stack: current, tun: memoryTun, handed: make([]*buf.Buffer, 0, goReadBatch), blocked: make(map[*OutboundQueue]*goBlockedWriters)}}, nil
		}
	}
	stack.tunFailureHandler = tunFailureHandler
	if len(options.TunOptions.Inet4Address) > 0 {
		stack.inet4Address = options.TunOptions.Inet4Address[0].Addr()
	}
	if len(options.TunOptions.Inet6Address) > 0 {
		stack.inet6Address = options.TunOptions.Inet6Address[0].Addr()
	}
	return stack, nil
}

func (s *Go) connectionContext(user string) context.Context {
	if user == "" {
		return s.ctx
	}
	return auth.ContextWithUser(s.ctx, user)
}

// Ownership
//
// Two things are owned here, and they have different owners.
//
// The started resources - s.udpNats, s.dispatcher, s.engines and the directory map Start sizes - are
// owned by Start. It is the only writer. It publishes them while holding s.access, and it publishes
// all of them before it creates any engine goroutine, so every goroutine Start creates observes the
// complete published state without further synchronisation. The slice is filled in before it is
// reachable from anywhere else; publishing it half-built would let a concurrent reader dereference a
// nil engine.
//
// The started state is owned by Close. s.closed is its decision bit, and Close sets it while holding
// s.access, before it reads or tears down anything.
//
// Start and Close meet on s.access, and that is what makes Close win. Start checks s.closed in the
// same critical section in which it would publish, so a Start that loses the race publishes nothing
// and a Start that was refused cannot leave a resource behind. Close sets s.closed and takes its
// snapshot of the published resources in one critical section, so that snapshot is either empty
// (Start never published, and its own check now refuses to) or complete (Start published, and
// everything it published is torn down by this Close call). There is no window in which Start can
// publish after Close has decided to stop.
//
// Close releases s.access before it waits for the engines to exit. It must: the wait is on the
// engine goroutines, and holding the publish lock through a shutdown would block ResetNetwork and
// any later Start behind it. The wait itself is on the state Close already took, so nothing can
// change under it - a second Close returns early on the CAS, and Start cannot publish again.
//
// The deadlock rule for s.access: a holder may only wait on something that does not itself wait on
// s.access. Start holds it while it builds the queues and launches the engines, and nothing else
// waits on Start. Close holds it only while it snapshots and posts a close message, and postMessage
// never takes s.access (a lock-free push, a non-blocking wake, and for an already-exited engine a
// drain under the per-connection locks); it drops the lock before it waits for an engine to exit. So
// Close never waits on an engine while holding the lock, Start never waits on Close, and there is no
// path where each holds what the other needs.
//
// # Unexpected engine exit
//
// A Go stack dies in one way that its owner cannot see: an engine goroutine returns because the
// device underneath it failed. Close is the orderly version of the same return and needs no
// notification, but the failure return leaves the stack published and the tunnel silently dead.
// TunFailureHandler is the one place that becomes observable outside the package.
//
// A generation is one Go stack, and its token is the Tun value the stack was constructed with.
// The token is allocated by NewGo and never changes; it is what lets an embedding application
// tell the tunnel it is running now from a stack it has already replaced, because a replacement
// constructs a new stack over a new device and the old token stops matching. The fork does not
// carry a generation counter: it guarantees the part it can see (one stack, one device, one
// notification) and the embedding layer owns the rest (which token is current, and what to do
// with one that is not).
//
// The notification is produced from exactly two places in goEngine.run, and both are exits that
// are neither an orderly stop nor a recoverable condition:
//
//   - the event wait failed (a wait that succeeds is how every packet arrives, so after a failed
//     wait no traffic can be read or acknowledged);
//   - the read returned an error that IsRecoverableReadError rejects (a recoverable read error
//     retries in place and keeps the engine alive, and is left exactly as it was).
//
// The engine returns for a third reason, a closed or cancelled read after Close or a cancelled
// context, and that one stays silent: it is the shutdown signal, not a failure.
//
// Once. The first failing engine consumes the stack's single notification. The engines of one
// stack read the same device, so a second engine dying of the same device error describes the
// same failure and must not produce a second notification; sync.Once both converges concurrent
// reports and keeps every report after the first out. The first reason wins.
//
// Orderly stop is silent. Go.Close sets s.closed before it wakes any engine, and the report is
// dropped when it sees s.closed set. A report that already passed that check when Close began
// may still run concurrently with Close (the handler runs on the exiting engine goroutine), so
// the consumer must also make its own generation check and its own side effect idempotent;
// libbox invalidates its generation before it asks the service to close, which drops exactly
// that race.
//
// Nothing is retried or restarted here. The fork reports the failure once and stops; whether a
// new tunnel is built is the platform's decision, on the platform's generation.
type TunFailureHandler func(device Tun, reason error)

type tunFailureHandlerKey struct{}

// WithTunFailureHandler returns a context carrying handler, so every Go stack constructed from
// that context reports its first unexpected engine exit to it. It is installed where the stack
// is built (NewGo reads it once), which is what keeps the notification out of the constructor
// call chain: the layer that owns the tunnel does not hold the *Go - it hands the device over
// and keeps the generation - so the device carried by the report is the identity it matches on.
//
// The handler is called at most once per stack, from the exiting engine goroutine, and must not
// block: the stack's own shutdown is already running. It must be safe to call concurrently with
// Go.Close and with a replacement stack being built.
func WithTunFailureHandler(ctx context.Context, handler TunFailureHandler) context.Context {
	return context.WithValue(ctx, tunFailureHandlerKey{}, handler)
}

// TunFailureHandlerFromContext returns the handler installed by WithTunFailureHandler. A stack
// built from a context without one keeps the historical behaviour: the engine exit is logged
// and nothing else observes it.
func TunFailureHandlerFromContext(ctx context.Context) (TunFailureHandler, bool) {
	if ctx == nil {
		return nil, false
	}
	handler, loaded := ctx.Value(tunFailureHandlerKey{}).(TunFailureHandler)
	if !loaded || handler == nil {
		return nil, false
	}
	return handler, true
}

// reportTunFailure publishes the first unexpected exit of this stack.
//
// It is called on the engine goroutine after the return decision is already made, so it cannot
// change what the engine does. The nil-reason and no-handler cases are refused before the once
// so a stack without a consumer costs one nil check per exit, not a consumed notification.
func (s *Go) reportTunFailure(reason error) {
	if reason == nil || s.tunFailureHandler == nil {
		return
	}
	s.tunFailureOnce.Do(func() {
		// Re-check under the once: Close may have set the bit between the caller's exit
		// decision and this report. An orderly stop must never be surfaced as a tunnel
		// failure, and the check has to happen where the notification can no longer be
		// overtaken by a second reporter.
		if s.closed.Load() {
			return
		}
		s.tunFailureHandler(s.tun, reason)
	})
}

func (s *Go) Start() error {
	s.access.Lock()
	defer s.access.Unlock()
	if s.closed.Load() {
		// Close won. Refuse before the queue factory runs, so a refused Start creates nothing that
		// would then have to be undone, and nothing can come back to life after Close returned.
		return os.ErrClosed
	}
	if s.started {
		// A duplicate Start. The stack is already up, so this is a no-op rather than a second
		// publish that would leak the first set of engines.
		return nil
	}
	queues, err := s.queueFactory(s)
	if err != nil {
		return err
	}
	for index, queue := range queues {
		err = queue.start()
		if err == nil {
			continue
		}
		if index > 0 && errors.Is(err, errGoQueueUnavailable) {
			queues = queues[:index]
			break
		}
		return E.Errors(err, goCloseQueues(queues[:index]))
	}
	natCount := uint32(1)
	var udpNats []*UDPNat
	if s.handler != nil {
		udpNATOptions := s.udpNATOptions
		udpNATOptions.Handler = s.handler
		udpNATOptions.Prepare = s.prepareUDPConnection
		maxSize := udpNATOptions.MaxSize
		if maxSize == 0 {
			if runtime.GOOS == "ios" {
				maxSize = 4096
			} else {
				maxSize = 16384
			}
		}
		if udpNATOptions.Mapping == NATMappingAddressAndPortDependent {
			natCount = min(uint32(len(queues)), maxSize)
		}
		udpNats = make([]*UDPNat, natCount)
		for index := range udpNats {
			udpNATOptions.Shared = index+int(natCount) < len(queues)
			udpNATOptions.MaxSize = maxSize / natCount
			if uint32(index) < maxSize%natCount {
				udpNATOptions.MaxSize++
			}
			udpNat := NewUDPNat(udpNATOptions)
			err = udpNat.Start()
			if err != nil {
				udpNat.Close()
				for _, started := range udpNats[:index] {
					started.Close()
				}
				return E.Errors(err, goCloseQueues(queues))
			}
			udpNats[index] = udpNat
		}
		s.dispatcher = NewForwardDispatcher(s.handler, &goWriteback{platformIO: queues[0]}, s.logger, s.udpNATOptions, s.icmpTimeout)
		s.dispatcher.mtu = uint32(s.mtu)
	}
	s.udpNats = udpNats
	if natCount > 1 {
		s.directory.udpFlows = make(map[udpNatSessionKey]*GoPacketConn)
	}
	s.engines = make([]*goEngine, len(queues))
	if len(queues) != 1 {
		s.memoryControl.failPending(TUNMemoryTrimReasonUnsupportedStack)
		s.memoryControl.resetGate()
	}
	_, memoryCeiling, memoryFrozen := s.memoryControl.currentGate()
	for index, queue := range queues {
		s.engines[index] = newGoEngine(s, queue, len(queues))
		// A directive may be published before Start. Apply its initial read-pool ceiling here;
		// ordinary stacks have ceiling goReadBatch and reach the same value as before.
		if memoryCeiling < s.engines[index].readBatchLimit || memoryFrozen {
			limit := min(memoryCeiling, s.engines[index].readBatchLimit)
			s.engines[index].setReadBatchLimit(limit)
		}
		if udpNats != nil {
			s.engines[index].udpNat = udpNats[index%int(natCount)]
		}
	}
	for _, engine := range s.engines {
		go engine.run()
	}
	for _, engine := range s.engines {
		engine.postMemoryControl()
	}
	s.started = true
	return nil
}

func goCloseQueues(queues []goPlatformIO) error {
	var err error
	for _, queue := range queues {
		err = E.Errors(err, queue.close())
	}
	return err
}

// RoutedPort marks the stack as a Port the dispatcher may deliver flows to. The stack serves them
// itself: WritePackets feeds the packet back into the engine, the local endpoints answer, and the
// answers leave through the attached return path.
func (s *Go) RoutedPort() {}

func (s *Go) PortAddresses() (netip.Addr, netip.Addr) {
	return s.inet4Address, s.inet6Address
}

func (s *Go) PortMTU() uint32 {
	return uint32(s.mtu)
}

func (s *Go) UpstreamPort() any {
	return s.tun
}

func (s *Go) AttachReturn(returnPath Return) error {
	if returnPath == nil {
		return E.New("nil return path")
	}
	s.returnPath.Store(&returnPath)
	return nil
}

// DetachReturn clears whatever this stack has attached. A routed port carries exactly one return
// path (the dispatcher's), so there is nothing to match against.
func (s *Go) DetachReturn(Return) error {
	s.returnPath.Store(nil)
	return nil
}

// WritePackets delivers dispatched flows back into the stack. The packet is not copied: the engines
// consume the frame before writeDatagram returns, which is the same contract the dispatcher's own
// writeback relies on.
func (s *Go) WritePackets(packets [][]byte) error {
	if len(s.engines) == 0 {
		return E.New("stack not started")
	}
	platformIO := s.engines[0].platformIO
	var writeErr error
	for _, packet := range packets {
		writeErr = E.Errors(writeErr, goIgnoreDropped(platformIO.writeDatagram(packet, ForwardFrameMeta{forwarded: true})))
	}
	return writeErr
}

func (s *Go) HasEndpoint(protocol uint8, local, remote netip.AddrPort) bool {
	if s.closed.Load() || !local.IsValid() || !remote.IsValid() {
		return false
	}
	local = netip.AddrPortFrom(local.Addr().Unmap(), local.Port())
	remote = netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port())
	if local.Addr().Is4() != remote.Addr().Is4() {
		return false
	}
	s.directory.access.RLock()
	defer s.directory.access.RUnlock()
	switch protocol {
	case uint8(header.TCPProtocolNumber):
		return s.directory.flows[flowKey{protocol: protocol, source: remote, destination: local}] != nil || s.directory.listeners[local] != nil
	case uint8(header.UDPProtocolNumber):
		socket := s.directory.udpSockets[local]
		return socket != nil && (!socket.connected || socket.remote == remote)
	default:
		return false
	}
}

type goPortKey struct {
	protocol uint8
	local    netip.AddrPort
}

type goFlowDirectory struct {
	access     sync.RWMutex
	flows      map[flowKey]*GoConn
	udpFlows   map[udpNatSessionKey]*GoPacketConn
	udpSockets map[netip.AddrPort]*GoUDPConn
	listeners  map[netip.AddrPort]*GoListener
	tcpLocals  map[netip.AddrPort]uint32
	reserved   map[goPortKey]struct{}
	// flowsHighWater is the largest len(flows) seen since the last rebuild. flows is a Go map,
	// and a Go map never gives its bucket array back when entries are deleted, so without this a
	// burst of short flows leaves the stack holding buckets sized for the peak. It is written
	// under access like every other field here.
	flowsHighWater int
}

// flowsDueLocked reports whether flows has drained far enough below its high-water to be worth
// rebuilding. It is the same hysteresis ForwardStage.shrinkTable uses for the dispatcher table:
// rebuild only once the table is down to a quarter of the peak it reached, so a steady load
// oscillating near the peak never triggers it. The caller must hold access.
func (d *goFlowDirectory) flowsDueLocked() bool {
	if d.flowsHighWater < flowTableRebuildFloor {
		return false
	}
	return len(d.flows)*flowTableRebuildRatio <= d.flowsHighWater
}

// rebuildFlowsLocked re-inserts the live entries into a new map and hands the old bucket array
// back to the runtime. The connections themselves are untouched: same pointers, same NAT
// reservations, same deadlines. It returns the rebuilt map, or nil when the hysteresis says no.
// The caller must hold access and must repoint every alias of the old map.
func (d *goFlowDirectory) rebuildFlowsLocked() map[flowKey]*GoConn {
	if !d.flowsDueLocked() {
		return nil
	}
	rebuilt := make(map[flowKey]*GoConn, len(d.flows))
	for key, conn := range d.flows {
		rebuilt[key] = conn
	}
	d.flows = rebuilt
	d.flowsHighWater = len(rebuilt)
	return rebuilt
}

func (d *goFlowDirectory) reservedLocked(protocol uint8, local netip.AddrPort) bool {
	_, reserved := d.reserved[goPortKey{protocol: protocol, local: local}]
	return reserved
}

func (d *goFlowDirectory) insertListenerLocked(listener *GoListener) {
	if len(listener.engine.stack.engines) > 1 {
		listener.engine.tcpListeners[listener.local] = listener
	}
	d.listeners[listener.local] = listener
}

func (d *goFlowDirectory) removeListener(listener *GoListener) {
	d.access.Lock()
	if len(listener.engine.stack.engines) > 1 && listener.engine.tcpListeners[listener.local] == listener {
		delete(listener.engine.tcpListeners, listener.local)
	}
	if d.listeners[listener.local] == listener {
		delete(d.listeners, listener.local)
	}
	d.access.Unlock()
}

func (d *goFlowDirectory) lookupListener(local netip.AddrPort) *GoListener {
	d.access.RLock()
	listener := d.listeners[local]
	d.access.RUnlock()
	return listener
}

func (d *goFlowDirectory) insertUDPSocketLocked(socket *GoUDPConn) {
	if len(socket.engine.stack.engines) > 1 {
		socket.engine.udpSockets[socket.local] = socket
	}
	d.udpSockets[socket.local] = socket
}

func (d *goFlowDirectory) removeUDPSocket(socket *GoUDPConn) {
	d.access.Lock()
	if len(socket.engine.stack.engines) > 1 && socket.engine.udpSockets[socket.local] == socket {
		delete(socket.engine.udpSockets, socket.local)
	}
	if d.udpSockets[socket.local] == socket {
		delete(d.udpSockets, socket.local)
	}
	d.access.Unlock()
}

func (d *goFlowDirectory) lookupUDPSocket(local netip.AddrPort) *GoUDPConn {
	d.access.RLock()
	socket := d.udpSockets[local]
	d.access.RUnlock()
	return socket
}

func (d *goFlowDirectory) insert(key flowKey, conn *GoConn) {
	d.access.Lock()
	d.insertLocked(key, conn)
	d.access.Unlock()
}

func (d *goFlowDirectory) insertLocked(key flowKey, conn *GoConn) {
	if len(conn.engine.stack.engines) > 1 {
		conn.engine.flows[key] = conn
		if count := len(conn.engine.flows); count > conn.engine.flowsHighWater {
			conn.engine.flowsHighWater = count
		}
	}
	_, exists := d.flows[key]
	if !exists {
		d.tcpLocals[key.destination]++
	}
	d.flows[key] = conn
	if count := len(d.flows); count > d.flowsHighWater {
		d.flowsHighWater = count
	}
}

func (d *goFlowDirectory) remove(key flowKey, conn *GoConn) {
	d.access.Lock()
	if len(conn.engine.stack.engines) > 1 && conn.engine.flows[key] == conn {
		delete(conn.engine.flows, key)
	}
	if d.flows[key] == conn {
		delete(d.flows, key)
		if d.tcpLocals[key.destination] > 1 {
			d.tcpLocals[key.destination]--
		} else {
			delete(d.tcpLocals, key.destination)
		}
	}
	d.access.Unlock()
}

func (d *goFlowDirectory) lookup(key flowKey) *GoConn {
	d.access.RLock()
	conn := d.flows[key]
	d.access.RUnlock()
	return conn
}

func (s *Go) ReserveSelector(protocol uint8, address netip.AddrPort) bool {
	directory := &s.directory
	directory.access.Lock()
	defer directory.access.Unlock()
	switch protocol {
	case uint8(header.UDPProtocolNumber):
		if directory.udpSockets[address] != nil {
			return false
		}
	case uint8(header.TCPProtocolNumber):
		if directory.listeners[address] != nil || directory.tcpLocals[address] > 0 {
			return false
		}
	default:
		return true
	}
	directory.reserved[goPortKey{protocol: protocol, local: address}] = struct{}{}
	return true
}

func (s *Go) ReleaseSelector(protocol uint8, address netip.AddrPort) {
	s.directory.access.Lock()
	delete(s.directory.reserved, goPortKey{protocol: protocol, local: address})
	s.directory.access.Unlock()
}

func (s *Go) ResetNetwork() {
	s.access.Lock()
	defer s.access.Unlock()
	if s.closed.Load() || !s.started {
		return
	}
	for _, udpNat := range s.udpNats {
		udpNat.Purge()
	}
	s.dispatcher.ResetNetwork()
	for _, engine := range s.engines {
		engine.postMessage(&engine.resetMessage)
	}
}

func (s *Go) Close() error {
	s.access.Lock()
	if !s.closed.CompareAndSwap(false, true) {
		s.access.Unlock()
		return nil
	}
	// A request that is still merely pending must never become runnable after Close wins. A
	// request already claimed by an engine keeps running to its terminal actual receipt.
	s.memoryControl.failPending(TUNMemoryTrimReasonStackClosed)
	// Snapshot under the lock Start publishes under, and not before: the CAS above is the decision
	// that Start can no longer publish, so what is read here is final. Reading the fields again after
	// the unlock is what raced with a late Start, and reading a half-built engine slice is what
	// panicked.
	engines := s.engines
	udpNats := s.udpNats
	dispatcher := s.dispatcher
	for _, engine := range engines {
		engine.postMessage(&engine.closeMessage)
	}
	s.access.Unlock()
	// From here on work from the snapshot. s.access is released so the wait below cannot block the
	// publish lock, and the snapshot is what this Close owns: a refused Start never writes these
	// fields, so there is no state left to observe.
	for _, engine := range engines {
		<-engine.exitSignal
	}
	if dispatcher != nil {
		dispatcher.Close()
	}
	for _, udpNat := range udpNats {
		udpNat.Close()
	}
	var err error
	for _, engine := range engines {
		err = E.Errors(err, engine.platformIO.close())
	}
	return err
}

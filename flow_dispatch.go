package tun

import (
	"bytes"
	"encoding/binary"
	"maps"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-tun/gtcpip"
	"github.com/sagernet/sing-tun/gtcpip/checksum"
	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
)

const (
	tcpEstablishedTimeout = 2*time.Hour + 4*time.Minute
	tcpTransitoryTimeout  = 4 * time.Minute
	tcpClosingTimeout     = 10 * time.Second

	defaultUDPTimeout = 5 * time.Minute

	defaultICMPTimeout = time.Minute

	flowTombstoneTimeout = 4 * time.Minute

	flowTableCapacity = 16384
	flowStageCapacity = 1024

	flowSweepInterval = 30 * time.Second
	flowSweepLimit    = flowTableCapacity / int(flowTombstoneTimeout/flowSweepInterval)

	// A Go map never gives its bucket array back when entries are deleted, so one burst of short
	// flows leaves a stage holding the buckets sized for the peak while it holds a fraction of
	// those entries. flowTableRebuildFloor keeps the rebuild away from the small maps every
	// instance has; flowTableRebuildRatio is the hysteresis (rebuild only once the table is down
	// to a quarter of its high-water), which is what stops the rebuild from becoming a per-sweep
	// copy under a steady load. The rebuild re-inserts the live pointers only - no entry is
	// recreated, no deadline is recomputed, and a Go map's iteration order was never an ordering
	// guarantee for anything here.
	flowTableRebuildFloor = 1024
	flowTableRebuildRatio = 4

	// mapShrinkThreshold and mapShrinkRatio are the shared high-water hysteresis for the
	// dispatcher-owned tables that are not per-stage flow tables: the system TCP NAT tables and
	// the forward/reverse NAT tables. Rebuilding only after a map has drained to a quarter of its
	// peak reclaims the bucket array after a burst without turning steady-state deletes into a
	// copy of every remaining entry.
	mapShrinkThreshold = 256
	mapShrinkRatio     = 4

	// flowHoldCapacity bounds the packets (and therefore the judgements) a stage may park while a
	// flow is being judged, and flowHoldPerFlow bounds what one flow may park. A slow JudgeFlow
	// must not be able to grow the stage without bound, so packets beyond the bound are dropped
	// by the stage that could not hold them, not queued somewhere else.
	//
	// flowHoldPerFlow is 128 (upstream's value after "Apply UDP NAT backpressure to go stack"):
	// 16 packets is less than one 64 KiB datagram burst at a 1500 byte MTU, so a UDP flow that
	// keeps arriving while its judgement is pending hits the per-flow share and drops long before
	// the stage-wide bound is in play. The stage-wide 512 still caps what all flows together
	// park, so the deeper per-flow share cannot grow the stage.
	flowHoldCapacity = 512
	flowHoldPerFlow  = 128
)

type ForwardWriteback interface {
	ReturnHeadroom() int
	WriteReturnPackets(packets [][]byte) error
}

type ForwardFrameMeta struct {
	user           string
	needsChecksum  bool
	checksumStart  uint16
	checksumOffset uint16
	gsoType        uint8
	forwarded      bool
	gsoSize        uint16
}

func (m *ForwardFrameMeta) completeChecksum(raw []byte) {
	if !m.needsChecksum {
		return
	}
	m.needsChecksum = false
	checksumAt := int(m.checksumStart) + int(m.checksumOffset)
	if int(m.checksumStart) >= len(raw) || checksumAt+2 > len(raw) {
		return
	}
	initial := binary.BigEndian.Uint16(raw[checksumAt:])
	raw[checksumAt], raw[checksumAt+1] = 0, 0
	transportChecksum := ^checksum.Checksum(raw[m.checksumStart:], initial)
	if transportChecksum == 0 {
		transportChecksum = 0xffff
	}
	binary.BigEndian.PutUint16(raw[checksumAt:], transportChecksum)
}

type flowEntry struct {
	action   FlowAction
	deadline int64
	idle     time.Duration
	flow     *forwardFlow
	verdict  FlowVerdict
}

type forwardFlow struct {
	nat          *portNAT
	mapping      *natMapping
	selectorKey  natSelectorKey
	owner        *ForwardStage
	reverseKey   flowKey
	forwardRule  rewriteRule
	reverseRule  rewriteRule
	effectiveMTU atomic.Uint32
	protocol     uint8
	udpTimeout   time.Duration
	tracker      FlowTracker

	clientAddress            netip.Addr
	clientSelector           uint16
	clientDestinationAddress netip.Addr
	clientDestinationPort    uint16
	serverAddress            netip.Addr
	dnatAddress              bool
	dnatPort                 bool

	finForward  atomic.Bool
	established atomic.Bool
	finReverse  atomic.Bool
	reported    atomic.Bool
	closed      atomic.Bool
	aborted     atomic.Bool
	lastReverse atomic.Int64
}

func (f *forwardFlow) report(reason FlowCloseReason) {
	if !f.reported.CompareAndSwap(false, true) {
		return
	}
	if f.tracker != nil {
		f.tracker.CloseFlow(reason)
	}
}

func (f *forwardFlow) close(reason FlowCloseReason) {
	if !f.closed.CompareAndSwap(false, true) {
		return
	}
	f.report(reason)
}

func (f *forwardFlow) CloseFlow() {
	f.aborted.Store(true)
	f.close(FlowCloseReset)
}

func (f *forwardFlow) observeReverse(packet *forwardPacket, now int64) {
	f.lastReverse.Store(now)
	if packet.protocol != uint8(header.TCPProtocolNumber) {
		return
	}
	if f.established.CompareAndSwap(false, true) && f.tracker != nil {
		f.tracker.FlowEstablished()
	}
	if packet.tcpFlags&header.TCPFlagRst != 0 {
		f.close(FlowCloseReset)
		return
	}
	if packet.tcpFlags&header.TCPFlagFin != 0 {
		f.finReverse.Store(true)
	} else if f.finReverse.Load() && f.finForward.Load() {
		f.report(FlowCloseFinished)
	}
}

type ForwardDispatcher struct {
	epoch        time.Time
	handler      Handler
	writeback    ForwardWriteback
	mtu          uint32
	logger       logger.Logger
	udpTimeout   time.Duration
	udpMapping   NATMapping
	udpFiltering NATFiltering
	icmpTimeout  time.Duration

	closed      atomic.Bool
	closeOnce   sync.Once
	portsAccess sync.Mutex
	ports       map[Port]*portReturn
	// routedPort is the return path of the one port that serves flows from the local stack. It is
	// kept apart from ports so ReturnParsed can find it without the ports lock on the engine's path;
	// every other port's return path stays in ports.
	routedPort      atomic.Pointer[portReturn]
	stagesAccess    sync.Mutex
	stages          []*ForwardStage
	stageCount      atomic.Int32
	resetGeneration atomic.Uint32
	// identification numbers the synthesized IPv4 packets this dispatcher builds itself (the DNS
	// hijack's replies): sharing one constant ID across every reply makes a reassembling peer
	// stitch unrelated datagrams together, so each synthesized packet takes the next value.
	identification atomic.Uint32
}

type stagedPort struct {
	nat     *portNAT
	packets [][]byte
	// buffers are owned packets for a PacketBufferPort. A port is either a packets port or a
	// buffers port for the lifetime of the stage, never both.
	buffers []*buf.Buffer
}

type ForwardStage struct {
	dispatcher *ForwardDispatcher
	writeback  ForwardWriteback
	// resume wakes the stack's packet loop so it drains judged flows. The judgement itself runs on
	// its own goroutine; only this callback re-enters the loop, which keeps the lock order
	// stage.access -> loop -> stage.access impossible.
	resume    func()
	access    sync.Mutex
	table     map[flowKey]*flowEntry
	judging   map[flowKey]*flowJudgement
	judged    []*flowJudgement
	held      int
	lastSweep int64
	resetSeen uint32
	// tableHighWater is the largest len(table) seen since the last rebuild. It is what the
	// bucket-array reclaim in shrinkTable measures against; tracking it is one integer compare
	// per insert and is owned by the same access lock as table itself.
	tableHighWater int

	exhaustedLogAt int64
	ports          []stagedPort
	writebackBatch [][]byte
	segmentBuffers [][]byte
	segmentSizes   []int
	segmentUsed    int
	// flushEntryHook is a test seam for the window between Flush's unlocked closed check and the
	// stage lock, where Close can run first. Production leaves it nil.
	flushEntryHook func()
}

// heldPacket is one packet parked while its flow is judged. The bytes are a private copy: the
// caller may reuse the frame as soon as Dispatch returns, because the whole point of the async
// path is that Dispatch does not wait for the verdict.
type heldPacket struct {
	packet          []byte
	transportLength int
	meta            ForwardFrameMeta
}

type flowJudgement struct {
	key        flowKey
	generation uint32
	packets    []heldPacket
	verdict    FlowVerdict
}

func addrToTCPIP(addr netip.Addr) tcpip.Address {
	if addr.Is4() {
		return tcpip.AddrFrom4(addr.As4())
	}
	return tcpip.AddrFrom16(addr.As16())
}

func NewForwardDispatcher(handler Handler, writeback ForwardWriteback, logger logger.Logger, udpOptions UDPNatOptions, icmpTimeout time.Duration) *ForwardDispatcher {
	dispatcher := &ForwardDispatcher{
		epoch:        time.Now(),
		handler:      handler,
		writeback:    writeback,
		logger:       logger,
		udpTimeout:   udpOptions.Timeout,
		udpMapping:   udpOptions.Mapping,
		udpFiltering: udpOptions.Filtering,
		icmpTimeout:  icmpTimeout,
		ports:        make(map[Port]*portReturn),
	}
	if dispatcher.udpTimeout <= 0 {
		dispatcher.udpTimeout = defaultUDPTimeout
	}
	if dispatcher.icmpTimeout <= 0 {
		dispatcher.icmpTimeout = defaultICMPTimeout
	}
	return dispatcher
}

func (d *ForwardDispatcher) NewStage(writeback ForwardWriteback, resume func()) *ForwardStage {
	if d == nil {
		return nil
	}
	if writeback == nil {
		writeback = d.writeback
	}
	stage := &ForwardStage{
		dispatcher: d,
		writeback:  writeback,
		resume:     resume,
		table:      make(map[flowKey]*flowEntry),
		judging:    make(map[flowKey]*flowJudgement),
		resetSeen:  d.resetGeneration.Load(),
	}
	d.stagesAccess.Lock()
	d.stages = append(d.stages, stage)
	d.stageCount.Store(int32(len(d.stages)))
	d.stagesAccess.Unlock()
	return stage
}

func (d *ForwardDispatcher) now() int64 {
	return int64(time.Since(d.epoch))
}

func (d *ForwardDispatcher) Close() {
	if d == nil {
		return
	}
	// Close is idempotent and a concurrent Close waits for the same completion: sync.Once both
	// elects the single releaser and makes later callers observe a finished cleanup. Setting the
	// closed bit inside the once, before any lock, keeps the existing contract that Dispatch
	// refuses immediately while an in-flight Flush holds the stage lock.
	d.closeOnce.Do(func() {
		d.closed.Store(true)
		d.stagesAccess.Lock()
		stages := d.stages
		d.stagesAccess.Unlock()
		for _, stage := range stages {
			stage.access.Lock()
			for key, entry := range stage.table {
				stage.removeEntry(key, entry, FlowCloseReset)
			}
			clear(stage.table)
			// Judgements that have not resumed yet own private packet copies. Drop the packet
			// references immediately: the judge goroutine may still be blocked inside JudgeFlow,
			// and it must find its judgement gone when it returns instead of re-installing a flow
			// after close. Clearing the slice data also releases the packets the goroutine would
			// otherwise keep alive for as long as the handler runs.
			for _, judgement := range stage.judging {
				judgement.packets = nil
			}
			clear(stage.judging)
			for _, judgement := range stage.judged {
				judgement.packets = nil
			}
			clear(stage.judged)
			stage.judged = stage.judged[:0]
			stage.held = 0
			// A stage closed with packets still staged would otherwise leak them (or, for owned
			// buffers, keep the pool charges): Flush returns early once the dispatcher is closed.
			// The release and clears are under the same lock Flush takes around the port loop and
			// the return writeback, so a Flush already inside the critical section is waited for
			// and a Flush that passed the entry check re-checks closed after taking the lock.
			for index := range stage.ports {
				staged := &stage.ports[index]
				if len(staged.buffers) > 0 {
					buf.ReleaseMulti(staged.buffers)
					clear(staged.buffers)
				}
				staged.buffers = nil
				if len(staged.packets) > 0 {
					clear(staged.packets)
				}
				staged.packets = nil
			}
			if len(stage.writebackBatch) > 0 {
				clear(stage.writebackBatch)
			}
			stage.writebackBatch = nil
			clear(stage.segmentBuffers)
			stage.segmentBuffers = nil
			stage.segmentSizes = nil
			stage.segmentUsed = 0
			stage.access.Unlock()
		}
		d.portsAccess.Lock()
		returnPaths := slices.Collect(maps.Values(d.ports))
		clear(d.ports)
		d.portsAccess.Unlock()
		d.routedPort.Store(nil)
		for _, returnPath := range returnPaths {
			returnPath.nat.port.DetachReturn(returnPath)
			releasePortNAT(returnPath.nat)
		}
	})
}

func (s *ForwardStage) Dispatch(packet []byte) bool {
	if s == nil || s.dispatcher.closed.Load() {
		return false
	}
	parsed, ok := parseForwardPacket(packet)
	if !ok {
		return false
	}
	return s.dispatch(packet, &parsed, nil)
}

func (s *ForwardStage) DispatchParsed(packet []byte, meta ForwardFrameMeta, parsed *forwardPacket) bool {
	if s == nil || s.dispatcher.closed.Load() {
		return false
	}
	if parsed == nil {
		return false
	}
	// The frame metadata is the authoritative user identity. Normalize the parsed packet to it
	// (keeping a parsed-only named identity when no metadata was supplied) so a named request can
	// never enter the table under the anonymous key just because the caller only filled one side.
	user := meta.user
	if user == "" {
		user = parsed.user
	}
	meta.user = user
	parsed.user = user
	return s.dispatch(packet, parsed, &meta)
}

// ReturnParsed offers one packet the local stack is about to send to the routed port's return path.
// It reports whether the packet belonged to a dispatched flow and was consumed.
//
// The packet is copied because classifyReturn rewrites in place and the caller's buffer is reused as
// soon as this returns. The copy also carries the headroom ReturnPackets slices by, which is the
// writeback's own return headroom.
//
// Named return packets are refused here: this entry cannot attribute a return to a user, so a
// named packet must never be classified against the anonymous reverse table (which would silently
// apply another identity's flow and rewrite). Leaving it unconsumed hands it back to the stack.
//
// Nothing is reported for a packet that no routed port is registered for: the stack keeps writing it
// the way it always has, which is what keeps the feature off by default.
func (s *ForwardStage) ReturnParsed(packet []byte, meta ForwardFrameMeta, parsed *forwardPacket) bool {
	if s == nil || s.dispatcher == nil {
		return false
	}
	if meta.user != "" || (parsed != nil && parsed.user != "") {
		// Fail closed: the return classifier has no user in its lookup key, and named flows have
		// no reliable return attribution. Never fall back to the anonymous flow table.
		return false
	}
	returnPath := s.dispatcher.routedPort.Load()
	if returnPath == nil {
		return false
	}
	headroom := returnPath.ReturnHeadroom()
	staged := make([]byte, headroom+len(packet))
	copy(staged[headroom:], packet)
	return len(returnPath.ReturnPackets([][]byte{staged})) == 0
}

func (s *ForwardStage) dispatch(packet []byte, parsed *forwardPacket, meta *ForwardFrameMeta) bool {
	if parsed.fragment || !parsed.hasFlow {
		return false
	}
	key := parsed.flowKey()
	now := s.dispatcher.now()
	s.access.Lock()
	defer s.access.Unlock()
	s.syncResetLocked()
	entry, loaded := s.table[key]
	if loaded {
		if entryExpired(entry, now) {
			s.removeEntry(key, entry, FlowCloseTimeout)
		} else {
			handled, remove := s.handleHit(entry, parsed, packet, now, meta)
			if remove {
				s.removeEntry(key, entry, FlowCloseReset)
			}
			return handled
		}
	}
	judgement, judging := s.judging[key]
	if judging {
		// The verdict for this flow is still running. Park a copy of the packet in order, bounded
		// per flow, so the packets that triggered the judgement are not reordered behind the ones
		// that follow, and report it consumed: the resume path owns it from here.
		if len(judgement.packets) < flowHoldPerFlow {
			s.hold(judgement, packet, parsed, meta)
		}
		return true
	}
	if parsed.protocol == uint8(header.TCPProtocolNumber) &&
		(parsed.tcpFlags&header.TCPFlagSyn == 0 || parsed.tcpFlags&header.TCPFlagAck != 0) {
		return false
	}
	judgement = &flowJudgement{key: key, generation: s.resetSeen}
	if !s.hold(judgement, packet, parsed, meta) {
		// The stage is already holding its whole budget for other judgements. Dropping this
		// packet keeps the bound; queueing it would not.
		return true
	}
	s.judging[key] = judgement
	var firstPacket []byte
	if parsed.protocol == uint8(header.UDPProtocolNumber) {
		// firstPacket is handed to JudgeFlow after Dispatch has returned, so it must not alias a
		// caller-owned frame.
		firstPacket = bytes.Clone(header.UDP(parsed.transport).Payload())
	}
	// Judge off the packet path. The verdict is applied by the stack's resume pump, or, for a
	// stage without one, by judge itself; either way the caller's frame is never touched again.
	go s.judge(judgement, firstPacket)
	return true
}

// hold copies one packet into judgement. It reports false when the stage budget is already used
// up; that is a deliberate drop, not an error.
func (s *ForwardStage) hold(judgement *flowJudgement, packet []byte, parsed *forwardPacket, meta *ForwardFrameMeta) bool {
	if s.held >= flowHoldCapacity {
		return false
	}
	held := heldPacket{
		packet:          bytes.Clone(packet),
		transportLength: len(parsed.transport),
	}
	if meta != nil {
		held.meta = *meta
	}
	judgement.packets = append(judgement.packets, held)
	s.held++
	return true
}

// syncResetLocked applies a pending network reset to this stage. The caller holds s.access.
//
// ResetNetwork is an atomic generation bump and deliberately takes no stage lock (a blocked port
// write must not stall it). The generation is therefore consumed here, at the next operation that
// touches the stage under the lock. Everything owned by the old generation is invalidated as one
// unit: installed flows, judgements still inside JudgeFlow, completed judgements waiting for the
// resume pump, staged packets/buffers, and return writes waiting in the batch. A late worker is
// rejected by its generation or by the missing map entry, so it cannot install into the new
// generation even when the same five-tuple (and the same user) is being judged again.
func (s *ForwardStage) syncResetLocked() {
	d := s.dispatcher
	generation := d.resetGeneration.Load()
	if s.resetSeen == generation {
		return
	}
	s.resetSeen = generation
	for key, entry := range s.table {
		s.removeEntry(key, entry, FlowCloseReset)
	}
	clear(s.table)
	for key, judgement := range s.judging {
		s.held -= len(judgement.packets)
		judgement.packets = nil
		delete(s.judging, key)
	}
	for _, judgement := range s.judged {
		s.held -= len(judgement.packets)
		judgement.packets = nil
	}
	clear(s.judged)
	s.judged = s.judged[:0]
	if s.held < 0 {
		s.held = 0
	}
	for index := range s.ports {
		staged := &s.ports[index]
		if len(staged.buffers) > 0 {
			buf.ReleaseMulti(staged.buffers)
			clear(staged.buffers)
		}
		staged.buffers = nil
		if len(staged.packets) > 0 {
			clear(staged.packets)
		}
		staged.packets = nil
	}
	if len(s.writebackBatch) > 0 {
		clear(s.writebackBatch)
	}
	s.writebackBatch = nil
}

func (s *ForwardStage) judge(judgement *flowJudgement, firstPacket []byte) {
	key := judgement.key
	var verdict FlowVerdict
	if handler, loaded := s.dispatcher.handler.(UserHandler); loaded {
		verdict = handler.JudgeFlowWithUser(key.user, key.protocol, key.source, key.destination, firstPacket)
	} else {
		verdict = s.dispatcher.handler.JudgeFlow(key.protocol, key.source, key.destination, firstPacket)
	}
	if verdict.Action == ActionBypass && verdict.Port != nil {
		verdict.Action = ActionFlow
	}
	s.access.Lock()
	if s.judging[key] != judgement {
		// Close (or Flush) dropped the judgement while JudgeFlow was running. The packets are
		// already released; do not install a flow into a closed stage.
		s.access.Unlock()
		return
	}
	if judgement.generation != s.dispatcher.resetGeneration.Load() || judgement.generation != s.resetSeen {
		// ResetNetwork invalidated the generation while JudgeFlow was running. Drop this
		// judgement now instead of queueing a verdict that could install into the new generation.
		// syncResetLocked may not have run yet on this stage (ResetNetwork only bumps the atomic),
		// so release this judgement's own hold here; other old entries are cleaned by the next
		// sync. A new same-tuple judgement has its own pointer and is unaffected.
		delete(s.judging, key)
		s.held -= len(judgement.packets)
		if s.held < 0 {
			s.held = 0
		}
		judgement.packets = nil
		s.access.Unlock()
		return
	}
	judgement.verdict = verdict
	s.judged = append(s.judged, judgement)
	s.access.Unlock()
	if s.resume != nil {
		s.resume()
	} else {
		s.ResumeJudged(func([]byte, ForwardFrameMeta) {})
	}
}

// ResumeJudged installs every completed judgement in order and hands the packets that are not
// consumed by an installed flow to process.
//
// process runs without the stage lock: an installed ACCEPT flow means the packet belongs to the
// stack, and the stack may itself call back into this stage while processing it.
func (s *ForwardStage) ResumeJudged(process func(packet []byte, meta ForwardFrameMeta)) {
	var unhandled []heldPacket
	s.access.Lock()
	if s.dispatcher.closed.Load() {
		s.access.Unlock()
		return
	}
	s.syncResetLocked()
	now := s.dispatcher.now()
	for _, judgement := range s.judged {
		delete(s.judging, judgement.key)
		s.held -= len(judgement.packets)
		for index := range judgement.packets {
			held := &judgement.packets[index]
			parsed, parsedOK := parseForwardPacket(held.packet)
			if !parsedOK {
				continue
			}
			parsed.user = held.meta.user
			if held.transportLength <= len(parsed.transport) {
				parsed.transport = parsed.transport[:held.transportLength]
			}
			if !s.install(judgement.key, &parsed, held.packet, &held.meta, judgement.verdict, now) {
				unhandled = append(unhandled, *held)
			}
		}
	}
	clear(s.judged)
	s.judged = s.judged[:0]
	s.access.Unlock()
	for _, held := range unhandled {
		process(held.packet, held.meta)
	}
}

func (s *ForwardStage) teardownFlow(key flowKey, reason FlowCloseReason) {
	if s == nil || s.dispatcher.closed.Load() {
		return
	}
	s.access.Lock()
	entry, loaded := s.table[key]
	if loaded {
		s.removeEntry(key, entry, reason)
	}
	s.access.Unlock()
}

func (s *ForwardStage) handleHit(entry *flowEntry, packet *forwardPacket, raw []byte, now int64, meta *ForwardFrameMeta) (handled bool, remove bool) {
	switch entry.action {
	case ActionFlow:
		flow := entry.flow
		if flow.closed.Load() {
			tombstoneEntry(entry, now)
			return true, false
		}
		var flowFinished bool
		if packet.protocol == uint8(header.TCPProtocolNumber) {
			if packet.tcpFlags&header.TCPFlagRst != 0 {
				s.forwardToPort(flow, packet, raw, meta)
				flow.close(FlowCloseReset)
				tombstoneEntry(entry, now)
				return true, false
			}
			if packet.tcpFlags&header.TCPFlagFin != 0 {
				flow.finForward.Store(true)
			} else if flow.finForward.Load() && flow.finReverse.Load() {
				flowFinished = true
			}
		}
		entry.idle = s.dispatcher.flowIdle(flow)
		entry.deadline = now + int64(entry.idle)
		s.forwardToPort(flow, packet, raw, meta)
		if flowFinished {
			flow.report(FlowCloseFinished)
		}
		return true, false
	case ActionAccept:
		if packet.protocol == uint8(header.TCPProtocolNumber) && packet.tcpFlags&header.TCPFlagSyn == 0 {
			// The handshake is complete: the stack owns the connection now, so this flow entry
			// has done its job. Keeping it would retain an accepted TCP connection for the
			// lifetime of the tunnel. The caller removes it (remove=true) and the packet
			// continues to the stack. Upstream baaa611, adapted to this dispatcher's two-result
			// contract.
			return false, true
		}
		packet.verdict = entry.verdict
		entry.deadline = now + int64(entry.idle)
		return false, false
	case ActionReject:
		entry.deadline = now + int64(entry.idle)
		s.stageReject(packet, raw, meta)
		return true, false
	default:
		entry.deadline = now + int64(entry.idle)
		return true, false
	}
}

// install applies a verdict to a flow. The caller holds stage.access: it is the second half of
// ResumeJudged, which has already removed the judgement and must decide and stage atomically with
// respect to a concurrent Flush or Close.
func (s *ForwardStage) install(key flowKey, packet *forwardPacket, raw []byte, meta *ForwardFrameMeta, verdict FlowVerdict, now int64) bool {
	d := s.dispatcher
	if d.closed.Load() {
		return false
	}
	existing, loaded := s.table[key]
	if loaded {
		if entryExpired(existing, now) {
			s.removeEntry(key, existing, FlowCloseTimeout)
		} else {
			handled, _ := s.handleHit(existing, packet, raw, now, meta)
			return handled
		}
	}
	switch verdict.Action {
	case ActionFlow:
		if verdict.Port != nil {
			flow, result := s.createFlow(packet, verdict)
			if result == createFlowOK {
				entry := &flowEntry{action: ActionFlow, flow: flow, idle: d.flowIdle(flow)}
				entry.deadline = now + int64(entry.idle)
				s.insertEntry(key, entry, now)
				s.forwardToPort(flow, packet, raw, meta)
				return true
			}
			if result == createFlowExhausted {
				if now-s.exhaustedLogAt >= int64(exhaustedLogInterval) {
					s.exhaustedLogAt = now
					d.logger.Warn("port selector range exhausted, rejecting flow to ", packet.destination)
				}
				// No reject entry is cached for this five-tuple. Exhaustion is a property of the port
				// selector, not of the flow: a cached reject kept answering this key for a whole flow
				// idle period after allocations were succeeding again for other flows. The packet is
				// dropped now and the next one re-judges (upstream d9a8db2, final form).
				s.stageReject(packet, raw, meta)
				return true
			}
			if result == createFlowUnattributable {
				// The request has no reliable return attribution. Reject it explicitly instead of
				// installing a flow that a later reply could deliver to the wrong identity.
				s.stageReject(packet, raw, meta)
				return true
			}
		}
		s.installAccept(key, packet, verdict, now)
		return false
	case ActionReject:
		s.installSimple(key, ActionReject, packet.protocol, now)
		s.stageReject(packet, raw, meta)
		return true
	case ActionDrop:
		s.installSimple(key, ActionDrop, packet.protocol, now)
		return true
	case ActionHijackDNS:
		if packet.protocol == uint8(header.UDPProtocolNumber) {
			d.hijackDNSPacket(packet)
			return true
		}
		s.installAccept(key, packet, verdict, now)
		return false
	default:
		s.installAccept(key, packet, verdict, now)
		return false
	}
}

func (s *ForwardStage) installSimple(key flowKey, action FlowAction, protocol uint8, now int64) *flowEntry {
	entry := &flowEntry{action: action, idle: s.dispatcher.idleTimeout(protocol, false)}
	entry.deadline = now + int64(entry.idle)
	s.insertEntry(key, entry, now)
	return entry
}

func (s *ForwardStage) installAccept(key flowKey, packet *forwardPacket, verdict FlowVerdict, now int64) {
	entry := s.installSimple(key, ActionAccept, packet.protocol, now)
	// The verdict is recorded for every protocol: the gvisor forwarders ask the dispatcher for the
	// verdict this flow already got through the tunnel, so they do not judge the same flow twice
	// and get a different answer.
	entry.verdict = verdict
	packet.verdict = verdict
}

// acceptedVerdict returns the verdict already recorded for an accepted flow, if this dispatcher has
// one. It lets the gvisor-side forwarders (TCP, UDP and ICMP) reuse the decision the tunnel flow
// made instead of calling JudgeFlow a second time.
//
// The lookup key is the flow key: five-tuple plus the authenticated user. A verdict is per-user
// state, so an anonymous verdict (user "") must never answer for a named user's flow, and a named
// user's verdict must never answer for another user or for anonymous traffic. Callers pass the
// user selected by the packet mark ("" when the mark is absent or invalid).
func (d *ForwardDispatcher) acceptedVerdict(protocol uint8, source netip.AddrPort, destination netip.AddrPort, user string) (FlowVerdict, bool) {
	if d == nil || d.closed.Load() {
		return FlowVerdict{}, false
	}
	key := flowKey{user: user, protocol: protocol, source: source, destination: destination}
	now := d.now()
	d.stagesAccess.Lock()
	stages := d.stages
	d.stagesAccess.Unlock()
	for _, stage := range stages {
		stage.access.Lock()
		entry, loaded := stage.table[key]
		if loaded && entry.action == ActionAccept && !entryExpired(entry, now) {
			verdict := entry.verdict
			stage.access.Unlock()
			return verdict, true
		}
		stage.access.Unlock()
	}
	return FlowVerdict{}, false
}

func (d *ForwardDispatcher) idleTimeout(protocol uint8, established bool) time.Duration {
	switch protocol {
	case uint8(header.TCPProtocolNumber):
		if established {
			return tcpEstablishedTimeout
		}
		return tcpTransitoryTimeout
	case uint8(header.UDPProtocolNumber):
		return d.udpTimeout
	default:
		return d.icmpTimeout
	}
}

func (d *ForwardDispatcher) flowIdle(flow *forwardFlow) time.Duration {
	if flow.protocol == uint8(header.TCPProtocolNumber) && flow.finForward.Load() && flow.finReverse.Load() {
		return tcpClosingTimeout
	}
	if flow.udpTimeout > 0 {
		return flow.udpTimeout
	}
	established := flow.established.Load() && !flow.finForward.Load() && !flow.finReverse.Load()
	return d.idleTimeout(flow.protocol, established)
}

type createFlowResult uint8

const (
	createFlowOK createFlowResult = iota
	createFlowUnsupported
	createFlowExhausted
	// createFlowUnattributable is refused because a port NAT has no user in its reverse lookup:
	// a named flow would share the userless return path, so named mode is disabled instead.
	createFlowUnattributable
)

const exhaustedLogInterval = 5 * time.Second

// resolveEffectiveMTU is the single source of a flow's path MTU: the smaller of the return path
// to the client and the outbound port's path to the server. Both sides may be per-peer queues; the
// writeback and port interfaces answer for the specific addresses of this flow.
func (s *ForwardStage) resolveEffectiveMTU(clientAddress netip.Addr, serverAddress netip.Addr, port Port) uint32 {
	clientMTU := s.dispatcher.mtu
	if link, ok := s.writeback.(PortWithPathMTU); ok {
		clientMTU = link.PathMTU(clientAddress)
	}
	var effectiveMTU uint32
	if link, ok := portCapability[PortWithPathMTU](port); ok {
		effectiveMTU = link.PathMTU(serverAddress)
	} else {
		effectiveMTU = port.PortMTU()
	}
	if clientMTU != 0 && (effectiveMTU == 0 || clientMTU < effectiveMTU) {
		effectiveMTU = clientMTU
	}
	return effectiveMTU
}

func (s *ForwardStage) createFlow(packet *forwardPacket, verdict FlowVerdict) (*forwardFlow, createFlowResult) {
	if packet.user != "" {
		return nil, createFlowUnattributable
	}
	var portAddress netip.Addr
	inet4Address, inet6Address := verdict.Port.PortAddresses()
	if packet.ipVersion == 6 {
		portAddress = inet6Address
	} else {
		portAddress = inet4Address
	}
	if !portAddress.IsValid() {
		return nil, createFlowUnsupported
	}
	isICMP := isICMPProtocol(packet.protocol)
	clientDestinationAddress := packet.destination.Addr()
	clientDestinationPort := packet.destination.Port()
	serverAddress := clientDestinationAddress
	serverPort := clientDestinationPort
	if verdict.Destination.Addr().IsValid() {
		serverAddress = verdict.Destination.Addr()
		if serverAddress.Is4() != clientDestinationAddress.Is4() {
			return nil, createFlowUnsupported
		}
	}
	if verdict.Destination.Port() != 0 && !isICMP {
		serverPort = verdict.Destination.Port()
	}
	effectiveMTU := s.resolveEffectiveMTU(packet.source.Addr(), serverAddress, verdict.Port)
	if packet.ipVersion == 6 && effectiveMTU != 0 && effectiveMTU < header.IPv6MinimumMTU {
		return nil, createFlowUnsupported
	}
	nat := s.dispatcher.natFor(verdict.Port)
	if nat == nil {
		return nil, createFlowUnsupported
	}
	server := netip.AddrPortFrom(serverAddress, serverPort)
	reservation, reserved := nat.reserve(s.dispatcher, packet.protocol, portAddress, packet.source, server, packet.user)
	if !reserved {
		rangedPort, isRanged := portCapability[PortWithSelectorRange](verdict.Port)
		if isRanged && rangedPort.ExpandSelectorRanges(packet.protocol) {
			reservation, reserved = nat.reserve(s.dispatcher, packet.protocol, portAddress, packet.source, server, packet.user)
		}
		if !reserved {
			return nil, createFlowExhausted
		}
	}
	var udpTimeout time.Duration
	if packet.protocol == uint8(header.UDPProtocolNumber) {
		udpTimeout = verdict.UDPTimeout
	}
	flow := &forwardFlow{
		nat:                      nat,
		owner:                    s,
		protocol:                 packet.protocol,
		udpTimeout:               udpTimeout,
		clientAddress:            packet.source.Addr(),
		clientSelector:           packet.source.Port(),
		clientDestinationAddress: clientDestinationAddress,
		clientDestinationPort:    clientDestinationPort,
		serverAddress:            serverAddress,
		dnatAddress:              serverAddress != clientDestinationAddress,
		dnatPort:                 serverPort != clientDestinationPort && !isICMP,
	}
	flow.effectiveMTU.Store(effectiveMTU)
	flow.forwardRule = rewriteRule{
		sourceAddress:     addrToTCPIP(portAddress),
		rewriteSourcePort: true,
	}
	if flow.dnatAddress {
		flow.forwardRule.destinationAddress = addrToTCPIP(serverAddress)
	}
	if flow.dnatPort {
		flow.forwardRule.destinationPort = serverPort
		flow.forwardRule.rewriteDestinationPort = true
	}
	flow.reverseRule = rewriteRule{
		destinationAddress:     addrToTCPIP(flow.clientAddress),
		destinationPort:        flow.clientSelector,
		rewriteDestinationPort: true,
	}
	if flow.dnatAddress {
		flow.reverseRule.sourceAddress = addrToTCPIP(clientDestinationAddress)
	}
	if flow.dnatPort {
		flow.reverseRule.sourcePort = clientDestinationPort
		flow.reverseRule.rewriteSourcePort = true
	}
	if verdict.NewTracker != nil {
		flow.tracker = verdict.NewTracker()
		if flow.tracker != nil {
			flow.tracker.AttachFlow(flow)
		}
	}
	nat.publish(flow, reservation)
	return flow, createFlowOK
}

func (d *ForwardDispatcher) natFor(port Port) *portNAT {
	d.portsAccess.Lock()
	defer d.portsAccess.Unlock()
	if d.closed.Load() {
		return nil
	}
	returnPath, loaded := d.ports[port]
	if loaded {
		return returnPath.nat
	}
	returnPath = &portReturn{
		dispatcher: d,
		nat:        acquirePortNAT(port),
		fragments:  fragmentTable{entries: make(map[fragmentKey]*fragmentEntry)},
	}
	err := port.AttachReturn(returnPath)
	if err != nil {
		releasePortNAT(returnPath.nat)
		d.logger.Trace(E.Cause(err, "attach return path"))
		return nil
	}
	d.ports[port] = returnPath
	if _, isRouted := port.(RoutedPort); isRouted {
		// Published after the attach and under the same lock that guards ports, so a reader that
		// observes the routed path also observes a complete portReturn.
		d.routedPort.Store(returnPath)
	}
	return returnPath.nat
}

func (s *ForwardStage) forwardToPort(flow *forwardFlow, packet *forwardPacket, raw []byte, meta *ForwardFrameMeta) {
	effectiveMTU := flow.effectiveMTU.Load()
	if effectiveMTU == 0 || uint32(len(raw)) > effectiveMTU {
		// Path MTU is a property of the peer at send time, not only at flow creation. Refresh when
		// a packet would exceed the cached limit (the common case stays one atomic load): a
		// lowered MTU takes effect on an existing flow, and a raised one lets it use the new room.
		refreshed := s.resolveEffectiveMTU(flow.clientAddress, flow.serverAddress, flow.nat.port)
		if refreshed != effectiveMTU {
			effectiveMTU = refreshed
			flow.effectiveMTU.Store(effectiveMTU)
		}
	}
	if meta != nil {
		meta.completeChecksum(raw)
		if meta.gsoSize != 0 && packet.protocol == uint8(header.TCPProtocolNumber) {
			headerLength := len(raw) - len(packet.transport) + int(header.TCP(packet.transport).DataOffset())
			offloadMTU := uint32(headerLength) + uint32(meta.gsoSize)
			if effectiveMTU == 0 || offloadMTU < effectiveMTU {
				effectiveMTU = offloadMTU
			}
		}
	}
	split := packet.splitForMTU(effectiveMTU, false)
	if split.kind == splitTooBig {
		s.writebackBatch = append(s.writebackBatch, buildICMPError(packet, ICMPErrorPacketTooBig, effectiveMTU, s.writeback.ReturnHeadroom()))
		return
	}
	if flow.tracker != nil {
		flow.tracker.CountForward(len(raw))
	}
	rewriteForward(flow, packet)
	switch split.kind {
	case splitTCP:
		s.resegmentTCP(flow, packet, raw, effectiveMTU)
	case splitIPv4:
		fragments, ok := fragmentIPv4Packet(header.IPv4(packet.network), effectiveMTU)
		if ok {
			for _, fragment := range fragments {
				s.stagePort(flow.nat, fragment)
			}
		}
	default:
		// A PacketBufferPort takes ownership of a headroomed buffer, so the packet is copied exactly
		// once (into that buffer) instead of into the stage and then again into the port's own buffer.
		if !s.stagePortBuffer(flow.nat, raw) {
			if meta != nil {
				raw = s.copyForStage(raw)
			}
			s.stagePort(flow.nat, raw)
		}
	}
}

func (s *ForwardStage) copyForStage(raw []byte) []byte {
	staged, _ := s.reserveSegments(1, len(raw))
	copy(staged[0], raw)
	return staged[0]
}

func rewriteForward(flow *forwardFlow, packet *forwardPacket) {
	if packet.isTCPSyn() {
		applyRewriteRaw(packet, &flow.forwardRule)
		clampTCPMSS(packet, flow.effectiveMTU.Load())
		recomputeChecksums(packet)
	} else {
		applyRewrite(packet, &flow.forwardRule)
	}
}

func (s *ForwardStage) stagePort(nat *portNAT, packet []byte) {
	// Fragmentation and TCP resegmentation call this with a packet that is not the forwarded
	// frame's bytes. A buffer port must still receive those in order with the rest of the
	// traffic to that port, so they take the same owned-buffer path.
	if s.stagePortBuffer(nat, packet) {
		return
	}
	for index := range s.ports {
		if s.ports[index].nat == nat {
			s.ports[index].packets = append(s.ports[index].packets, packet)
			return
		}
	}
	s.ports = append(s.ports, stagedPort{nat: nat, packets: [][]byte{packet}})
}

// stagePortBuffer copies packet into one headroomed buffer and stages it for a PacketBufferPort.
// It reports whether the port takes owned buffers; when it returns false the caller keeps using
// the borrowed staging path.
func (s *ForwardStage) stagePortBuffer(nat *portNAT, packet []byte) bool {
	bufferPort, ok := nat.port.(PacketBufferPort)
	if !ok {
		return false
	}
	headroom := max(bufferPort.PacketHeadroom(), 0)
	buffer := buf.NewSize(headroom + len(packet))
	if headroom > 0 {
		buffer.Resize(headroom, 0)
	}
	_, _ = buffer.Write(packet)
	for index := range s.ports {
		if s.ports[index].nat == nat {
			s.ports[index].buffers = append(s.ports[index].buffers, buffer)
			return true
		}
	}
	s.ports = append(s.ports, stagedPort{nat: nat, buffers: []*buf.Buffer{buffer}})
	return true
}

func (s *ForwardStage) stageReject(packet *forwardPacket, raw []byte, meta *ForwardFrameMeta) {
	if meta != nil {
		meta.completeChecksum(raw)
	}
	reply, ok := buildReject(packet, s.writeback.ReturnHeadroom())
	if ok {
		s.writebackBatch = append(s.writebackBatch, reply)
	}
}

func (d *ForwardDispatcher) ResetNetwork() {
	if d == nil {
		return
	}
	d.resetGeneration.Add(1)
}

func (s *ForwardStage) Flush() {
	if s == nil {
		return
	}
	d := s.dispatcher
	if d.closed.Load() {
		return
	}
	if s.flushEntryHook != nil {
		s.flushEntryHook()
	}
	now := d.now()
	// Take the stage lock once for the reset, the port loop and the return writeback. The closed
	// flag is checked again after acquiring it: Close may have run between the entry check and
	// here, and it would already have released the staged buffers and detached the NAT port.
	// Everything handed to a port or the writeback happens in this critical section, so Close
	// waits for an in-flight write instead of releasing its input underneath it.
	s.access.Lock()
	if d.closed.Load() {
		s.access.Unlock()
		return
	}
	s.syncResetLocked()
	for index := range s.ports {
		staged := &s.ports[index]
		if len(staged.buffers) > 0 {
			if bufferPort, ok := staged.nat.port.(PacketBufferPort); ok {
				// Ownership transfers unconditionally: on any return the port has released or
				// transferred every buffer, so this code must not touch them again.
				err := bufferPort.WritePacketBuffers(staged.buffers)
				if err != nil {
					d.logger.Trace(E.Cause(err, "forward packets"))
				}
			} else {
				buf.ReleaseMulti(staged.buffers)
			}
			clear(staged.buffers)
			staged.buffers = staged.buffers[:0]
		}
		if len(staged.packets) == 0 {
			continue
		}
		err := staged.nat.port.WritePackets(staged.packets)
		if err != nil {
			d.logger.Trace(E.Cause(err, "forward packets"))
		}
		clear(staged.packets)
		staged.packets = staged.packets[:0]
	}
	if retain := max(s.segmentUsed, segmentRetainCount); len(s.segmentBuffers) > retain {
		clear(s.segmentBuffers[retain:])
		s.segmentBuffers = s.segmentBuffers[:retain]
		s.segmentSizes = s.segmentSizes[:retain]
	}
	s.segmentUsed = 0
	if len(s.writebackBatch) > 0 {
		err := s.writeback.WriteReturnPackets(s.writebackBatch)
		if err != nil {
			d.logger.Trace(E.Cause(err, "write back packets"))
		}
		clear(s.writebackBatch)
		s.writebackBatch = s.writebackBatch[:0]
	}
	s.access.Unlock()
	if now-s.lastSweep >= int64(flowSweepInterval) {
		s.lastSweep = now
		s.access.Lock()
		if !d.closed.Load() {
			s.sweep(now)
		}
		s.access.Unlock()
	}
}

func (s *ForwardStage) sweepDue() (time.Duration, bool) {
	if s == nil {
		return 0, false
	}
	s.access.Lock()
	count := len(s.table)
	s.access.Unlock()
	if count == 0 {
		return 0, false
	}
	return max(time.Duration(s.lastSweep+int64(flowSweepInterval)-s.dispatcher.now()), 0), true
}

func entryExpired(entry *flowEntry, now int64) bool {
	// An aborted flow holds no state worth keeping: its connection was closed by the caller, so
	// the next packet on the same four-tuple has to reach the classifier instead of the entry.
	if entry.flow != nil && entry.flow.aborted.Load() {
		return true
	}
	if now <= entry.deadline {
		return false
	}
	if entry.action == ActionFlow {
		lastReverse := entry.flow.lastReverse.Load()
		reverseDeadline := lastReverse + int64(entry.idle)
		if lastReverse != 0 && now <= reverseDeadline {
			entry.deadline = reverseDeadline
			return false
		}
	}
	return true
}

func tombstoneEntry(entry *flowEntry, now int64) {
	entry.action = ActionDrop
	entry.idle = flowTombstoneTimeout
	entry.deadline = now + int64(entry.idle)
}

func (s *ForwardStage) removeEntry(key flowKey, entry *flowEntry, reason FlowCloseReason) {
	delete(s.table, key)
	if entry.flow != nil {
		if reason == FlowCloseTimeout && entry.flow.finForward.Load() && entry.flow.finReverse.Load() {
			reason = FlowCloseFinished
		}
		entry.flow.close(reason)
		entry.flow.nat.release(entry.flow)
	}
}

func (s *ForwardStage) insertEntry(key flowKey, entry *flowEntry, now int64) {
	if len(s.table) >= max(flowTableCapacity/int(s.dispatcher.stageCount.Load()), flowStageCapacity) {
		s.evictEntries(now)
	}
	s.table[key] = entry
	if count := len(s.table); count > s.tableHighWater {
		s.tableHighWater = count
	}
}

// shrinkTable hands a high-water table's bucket array back to the runtime once the table has
// drained to a quarter of the peak it reached. It runs from sweep, under the stage lock, on the
// engine goroutine; the live entries are re-inserted as they are, so a flow keeps its deadline,
// its forwardFlow and its NAT reservation across the rebuild.
func (s *ForwardStage) shrinkTable() {
	if s.tableHighWater < flowTableRebuildFloor {
		return
	}
	if len(s.table)*flowTableRebuildRatio > s.tableHighWater {
		return
	}
	rebuilt := make(map[flowKey]*flowEntry, len(s.table))
	for key, entry := range s.table {
		rebuilt[key] = entry
	}
	s.table = rebuilt
	s.tableHighWater = len(s.table)
}

func (s *ForwardStage) evictEntries(now int64) {
	var (
		freed     int
		visited   int
		oldestKey flowKey
		oldest    *flowEntry
	)
	for key, entry := range s.table {
		if entryExpired(entry, now) {
			s.removeEntry(key, entry, FlowCloseTimeout)
			freed++
		} else if oldest == nil || entry.deadline < oldest.deadline {
			oldestKey = key
			oldest = entry
		}
		visited++
		if visited >= flowSweepLimit {
			break
		}
	}
	if freed == 0 && oldest != nil {
		s.removeEntry(oldestKey, oldest, FlowCloseReset)
	}
}

func (s *ForwardStage) sweep(now int64) {
	visited := 0
	for key, entry := range s.table {
		if entryExpired(entry, now) {
			s.removeEntry(key, entry, FlowCloseTimeout)
		} else if entry.action == ActionFlow && entry.flow.closed.Load() {
			tombstoneEntry(entry, now)
		}
		visited++
		if visited >= flowSweepLimit {
			break
		}
	}
	s.shrinkTable()
	if s.dispatcher != nil {
		s.dispatcher.sweepFragments(now)
	}
}

func (d *ForwardDispatcher) sweepFragments(now int64) {
	d.portsAccess.Lock()
	returnPaths := slices.Collect(maps.Values(d.ports))
	d.portsAccess.Unlock()
	for _, returnPath := range returnPaths {
		returnPath.fragments.sweep(now)
	}
}

func isICMPProtocol(protocol uint8) bool {
	return protocol == uint8(header.ICMPv4ProtocolNumber) || protocol == uint8(header.ICMPv6ProtocolNumber)
}

type portReturn struct {
	dispatcher *ForwardDispatcher
	nat        *portNAT
	fragments  fragmentTable
}

func (r *portReturn) ReturnHeadroom() int {
	return r.dispatcher.writeback.ReturnHeadroom()
}

type returnDecision uint8

const (
	returnPass returnDecision = iota
	returnWrite
	returnDrop
)

type returnBatch struct {
	writeback ForwardWriteback
	packets   [][]byte
}

// ReturnPackets classifies one batch of packets returning from a port and writes each group back
// through the writeback that owns it.
//
// # Why there is no grouping container on the common path
//
// A writeback is the stage that owns the flow, and in production one port serves one stage, so a
// whole batch carries a single writeback. The previous implementation could not know that before
// classifying, so it always built a []returnBatch plus one packet slice per batch: two
// allocations for a single packet, seven for a 64-packet burst. The grouping is only needed when a
// SECOND writeback appears.
//
// So the packets are compacted in place while every packet so far shares one writeback, and the
// original grouping is built on the first disagreement. That keeps the allocation-free path exact
// and leaves the multi-writeback path with the same batches, boundaries and order it had before.
//
// The compaction reuses the caller's slice, so it may only write at positions already read; that is
// why the target index is always at most the loop index. A batch with no dropped or passed packet
// is left completely untouched: every write would land on the element already there, so the branch
// below skips it. That keeps the input unmodified on the common path, which is the contract the
// callers had before this change and the one a shared read-only batch can rely on.
func (r *portReturn) ReturnPackets(packets [][]byte) [][]byte {
	return r.returnPackets(packets, nil)
}

// ReturnPacketsMask reports, for every input position, whether the packet was consumed. It runs the
// same classifier and the same writes as ReturnPackets; only the reporting changes.
func (r *portReturn) ReturnPacketsMask(packets [][]byte) []bool {
	consumed := make([]bool, len(packets))
	r.returnPackets(packets, consumed)
	return consumed
}

func (r *portReturn) returnPackets(packets [][]byte, consumed []bool) [][]byte {
	if r.dispatcher.closed.Load() {
		return packets
	}
	headroom := r.dispatcher.writeback.ReturnHeadroom()
	now := r.dispatcher.now()
	var (
		// kept counts the packets of the first writeback, compacted towards the front of the
		// caller's slice.
		kept           int
		firstWriteback ForwardWriteback
		haveWriteback  bool
		batches        []returnBatch
		mixed          bool
		// unconsumed only allocates when a packet is passed back to the caller, which is the
		// uncommon case; the common path returns a nil slice.
		unconsumed [][]byte
	)
	for index, raw := range packets {
		decision, writeback := r.classifyReturn(raw, headroom, now)
		switch decision {
		case returnWrite:
			if consumed != nil {
				consumed[index] = true
			}
			if !mixed {
				if !haveWriteback {
					firstWriteback = writeback
					haveWriteback = true
				}
				if writeback == firstWriteback {
					if index != kept {
						// Only reached after a drop or a pass left a gap, and the target is
						// always an element already read.
						packets[kept] = raw
					}
					kept++
					continue
				}
				// A second writeback in one batch: build exactly the grouping the previous
				// implementation built, seeded with everything already classified.
				mixed = true
				batches = append(batches, returnBatch{writeback: firstWriteback, packets: packets[:kept]})
			}
			index := slices.IndexFunc(batches, func(batch returnBatch) bool { return batch.writeback == writeback })
			if index < 0 {
				batches = append(batches, returnBatch{writeback: writeback})
				index = len(batches) - 1
			}
			batches[index].packets = append(batches[index].packets, raw)
		case returnDrop:
			if consumed != nil {
				consumed[index] = true
			}
		default:
			unconsumed = append(unconsumed, raw)
		}
	}
	if !mixed {
		if haveWriteback && kept > 0 {
			err := firstWriteback.WriteReturnPackets(packets[:kept])
			if err != nil {
				r.dispatcher.logger.Trace(E.Cause(err, "write return packets"))
			}
		}
		return unconsumed
	}
	for _, batch := range batches {
		err := batch.writeback.WriteReturnPackets(batch.packets)
		if err != nil {
			r.dispatcher.logger.Trace(E.Cause(err, "write return packets"))
		}
	}
	return unconsumed
}

func (r *portReturn) classifyReturn(raw []byte, headroom int, now int64) (returnDecision, ForwardWriteback) {
	if len(raw) < headroom+header.IPv4MinimumSize {
		return returnPass, nil
	}
	parsed, ok := parseForwardPacket(raw[headroom:])
	if !ok {
		return returnPass, nil
	}
	if parsed.fragment {
		return r.classifyFragment(&parsed, len(raw)-headroom, now)
	}
	if !parsed.hasFlow {
		if parsed.isICMPError() {
			flow := r.returnICMPError(&parsed)
			if flow != nil {
				return returnWrite, flow.owner.writeback
			}
		}
		return returnPass, nil
	}
	flow, rule := r.matchReverse(&parsed)
	if flow == nil {
		return returnPass, nil
	}
	if flow.closed.Load() {
		return returnDrop, nil
	}
	if flow.tracker != nil {
		flow.tracker.CountReverse(len(raw) - headroom)
	}
	flow.observeReverse(&parsed, now)
	if parsed.isTCPSyn() {
		applyRewriteRaw(&parsed, rule)
		clampTCPMSS(&parsed, flow.effectiveMTU.Load())
		recomputeChecksums(&parsed)
	} else {
		applyRewrite(&parsed, rule)
	}
	return returnWrite, flow.owner.writeback
}

func (r *portReturn) matchReverse(parsed *forwardPacket) (*forwardFlow, *rewriteRule) {
	key := parsed.flowKey()
	// This lookup has no authenticated user to offer, so it can only ever resolve the anonymous
	// flow namespace. Named flows are rejected at installation; keeping the explicit empty user
	// here means even a directly inserted named flow is never matched by a return.
	key.user = ""
	flow := r.nat.lookup(key)
	if flow != nil {
		if flow.owner.dispatcher != r.dispatcher {
			return nil, nil
		}
		return flow, &flow.reverseRule
	}
	if parsed.protocol != uint8(header.UDPProtocolNumber) {
		return nil, nil
	}
	mapping, anchor := r.nat.lookupMapping(key.destination.Addr(), key.destination.Port(), key.source.Addr())
	if mapping == nil || mapping.key.dispatcher != r.dispatcher {
		return nil, nil
	}
	return anchor, &mapping.reverseRule
}

func (r *portReturn) returnICMPError(parsed *forwardPacket) *forwardFlow {
	inner, ok := parsed.icmpErrorInner()
	if !ok {
		return nil
	}
	embedded, parsedInner := parseEmbedded(inner)
	if !parsedInner {
		return nil
	}
	flow := r.nat.lookup(embedded.flowKey().reversed())
	if flow == nil || flow.owner.dispatcher != r.dispatcher || flow.closed.Load() {
		return nil
	}
	rewriteEmbeddedSource(&embedded, addrToTCPIP(flow.clientAddress), flow.clientSelector, true)
	if flow.dnatAddress || flow.dnatPort {
		rewriteEmbeddedDestination(&embedded, addrToTCPIP(flow.clientDestinationAddress), flow.clientDestinationPort, flow.dnatPort)
	}
	sourceAddress, destinationAddress := parsed.addressSlices()
	copy(destinationAddress, flow.clientAddress.AsSlice())
	if parsed.source.Addr() == flow.serverAddress {
		copy(sourceAddress, flow.clientDestinationAddress.AsSlice())
	}
	recomputeChecksums(parsed)
	return flow
}

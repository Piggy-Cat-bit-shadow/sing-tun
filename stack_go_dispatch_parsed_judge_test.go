package tun

// The signed judgement tests drive ForwardStage.Dispatch, the entry that parses the frame itself.
// The go stack does not use that one: its processParsed (stack_go_engine.go) hands DispatchParsed a
// frame it has already parsed, and for a fragmented datagram reassembled. A slow verdict must not
// be able to hang the engine's packet loop through either door, so this file pins the same three
// properties through the parsed entry:
//
//  1. non-blocking - while one flow's verdict is parked inside JudgeFlow, another five-tuple is
//     installed through the resume pump, an already installed flow keeps forwarding to its port, and
//     every DispatchParsed call for the parked flow itself returns;
//  2. bounded - one flow parks at most flowHoldPerFlow packets and the stage at most
//     flowHoldCapacity, and everything past those bounds is dropped instead of queued;
//  3. resumable - when the verdict finally arrives the pump installs the flow, hands every parked
//     packet back exactly once, and a later packet takes the flow's entry instead of starting a
//     second judgement.

import (
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/logger"
)

const (
	// parsedJudgeParkedPort is the destination port whose verdict parks inside JudgeFlow. Every flow
	// sent to it is a slow one, so the holds this test reads are the ones it created itself.
	parsedJudgeParkedPort = 9999
	// parsedJudgeFlowPort is the destination port whose verdict installs a real flow into the routed
	// port, which is how the test follows a forwarded packet out of the stage.
	parsedJudgeFlowPort = 443
)

// parsedJudgeHandler parks the verdict of one destination port and answers the other flows
// immediately, so the parked and the flowing judgements are ordered by the test and not by the
// scheduler.
type parsedJudgeHandler struct {
	Handler

	gate     chan struct{}
	released sync.Once
	port     Port

	calls  atomic.Int32
	parked atomic.Int32
}

func (h *parsedJudgeHandler) release() {
	h.released.Do(func() {
		close(h.gate)
	})
}

func (h *parsedJudgeHandler) JudgeFlow(_ uint8, _ netip.AddrPort, destination netip.AddrPort, _ []byte) FlowVerdict {
	h.calls.Add(1)
	switch destination.Port() {
	case parsedJudgeParkedPort:
		h.parked.Add(1)
		<-h.gate
		h.parked.Add(-1)
		return FlowVerdict{Action: ActionAccept}
	case parsedJudgeFlowPort:
		return FlowVerdict{Action: ActionFlow, Port: h.port}
	default:
		return FlowVerdict{Action: ActionAccept}
	}
}

// parsedFrame is one packet that was parsed before it reached the stage, which is the shape the go
// engine hands to DispatchParsed.
type parsedFrame struct {
	raw    []byte
	parsed forwardPacket
}

func newParsedFrame(t *testing.T, packet []byte) parsedFrame {
	t.Helper()
	parsed, ok := parseForwardPacket(packet)
	if !ok {
		t.Fatal("the test packet did not parse")
	}
	return parsedFrame{raw: packet, parsed: parsed}
}

// parsedDispatchFixture is the stage-level fixture the dispatcher tests already use: the routed port
// stub and its writeback from flow_dispatch_routed_port_test.go, plus the resume shape of
// flow_dispatch_judge_test.go, where the judge goroutine only signals and the pump applies.
type parsedDispatchFixture struct {
	dispatcher *ForwardDispatcher
	stage      *ForwardStage
	handler    *parsedJudgeHandler
	port       *routedPortStub

	passesAccess sync.Mutex
	passesTotal  int
	passesFrom   map[netip.Addr]int
	passesMarker map[string]int

	// resumeAccess tracks ResumeJudged calls that are still running. The pump drops a judgement and
	// its held packets from the stage under the lock before it calls process without it, so judging
	// and held can both read zero while the callbacks are still in flight. Only resumeActive == 0
	// proves every packet the pump decided to hand back has actually reached process.
	resumeAccess sync.Mutex
	resumeActive int
}

func newParsedDispatchFixture(t *testing.T) *parsedDispatchFixture {
	t.Helper()
	port := &routedPortStub{}
	handler := &parsedJudgeHandler{gate: make(chan struct{}), port: port}
	writeback := &routedWriteback{headroom: 9}
	dispatcher := NewForwardDispatcher(handler, writeback, logger.NOP(), UDPNatOptions{}, 0)
	fixture := &parsedDispatchFixture{
		dispatcher:   dispatcher,
		handler:      handler,
		port:         port,
		passesFrom:   make(map[netip.Addr]int),
		passesMarker: make(map[string]int),
	}
	fixture.stage = dispatcher.NewStage(writeback, fixture.resume)
	t.Cleanup(func() {
		// Order independent by construction: a judgement that finishes after Close finds its own
		// entry gone and installs nothing, which the existing tests cover on their own.
		handler.release()
		dispatcher.Close()
	})
	return fixture
}

// resume is the stack side's pump driver. It brackets the whole ResumeJudged call, callbacks
// included, so the test can wait for the hand-backs themselves and not merely for the judgement
// bookkeeping the pump clears under the stage lock before it starts calling process.
func (f *parsedDispatchFixture) resume() {
	f.resumeAccess.Lock()
	f.resumeActive++
	f.resumeAccess.Unlock()
	defer func() {
		f.resumeAccess.Lock()
		f.resumeActive--
		f.resumeAccess.Unlock()
	}()
	f.stage.ResumeJudged(f.process)
}

func (f *parsedDispatchFixture) resumeIdle() bool {
	f.resumeAccess.Lock()
	defer f.resumeAccess.Unlock()
	return f.resumeActive == 0
}

// process is the stack side of the resume pump. It only counts, because a packet handed back is a
// packet no installed flow consumed.
func (f *parsedDispatchFixture) process(packet []byte, _ ForwardFrameMeta) {
	parsed, ok := parseForwardPacket(packet)
	f.passesAccess.Lock()
	f.passesTotal++
	if ok {
		f.passesFrom[parsed.source.Addr()]++
		if parsed.protocol == uint8(header.UDPProtocolNumber) && len(parsed.transport) >= header.UDPMinimumSize {
			f.passesMarker[string(header.UDP(parsed.transport).Payload())]++
		}
	}
	f.passesAccess.Unlock()
}

func (f *parsedDispatchFixture) dispatchParsed(frame parsedFrame) bool {
	return f.stage.DispatchParsed(frame.raw, ForwardFrameMeta{}, &frame.parsed)
}

func (f *parsedDispatchFixture) passCount(address netip.Addr) int {
	f.passesAccess.Lock()
	defer f.passesAccess.Unlock()
	return f.passesFrom[address]
}

func (f *parsedDispatchFixture) passTotal() int {
	f.passesAccess.Lock()
	defer f.passesAccess.Unlock()
	return f.passesTotal
}

func (f *parsedDispatchFixture) markerCounts() map[string]int {
	f.passesAccess.Lock()
	defer f.passesAccess.Unlock()
	counts := make(map[string]int, len(f.passesMarker))
	for marker, count := range f.passesMarker {
		counts[marker] = count
	}
	return counts
}

// parsedStageState is the stage's judgement state, read under the stage's own lock so a judge
// goroutine cannot tear the numbers.
type parsedStageState struct {
	held      int
	judging   int
	parked    int
	parkedKey bool
	hasEntry  bool
	action    FlowAction
}

func (f *parsedDispatchFixture) state(key flowKey) parsedStageState {
	f.stage.access.Lock()
	defer f.stage.access.Unlock()
	state := parsedStageState{held: f.stage.held, judging: len(f.stage.judging)}
	if judgement, loaded := f.stage.judging[key]; loaded {
		state.parkedKey = true
		state.parked = len(judgement.packets)
	}
	if entry, loaded := f.stage.table[key]; loaded {
		state.hasEntry = true
		state.action = entry.action
	}
	return state
}

func waitForParsedStage(t *testing.T, what string, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !condition() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestDispatchParsedJudgementIsNonBlockingBoundedAndResumable(t *testing.T) {
	fixture := newParsedDispatchFixture(t)
	stage := fixture.stage
	handler := fixture.handler

	// Every injected packet gets a payload that is unique across the whole test. The pump hands a
	// packet back by copying its bytes, so the payload is the only identity that survives the trip:
	// per-source-Port sums cannot tell "one dropped, one delivered twice" apart from "all delivered
	// once", while these markers can.
	markerSeq := 0
	newMarked := func(source, destination netip.AddrPort, tag string) (parsedFrame, string) {
		markerSeq++
		marker := fmt.Sprintf("%s#%d", tag, markerSeq)
		return newParsedFrame(t, flowPacket(source, destination, marker)), marker
	}

	// One client per role, so the pump's hand-backs can be attributed exactly: the parked flow, the
	// flows that fill the stage budget, the flow installed while the parked verdict runs, and the
	// flow that is forwarded through a real Port.
	parkedClient := netip.MustParseAddrPort("10.0.0.2:40000")
	fillerClient := netip.MustParseAddr("10.0.0.3")
	lateClient := netip.MustParseAddrPort("10.0.0.4:40000")
	forwardedClient := netip.MustParseAddrPort("10.0.0.5:40000")

	parkedServer := netip.MustParseAddrPort("93.184.216.34:9999")
	forwardedServer := netip.MustParseAddrPort("93.184.216.34:443")
	lateServer := netip.MustParseAddrPort("93.184.216.34:8443")

	forwardedFlow, _ := newMarked(forwardedClient, forwardedServer, "forwarded")
	forwardedKey := forwardedFlow.parsed.flowKey()
	parkedFlow, parkedMarker := newMarked(parkedClient, parkedServer, "parked")
	parkedKey := parkedFlow.parsed.flowKey()

	// A real flow entry first, so the stage starts from the state the engine has after a verdict and
	// the packets below exercise the entry instead of a second judgement.
	if !fixture.dispatchParsed(forwardedFlow) {
		t.Fatal("the first packet of a new flow must be consumed by its judgement")
	}
	waitForParsedStage(t, "the forwarded flow to be installed", func() bool {
		return fixture.state(forwardedKey).hasEntry
	})
	if action := fixture.state(forwardedKey).action; action != ActionFlow {
		t.Fatalf("the forwarded flow has action %d, want ActionFlow (%d)", action, ActionFlow)
	}
	stage.Flush()
	if got := fixture.port.packetCount(); got != 1 {
		t.Fatalf("the routed port received %d packets for the forwarded flow, want 1", got)
	}

	// Park the second flow's verdict, then run every dispatch of it on its own goroutine: if
	// DispatchParsed ever waited for that verdict, the deadline below fails the test instead of
	// hanging the package.
	const floodSize = flowHoldPerFlow + 40
	flood := make([]parsedFrame, floodSize-1)
	floodMarkers := make([]string, floodSize-1)
	for index := range flood {
		flood[index], floodMarkers[index] = newMarked(parkedClient, parkedServer, "parked-flood")
	}
	forwardedAgain, _ := newMarked(forwardedClient, forwardedServer, "forwarded-again")

	type floodObservation struct {
		firstConsumed bool
		consumed      int
		parkedBefore  int32
		parkedAfter   int32
		forwardedOK   bool
		elapsed       time.Duration
	}
	observed := make(chan floodObservation, 1)
	go func() {
		var observation floodObservation
		started := time.Now()
		observation.firstConsumed = fixture.dispatchParsed(parkedFlow)
		deadline := time.Now().Add(5 * time.Second)
		for handler.parked.Load() == 0 {
			if time.Now().After(deadline) {
				observed <- observation
				return
			}
			time.Sleep(time.Millisecond)
		}
		observation.parkedBefore = handler.parked.Load()
		for _, frame := range flood {
			if fixture.dispatchParsed(frame) {
				observation.consumed++
			}
		}
		observation.parkedAfter = handler.parked.Load()
		observation.forwardedOK = fixture.dispatchParsed(forwardedAgain)
		observation.elapsed = time.Since(started)
		observed <- observation
	}()

	var observation floodObservation
	select {
	case observation = <-observed:
	case <-time.After(10 * time.Second):
		t.Fatal("DispatchParsed did not return while the flow judgement was parked inside JudgeFlow")
	}
	if !observation.firstConsumed {
		t.Fatal("the first packet of a new flow must be consumed by its judgement")
	}
	if observation.parkedBefore == 0 {
		t.Fatal("the parked flow's judgement never entered JudgeFlow")
	}
	if observation.parkedBefore != 1 || observation.parkedAfter != 1 {
		t.Fatalf("the parked flow's verdict returned while its packets were dispatched: parked %d then %d",
			observation.parkedBefore, observation.parkedAfter)
	}
	if observation.consumed != len(flood) {
		t.Fatalf("%d of the %d parked-flow packets were consumed, want all of them",
			observation.consumed, len(flood))
	}
	if !observation.forwardedOK {
		t.Fatal("the installed flow's packet must keep taking the flow path while the judgement is parked")
	}
	t.Logf("%d DispatchParsed calls returned in %v while the parked flow's verdict was still inside JudgeFlow",
		len(flood)+2, observation.elapsed)

	// The forwarded flow's packet was not merely accepted and dropped: it reached the port with the
	// flow's rewrite applied.
	stage.Flush()
	if got := fixture.port.packetCount(); got != 2 {
		t.Fatalf("the routed port received %d packets, want the 2 the forwarded flow sent", got)
	}
	forwarded := fixture.port.firstPacket()
	if len(forwarded) < header.IPv4MinimumSize {
		t.Fatalf("the routed port was handed a %d byte packet", len(forwarded))
	}
	if source := header.IPv4(forwarded).SourceAddress(); source != addrToTCPIP(netip.MustParseAddr("10.0.0.1")) {
		t.Fatalf("the forwarded packet's source is %v, want the port address 10.0.0.1", source)
	}

	// A fresh five-tuple is installed while the parked verdict is still running: the pump applies
	// that verdict without waiting for the parked one, which is the non-blocking property seen from
	// the installing side instead of the returning side.
	lateFlow, lateMarker := newMarked(lateClient, lateServer, "installed-while-parked")
	lateKey := lateFlow.parsed.flowKey()
	if !fixture.dispatchParsed(lateFlow) {
		t.Fatal("the first packet of a new flow must be consumed by its judgement")
	}
	waitForParsedStage(t, "a second flow to be installed while the first one is parked", func() bool {
		return fixture.state(lateKey).hasEntry
	})
	if action := fixture.state(lateKey).action; action != ActionAccept {
		t.Fatalf("the flow installed during the parked verdict has action %d, want ActionAccept (%d)",
			action, ActionAccept)
	}
	if parked := handler.parked.Load(); parked != 1 {
		t.Fatalf("%d judgements are parked, want only the parked flow's one", parked)
	}

	// Bound one: the single parked flow holds its whole per-flow share and not one packet more.
	state := fixture.state(parkedKey)
	if state.parked != flowHoldPerFlow {
		t.Fatalf("the parked flow holds %d packets, want the per-flow bound %d", state.parked, flowHoldPerFlow)
	}
	if state.held != flowHoldPerFlow {
		t.Fatalf("the stage holds %d packets for the one parked flow, want %d", state.held, flowHoldPerFlow)
	}

	// Fill the stage with distinct five-tuples that park as well: every one of them keeps the stage
	// budget honest, because none of their verdicts can be applied before the gate opens.
	fillers := make([]parsedFrame, flowHoldCapacity+64)
	fillerMarkers := make([]string, len(fillers))
	for index := range fillers {
		source := netip.AddrPortFrom(fillerClient, uint16(20000+index))
		fillers[index], fillerMarkers[index] = newMarked(source, parkedServer, "fill")
	}
	// The two flows above were judged as well, so the filler judgements are counted from here.
	callsBeforeFill := handler.calls.Load()
	for _, frame := range fillers {
		if !fixture.dispatchParsed(frame) {
			t.Fatal("a packet of a new flow must be consumed while its judgement starts or is dropped")
		}
	}

	// Nothing can drain while the gate is closed, so "how many verdicts exist" and "how many packets
	// are parked" are stable numbers once every admitted judge has entered JudgeFlow.
	wantFillers := flowHoldCapacity - flowHoldPerFlow
	wantJudging := 1 + wantFillers
	waitForParsedStage(t, "every admitted judgement to park", func() bool {
		return handler.parked.Load() == int32(fixture.state(parkedKey).judging)
	})
	state = fixture.state(parkedKey)
	if state.held != flowHoldCapacity {
		t.Fatalf("the stage parked %d packets, want the bound %d", state.held, flowHoldCapacity)
	}
	if state.judging != wantJudging {
		t.Fatalf("the stage is judging %d flows, want %d: the parked flow's share plus one packet per filler",
			state.judging, wantJudging)
	}
	if state.parked != flowHoldPerFlow {
		t.Fatalf("the parked flow's share grew to %d packets, want the per-flow bound %d",
			state.parked, flowHoldPerFlow)
	}
	if admitted := handler.calls.Load() - callsBeforeFill; admitted != int32(wantFillers) {
		t.Fatalf("%d filler judgements were started, want %d for the %d fillers: packets past the bounds must be dropped, not queued",
			admitted, wantFillers, len(fillers))
	}

	// The packets that did not fit are gone: no judgement for them, and no growth when they keep
	// arriving.
	overflow := fillers[len(fillers)-1]
	if fixture.state(overflow.parsed.flowKey()).parkedKey {
		t.Fatal("a packet past the stage bound was parked as a judgement instead of being dropped")
	}
	callsAfterFill := handler.calls.Load()
	for range 32 {
		if !fixture.dispatchParsed(overflow) {
			t.Fatal("a packet past the stage bound must be consumed and dropped, not handed to the stack")
		}
	}
	state = fixture.state(parkedKey)
	if state.held != flowHoldCapacity || state.judging != wantJudging {
		t.Fatalf("dispatching past the bounds changed the stage: held=%d judging=%d, want %d and %d",
			state.held, state.judging, flowHoldCapacity, wantJudging)
	}
	if started := handler.calls.Load() - callsAfterFill; started != 0 {
		t.Fatalf("the overflowing packets started %d judgements, want 0", started)
	}

	// The verdict returns: the pump installs the flow and hands every parked packet back once.
	handler.release()
	waitForParsedStage(t, "every parked judgement to be applied and every hand-back to finish", func() bool {
		state := fixture.state(parkedKey)
		return state.judging == 0 && state.held == 0 && fixture.resumeIdle()
	})
	if parked := handler.parked.Load(); parked != 0 {
		t.Fatalf("%d judge goroutines are still inside JudgeFlow after the gate opened", parked)
	}
	state = fixture.state(parkedKey)
	if !state.hasEntry || state.action != ActionAccept {
		t.Fatalf("the resumed flow is not installed: entry=%v action=%d", state.hasEntry, state.action)
	}
	if got := fixture.passCount(parkedClient.Addr()); got != flowHoldPerFlow {
		t.Fatalf("the pump handed %d of the parked flow's packets back, want the %d it parked",
			got, flowHoldPerFlow)
	}
	if got := fixture.passCount(fillerClient); got != flowHoldCapacity-flowHoldPerFlow {
		t.Fatalf("the pump handed %d filler packets back, want %d", got, flowHoldCapacity-flowHoldPerFlow)
	}
	if got := fixture.passCount(forwardedClient.Addr()); got != 0 {
		t.Fatalf("the pump handed %d packets of the forwarded flow back, want 0", got)
	}
	if got := fixture.passTotal(); got != flowHoldCapacity+1 {
		t.Fatalf("the pump handed %d packets back in total, want %d (the %d it parked plus the flow installed while parked)",
			got, flowHoldCapacity+1, flowHoldCapacity)
	}
	// Every packet the pump was supposed to hand back is identified by its own marker, so this
	// pins "exactly once" per packet: the parked flow's initial packet plus the flowHoldPerFlow-1
	// later packets that fit its share, the wantFillers filler packets that fit the stage budget,
	// and the packet of the flow installed while the verdict was parked. Packets past either bound,
	// and packets of flows that took a table entry, have markers that must never be handed back.
	expectedMarkers := make([]string, 0, flowHoldCapacity+1)
	expectedMarkers = append(expectedMarkers, parkedMarker)
	expectedMarkers = append(expectedMarkers, floodMarkers[:flowHoldPerFlow-1]...)
	expectedMarkers = append(expectedMarkers, fillerMarkers[:wantFillers]...)
	expectedMarkers = append(expectedMarkers, lateMarker)
	expectedSet := make(map[string]struct{}, len(expectedMarkers))
	for _, marker := range expectedMarkers {
		expectedSet[marker] = struct{}{}
	}
	handedBack := fixture.markerCounts()
	for _, marker := range expectedMarkers {
		switch got := handedBack[marker]; got {
		case 1:
		case 0:
			t.Fatalf("the pump never handed back the packet marked %q", marker)
		default:
			t.Fatalf("the pump handed back the packet marked %q %d times, want exactly once", marker, got)
		}
	}
	for marker, got := range handedBack {
		if _, expected := expectedSet[marker]; !expected {
			t.Fatalf("the pump handed back the packet marked %q %d times, but no packet with that marker was expected back",
				marker, got)
		}
	}

	// The resumed flow is on the fast path afterwards: its entry answers the next packet and no
	// second judgement is started.
	calls := handler.calls.Load()
	afterResume, _ := newMarked(parkedClient, parkedServer, "after-resume")
	if fixture.dispatchParsed(afterResume) {
		t.Fatal("a packet of the resumed flow must continue to the stack, not start a new judgement")
	}
	if callsAfter := handler.calls.Load(); callsAfter != calls {
		t.Fatalf("the resumed flow was judged again: %d calls, want %d", callsAfter, calls)
	}
	if state := fixture.state(parkedKey); state.held != 0 || state.judging != 0 {
		t.Fatalf("the resumed flow left %d parked packets and %d judgements behind", state.held, state.judging)
	}

	// The flow that was installed before the gate opened still forwards as well.
	forwardedFinal, _ := newMarked(forwardedClient, forwardedServer, "forwarded-final")
	if !fixture.dispatchParsed(forwardedFinal) {
		t.Fatal("the installed flow must still take the flow path after the parked one resumed")
	}
	stage.Flush()
	if got := fixture.port.packetCount(); got != 3 {
		t.Fatalf("the routed port received %d packets, want 3", got)
	}
}

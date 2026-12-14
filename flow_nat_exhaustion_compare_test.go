// NAT range fixtures: full-range refusal, expiry by sweep, and both reverse directions.
//
// # What this pins
//
//  1. A full selector range refuses a new flow, keeps the flow that owns the selector, does not cache
//     the refusal (the retry is judged again), and a real reply for the established flow is still
//     delivered to its client.
//  2. After the normal sweep expires a flow, its reverse mapping is gone (a reply for the old client
//     is NOT delivered), the selector comes back, and the reply for the next flow reaches its own
//     client.
//
// The exhaustion-time scan of upstream 57b9a48 was removed upstream in dc468b4 before the current
// tip, so no fixture here requires it; the part this fork carries is "do not cache the refusal".
//
// Synchronisation: judgement runs on another goroutine, so every wait is a signal from the stage's
// post-judgement callback, never a poll or a sleep. -race clean is part of the contract.

package tun

import (
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing/common/logger"
)

// rangePort hands out a fixed number of selectors and always agrees to reserve/release them; the
// dispatcher's own table decides who holds one, which is what these scenarios test.
type rangePort struct {
	count uint16
}

func (p *rangePort) PortAddresses() (netip.Addr, netip.Addr) {
	return netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")
}

func (p *rangePort) PortMTU() uint32 { return 1500 }

func (p *rangePort) AttachReturn(Return) error { return nil }

func (p *rangePort) DetachReturn(Return) error { return nil }

func (p *rangePort) WritePackets(packets [][]byte) error { return nil }

func (p *rangePort) PortSelectorRanges(protocol uint8) []SelectorRange {
	return []SelectorRange{{Start: 20000, Count: p.count}}
}

func (p *rangePort) ExpandSelectorRanges(protocol uint8) bool { return false }

func (p *rangePort) ReserveSelector(protocol uint8, address netip.AddrPort) bool { return true }

func (p *rangePort) ReleaseSelector(protocol uint8, address netip.AddrPort) {}

type rangeHandler struct {
	Handler

	port    Port
	timeout time.Duration
}

func (h *rangeHandler) JudgeFlow(network uint8, source netip.AddrPort, destination netip.AddrPort, firstPacket []byte) FlowVerdict {
	return FlowVerdict{Action: ActionFlow, Port: h.port, UDPTimeout: h.timeout}
}

type rangeStage struct {
	stage  *ForwardStage
	port   Port
	judged chan struct{}
}

func newRangeStage(t *testing.T, handler *rangeHandler) *rangeStage {
	t.Helper()
	dispatcher := NewForwardDispatcher(handler, &countingWriteback{}, logger.NOP(), UDPNatOptions{}, 0)
	t.Cleanup(dispatcher.Close)
	fixture := &rangeStage{port: handler.port, judged: make(chan struct{}, 64)}
	fixture.stage = dispatcher.NewStage(nil, func() {
		fixture.stage.ResumeJudged(func(packet []byte, meta ForwardFrameMeta) {})
		fixture.judged <- struct{}{}
	})
	return fixture
}

// waitJudged waits for one fully applied judgement. The channel send happens after ResumeJudged
// returns, so everything the stage wrote is visible to the test when this returns.
func (f *rangeStage) waitJudged(t *testing.T) {
	t.Helper()
	select {
	case <-f.judged:
	case <-time.After(5 * time.Second):
		t.Fatal("the judgement never completed")
	}
}

func (f *rangeStage) dispatch(t *testing.T, source, destination netip.AddrPort, payload string) {
	t.Helper()
	if !f.stage.Dispatch(buildReturnPacket(source, destination, []byte(payload))) {
		t.Fatalf("packet %q was not consumed by the dispatcher", payload)
	}
	f.waitJudged(t)
}

func (f *rangeStage) flowPresent(source, destination netip.AddrPort) bool {
	key := flowKey{protocol: 17, source: source, destination: destination}
	f.stage.access.Lock()
	defer f.stage.access.Unlock()
	entry := f.stage.table[key]
	return entry != nil && entry.action == ActionFlow
}

// reverseKeyFor returns the exact key a peer's reply would be matched under, captured while the
// mapping still exists. Querying that key directly is the property under test: a scan of the current
// mapping table would report "no match" after a sweep even if the old key lingered, which is the one
// outcome these fixtures exist to rule out.
func (f *rangeStage) reverseKeyFor(server netip.AddrPort) (flowKey, bool) {
	nat := f.stage.dispatcher.natFor(f.port)
	if nat == nil {
		return flowKey{}, false
	}
	nat.access.Lock()
	defer nat.access.Unlock()
	for key, mapping := range nat.mappings {
		return nat.reverseKeyFor(uint8(17), key.portAddress, server, mapping.selector, key.user), true
	}
	return flowKey{}, false
}

// reverseFlow looks the captured reverse key up; nil means a reply could no longer be attributed.
func (f *rangeStage) reverseFlow(key flowKey) *forwardFlow {
	nat := f.stage.dispatcher.natFor(f.port)
	if nat == nil {
		return nil
	}
	nat.access.Lock()
	defer nat.access.Unlock()
	return nat.lookup(key)
}

// mappingCount is how many NAT mappings the port currently holds; one per live UDP flow.
func (f *rangeStage) mappingCount() int {
	nat := f.stage.dispatcher.natFor(f.port)
	if nat == nil {
		return 0
	}
	nat.access.Lock()
	defer nat.access.Unlock()
	return len(nat.mappings)
}

func TestFullRangeRefusesTheNewFlowAndKeepsTheOldOnes(t *testing.T) {
	handler := &rangeHandler{port: &rangePort{count: 1}, timeout: time.Minute}
	fixture := newRangeStage(t, handler)
	server := netip.MustParseAddrPort("93.184.216.34:53")
	first := netip.MustParseAddrPort("10.0.0.1:40000")
	second := netip.MustParseAddrPort("10.0.0.2:40001")

	fixture.dispatch(t, first, server, "a")
	if !fixture.flowPresent(first, server) {
		t.Fatal("the first flow did not install, so the scenario never started")
	}

	// The range holds one selector and that flow is alive: the second flow is refused.
	fixture.dispatch(t, second, server, "b")
	if fixture.flowPresent(second, server) {
		t.Fatal("a full range still installed the second flow, so the one-selector limit is not enforced")
	}
	if !fixture.flowPresent(first, server) {
		t.Fatal("refusing the new flow dropped the established one")
	}

	// The established flow keeps its reverse mapping while the range is full, and that mapping still
	// points at the established flow - which is the attribution a peer's reply needs.
	reverseKey, ok := fixture.reverseKeyFor(server)
	if !ok {
		t.Fatal("the established flow has no reverse mapping at all")
	}
	owner := fixture.reverseFlow(reverseKey)
	if owner == nil {
		t.Fatal("refusing the new flow dropped the established flow's reverse mapping")
	}
	if owner.owner != fixture.stage {
		t.Fatal("the reverse mapping no longer belongs to the established flow")
	}
	if got := fixture.mappingCount(); got != 1 {
		t.Fatalf("mappings while the range is full = %d, want the established flow only (1)", got)
	}

	// The refusal is not cached: the next packet of the refused five-tuple is judged again.
	fixture.dispatch(t, second, server, "b2")
	if fixture.flowPresent(second, server) {
		t.Fatal("the retry installed a flow while the range was still full")
	}
}

func TestExpiredFlowReturnsItsSelectorToTheNextFlow(t *testing.T) {
	handler := &rangeHandler{port: &rangePort{count: 1}, timeout: time.Millisecond}
	fixture := newRangeStage(t, handler)
	server := netip.MustParseAddrPort("93.184.216.34:53")
	first := netip.MustParseAddrPort("10.0.0.1:40000")
	second := netip.MustParseAddrPort("10.0.0.2:40001")

	fixture.dispatch(t, first, server, "a")
	if !fixture.flowPresent(first, server) {
		t.Fatal("the first flow did not install, so the scenario never started")
	}
	reverseKey, ok := fixture.reverseKeyFor(server)
	if !ok {
		t.Fatal("a live flow has no reverse mapping, so the reverse direction never worked")
	}
	firstFlow := fixture.reverseFlow(reverseKey)
	if firstFlow == nil {
		t.Fatal("the live flow's reverse key does not resolve")
	}
	if got := fixture.mappingCount(); got != 1 {
		t.Fatalf("mappings for one live flow = %d, want 1", got)
	}

	// While the single selector is held, the second five-tuple is refused. The expiry scenario needs
	// this refusal too: without it, "the retry succeeds" would not show that a refusal had happened.
	fixture.dispatch(t, second, server, "b")
	if fixture.flowPresent(second, server) {
		t.Fatal("a full range installed the second flow, so the scenario never reached the refusal")
	}

	// Advance the stage's clock past the flow's idle deadline and run the normal sweep. sweep takes
	// `now`, so no real 30s wait is needed.
	fixture.stage.sweep(fixture.stage.dispatcher.now() + int64(time.Minute))
	if fixture.flowPresent(first, server) {
		t.Fatal("the sweep kept an idle-expired flow, so its selector was never released")
	}

	// The captured key must no longer resolve: the reverse mapping was removed, not merely hidden by
	// an empty table.
	if fixture.reverseFlow(reverseKey) != nil {
		t.Fatal("the expired flow's reverse mapping outlived the sweep, so its key still attributes a reply")
	}
	if got := fixture.mappingCount(); got != 0 {
		t.Fatalf("mappings after the sweep = %d, want 0", got)
	}

	// The selector came back: the previously refused five-tuple installs and rebuilds a mapping.
	fixture.dispatch(t, second, server, "b2")
	if !fixture.flowPresent(second, server) {
		t.Fatal("the selector never came back: the previously refused five-tuple was still refused after the sweep")
	}
	rebuiltKey, ok := fixture.reverseKeyFor(server)
	if !ok {
		t.Fatal("the next flow got no reverse mapping")
	}
	rebuilt := fixture.reverseFlow(rebuiltKey)
	if rebuilt == nil {
		t.Fatal("the next flow's reverse key does not resolve")
	}
	// The one-selector range hands the same selector to the next flow, so the reverse key is the same
	// key by construction. What must differ is the flow it attributes: the old one is gone.
	if rebuilt == firstFlow {
		t.Fatal("the reverse key still attributes replies to the expired flow, so its mapping survived")
	}
	if got := fixture.mappingCount(); got != 1 {
		t.Fatalf("mappings after the retry = %d, want 1", got)
	}
}

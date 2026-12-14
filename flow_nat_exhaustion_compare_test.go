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

// reverseResolves reports whether the NAT still resolves the reverse key a peer's reply would carry
// for this server: exactly what matchReverse looks up before a reply reaches a client.
//
// A UDP reply in production travels through the UDP socket's own return path, so pushing a raw reply
// through portReturn would prove nothing here; the reverse key is the shared half.
func (f *rangeStage) reverseResolves(server netip.AddrPort) bool {
	nat := f.stage.dispatcher.natFor(f.port)
	if nat == nil {
		return false
	}
	nat.access.Lock()
	defer nat.access.Unlock()
	for key, mapping := range nat.mappings {
		reverseKey := nat.reverseKeyFor(uint8(17), key.portAddress, server, mapping.selector)
		if nat.lookup(reverseKey) != nil {
			return true
		}
	}
	return false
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

	// The established flow keeps its reverse mapping while the range is full, which is what a reply
	// from the peer needs in order to reach the client.
	if !fixture.reverseResolves(server) {
		t.Fatal("refusing the new flow dropped the established flow's reverse mapping")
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
	if !fixture.reverseResolves(server) {
		t.Fatal("a live flow has no reverse mapping, so the reverse direction never worked")
	}
	if got := fixture.mappingCount(); got != 1 {
		t.Fatalf("mappings for one live flow = %d, want 1", got)
	}

	// Advance the stage's clock past the flow's idle deadline and run the normal sweep. sweep takes
	// `now`, so no real 30s wait is needed.
	fixture.stage.sweep(fixture.stage.dispatcher.now() + int64(time.Minute))
	if fixture.flowPresent(first, server) {
		t.Fatal("the sweep kept an idle-expired flow, so its selector was never released")
	}

	// The old reverse mapping is gone: a reply for that peer could no longer reach the client.
	if fixture.reverseResolves(server) {
		t.Fatal("the reverse mapping outlived the sweep, so the expired flow still owns a window")
	}
	if got := fixture.mappingCount(); got != 0 {
		t.Fatalf("mappings after the sweep = %d, want 0", got)
	}

	// The selector came back: the previously refused five-tuple installs and rebuilds the mapping.
	fixture.dispatch(t, second, server, "b")
	if !fixture.flowPresent(second, server) {
		t.Fatal("the selector never came back: the next flow was refused after the sweep")
	}
	if !fixture.reverseResolves(server) {
		t.Fatal("the reverse mapping was not rebuilt for the next flow")
	}
	if got := fixture.mappingCount(); got != 1 {
		t.Fatalf("mappings after the retry = %d, want 1", got)
	}
}

// NAT full-range fixture, compared against upstream 587e0212.
//
// # What this pins, and what it deliberately does not
//
// A selector range with no free slot refuses a new flow by contract, and refuses it without
// disturbing the flow that already owns the selector.
//
// It deliberately does NOT assert that an expired mapping is reclaimed on the exhaustion path.
// That was upstream 57b9a48, and upstream removed the exhaustion-triggered scan again in dc468b4:
// createFlow returns createFlowExhausted there too. Expiry is the sweep's job, not the new flow's,
// so a fixture that required the third flow to succeed would fail on upstream 587e0212 and this
// fork alike - it would encode a contract neither tree has.
//
// The other half of the upstream pair (`dc468b4`: do not cache a reject entry on exhaustion) is
// covered by TestExhaustionDoesNotCacheARejectEntry.

package tun

import (
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing/common/logger"
)

// rangePort hands out a fixed number of selectors and always agrees to reserve/release them; the
// dispatcher's own table decides who holds one, which is what this scenario tests.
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

type udpFlowHandler struct {
	Handler

	port    Port
	timeout time.Duration
	judged  int
}

func (h *udpFlowHandler) JudgeFlow(network uint8, source netip.AddrPort, destination netip.AddrPort, firstPacket []byte) FlowVerdict {
	h.judged++
	return FlowVerdict{Action: ActionFlow, Port: h.port, UDPTimeout: h.timeout}
}

func newNATRangeStage(t *testing.T, handler *udpFlowHandler) *ForwardStage {
	t.Helper()
	dispatcher := NewForwardDispatcher(handler, &countingWriteback{}, logger.NOP(), UDPNatOptions{}, 0)
	t.Cleanup(dispatcher.Close)
	var stage *ForwardStage
	stage = dispatcher.NewStage(nil, func() {
		stage.ResumeJudged(func(packet []byte, meta ForwardFrameMeta) {})
	})
	return stage
}

// flowPresent reports whether the stage holds an installed flow for this five-tuple.
func flowPresent(stage *ForwardStage, source, destination netip.AddrPort) bool {
	key := flowKey{
		protocol:    17,
		source:      source,
		destination: destination,
	}
	stage.access.Lock()
	defer stage.access.Unlock()
	entry := stage.table[key]
	return entry != nil && entry.action == ActionFlow
}

func waitRangeJudged(t *testing.T, handler *udpFlowHandler, n int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for handler.judged < n {
		if time.Now().After(deadline) {
			t.Fatalf("only %d of %d judgements happened", handler.judged, n)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestFullRangeRefusesTheNewFlowAndKeepsTheOldOnes(t *testing.T) {
	handler := &udpFlowHandler{port: &rangePort{count: 1}, timeout: time.Minute}
	stage := newNATRangeStage(t, handler)
	server := netip.MustParseAddrPort("93.184.216.34:53")
	first := netip.MustParseAddrPort("10.0.0.1:40000")
	second := netip.MustParseAddrPort("10.0.0.2:40001")

	if !stage.Dispatch(buildReturnPacket(first, server, []byte("a"))) {
		t.Fatal("the first flow must be consumed")
	}
	waitRangeJudged(t, handler, 1)
	if !flowPresent(stage, first, server) {
		t.Fatal("the first flow did not install, so the scenario never started")
	}

	// The range holds one selector and that flow is alive: the second flow is refused.
	if !stage.Dispatch(buildReturnPacket(second, server, []byte("b"))) {
		t.Fatal("the refused packet must still be consumed by the dispatcher")
	}
	waitRangeJudged(t, handler, 2)
	time.Sleep(20 * time.Millisecond)
	if flowPresent(stage, second, server) {
		t.Fatal("a full range still installed the second flow, so the one-selector limit is not enforced")
	}
	if !flowPresent(stage, first, server) {
		t.Fatal("refusing the new flow dropped the established one")
	}

	// The refusal is not cached: the next packet of the refused five-tuple is judged again.
	if !stage.Dispatch(buildReturnPacket(second, server, []byte("b2"))) {
		t.Fatal("the retry must still reach the dispatcher")
	}
	waitRangeJudged(t, handler, 3)
}

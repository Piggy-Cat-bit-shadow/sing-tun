// Regression test for the port-selector exhaustion path.
//
// # The failure this pins (upstream d9a8db2)
//
// When the port selector had no free range, the dispatcher refused the packet AND cached an
// ActionReject entry for that five-tuple with the flow idle as its deadline. Exhaustion is a
// property of the selector, not of the flow: once allocations succeeded again for other flows,
// this key kept being rejected from the cache for a whole idle period, and the classifier was
// never consulted again.
//
// The observable difference is the judgement count: with the cache, the second packet is answered
// by the entry and JudgeFlow is not called; without it, every packet re-judges.

package tun

import (
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing/common/logger"
)

type exhaustionHandler struct {
	Handler

	judged atomic.Int32
	port   Port
}

func (h *exhaustionHandler) JudgeFlow(network uint8, source netip.AddrPort, destination netip.AddrPort, firstPacket []byte) FlowVerdict {
	h.judged.Add(1)
	return FlowVerdict{Action: ActionFlow, Port: h.port}
}

// exhaustionPort refuses every selector reservation until allowed is set, which is what a port
// whose selector range is full does.
type exhaustionPort struct {
	allowed atomic.Bool
}

func (p *exhaustionPort) PortAddresses() (netip.Addr, netip.Addr) {
	return netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")
}

func (p *exhaustionPort) PortMTU() uint32 { return 1500 }

func (p *exhaustionPort) AttachReturn(Return) error { return nil }

func (p *exhaustionPort) DetachReturn(Return) error { return nil }

func (p *exhaustionPort) WritePackets(packets [][]byte) error { return nil }

func (p *exhaustionPort) PortSelectorRanges(protocol uint8) []SelectorRange {
	return []SelectorRange{{Start: 20000, Count: 1}}
}

func (p *exhaustionPort) ExpandSelectorRanges(protocol uint8) bool { return false }

func (p *exhaustionPort) ReserveSelector(protocol uint8, address netip.AddrPort) bool {
	return p.allowed.Load()
}

func (p *exhaustionPort) ReleaseSelector(protocol uint8, address netip.AddrPort) {}

func TestExhaustionDoesNotCacheARejectEntry(t *testing.T) {
	port := &exhaustionPort{}
	handler := &exhaustionHandler{port: port}
	dispatcher := NewForwardDispatcher(handler, &countingWriteback{}, logger.NOP(), UDPNatOptions{}, 0)
	t.Cleanup(dispatcher.Close)

	var stage *ForwardStage
	stage = dispatcher.NewStage(nil, func() {
		stage.ResumeJudged(func(packet []byte, meta ForwardFrameMeta) {})
	})

	client := netip.MustParseAddrPort("10.0.0.1:40000")
	server := netip.MustParseAddrPort("93.184.216.34:443")
	packet := buildReturnPacket(client, server, []byte("exhaust-1"))

	if !stage.Dispatch(packet) {
		t.Fatal("the first packet of a new flow must be consumed by the judgement")
	}
	deadline := time.Now().Add(2 * time.Second)
	for handler.judged.Load() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the first packet was never judged")
		}
		time.Sleep(time.Millisecond)
	}
	if got := handler.judged.Load(); got != 1 {
		t.Fatalf("judgements after the first packet = %d, want 1", got)
	}

	// The selector has room again, but the five-tuple must be re-judged rather than answered from a
	// cached reject entry.
	port.allowed.Store(true)
	if !stage.Dispatch(buildReturnPacket(client, server, []byte("exhaust-2"))) {
		t.Fatal("the second packet must still reach the dispatcher")
	}
	deadline = time.Now().Add(2 * time.Second)
	for handler.judged.Load() < 2 {
		if time.Now().After(deadline) {
			t.Fatalf("exhaustion cached a reject entry: JudgeFlow ran %d time(s), so the second "+
				"packet was answered from the cache instead of re-judged", handler.judged.Load())
		}
		time.Sleep(time.Millisecond)
	}
}

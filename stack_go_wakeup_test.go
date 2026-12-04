package tun

// Wakeup contract of the in-memory device, and the bound that explains why a burst larger than the
// flow-judgement hold budget is not an engine stall.
//
// # Why these tests exist
//
// A host acceptance test in the main repository (before it was paced) submitted 16,385 TCP SYNs in
// one unpaced burst and required every one of them to reach the handler. On a multi-core runner it
// passed in ~200 ms; on a GOMAXPROCS=1 runner it stalled with the engine parked in goMemoryIO.wait,
// the device inbound ring empty and handler.accepted far below the burst. The stack dump of that
// state looks exactly like a lost wakeup between the memory device's write path and the engine's
// park path, so the wakeup path is pinned here directly, and the real cause - the flow-judgement
// stage's documented packet hold budget shedding the excess - is pinned as its own property.

import (
	"context"
	"net"
	"net/netip"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-tun/gtcpip/checksum"
	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func wakeupTestStack(t *testing.T, device *MemoryTun, handler Handler) *Go {
	t.Helper()
	stack, err := NewGo(StackOptions{
		Context: context.Background(),
		Tun:     device,
		TunOptions: Options{
			Name:                      "wakeup",
			MTU:                       1500,
			Inet4Address:              []netip.Prefix{netip.MustParsePrefix("172.19.0.1/30")},
			EXP_ExternalConfiguration: true,
			Logger:                    logger.NOP(),
		},
		Handler:     handler,
		Logger:      logger.NOP(),
		UDPTimeout:  time.Minute,
		ICMPTimeout: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = stack.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = stack.Close()
		_ = device.Close()
	})
	return stack
}

func wakeupWaitParked(t *testing.T, engine *goEngine, device *MemoryTun) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		device.inboundAccess.Lock()
		empty := device.inbound.empty()
		device.inboundAccess.Unlock()
		if empty && engine.engineState.Load() == goEngineParked {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the engine never parked with an empty inbound ring: state=%d",
				engine.engineState.Load())
		}
		runtime.Gosched()
	}
}

// wakeupICMPEcho builds an echo request the stack answers with an echo reply, so the test observes
// "the frame was read and processed" through the device's own outbound path.
func wakeupICMPEcho(source netip.Addr, destination netip.Addr, sequence uint16) []byte {
	packet := make([]byte, header.IPv4MinimumSize+header.ICMPv4MinimumSize)
	ipHdr := header.IPv4(packet)
	ipHdr.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(packet)),
		TTL:         64,
		Protocol:    uint8(header.ICMPv4ProtocolNumber),
		SrcAddr:     source,
		DstAddr:     destination,
	})
	icmpHdr := header.ICMPv4(ipHdr.Payload())
	icmpHdr.SetType(header.ICMPv4Echo)
	icmpHdr.SetCode(0)
	icmpHdr.SetIdent(1)
	icmpHdr.SetSequence(sequence)
	icmpHdr.SetChecksum(0)
	icmpHdr.SetChecksum(header.ICMPv4Checksum(icmpHdr, 0))
	ipHdr.SetChecksum(0)
	ipHdr.SetChecksum(^ipHdr.CalculateChecksum())
	return packet
}

func wakeupTCPPacket(sourcePort uint16, seq uint32, flags header.TCPFlags) []byte {
	source := netip.MustParseAddr("172.19.0.2")
	destination := netip.MustParseAddrPort("203.0.113.7:443")
	packet := make([]byte, header.IPv4MinimumSize+header.TCPMinimumSize)
	ipHdr := header.IPv4(packet)
	ipHdr.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(packet)),
		TTL:         64,
		Protocol:    uint8(header.TCPProtocolNumber),
		SrcAddr:     source,
		DstAddr:     destination.Addr(),
	})
	ipHdr.SetChecksum(0)
	ipHdr.SetChecksum(^ipHdr.CalculateChecksum())
	tcpHdr := header.TCP(ipHdr.Payload())
	tcpHdr.Encode(&header.TCPFields{
		SrcPort:    sourcePort,
		DstPort:    destination.Port(),
		SeqNum:     seq,
		AckNum:     0,
		DataOffset: header.TCPMinimumSize,
		Flags:      flags,
		WindowSize: 65535,
	})
	pseudo := header.PseudoHeaderChecksum(header.TCPProtocolNumber, ipHdr.SourceAddressSlice(), ipHdr.DestinationAddressSlice(), header.TCPMinimumSize)
	tcpHdr.SetChecksum(0)
	tcpHdr.SetChecksum(^checksum.Checksum(tcpHdr, pseudo))
	return packet
}

// TestGoMemoryIOWakeupFromParkAtOneP pins the contract the stack dump was read as: a frame written
// to the memory device after the engine armed its wait is always observed, on a single P, without
// any further write. Each iteration of phase A waits for the engine to reach goEngineParked and
// then writes exactly one frame, so every iteration exercises "the writer must wake the parked
// engine" (or be caught by park's poll). Phase B writes without waiting for the park, so the frame
// can land in the park/poll window; every frame must still be answered.
//
// The test is green on the pinned sing-tun: there is no lost wakeup. The readiness check happens
// after the wakeup token is consumed (goMemoryIO.wait checks inboundReady, selects on engineWake and
// checks inboundReady again), and the writer publishes the frame under the same inboundAccess lock
// the check takes before it notifies, so "saw not-ready, then pushed" always leaves either a token
// for the next wait or a frame for the re-check.
func TestGoMemoryIOWakeupFromParkAtOneP(t *testing.T) {
	previous := runtime.GOMAXPROCS(1)
	defer runtime.GOMAXPROCS(previous)

	replies := make(chan struct{}, 256)
	device := NewMemoryTun(MemoryTunOptions{
		MTU: 1500,
		Outbound: func(packets []*buf.Buffer) {
			for range packets {
				select {
				case replies <- struct{}{}:
				default:
				}
			}
			buf.ReleaseMulti(packets)
		},
	})
	stack := wakeupTestStack(t, device, nil)
	engine := stack.engines[0]
	client := netip.MustParseAddr("172.19.0.2")
	local := netip.MustParseAddr("172.19.0.1")

	received := 0
	waitReplies := func(want int) {
		t.Helper()
		deadline := time.After(10 * time.Second)
		for received < want {
			select {
			case <-replies:
				received++
			case <-deadline:
				t.Fatalf("only %d of %d frames written to the device were processed", received, want)
			}
		}
	}

	wakeupWaitParked(t, engine, device)

	const parkedWrites = 64
	for sequence := range parkedWrites {
		wakeupWaitParked(t, engine, device)
		if err := device.WaitWritePackets([][]byte{wakeupICMPEcho(client, local, uint16(sequence))}); err != nil {
			t.Fatalf("write while parked: %v", err)
		}
		waitReplies(sequence + 1)
	}

	const burstWrites = 64
	for sequence := range burstWrites {
		if err := device.WaitWritePackets([][]byte{wakeupICMPEcho(client, local, uint16(parkedWrites+sequence))}); err != nil {
			t.Fatalf("write in burst: %v", err)
		}
	}
	waitReplies(parkedWrites + burstWrites)
}

// wakeupGateHandler holds every flow verdict until the test opens the gate, which makes the
// judgement backlog deterministic instead of scheduler-dependent.
type wakeupGateHandler struct {
	gate     <-chan struct{}
	accepted atomic.Int64
}

func (h *wakeupGateHandler) JudgeFlow(uint8, netip.AddrPort, netip.AddrPort, []byte) FlowVerdict {
	<-h.gate
	return FlowVerdict{Action: ActionAccept}
}

func (h *wakeupGateHandler) NewDNSPacket([]byte, M.Socksaddr, M.Socksaddr, N.PacketWriter) {}

func (h *wakeupGateHandler) NewConnectionEx(_ context.Context, _ net.Conn, _ M.Socksaddr, _ M.Socksaddr, _ N.CloseHandlerFunc) {
	h.accepted.Add(1)
}

func (h *wakeupGateHandler) NewPacketConnectionEx(_ context.Context, conn N.PacketConn, _ M.Socksaddr, _ M.Socksaddr, _ N.CloseHandlerFunc) {
	_ = conn.Close()
}

// TestGoFlowJudgeHoldBudgetShedsOverload pins the mechanism behind the acceptance stall: ForwardStage
// parks a copy of each packet whose flow is being judged and holds at most flowHoldCapacity packets
// across all in-flight judgements; beyond that it drops the packet ON PURPOSE ("a slow JudgeFlow must
// not be able to grow the stage without bound", flow_dispatch.go). With the verdicts held open, the
// engine still consumes every submitted frame, the device ring empties and the engine parks - so the
// shortfall is shed load, not a stalled reader. Opening the gate resumes exactly the held judgements
// and the shed frames never reach the handler.
//
// Consequence for callers: a burst submitted faster than the judge/resume handoff can apply verdicts
// loses SYNs at the stage. That is normal overload shedding for TCP (a peer retransmits), but an
// acceptance test that submits 16k SYNs once and requires all of them to arrive must pace the burst
// so the in-flight judgements stay under the bound, which is what the main-repository test now does.
func TestGoFlowJudgeHoldBudgetShedsOverload(t *testing.T) {
	gate := make(chan struct{})
	handler := &wakeupGateHandler{gate: gate}
	device := NewMemoryTun(MemoryTunOptions{MTU: 1500, Outbound: func(packets []*buf.Buffer) {
		buf.ReleaseMulti(packets)
	}})
	stack := wakeupTestStack(t, device, handler)
	engine := stack.engines[0]
	if engine.dispatchStage == nil {
		t.Fatal("the go engine must build a flow dispatch stage for a handler")
	}

	const submitted = 2 * flowHoldCapacity
	packets := make([][]byte, 0, submitted)
	for index := range submitted {
		packets = append(packets, wakeupTCPPacket(uint16(22000+index), 1000, header.TCPFlagSyn))
	}
	for len(packets) > 0 {
		chunk := packets[:min(len(packets), 128)]
		if err := device.WaitWritePackets(chunk); err != nil {
			t.Fatalf("inject: %v", err)
		}
		packets = packets[len(chunk):]
	}

	wakeupWaitParked(t, engine, device)

	stage := engine.dispatchStage
	stage.access.Lock()
	held := stage.held
	judging := len(stage.judging)
	stage.access.Unlock()
	if held != flowHoldCapacity {
		t.Fatalf("the stage holds %d packets, want the whole budget %d", held, flowHoldCapacity)
	}
	if judging != flowHoldCapacity {
		t.Fatalf("the stage is judging %d flows, want the bound %d", judging, flowHoldCapacity)
	}
	if got := handler.accepted.Load(); got != 0 {
		t.Fatalf("%d flows reached the handler before any verdict was applied", got)
	}

	close(gate)

	deadline := time.Now().Add(10 * time.Second)
	for handler.accepted.Load() != flowHoldCapacity {
		if time.Now().After(deadline) {
			t.Fatalf("%d of the %d held judgements resumed, want all of them", handler.accepted.Load(), flowHoldCapacity)
		}
		runtime.Gosched()
	}
	// The shed frames were consumed by the stage and never queued anywhere: the count must not creep
	// up after the held judgements resume.
	time.Sleep(50 * time.Millisecond)
	if got := handler.accepted.Load(); got != flowHoldCapacity {
		t.Fatalf("%d flows reached the handler, want exactly the %d held judgements (the rest are shed)",
			got, flowHoldCapacity)
	}
	if got := len(engine.flows); got != flowHoldCapacity {
		t.Fatalf("flow table holds %d entries, want the %d judged flows", got, flowHoldCapacity)
	}
	wakeupWaitParked(t, engine, device)
}

package tun

// A-01 host acceptance: the Go stack's per-flow budget and the goroutine it owns.
//
// # What the "budget" actually is
//
// The budget is a COUNT of live flows, not a byte budget and not a goroutine budget of its own:
// goEngine.flowCapacity bounds len(engine.flows). Every accepted TUN TCP flow is inserted into that
// map by handleTCPSyn (stack_go_tcp_input.go) and by handleDial (stack_go_dial.go) before the
// handler is dispatched with goDispatch, which runs the handler call in its own goroutine. The
// capacity is therefore the only bound on the dispatcher goroutines a burst of flows can create -
// which is why the goroutine sub-item of A-01 is this mechanism and not a second limiter.
//
// When the map is at capacity, evictFlow first drops a dead entry, then a SYN_RECEIVED entry; an
// established flow is never evicted. If nothing is evictable the new SYN is dropped. Either way the
// table never exceeds flowCapacity, and every path that ends a flow removes its key immediately
// (immediate death) or at the FIN/abort linger (removeFlowKey on teardown).
//
// # Why the capacity is lowered here
//
// goFlowCapacity is a build-profile constant (16384 on the default profile, 1024 on iOS), not a
// StackOptions field: there is no product knob for it. This test drives the real constructor
// (NewGo), the real MemoryTun device, the real SYN path and the real evictFlow, but sets the single
// engine's flowCapacity to a small number before the first packet is injected, so "more than
// capacity" is reachable deterministically on a host. That is a test seam only - the mechanism under
// test is the production one, the field is the production field.
//
// The test asserts:
//   - the flow table plateaus AT the capacity and never above it (flowsHighWater == capacity);
//   - extra half-open SYNs are absorbed by eviction (accepted rises past capacity);
//   - once every flow is established, extra SYNs are rejected (accepted does not rise);
//   - after every flow is closed the table is empty, no dispatcher call is in flight, and the
//     goroutine count is back at its pre-burst baseline;
//   - a churn of 10x capacity short flows (each established then closed at once) also ends at zero.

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

const (
	a01ClientAddress      = "172.19.0.2"
	a01DestinationAddress = "203.0.113.7:443"
	a01ClientISN          = uint32(1000)
	a01BasePort           = uint16(22000)
)

// a01FlowHandler is the TUN-side consumer: it completes the handshake, optionally holds the
// established flow until the test releases it, and closes the connection on its own goroutine.
// Its counters are the observable the acceptance uses for "the flow reached the application" and
// "the dispatcher goroutine returned".
type a01FlowHandler struct {
	hold            <-chan struct{}
	accepted        atomic.Int64
	established     atomic.Int64
	handshakeFailed atomic.Int64
	returned        atomic.Int64
}

func (h *a01FlowHandler) JudgeFlow(uint8, netip.AddrPort, netip.AddrPort, []byte) FlowVerdict {
	return FlowVerdict{Action: ActionAccept}
}

func (h *a01FlowHandler) NewDNSPacket([]byte, M.Socksaddr, M.Socksaddr, N.PacketWriter) {}

func (h *a01FlowHandler) NewConnectionEx(_ context.Context, conn net.Conn, _ M.Socksaddr, _ M.Socksaddr, _ N.CloseHandlerFunc) {
	h.accepted.Add(1)
	goConn, isGoConn := conn.(*GoConn)
	if isGoConn {
		if err := goConn.HandshakeSuccess(); err == nil {
			h.established.Add(1)
			if h.hold != nil {
				<-h.hold
			}
		} else {
			// The flow was detached under the handler: an eviction, or the device reset before the
			// handshake completed. For this test it is the measured eviction count.
			h.handshakeFailed.Add(1)
		}
		_ = goConn.Close()
	}
	h.returned.Add(1)
}

func (h *a01FlowHandler) NewPacketConnectionEx(_ context.Context, conn N.PacketConn, _ M.Socksaddr, _ M.Socksaddr, _ N.CloseHandlerFunc) {
	_ = conn.Close()
}

type a01Peer struct {
	device  *MemoryTun
	stack   *Go
	handler *a01FlowHandler
}

func newA01Peer(t *testing.T, handler *a01FlowHandler, capacity int) *a01Peer {
	t.Helper()
	peer := &a01Peer{handler: handler}
	device := NewMemoryTun(MemoryTunOptions{MTU: 1500, Outbound: func(packets []*buf.Buffer) {
		buf.ReleaseMulti(packets)
	}})
	peer.device = device
	stack, err := NewGo(StackOptions{
		Context: context.Background(),
		Tun:     device,
		TunOptions: Options{
			Name:                      "a01-flow-capacity",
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
	// The capacity is read only by handleTCPSyn/handleDial on the engine goroutine. No packet has
	// been submitted yet, and the first submission is published to the engine through the device
	// queue lock, so this write happens-before the first read.
	stack.engines[0].flowCapacity = capacity
	t.Cleanup(func() {
		_ = stack.Close()
		_ = device.Close()
	})
	peer.stack = stack
	return peer
}

func (p *a01Peer) writeAll(t *testing.T, packets [][]byte) {
	t.Helper()
	for len(packets) > 0 {
		chunk := packets[:min(len(packets), 128)]
		if err := p.device.WaitWritePackets(chunk); err != nil {
			t.Fatalf("inject: %v", err)
		}
		packets = packets[len(chunk):]
	}
}

// waitIdle waits until every submitted frame has been consumed and the engine has finished the
// burst and parked. It is the deterministic barrier for negative assertions: a packet submitted
// before this call has been processed when it returns.
func (p *a01Peer) waitIdle(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		p.device.inboundAccess.Lock()
		empty := p.device.inbound.empty()
		p.device.inboundAccess.Unlock()
		if empty && p.stack.engines[0].engineState.Load() == goEngineParked {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the engine never drained the injected burst")
		}
		time.Sleep(time.Millisecond)
	}
}

func a01TCPPacket(sourcePort uint16, seq, ack uint32, flags header.TCPFlags) []byte {
	source := netip.MustParseAddr(a01ClientAddress)
	destination := netip.MustParseAddrPort(a01DestinationAddress)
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
		AckNum:     ack,
		DataOffset: header.TCPMinimumSize,
		Flags:      flags,
		WindowSize: 65535,
	})
	pseudo := header.PseudoHeaderChecksum(header.TCPProtocolNumber, ipHdr.SourceAddressSlice(), ipHdr.DestinationAddressSlice(), header.TCPMinimumSize)
	tcpHdr.SetChecksum(0)
	tcpHdr.SetChecksum(^checksum.Checksum(tcpHdr, pseudo))
	return packet
}

func (p *a01Peer) liveFlows() map[flowKey]*GoConn {
	p.stack.directory.access.RLock()
	defer p.stack.directory.access.RUnlock()
	live := make(map[flowKey]*GoConn, len(p.stack.directory.flows))
	for key, conn := range p.stack.directory.flows {
		live[key] = conn
	}
	return live
}

func (p *a01Peer) flowCount() int {
	p.stack.directory.access.RLock()
	defer p.stack.directory.access.RUnlock()
	return len(p.stack.directory.flows)
}

func (p *a01Peer) waitFlowCount(t *testing.T, want int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if got := p.flowCount(); got == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("flow table holds %d entries, want %d", p.flowCount(), want)
		}
		time.Sleep(time.Millisecond)
	}
}

func (p *a01Peer) establish(t *testing.T, flows map[flowKey]*GoConn, wantTotal int64) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for p.handler.established.Load() < wantTotal {
		if time.Now().After(deadline) {
			t.Fatalf("%d of %d flows reached the established state", p.handler.established.Load(), wantTotal)
		}
		for _, conn := range flows {
			p.writeAll(t, [][]byte{a01TCPPacket(conn.key.source.Port(), a01ClientISN+1, conn.sendISN+1, header.TCPFlagAck)})
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func (p *a01Peer) reset(t *testing.T, ports []uint16) {
	t.Helper()
	packets := make([][]byte, 0, len(ports))
	for _, port := range ports {
		packets = append(packets, a01TCPPacket(port, a01ClientISN+1, 0, header.TCPFlagRst))
	}
	p.writeAll(t, packets)
}

func (p *a01Peer) waitDispatchers(t *testing.T, want int64) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for TCPDispatcherStats().TCPActive != want {
		if time.Now().After(deadline) {
			t.Fatalf("%d dispatcher calls in flight, want %d", TCPDispatcherStats().TCPActive, want)
		}
		time.Sleep(time.Millisecond)
	}
}

// waitAccepted waits for the handler goroutines the engine dispatched to run: the engine can
// park and drain its inbound ring before those goroutines are scheduled, so a handler-side
// counter is not readable immediately after waitIdle.
func (p *a01Peer) waitAccepted(t *testing.T, want int64) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if got := p.handler.accepted.Load(); got == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("accepted %d flows, want %d", p.handler.accepted.Load(), want)
		}
		time.Sleep(time.Millisecond)
	}
}

func a01GoroutineBaseline() int {
	runtime.GC()
	runtime.Gosched()
	return runtime.NumGoroutine()
}

// TestA01FlowTableOverflowReturnsToZero is the capacity leg: a nine-times-capacity SYN burst on a
// capacity of 8. Half-open flows are evicted so the table stays AT 8, established flows cannot be
// evicted so further SYNs are rejected, and after the last close the table, the dispatcher calls and
// the goroutines are all back where they started.
func TestA01FlowTableOverflowReturnsToZero(t *testing.T) {
	const (
		capacity = 8
		burst    = capacity * 8
		overflow = capacity
	)
	hold := make(chan struct{})
	handler := &a01FlowHandler{hold: hold}
	peer := newA01Peer(t, handler, capacity)

	baselineDispatched := TCPDispatcherStats().TCPAccepted
	baselineGoroutines := a01GoroutineBaseline()

	syns := make([][]byte, 0, burst)
	for index := range burst {
		syns = append(syns, a01TCPPacket(a01BasePort+uint16(index), a01ClientISN, 0, header.TCPFlagSyn))
	}
	peer.writeAll(t, syns)
	peer.waitIdle(t)

	peer.waitAccepted(t, burst)
	if got := peer.handler.accepted.Load(); got != burst {
		t.Fatalf("accepted %d flows, want %d: the budget must make room by evicting half-open flows", got, burst)
	}
	if got := peer.flowCount(); got != capacity {
		t.Fatalf("flow table peaked at %d entries, want the capacity %d", got, capacity)
	}
	peer.stack.directory.access.RLock()
	peak := peer.stack.directory.flowsHighWater
	peer.stack.directory.access.RUnlock()
	if peak != capacity {
		t.Fatalf("flow high-water is %d, want the capacity %d", peak, capacity)
	}

	live := peer.liveFlows()
	if len(live) != capacity {
		t.Fatalf("live flow map holds %d entries, want %d", len(live), capacity)
	}
	peer.establish(t, live, capacity)
	peer.waitIdle(t)
	deadlineEvicted := time.Now().Add(5 * time.Second)
	for handler.handshakeFailed.Load() != int64(burst-capacity) {
		if time.Now().After(deadlineEvicted) {
			t.Fatalf("%d flows failed their handshake, want the %d half-open flows the budget evicted",
				handler.handshakeFailed.Load(), burst-capacity)
		}
		time.Sleep(time.Millisecond)
	}

	// The table is full of ESTABLISHED flows now: evictFlow has nothing to take, so the next SYNs
	// must be dropped without reaching the handler.
	survivorPorts := make([]uint16, 0, capacity)
	for key := range live {
		survivorPorts = append(survivorPorts, key.source.Port())
	}
	overflowSyns := make([][]byte, 0, overflow)
	for index := range overflow {
		overflowSyns = append(overflowSyns, a01TCPPacket(a01BasePort+uint16(burst+index), a01ClientISN, 0, header.TCPFlagSyn))
	}
	peer.writeAll(t, overflowSyns)
	peer.waitIdle(t)
	if got := peer.handler.accepted.Load(); got != burst {
		t.Fatalf("accepted %d flows after the overflow SYNs, want %d: established flows were evicted or replaced", got, burst)
	}
	if got := peer.flowCount(); got != capacity {
		t.Fatalf("flow table holds %d entries after the overflow SYNs, want %d", got, capacity)
	}

	// Established flows, then every one of them closes: the handler is released (it closes its own
	// connection, which sends the FIN) and the device aborts the flow with a RST, which is the
	// immediate-release path that removes the key from the table.
	close(hold)
	peer.reset(t, survivorPorts)
	peer.waitFlowCount(t, 0)
	peer.waitDispatchers(t, 0)

	if got := peer.handler.returned.Load(); got != burst {
		t.Fatalf("%d of %d handler calls returned", got, burst)
	}
	if got := TCPDispatcherStats().TCPAccepted - baselineDispatched; got != burst {
		t.Fatalf("dispatcher accepted delta is %d, want %d", got, burst)
	}
	if got := peer.flowCount(); got != 0 {
		t.Fatalf("flow table still holds %d entries", got)
	}

	deadline := time.Now().Add(5 * time.Second)
	for runtime.NumGoroutine() > baselineGoroutines+8 {
		if time.Now().After(deadline) {
			t.Fatalf("goroutines did not fall back: %d before, %d after %d injected flows through a cap of %d",
				baselineGoroutines, runtime.NumGoroutine(), burst, capacity)
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Logf("A-01 capacity leg: capacity=%d injected=%d accepted=%d evicted-half-open=%d established=%d overflow-dropped=%d peak=%d highWater=%d end=%d dispatchers=%d goroutines=%d->%d",
		capacity, burst, burst, handler.handshakeFailed.Load(), handler.established.Load(), overflow,
		capacity, peak, peer.flowCount(), TCPDispatcherStats().TCPActive, baselineGoroutines, runtime.NumGoroutine())
}

// TestA01ShortFlowChurnBeyondCapacityReturnsToZero is the literal A-01 burst: ten times the
// capacity of short flows, each one ESTABLISHED and then closed immediately, in batches that fit
// under the budget. The table and the goroutines must be back at zero after every batch, and the
// total number of flows carried is an order of magnitude past the configured capacity.
func TestA01ShortFlowChurnBeyondCapacityReturnsToZero(t *testing.T) {
	const (
		capacity = 8
		batch    = capacity
		batches  = 10
		total    = batch * batches
	)
	handler := &a01FlowHandler{}
	peer := newA01Peer(t, handler, capacity)

	baselineDispatched := TCPDispatcherStats().TCPAccepted
	baselineGoroutines := a01GoroutineBaseline()

	for round := range batches {
		first := round * batch
		syns := make([][]byte, 0, batch)
		for index := range batch {
			syns = append(syns, a01TCPPacket(a01BasePort+uint16(first+index), a01ClientISN, 0, header.TCPFlagSyn))
		}
		peer.writeAll(t, syns)
		peer.waitIdle(t)
		peer.waitAccepted(t, int64(first+batch))
		if got := peer.handler.accepted.Load(); got != int64(first+batch) {
			t.Fatalf("round %d: accepted %d flows, want %d", round, got, first+batch)
		}
		if got := peer.flowCount(); got != batch {
			t.Fatalf("round %d: flow table holds %d entries, want %d", round, got, batch)
		}

		live := peer.liveFlows()
		peer.establish(t, live, int64(first+batch))
		ports := make([]uint16, 0, batch)
		for index := range batch {
			ports = append(ports, a01BasePort+uint16(first+index))
		}
		peer.reset(t, ports)
		peer.waitFlowCount(t, 0)
		peer.waitDispatchers(t, 0)
	}
	peer.waitIdle(t)

	if got := peer.handler.established.Load(); got != total {
		t.Fatalf("%d of %d short flows were established", got, total)
	}
	if got := peer.handler.handshakeFailed.Load(); got != 0 {
		t.Fatalf("%d short flows failed their handshake; the churn stays under the budget", got)
	}
	if got := TCPDispatcherStats().TCPAccepted - baselineDispatched; got != total {
		t.Fatalf("dispatcher accepted delta is %d, want %d", got, total)
	}
	if got := peer.flowCount(); got != 0 {
		t.Fatalf("flow table still holds %d entries", got)
	}
	deadline := time.Now().Add(5 * time.Second)
	for runtime.NumGoroutine() > baselineGoroutines+8 {
		if time.Now().After(deadline) {
			t.Fatalf("goroutines did not fall back: %d before, %d after %d short flows through a cap of %d",
				baselineGoroutines, runtime.NumGoroutine(), total, capacity)
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Logf("A-01 churn leg: capacity=%d batches=%dx%d total=%d established=%d failed=%d end=%d dispatchers=%d goroutines=%d->%d",
		capacity, batches, batch, total, handler.established.Load(), handler.handshakeFailed.Load(),
		peer.flowCount(), TCPDispatcherStats().TCPActive, baselineGoroutines, runtime.NumGoroutine())
}

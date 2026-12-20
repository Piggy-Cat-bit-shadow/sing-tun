package tun

// Round 24 resource pressure probes.
//
// These are measurements with a final-watermark oracle, not performance gates: every test
// drives the production path (real Go engine over a MemoryTun, real UDPNat, real
// fragmentTable, the real read-window state machine) and logs what it observed. The
// assertions are only "the watermark returns to where it started" and "the table actually
// shrank" - not wall-clock budgets, which would turn a busy host into a failure.

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// round24MixedHandler is a01FlowHandler with the hold applied only to the long-lived
// source ports: the short flows must complete and return immediately.
type round24MixedHandler struct {
	hold            <-chan struct{}
	longPorts       func(uint16) bool
	accepted        atomic.Int64
	established     atomic.Int64
	handshakeFailed atomic.Int64
	returned        atomic.Int64
}

func (h *round24MixedHandler) JudgeFlow(uint8, netip.AddrPort, netip.AddrPort, []byte) FlowVerdict {
	return FlowVerdict{Action: ActionAccept}
}

func (h *round24MixedHandler) NewDNSPacket([]byte, M.Socksaddr, M.Socksaddr, N.PacketWriter) {}

func (h *round24MixedHandler) NewConnectionEx(_ context.Context, conn net.Conn, source M.Socksaddr, _ M.Socksaddr, _ N.CloseHandlerFunc) {
	h.accepted.Add(1)
	if goConn, isGoConn := conn.(*GoConn); isGoConn {
		if err := goConn.HandshakeSuccess(); err == nil {
			h.established.Add(1)
			if h.longPorts(source.Port) {
				<-h.hold
			}
		} else {
			h.handshakeFailed.Add(1)
		}
		_ = goConn.Close()
	}
	h.returned.Add(1)
}

func (h *round24MixedHandler) NewPacketConnectionEx(_ context.Context, conn N.PacketConn, _ M.Socksaddr, _ M.Socksaddr, _ N.CloseHandlerFunc) {
	_ = conn.Close()
}

type round24MixedPeer struct {
	device  *MemoryTun
	stack   *Go
	handler *round24MixedHandler
}

func newRound24MixedPeer(t *testing.T, handler *round24MixedHandler, capacity int) *round24MixedPeer {
	t.Helper()
	peer := &round24MixedPeer{handler: handler}
	device := NewMemoryTun(MemoryTunOptions{MTU: 1500, Outbound: func(packets []*buf.Buffer) {
		buf.ReleaseMulti(packets)
	}})
	peer.device = device
	stack, err := NewGo(StackOptions{
		Context: context.Background(),
		Tun:     device,
		TunOptions: Options{
			Name:                      "round24-long-short",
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
	stack.engines[0].flowCapacity = capacity
	t.Cleanup(func() {
		_ = stack.Close()
		_ = device.Close()
	})
	peer.stack = stack
	return peer
}

func (p *round24MixedPeer) writeAll(t *testing.T, packets [][]byte) {
	t.Helper()
	for len(packets) > 0 {
		chunk := packets[:min(len(packets), 128)]
		if err := p.device.WaitWritePackets(chunk); err != nil {
			t.Fatalf("inject: %v", err)
		}
		packets = packets[len(chunk):]
	}
}

func (p *round24MixedPeer) waitIdle(t *testing.T) {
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

func (p *round24MixedPeer) flowCount() int {
	p.stack.directory.access.RLock()
	defer p.stack.directory.access.RUnlock()
	return len(p.stack.directory.flows)
}

func (p *round24MixedPeer) liveFlows() map[flowKey]*GoConn {
	p.stack.directory.access.RLock()
	defer p.stack.directory.access.RUnlock()
	live := make(map[flowKey]*GoConn, len(p.stack.directory.flows))
	for key, conn := range p.stack.directory.flows {
		live[key] = conn
	}
	return live
}

func (p *round24MixedPeer) waitFlowCount(t *testing.T, want int) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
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

func (p *round24MixedPeer) waitAccepted(t *testing.T, want int64) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for p.handler.accepted.Load() != want {
		if time.Now().After(deadline) {
			t.Fatalf("accepted %d flows, want %d", p.handler.accepted.Load(), want)
		}
		time.Sleep(time.Millisecond)
	}
}

func (p *round24MixedPeer) waitDispatchers(t *testing.T, want int64) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for TCPDispatcherStats().TCPActive != want {
		if time.Now().After(deadline) {
			t.Fatalf("%d dispatcher calls in flight, want %d", TCPDispatcherStats().TCPActive, want)
		}
		time.Sleep(time.Millisecond)
	}
}

func (p *round24MixedPeer) establish(t *testing.T, flows map[flowKey]*GoConn, wantTotal int64) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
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

func (p *round24MixedPeer) reset(t *testing.T, ports []uint16) {
	t.Helper()
	packets := make([][]byte, 0, len(ports))
	for _, port := range ports {
		packets = append(packets, a01TCPPacket(port, a01ClientISN+1, 0, header.TCPFlagRst))
	}
	p.writeAll(t, packets)
}

// TestRound24PressureTCPFlowChurn is the "tens of thousands of TCP flows" leg: each flow
// is established through the real SYN path, acknowledged, and reset. Capacity is raised
// from the A01 default (8) so 1024 flows fit per round without eviction being the
// reclaim mechanism. The flow table must be empty, the engine idle and the goroutine
// count back at baseline after the churn. It also observes the flow-map high-water
// shrink: the peak bucket array must actually be handed back once the table drains.
// That rebuild may legitimately happen mid-drain (at most a quarter of the peak), in
// which case the small rebuilt map keeps a high-water below flowTableRebuildFloor and the
// hysteresis design does not rebuild it again - see the assertion after the churn.
func TestRound24PressureTCPFlowChurn(t *testing.T) {
	if testing.Short() {
		t.Skip("20x1024 established short TCP flows")
	}
	const (
		capacity = 1024
		// flowHoldCapacity is 512: a stage holding more than that many packets awaiting
		// asynchronous judgement drops the surplus SYN by design (TestA01 documents the
		// stage budget). Keep each round at the budget so this probe measures flow-table
		// reclaim, not the deliberate judgement-overload drop.
		half   = 512
		batch  = 2 * half
		rounds = 30
	)
	handler := &a01FlowHandler{}
	peer := newA01Peer(t, handler, capacity)
	baselineGoroutines := a01GoroutineBaseline()
	baselineDispatched := TCPDispatcherStats().TCPAccepted
	start := time.Now()

	peakHighWater := 0
	for round := 0; round < rounds; round++ {
		first := round * batch
		for part := 0; part < 2; part++ {
			syns := make([][]byte, 0, half)
			for index := 0; index < half; index++ {
				syns = append(syns, a01TCPPacket(a01BasePort+uint16(first+part*half+index), a01ClientISN, 0, header.TCPFlagSyn))
			}
			peer.writeAll(t, syns)
			peer.waitIdle(t)
			peer.waitAccepted(t, int64(first+part*half+half))
		}
		live := peer.liveFlows()
		if len(live) != batch {
			t.Fatalf("round %d: %d flows reached the table, want %d", round, len(live), batch)
		}
		peer.establish(t, live, int64(first+batch))
		ports := make([]uint16, 0, batch)
		for index := 0; index < batch; index++ {
			ports = append(ports, a01BasePort+uint16(first+index))
		}
		peer.reset(t, ports)
		peer.waitFlowCount(t, 0)
		peer.waitDispatchers(t, 0)
		peer.stack.directory.access.RLock()
		if hw := peer.stack.directory.flowsHighWater; hw > peakHighWater {
			peakHighWater = hw
		}
		peer.stack.directory.access.RUnlock()
	}
	peer.waitIdle(t)
	elapsed := time.Since(start)

	if got := peer.handler.established.Load(); got != int64(rounds*batch) {
		t.Fatalf("established %d of %d flows", got, rounds*batch)
	}
	if got := peer.handler.handshakeFailed.Load(); got != 0 {
		t.Fatalf("%d flows failed their handshake", got)
	}
	if got := TCPDispatcherStats().TCPAccepted - baselineDispatched; got != uint64(rounds*batch) {
		t.Fatalf("dispatcher accepted delta %d, want %d", got, rounds*batch)
	}
	if got := peer.flowCount(); got != 0 {
		t.Fatalf("flow table still holds %d entries", got)
	}
	if peakHighWater < flowTableRebuildFloor {
		t.Fatalf("flow high-water %d never reached the rebuild floor; shrink was not exercised", peakHighWater)
	}
	// A rebuild happens at the first load-window boundary (updateLoad) where the table is at
	// most a quarter of its high-water. Under -race that boundary can fall mid-drain: the
	// rebuild then leaves flowsHighWater at the surviving count (observed 52/112/161), which
	// is below flowTableRebuildFloor; by the hysteresis design ("a small table is never
	// rebuilt") that small map is not rebuilt again to zero. Demanding flowsHighWater == 0
	// therefore asserted a single rebuild landing exactly at an empty table - not the
	// contract. Assert instead that the peak was actually handed back: highWater was reset
	// by a rebuild to at most peak/ratio (without a rebuild it stays at peakHighWater), and
	// the live table is empty.
	waitForCondition(t, "the flow directory map to shrink below its rebuild ratio after the peak", 5*time.Second, func() bool {
		peer.stack.directory.access.RLock()
		defer peer.stack.directory.access.RUnlock()
		return len(peer.stack.directory.flows) == 0 && peer.stack.directory.flowsHighWater <= peakHighWater/flowTableRebuildRatio
	})
	peer.stack.directory.access.RLock()
	shrunkHighWater := peer.stack.directory.flowsHighWater
	peer.stack.directory.access.RUnlock()
	deadline := time.Now().Add(5 * time.Second)
	for runtime.NumGoroutine() > baselineGoroutines+8 {
		if time.Now().After(deadline) {
			t.Fatalf("goroutines did not fall back: %d before, %d after %d TCP flows", baselineGoroutines, runtime.NumGoroutine(), rounds*batch)
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Logf("TCP churn: flows=%d rounds=%d peakHighWater=%d shrunkTo=%d (ratio bound=%d floor=%d) elapsed=%s end flows=%d dispatchers=%d goroutines=%d->%d",
		rounds*batch, rounds, peakHighWater, shrunkHighWater, peakHighWater/flowTableRebuildRatio, flowTableRebuildFloor, elapsed.Round(time.Millisecond), peer.flowCount(), TCPDispatcherStats().TCPActive, baselineGoroutines, runtime.NumGoroutine())
}

// TestRound24FlowHighWaterHysteresisAfterIntermediateShrink pins the behaviour that made
// the churn oracle above flaky under -race: once a rebuild lands while the table is at
// most a quarter of its high-water, flowsHighWater becomes that (small) surviving count.
// It is then below flowTableRebuildFloor and the existing hysteresis contract refuses
// further rebuilds of the small map - even after the last entry is removed. The peak
// bucket array was already handed back by the first rebuild; only the final zero is not
// promised. This is deterministic (same white-box style as flow_directory_high_water_test).
func TestRound24FlowHighWaterHysteresisAfterIntermediateShrink(t *testing.T) {
	directory := newTestFlowDirectory()
	fillFlowDirectory(directory, flowTableRebuildFloor)
	keep := flowTableRebuildFloor / flowTableRebuildRatio / 2
	drainFlowsTo(directory, keep)
	directory.access.Lock()
	rebuilt := directory.rebuildFlowsLocked()
	directory.access.Unlock()
	if rebuilt == nil {
		t.Fatalf("a %d-entry table at %d entries was not rebuilt", flowTableRebuildFloor, keep)
	}
	if got := directory.flowsHighWater; got != keep {
		t.Fatalf("highWater after the intermediate rebuild = %d, want %d", got, keep)
	}
	if keep >= flowTableRebuildFloor {
		t.Fatalf("fixture keep=%d is not below the floor %d", keep, flowTableRebuildFloor)
	}
	drainFlowsTo(directory, 0)
	directory.access.Lock()
	rebuilt = directory.rebuildFlowsLocked()
	directory.access.Unlock()
	if rebuilt != nil {
		t.Fatal("the small rebuilt map was rebuilt again below the rebuild floor")
	}
	if got := directory.flowsHighWater; got != keep {
		t.Fatalf("highWater after draining to zero = %d, want the small %d (floor %d)", got, keep, flowTableRebuildFloor)
	}
	t.Logf("flow high-water hysteresis: peak=%d intermediateRebuild=%d afterDrainTo0=%d (floor=%d)",
		flowTableRebuildFloor, keep, directory.flowsHighWater, flowTableRebuildFloor)
}

// TestRound24PressureUDPFlowChurn is the UDP leg: 20,000 distinct UDP sessions through
// the real UDPNat are opened, one datagram each, and closed in batches with Purge. The
// session table must be empty between batches and at the end, every started handler must
// have ended, and the goroutines must fall back.
func TestRound24PressureUDPFlowChurn(t *testing.T) {
	if testing.Short() {
		t.Skip("20000 UDP sessions")
	}
	const (
		maxSize = 1024
		flows   = 50000
		batch   = 10000
	)
	handler := &natStressHandler{}
	nat, upstream, prepared := newStressNAT(t, maxSize, handler)
	baselineGoroutines := runtime.NumGoroutine()
	start := time.Now()

	for flow := 0; flow < flows; flow++ {
		packetTo(nat, uint16(1024+flow), "203.0.113.1:443")
		if (flow+1)%batch == 0 || flow == flows-1 {
			nat.Purge()
			want := int64((flow/batch + 1) * batch)
			if flow == flows-1 {
				want = flows
			}
			waitForStress(t, func() bool { return handler.live.Load() == 0 }, "every UDP batch handler to unwind after Purge")
			waitForStress(t, func() bool { return handler.closed.Load() == want }, "every closed UDP flow to be counted")
			if got := nat.cache.Len(); got != 0 {
				t.Fatalf("after Purge at flow %d the UDP session table holds %d entries", flow, got)
			}
		}
	}
	waitForStress(t, func() bool { return handler.created() == flows }, "every UDP flow to reach the handler")
	elapsed := time.Since(start)
	if got := int(prepared.Load()); got != flows {
		t.Fatalf("prepare called %d times for %d flows", got, flows)
	}
	if created, closed := handler.created(), int(handler.closed.Load()); created != closed {
		t.Fatalf("%d UDP handlers started but %d ended", created, closed)
	}
	if live := handler.live.Load(); live != 0 {
		t.Fatalf("%d UDP handlers still live", live)
	}
	if closed := upstream.closed.Load(); closed == 0 {
		t.Fatal("no UDP upstream was closed")
	}
	if got := nat.cache.Len(); got != 0 {
		t.Fatalf("final UDP session table holds %d entries", got)
	}
	if err := nat.Close(); err != nil {
		t.Fatalf("UDP NAT Close: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for runtime.NumGoroutine() > baselineGoroutines+8 {
		if time.Now().After(deadline) {
			t.Fatalf("goroutines did not fall back: %d before, %d after %d UDP flows", baselineGoroutines, runtime.NumGoroutine(), flows)
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Logf("UDP churn: flows=%d created=%d closed=%d packets=%d elapsed=%s goroutines=%d->%d",
		flows, handler.created(), handler.closed.Load(), handler.packets.Load(), elapsed.Round(time.Millisecond), baselineGoroutines, runtime.NumGoroutine())
}

// TestRound24PressureLongLivedPlusShortFlows keeps four connections established (the
// handler holds them) while 12 rounds of 1020 short flows come and go. The long flows
// must never be evicted by a short burst, the short ones must all leave, and once the
// table drains below a quarter of its peak the bucket array must shrink around the four
// survivors. Releasing the long flows then empties the table.
func TestRound24PressureLongLivedPlusShortFlows(t *testing.T) {
	if testing.Short() {
		t.Skip("4 long-lived + 12x1020 short TCP flows")
	}
	const (
		capacity   = 1024
		shortBatch = capacity - 4
		rounds     = 12
		longCount  = 4
	)
	hold := make(chan struct{})
	handler := &round24MixedHandler{hold: hold, longPorts: func(port uint16) bool { return port >= 30000 && port <= 30003 }}
	peer := newRound24MixedPeer(t, handler, capacity)
	longPorts := []uint16{30000, 30001, 30002, 30003}
	syns := make([][]byte, 0, longCount)
	for _, port := range longPorts {
		syns = append(syns, a01TCPPacket(port, a01ClientISN, 0, header.TCPFlagSyn))
	}
	peer.writeAll(t, syns)
	peer.waitIdle(t)
	peer.waitAccepted(t, longCount)
	peer.establish(t, peer.liveFlows(), longCount)
	if got := peer.flowCount(); got != longCount {
		t.Fatalf("long-lived flows in table = %d, want %d", got, longCount)
	}

	establishedShort := int64(0)
	for round := 0; round < rounds; round++ {
		base := uint16(31000 + round*shortBatch)
		syns := make([][]byte, 0, shortBatch)
		for index := 0; index < shortBatch; index++ {
			syns = append(syns, a01TCPPacket(base+uint16(index), a01ClientISN, 0, header.TCPFlagSyn))
		}
		peer.writeAll(t, syns)
		peer.waitIdle(t)
		peer.waitAccepted(t, int64(longCount)+int64(round+1)*shortBatch)
		live := peer.liveFlows()
		if len(live) != capacity {
			t.Fatalf("round %d: table holds %d, want %d (4 long + %d short)", round, len(live), capacity, shortBatch)
		}
		peer.establish(t, live, int64(longCount)+int64(round+1)*shortBatch)
		establishedShort += shortBatch
		ports := make([]uint16, 0, shortBatch)
		for index := 0; index < shortBatch; index++ {
			ports = append(ports, base+uint16(index))
		}
		peer.reset(t, ports)
		peer.waitFlowCount(t, longCount)
		peer.waitDispatchers(t, longCount)
	}
	// The four long-lived flows still exist, every short flow is gone, and the table has
	// shrunk its high-water around the survivors. The rebuild may land at any length at
	// most a quarter of the peak (4..256): once flowsHighWater drops below the rebuild
	// floor the small rebuilt map is not rebuilt again (hysteresis), so final high-water
	// need not be exactly 4. What must hold is that a rebuild happened (it is <= peak/4,
	// not the peak 1024) and the live table is exactly the four long-lived flows.
	if got := peer.flowCount(); got != longCount {
		t.Fatalf("after short churn the table holds %d flows, want the %d long-lived", got, longCount)
	}
	waitForCondition(t, "the flow table to shrink around the long-lived survivors", 5*time.Second, func() bool {
		peer.stack.directory.access.RLock()
		defer peer.stack.directory.access.RUnlock()
		highWater := peer.stack.directory.flowsHighWater
		return len(peer.stack.directory.flows) == longCount &&
			highWater >= longCount && highWater <= capacity/flowTableRebuildRatio
	})
	peer.stack.directory.access.RLock()
	shrunkHighWater := peer.stack.directory.flowsHighWater
	peer.stack.directory.access.RUnlock()
	close(hold)
	peer.reset(t, longPorts)
	peer.waitFlowCount(t, 0)
	deadline := time.Now().Add(5 * time.Second)
	for runtime.NumGoroutine() > a01GoroutineBaseline()+8 {
		if time.Now().After(deadline) {
			t.Fatal("goroutines did not fall back after the long-lived flows closed")
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Logf("long+short: long=%d shortPerRound=%d rounds=%d establishedShort=%d peakHighWaterShrunkTo=%d (ratio bound=%d) flows=%d dispatchers=%d",
		longCount, shortBatch, rounds, establishedShort, shrunkHighWater, capacity/flowTableRebuildRatio, peer.flowCount(), TCPDispatcherStats().TCPActive)
}

// TestRound24PressureRepeatedEngineLifecycle creates and closes a MemoryTun, a
// caller-owned OutboundQueue and a full Go engine 100 times. Each iteration also
// submits one datagram through the caller queue and one TCP SYN through the device.
// After the loop the goroutine count, the device byte total and the flow tables must be
// back to where they started.
func TestRound24PressureRepeatedEngineLifecycle(t *testing.T) {
	if testing.Short() {
		t.Skip("100 engine lifecycles")
	}
	baselineGoroutines := a01GoroutineBaseline()
	for iteration := 0; iteration < 100; iteration++ {
		device := NewMemoryTun(MemoryTunOptions{MTU: 1500, Outbound: func(packets []*buf.Buffer) { buf.ReleaseMulti(packets) }})
		extra := device.NewOutboundQueue(func(packets []*buf.Buffer) { buf.ReleaseMulti(packets) })
		extraPacket := buf.NewSize(96)
		extraPacket.Write(make([]byte, 96))
		extra.WriteBuffers([]*buf.Buffer{extraPacket})
		handler := &a01FlowHandler{}
		stack, err := NewGo(StackOptions{
			Context: context.Background(),
			Tun:     device,
			TunOptions: Options{
				Name:                      "round24-lifecycle",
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
			t.Fatalf("iteration %d NewGo: %v", iteration, err)
		}
		if err := stack.Start(); err != nil {
			t.Fatalf("iteration %d Start: %v", iteration, err)
		}
		if err := device.WaitWritePackets([][]byte{a01TCPPacket(a01BasePort+uint16(iteration), a01ClientISN, 0, header.TCPFlagSyn)}); err != nil {
			t.Fatalf("iteration %d inject: %v", iteration, err)
		}
		deadline := time.Now().Add(5 * time.Second)
		for handler.accepted.Load() != 1 {
			if time.Now().After(deadline) {
				t.Fatalf("iteration %d: SYN was never dispatched", iteration)
			}
			time.Sleep(time.Millisecond)
		}
		if err := stack.Close(); err != nil {
			t.Fatalf("iteration %d stack Close: %v", iteration, err)
		}
		if err := extra.Close(); err != nil {
			t.Fatalf("iteration %d queue Close: %v", iteration, err)
		}
		if err := device.Close(); err != nil {
			t.Fatalf("iteration %d device Close: %v", iteration, err)
		}
		if got := device.QueuedBytes(); got != 0 {
			t.Fatalf("iteration %d: device queued bytes %d after Close", iteration, got)
		}
		if got := device.queueCountForTest(); got != 0 {
			t.Fatalf("iteration %d: %d queues still registered after Close", iteration, got)
		}
	}
	deadline := time.Now().Add(10 * time.Second)
	for runtime.NumGoroutine() > baselineGoroutines+8 {
		if time.Now().After(deadline) {
			t.Fatalf("goroutines did not fall back: %d before, %d after 100 lifecycles", baselineGoroutines, runtime.NumGoroutine())
		}
		time.Sleep(2 * time.Millisecond)
	}
	runtime.GC()
	var stats runtime.MemStats
	runtime.ReadMemStats(&stats)
	t.Logf("lifecycle: iterations=100 goroutines=%d->%d heapAlloc=%d", baselineGoroutines, runtime.NumGoroutine(), stats.HeapAlloc)
}

// TestRound24PressureReadPoolReclaimsUnderSteadyTraffic drives the window state machine
// through the controlled platform IO while frames keep arriving. Under memory pressure
// every settlement must return the slots (the pool must not be pinned by the traffic).
func TestRound24PressureReadPoolReclaimsUnderSteadyTraffic(t *testing.T) {
	var pressure atomic.Int32
	fixture := newEnginePoolFixture(t, func() MemoryPressure { return MemoryPressure(pressure.Load()) })

	for range 512 {
		fixture.io.inject(poolPacket(64))
	}
	grown := fixture.waitSettle(t)
	if grown.target <= goReadBatchFloor {
		t.Fatalf("the burst only grew the read pool to %d (floor %d)", grown.target, goReadBatchFloor)
	}
	// Drop any settlements that queued while the burst was still being counted, so the one
	// this phase accepts is one decided after the pressure was published.
drainSettlements:
	for {
		select {
		case <-fixture.settles:
		default:
			break drainSettlements
		}
	}
	materializedBefore, releasedBefore := fixture.io.slots.snapshot()

	pressure.Store(int32(MemoryPressureWarning))
	deadline := time.Now().Add(10 * time.Second)
	for {
		for range 16 {
			fixture.io.inject(poolPacket(64))
		}
		select {
		case settlement := <-fixture.settles:
			// Only a window that actually carried frames is evidence about pressure with
			// traffic flowing: an empty window settles to the floor on its own (and is a
			// no-op release when the previous settlement already returned the slots).
			if settlement.target == goReadBatchFloor && settlement.frames > 0 {
				materialized, released := fixture.io.slots.snapshot()
				if released <= releasedBefore {
					t.Fatalf("pressure settlement did not release slots: released %d -> %d (materialized %d -> %d) settlement frames=%d target=%d", releasedBefore, released, materializedBefore, materialized, settlement.frames, settlement.target)
				}
				t.Logf("steady traffic with pressure: grew to %d (frames=%d), settled to %d (frames=%d), slots materialized %d->%d released %d->%d",
					grown.target, grown.frames, settlement.target, settlement.frames, materializedBefore, materialized, releasedBefore, released)
				goto growBack
			}
		case <-time.After(100 * time.Millisecond):
		}
		if time.Now().After(deadline) {
			t.Fatal("the pool never settled to the floor under pressure while traffic continued")
		}
	}
growBack:
	pressure.Store(int32(MemoryPressureNone))
	deadline = time.Now().Add(10 * time.Second)
	for {
		for range 16 {
			fixture.io.inject(poolPacket(64))
		}
		select {
		case settlement := <-fixture.settles:
			if settlement.target > goReadBatchFloor {
				t.Logf("after pressure cleared the pool grew again to %d (frames=%d)", settlement.target, settlement.frames)
				return
			}
		case <-time.After(100 * time.Millisecond):
		}
		if time.Now().After(deadline) {
			t.Fatal("the pool did not grow back after the pressure cleared")
		}
	}
}

// TestRound24PressureFragmentsShrink builds the real fragmentTable to a peak beyond the
// shared mapShrinkThreshold and then completes the datagrams. The map must be rebuilt
// (peak resets to the live count) rather than pinning its peak bucket array. It then
// fills and drains a second time to pin the hysteresis (a single shrink must not turn the
// table into a rebuild-every-insert map).
func TestRound24PressureFragmentsShrink(t *testing.T) {
	table := &fragmentTable{entries: make(map[fragmentKey]*fragmentEntry)}
	now := int64(1000)
	peak := mapShrinkThreshold + mapShrinkRatio*16
	flow := new(forwardFlow)
	for index := 0; index < peak; index++ {
		key := fragmentKey{user: "round24", id: uint32(index + 1)}
		table.insert(key, flow, nil, 8, now)
	}
	if len(table.entries) != peak || table.peak != peak {
		t.Fatalf("after the first fragments: entries=%d peak=%d, want %d", len(table.entries), table.peak, peak)
	}
	for index := 0; index < peak; index++ {
		key := fragmentKey{user: "round24", id: uint32(index + 1)}
		if table.lookup(key, fragmentInfo{offset: 8, payload: make([]byte, 8), more: false}, now) == nil {
			t.Fatalf("fragment %d did not match its first fragment", index)
		}
	}
	if len(table.entries) != 0 {
		t.Fatalf("completed fragments left %d entries", len(table.entries))
	}
	keep := peak / mapShrinkRatio
	if table.peak != keep {
		t.Fatalf("fragment table peak %d after every datagram completed, want the rebuilt height %d", table.peak, keep)
	}
	// Partial drain: keep exactly peak/4 entries alive; the map must shrink to that height
	// while every live entry survives.
	for index := 0; index < peak; index++ {
		table.insert(fragmentKey{id: uint32(index + 1)}, flow, nil, 8, now)
	}
	for index := 0; index < peak-keep; index++ {
		table.remove(fragmentKey{id: uint32(index + 1)})
	}
	if len(table.entries) != keep {
		t.Fatalf("table holds %d entries after partial drain, want %d", len(table.entries), keep)
	}
	if table.peak != keep {
		t.Fatalf("table peak %d after shrinking at peak/4, want the live %d", table.peak, keep)
	}
	for index := peak - keep; index < peak; index++ {
		if table.entries[fragmentKey{id: uint32(index + 1)}] == nil {
			t.Fatalf("live entry %d was lost by the shrink", index)
		}
	}
	t.Logf("fragment table: peak=%d completed->peak=%d partial-drain-keep=%d peakAfterShrink=%d", peak, keep, keep, table.peak)
}

var _ = fmt.Sprintf

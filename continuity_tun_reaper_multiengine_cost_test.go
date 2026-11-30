package tun

// The multi-engine half of the C2 reaper-cost acceptance.
//
// The single-engine cost test (TestGoDyingReapBlockedCost) proves the retry wakes one engine about
// once per second and does not scale with the number of blocked connections on that engine. The
// C2 audit also asked whether the cost scales with the number of ENGINES: every engine owns its own
// wheel node and its own dying list, so N engines with blocked teardowns should cost N wakes per
// second (not one, and not N per connection), with the same bounded CPU.
//
// # Why the blocked flows are injected instead of handshaken
//
// MemoryTun is a single-queue device by construction: its wake token is consumed by one engine, so
// a packet's owner engine is not selectable from a test. Rather than replace the data plane with a
// fake, this test drives the production close path for a minimal GoConn on each engine
// (initialize + Close: the engine detaches it and puts it on its dying list), then blocks exactly
// the way a real slow user read does - by holding readAccess - which is the same blocker class the
// single-engine test gets from a real handshake. The measurement is therefore the reaper's real
// wake and scan cost per engine, and the data-plane cost of multi-queue routing stays out of it.

import (
	"context"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
)

// newMultiEngineReaperPeer builds the same stack as newReaperPeer, but with engineCount memory
// queues so the stack runs engineCount engines.
func newMultiEngineReaperPeer(t *testing.T, engineCount int) *continuityPeer {
	t.Helper()
	peer := &continuityPeer{
		outbound: make(chan []byte, 8192),
		accepted: make(chan *GoConn, 32),
	}
	device := NewMemoryTun(MemoryTunOptions{MTU: 1500, Outbound: func(packets []*buf.Buffer) {
		for _, packet := range packets {
			select {
			case peer.outbound <- append([]byte(nil), packet.Bytes()...):
			default:
			}
		}
		buf.ReleaseMulti(packets)
	}})
	peer.device = device
	stack, err := NewGo(StackOptions{
		Context: context.Background(),
		Tun:     device,
		TunOptions: Options{
			Name:                      "continuity-reaper-multi",
			MTU:                       1500,
			Inet4Address:              []netip.Prefix{netip.MustParsePrefix("172.19.0.1/30")},
			EXP_ExternalConfiguration: true,
			Logger:                    logger.NOP(),
		},
		Handler:     continuityHandler{accepted: peer.accepted},
		Logger:      logger.NOP(),
		UDPTimeout:  time.Minute,
		ICMPTimeout: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	// One platform queue per engine, as newGoPlatformQueues does on a multi-queue device.
	stack.queueFactory = func(current *Go) ([]goPlatformIO, error) {
		queues := make([]goPlatformIO, engineCount)
		for index := range queues {
			queues[index] = &goMemoryIO{
				stack:   current,
				tun:     device,
				handed:  make([]*buf.Buffer, 0, goReadBatch),
				blocked: make(map[*OutboundQueue]*goBlockedWriters),
			}
		}
		return queues, nil
	}
	if err = stack.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stack.Close() })
	peer.stack = stack
	return peer
}

// blockSyntheticDyingFlow creates a minimal established connection on engine, starts a user read
// (readAccess held, the blocker), closes it, and waits until the engine has detached it onto the
// dying list. The caller owns the readAccess unlock that ends the block.
func blockSyntheticDyingFlow(t *testing.T, engine *goEngine, index int) *GoConn {
	t.Helper()
	peerAddress := netip.AddrPortFrom(netip.MustParseAddr("172.19.0.2"), uint16(50000+index))
	localAddress := netip.MustParseAddrPort(continuityServer)
	conn := new(GoConn)
	conn.initialize(engine,
		flowKey{protocol: uint8(header.TCPProtocolNumber), source: peerAddress, destination: localAddress},
		M.SocksaddrFromNetIP(peerAddress), M.SocksaddrFromNetIP(localAddress),
	)
	conn.state = goTCPEstablished
	conn.phase = goPhaseEstablished
	conn.ipVersion = 4
	conn.sendISN = 1000
	// An abortive close (linger 0) is what puts the flow on the dying list instead of sending a
	// graceful FIN and staying live; the block is the held user read that follows.
	conn.linger = 0
	conn.readAccess.Lock()
	if err := conn.Close(); err != nil {
		conn.readAccess.Unlock()
		t.Fatalf("closing a synthetic flow failed: %v", err)
	}
	// MemoryTun has ONE wake token shared by every queue, so a control message posted to this
	// engine can wake a sibling instead (a real multi-queue device wakes the owning queue). Keep
	// nudging until the owning engine runs and detaches the flow; this is a fixture limitation,
	// not a production path.
	deadline := time.Now().Add(5 * time.Second)
	for {
		engine.platformIO.wake()
		conn.access.Lock()
		dead := conn.dead
		conn.access.Unlock()
		if dead {
			return conn
		}
		if time.Now().After(deadline) {
			conn.readAccess.Unlock()
			t.Fatal("the synthetic flow was never detached onto the dying list")
		}
		time.Sleep(time.Millisecond)
	}
}

// TestGoDyingReapMultiEngineBlockedCost measures the price of long-blocked teardowns spread over
// several engines: one reaper wake per second per engine, no scaling with the number of blocked
// connections, bounded CPU, and no wake storm after the blockers clear.
func TestGoDyingReapMultiEngineBlockedCost(t *testing.T) {
	if testing.Short() {
		t.Skip("60 s window")
	}
	const (
		engineCount   = 2
		perEngine     = 8
		measureWindow = 60 * time.Second
	)

	var wakes atomic.Int64
	goDyingReapWake = func() { wakes.Add(1) }
	t.Cleanup(func() { goDyingReapWake = nil })

	peer := newMultiEngineReaperPeer(t, engineCount)
	if got := len(peer.stack.engines); got != engineCount {
		t.Fatalf("stack has %d engines, want %d", got, engineCount)
	}
	conns := make([]*GoConn, 0, engineCount*perEngine)
	for engineIndex, engine := range peer.stack.engines {
		for index := 0; index < perEngine; index++ {
			conns = append(conns, blockSyntheticDyingFlow(t, engine, engineIndex*perEngine+index))
		}
	}

	// Let the retry backoff reach its one second ceiling so the measurement does not include the
	// prompt first attempts.
	time.Sleep(1500 * time.Millisecond)
	for index, conn := range conns {
		if goConnReleased(conn) {
			t.Fatalf("blocked flow %d was reclaimed before the measurement started", index)
		}
	}

	wakes.Store(0)
	cpuStart := processCPUSeconds(t)
	nativeStart, nativeAvailable := nativeProcessCPUSeconds(t)
	start := time.Now()
	time.Sleep(measureWindow)
	elapsed := time.Since(start)
	fired := wakes.Load()
	cpu := processCPUSeconds(t) - cpuStart
	nativeCPU := time.Duration(0)
	if nativeAvailable {
		if after, ok := nativeProcessCPUSeconds(t); ok {
			nativeCPU = after - nativeStart
		}
	}
	rate := float64(fired) / elapsed.Seconds()
	t.Logf("MEASURED multi-engine: engines=%d connections=%d window=%v reaper_wakes=%d wake_rate=%.3f/s cpu=%v (%.3f%% of one core) native_cpu=%v native_available=%t",
		engineCount, len(conns), elapsed.Round(time.Millisecond), fired, rate,
		cpu.Round(time.Millisecond), 100*cpu.Seconds()/elapsed.Seconds(),
		nativeCPU.Round(time.Millisecond), nativeAvailable)

	// One wake per second PER ENGINE, with a small allowance for the first and last partial second.
	expectedPerEngine := int64(elapsed / time.Second)
	if limit := int64(engineCount) * (expectedPerEngine + 5); fired > limit {
		t.Fatalf("the blocked teardown woke %d times in %v (%.2f/s), want at most %d (%d engines x ~1/s)",
			fired, elapsed.Round(time.Millisecond), rate, limit, engineCount)
	}
	if floor := int64(engineCount) * (expectedPerEngine - 5); fired < floor {
		t.Fatalf("only %d wakes in %v, want at least %d: every blocked engine must keep retrying",
			fired, elapsed.Round(time.Millisecond), floor)
	}
	// 0.5 s of CPU for the whole process in 60 s is well under 1% of one core; the measured value
	// is reported so a busy host is visible in the log.
	if cpu > 500*time.Millisecond {
		t.Fatalf("blocked teardowns on %d engines used %v of CPU in %v", engineCount, cpu.Round(time.Millisecond), elapsed.Round(time.Millisecond))
	}

	// Clearing the blockers must reclaim every blocked flow promptly; then the lists drain, the
	// nodes are cancelled, and the wakes stop.
	for _, conn := range conns {
		conn.readAccess.Unlock()
	}
	for index, conn := range conns {
		if !waitGoConnReleased(conn, 5*time.Second) {
			t.Fatalf("blocked flow %d was not reclaimed after its blocker cleared", index)
		}
	}
	settled := wakes.Load()
	time.Sleep(1500 * time.Millisecond)
	if extra := wakes.Load() - settled; extra > int64(engineCount) {
		t.Fatalf("the reaper kept waking engines (%d extra) after the dying lists drained", extra)
	}
}

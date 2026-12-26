package tun

import (
	"bytes"
	"fmt"
	"runtime/metrics"
	"sync/atomic"
	"testing"
	"time"
)

// TestGoDyingReapBlockedCost measures the price of a legitimately long blocked teardown:
// connections whose peer stopped acknowledging never finish reclaim while their user I/O
// is in flight, so the dying list stays non-empty for as long as the block lasts. The
// reaper must wake the engine at most about once per second, and the cost must not grow
// with the number of blocked connections on the same engine (one wheel node drives them
// all). The measurement runs 60 s per configuration, so the test is named *Cost* and
// skipped by the fast run.
func TestGoDyingReapBlockedCost(t *testing.T) {
	if testing.Short() {
		t.Skip("60 s per connection configuration")
	}
	const window = 60 * time.Second

	var wakes atomic.Int64
	goDyingReapWake = func() { wakes.Add(1) }
	// Registered before any stack exists, so it runs after every stack is closed.
	t.Cleanup(func() { goDyingReapWake = nil })

	wakesByConnections := make(map[int]int64)
	cpuByConnections := make(map[int]time.Duration)
	for _, connections := range []int{1, 8} {
		t.Run(fmt.Sprintf("connections=%d", connections), func(t *testing.T) {
			peer := newReaperPeer(t)
			gateway := peer.stack.engines[0]

			conns := make([]*GoConn, 0, connections)
			for index := 0; index < connections; index++ {
				port := uint16(44000 + index)
				conn := peer.establishOn(t, port)
				killWithReset(t, peer, conn, port)
				conns = append(conns, conn)
			}
			// Let the retry backoff reach its one second ceiling before measuring, so the
			// measurement does not include the prompt first attempts.
			time.Sleep(1500 * time.Millisecond)
			for _, conn := range conns {
				if goConnReleased(conn) {
					t.Fatal("a blocked flow was reclaimed before the measurement started")
				}
			}

			wakes.Store(0)
			cpuStart := processCPUSeconds(t)
			start := time.Now()
			time.Sleep(window)
			elapsed := time.Since(start)
			fired := wakes.Load()
			cpu := processCPUSeconds(t) - cpuStart
			rate := float64(fired) / elapsed.Seconds()
			t.Logf("MEASURED: connections=%d window=%v reaper_wakes=%d wake_rate=%.3f/s cpu=%v (%.3f%% of one core) parked_engine=%t",
				connections, elapsed.Round(time.Millisecond), fired, rate, cpu.Round(time.Millisecond),
				100*cpu.Seconds()/elapsed.Seconds(), gateway.engineState.Load() != goEngineRunning)

			// One wake per second, plus a small allowance for the first and last partial
			// second of the window.
			if limit := int64(elapsed/time.Second) + 5; fired > limit {
				t.Fatalf("the blocked teardown woke the engine %d times in %v (%.2f/s), want at most %d",
					fired, elapsed.Round(time.Millisecond), rate, limit)
			}
			if fired < int64(elapsed/time.Second)-5 {
				t.Fatalf("the reaper stopped retrying: only %d wakes in %v", fired, elapsed.Round(time.Millisecond))
			}
			// 0.5 s of CPU in 60 s is well under 1% of one core; the measured value is
			// reported above so a busy host is visible in the log.
			if cpu > 500*time.Millisecond {
				t.Fatalf("a blocked teardown used %v of CPU in %v", cpu, elapsed.Round(time.Millisecond))
			}

			// Clearing the blocker must reclaim every blocked flow promptly, and then the
			// list is empty: no more wakes.
			for index, conn := range conns {
				conn.readAccess.Unlock()
				// The RST flow retains its already-received tail as drainable
				// data. Consume that tail after clearing the read-lock blocker;
				// only then is the connection eligible for reclaim.
				tail := make([]byte, 512)
				n, err := conn.Read(tail)
				if err != nil || n != len(tail) {
					t.Fatalf("blocked flow %d tail: n=%d err=%v", index, n, err)
				}
				if !bytes.Equal(tail, continuityPayload(512, uint32(44000+index))) {
					t.Fatalf("blocked flow %d tail bytes differ", index)
				}
			}
			for index, conn := range conns {
				if !waitGoConnReleased(conn, 4*time.Second) {
					t.Fatalf("blocked flow %d was not reclaimed after its blocker cleared", index)
				}
			}
			settled := wakes.Load()
			time.Sleep(1500 * time.Millisecond)
			if extra := wakes.Load() - settled; extra > 1 {
				t.Fatalf("the reaper kept waking the engine (%d extra) after the dying list drained", extra)
			}

			wakesByConnections[connections] = fired
			cpuByConnections[connections] = cpu
		})
	}

	if wakesByConnections[8] > wakesByConnections[1]+2 {
		t.Fatalf("reaper wakes scaled with the number of blocked connections: %d vs %d",
			wakesByConnections[8], wakesByConnections[1])
	}
	if cpuByConnections[8] > cpuByConnections[1]+300*time.Millisecond {
		t.Fatalf("blocked teardown CPU scaled with the number of blocked connections: %v vs %v",
			cpuByConnections[8], cpuByConnections[1])
	}
}

// processCPUSeconds returns the CPU time consumed by the process so far.
func processCPUSeconds(t *testing.T) time.Duration {
	t.Helper()
	samples := []metrics.Sample{{Name: "/cpu/classes/total:cpu-seconds"}}
	metrics.Read(samples)
	if samples[0].Value.Kind() != metrics.KindFloat64 {
		t.Fatalf("runtime/metrics %s: unexpected kind %v", samples[0].Name, samples[0].Value.Kind())
	}
	return time.Duration(samples[0].Value.Float64() * float64(time.Second))
}

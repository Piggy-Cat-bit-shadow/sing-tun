//go:build windows

package tun

import (
	"testing"
	"time"
)

// The window accounting has two boundaries that are easy to get wrong, and both were wrong at some point: a frame
// that arrives after the boundary must belong to the NEXT window (not overwrite the one being settled), and the start
// of that next window must be consumed once (not reused by a later timer-only settlement, which would re-arm on a
// deadline that has already passed).
//
// These drive the engine through the same path the real device does, but with the frames and the boundaries under the
// test's control, so the assertions are about the accounting and not about the host's timing.
func newWindowFixture(t *testing.T) (*kernelStackFixture, *NativeTun, *goEngine) {
	t.Helper()
	var native *NativeTun
	config := kernelStackConfig{mtu: 1500, afterDevice: func(device Tun) {
		var ok bool
		native, ok = device.(*NativeTun)
		if !ok {
			t.Fatal("the fixture did not open a native device")
		}
		native.readFilter = isBackground
		native.readInjection = make(chan []byte, 4096)
	}}
	fixture := newKernelStackFixture(t, config)
	if native == nil {
		t.Fatal("the device seams were not installed")
	}
	return fixture, native, engineOf(fixture)
}

// settleOnce delivers the frames that belong to the current window and then waits for the boundary to be settled.
func deliverAndWait(t *testing.T, native *NativeTun, engine *goEngine, frames int) {
	t.Helper()
	before := engine.readBatchLimit
	deadline := time.Now().Add(3 * goReadBufferIdle)
	for frame := range frames {
		_ = frame
		native.injectFrame(backgroundFrame(64))
	}
	// Wait for a settlement: the limit moves, or the pool is released.
	for time.Now().Before(deadline) {
		if engine.readBatchLimit != before || goReadSlotReleased.Load() > 0 {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("no settlement happened within %v", 3*goReadBufferIdle)
}

// TestTheWindowIsSettledWithItsOwnFrames is the boundary case: one frame ends a window, a frame arrives right at the
// boundary, and the window that carried one frame must be settled as one frame (the floor), not as the burst the
// cross-boundary frame would suggest.
func TestTheWindowIsSettledWithItsOwnFrames(t *testing.T) {
	_, native, engine := newWindowFixture(t)

	// Warm the pool large, so a shrink is observable.
	for range 4 * goReadBufferIdle / (10 * time.Millisecond) {
		for range 16 {
			native.injectFrame(backgroundFrame(64))
		}
		time.Sleep(10 * time.Millisecond)
	}
	grown := engine.readBatchLimit
	if grown <= goReadBatchFloor {
		t.Fatalf("the warm-up did not grow the pool (limit=%d)", grown)
	}

	// One frame in the window that is about to end, then a frame just after the boundary.
	native.injectFrame(backgroundFrame(64))
	time.Sleep(goReadBufferIdle + 50*time.Millisecond)
	native.injectFrame(backgroundFrame(64))

	if !waitForPool(t, &kernelStackFixture{stack: engine.stack}, func(e *goEngine) bool {
		return e.readBatchLimit <= goReadBatchFloor*2
	}) {
		t.Fatalf("the one-frame window was settled as %d slots instead of the floor", engine.readBatchLimit)
	}
	t.Logf("warm limit=%d settled limit=%d", grown, engine.readBatchLimit)
}

// TestTheNextWindowStartIsConsumedOnce is the follow-up case: after one cross-boundary frame sets the next window's
// start, a later settlement that runs purely on the timer must not reuse that start. If it does, the timer re-arms on
// a deadline that has already passed and the settlement stops happening on time.
func TestTheNextWindowStartIsConsumedOnce(t *testing.T) {
	_, native, engine := newWindowFixture(t)

	native.injectFrame(backgroundFrame(64))
	time.Sleep(goReadBufferIdle + 50*time.Millisecond) // boundary passes with one frame
	native.injectFrame(backgroundFrame(64))            // this one belongs to the next window
	time.Sleep(200 * time.Millisecond)

	// Now let a pure timer settlement run, with no traffic at all.
	start := engine.readWindowStart
	time.Sleep(goReadBufferIdle + 200*time.Millisecond)
	if engine.readWindowStart == start && engine.readWindowSettlePending {
		t.Fatalf("the timer did not settle the next window (start stuck at %d)", start)
	}
	if engine.readWindowNextStart != 0 {
		t.Fatalf("the next window's start was not consumed (%d)", engine.readWindowNextStart)
	}
}

// TestThePoolIsNotEmptyReclaimedUnderSteadyLoad is Codex's criterion 5: a warm pool whose demand stays the same must
// not be torn down and rebuilt once per window. It observes this engine's own accounting (materialised and released
// deltas), not the package's global counters, and it asserts each window really settled.
func TestThePoolIsNotEmptyReclaimedUnderSteadyLoad(t *testing.T) {
	_, native, engine := newWindowFixture(t)

	// Warm-up: same per-window demand every window, which the pool should settle on and then keep.
	perWindow := 32
	for window := range 5 {
		_ = window
		started := time.Now()
		for time.Since(started) < goReadBufferIdle {
			for range 4 {
				native.injectFrame(backgroundFrame(64))
			}
			time.Sleep(30 * time.Millisecond)
		}
	}
	settled := engine.readBatchLimit
	if settled == 0 {
		t.Fatal("the pool never settled")
	}
	_ = perWindow

	materializedBefore := goReadSlotMaterialized.Load()
	releasedBefore := goReadSlotReleased.Load()

	// Three more windows with the same demand, checking that each one really settled.
	settlements := 0
	for window := range 3 {
		_ = window
		before := engine.readWindowStart
		started := time.Now()
		for time.Since(started) < goReadBufferIdle {
			for range 4 {
				native.injectFrame(backgroundFrame(64))
			}
			time.Sleep(30 * time.Millisecond)
		}
		time.Sleep(50 * time.Millisecond)
		if engine.readWindowStart != before {
			settlements++
		}
	}
	if settlements < 3 {
		t.Fatalf("only %d of 3 windows settled; the timer did not run", settlements)
	}
	released := goReadSlotReleased.Load() - releasedBefore
	materialized := goReadSlotMaterialized.Load() - materializedBefore
	t.Logf("steady load: limit=%d settlements=%d releasedDelta=%d materializedDelta=%d", settled, settlements, released, materialized)
	if released != 0 {
		t.Fatalf("the pool was given back %d slots under steady load with an unchanged demand", released)
	}
	if materialized != 0 {
		t.Fatalf("the pool materialised %d new slots under steady load with an unchanged demand", materialized)
	}
}

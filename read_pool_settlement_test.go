package tun

import (
	"context"
	"sync/atomic"
	"testing"

	"github.com/sagernet/sing/common/logger"
)

// The window accounting is a state machine over three fields and a pool, so the cheapest honest way to pin it is to
// drive it synchronously: set the window, call the settlement, assert what was applied. No goroutine, no timer, no
// device - which also means these cases cannot be flaky, and a merge gate can rely on them.
//
// The live end-to-end paths (a real Wintun device and the original batch-idle case) stay where they are; these two
// layers answer different questions: the live one asks "does the engine reclaim under real traffic", the synchronous
// one asks "does the accounting decide what we think it decides".

// newSynchronousEngine builds an engine WITHOUT starting it: the cases below drive its window accounting directly, and
// an engine goroutine running at the same time would both race and change the state under them.
func newSynchronousEngine(t *testing.T, pressure func() MemoryPressure) *goEngine {
	t.Helper()
	device := NewMemoryTun(MemoryTunOptions{MTU: 1500})
	t.Cleanup(func() { device.Close() })
	stack, err := NewGo(StackOptions{
		Context:        context.Background(),
		Tun:            device,
		TunOptions:     Options{MTU: 1500},
		Logger:         logger.NOP(),
		MemoryPressure: pressure,
	})
	if err != nil {
		t.Fatal(err)
	}
	return newGoEngine(stack, newControlledIO(stack, 1500, device), 1)
}

// TestTheSettlementAppliesTheWindowsOwnDemand pins the basic mapping from demand to pool size.
func TestTheSettlementAppliesTheWindowsOwnDemand(t *testing.T) {
	cases := []struct {
		name   string
		frames int
		want   int
	}{
		{"one frame settles at the floor", 1, goReadBatchFloor},
		{"nine frames settle at sixteen", 9, 16},
		{"sixty-four frames settle at the batch capacity", 64, goReadBatch},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			engine := newSynchronousEngine(t, nil)
			engine.readWindowStart = 1
			engine.readWindowFrames = testCase.frames
			engine.readBuffersHeld = true
			engine.readWindowSettlePending = true
			engine.settleReadWindowIfDue()
			if engine.readBatchLimit != testCase.want {
				t.Fatalf("the settlement applied %d, want %d", engine.readBatchLimit, testCase.want)
			}
		})
	}
}

// TestIdleReclaimDoesNotCancelThePendingSettlement is R59's first reverse case, synchronously: the idle path must not
// release the pool (which cancels the release node and drops the recorded demand); it must record that a settlement is
// due, and the settlement must then use the window's own frames.
func TestIdleReclaimDoesNotCancelThePendingSettlement(t *testing.T) {
	engine := newSynchronousEngine(t, nil)

	engine.readWindowStart = 1
	engine.readWindowFrames = 64
	engine.readBuffersHeld = true
	engine.idleSince = 1
	engine.coarseTime.Store(int64(goReadBufferIdle) * 4)

	var releases int
	hook := func() { releases++ }
	goReadBufferReleaseHook.Store(&hook)
	t.Cleanup(func() { goReadBufferReleaseHook.Store(nil) })

	engine.waitDeadline(0)

	if releases != 0 {
		t.Fatalf("the idle path released the pool directly (%d releases) instead of marking the window due", releases)
	}
	if !engine.readWindowSettlePending {
		t.Fatal("the idle path did not mark the window for settlement, so the recorded demand would be dropped")
	}
	engine.settleReadWindowIfDue()
	if engine.readBatchLimit != goReadBatch {
		t.Fatalf("the settlement applied %d, want the window's 64-frame demand at %d", engine.readBatchLimit, goReadBatch)
	}
}

// TestARepeatedDemandDoesNotRebuildThePool is criterion 5 synchronously: the same demand twice must not release the
// pool the second time.
func TestARepeatedDemandDoesNotRebuildThePool(t *testing.T) {
	engine := newSynchronousEngine(t, nil)

	var releases int
	hook := func() { releases++ }
	goReadBufferReleaseHook.Store(&hook)
	t.Cleanup(func() { goReadBufferReleaseHook.Store(nil) })

	settle := func(frames int) {
		engine.readWindowStart = 1
		engine.readWindowFrames = frames
		engine.readBuffersHeld = true
		engine.readWindowSettlePending = true
		engine.settleReadWindowIfDue()
	}

	settle(64)
	if engine.readBatchLimit != goReadBatch {
		t.Fatalf("the first settlement applied %d", engine.readBatchLimit)
	}
	first := releases

	settle(64)
	settle(64)
	if engine.readBatchLimit != goReadBatch {
		t.Fatalf("the repeated demand changed the pool to %d", engine.readBatchLimit)
	}
	if releases != first {
		t.Fatalf("a repeated demand released the pool again (%d -> %d releases)", first, releases)
	}
}

// TestTheSameDemandGoesToTheFloorUnderPressure is R58's pressure comparison with the input held equal: the same window
// demand, once without pressure and once with it.
func TestTheSameDemandGoesToTheFloorUnderPressure(t *testing.T) {
	// The slab pool captures the pressure function when it is built, so the test publishes the value through an atomic
	// the closure reads rather than replacing the function afterwards.
	var pressure atomic.Int32
	engine := newSynchronousEngine(t, func() MemoryPressure { return MemoryPressure(pressure.Load()) })

	var releases int
	hook := func() { releases++ }
	goReadBufferReleaseHook.Store(&hook)
	t.Cleanup(func() { goReadBufferReleaseHook.Store(nil) })

	settle := func(frames int) {
		engine.readWindowStart = 1
		engine.readWindowFrames = frames
		engine.readBuffersHeld = true
		engine.readWindowSettlePending = true
		engine.settleReadWindowIfDue()
	}

	settle(64)
	if engine.readBatchLimit != goReadBatch {
		t.Fatalf("without pressure the same demand applied %d, want %d", engine.readBatchLimit, goReadBatch)
	}

	// The pool exists now; a memory warning must take the same demand to the floor.
	pressure.Store(int32(MemoryPressureWarning))
	settle(64)
	if engine.readBatchLimit != goReadBatchFloor {
		t.Fatalf("under pressure the same demand applied %d, want the floor %d", engine.readBatchLimit, goReadBatchFloor)
	}
	// The no-pressure settlement kept the pool; the pressure one is the only release.
	if releases != 1 {
		t.Fatalf("releases = %d, want exactly the pressure settlement's one", releases)
	}
}

// TestParkDoesNotBlockWhenASettlementIsDue is R60's reverse case: once the idle path has marked the window due, park()
// must not hand an indefinite wait to the platform - there may be no further I/O, and the loop would never reach the
// boundary that settles the window.
func TestParkDoesNotBlockWhenASettlementIsDue(t *testing.T) {
	engine := newSynchronousEngine(t, nil)
	io := engine.platformIO.(*controlledIO)

	// Nothing is pending at entry: the settlement comes due inside this very park(), through waitDeadline. That is the
	// path R61 reproduced - the earlier version of this case pre-armed the flag and so never covered it.
	engine.readWindowStart = 1
	engine.readWindowFrames = 64
	engine.readBuffersHeld = true
	engine.idleSince = 1
	engine.coarseTime.Store(int64(goReadBufferIdle) * 4)
	if engine.readWindowSettlePending {
		t.Fatal("the case must start with nothing pending")
	}

	// No wheel event is due and no frame is queued, so park() reaches the blocking branch and calls waitDeadline there.
	if _, scheduled := engine.wheel.nextDeadline(); scheduled {
		t.Fatal("the fixture scheduled a wheel event; the case needs an empty wheel")
	}
	engine.park()
	if !engine.readWindowSettlePending {
		t.Fatal("park() did not end with the window marked for settlement")
	}
	if got := io.lastTimeout.Load(); got != 0 {
		t.Fatalf("park asked the platform to wait %d ns with a settlement due; it must not block", got)
	}
	// The skipped wait must not skip the tail either: park publishes the engine as running again and refreshes its
	// clock on every return, or the stack looks parked while its goroutine is live.
	if state := engine.engineState.Load(); state != goEngineRunning {
		t.Fatalf("park left the engine in state %d, want running", state)
	}
	// And the settlement the flag announced must consume it.
	engine.settleReadWindowIfDue()
	if engine.readWindowSettlePending {
		t.Fatal("the settlement did not consume the pending flag")
	}
	if engine.readBatchLimit != goReadBatch {
		t.Fatalf("the settlement was not applied (%d)", engine.readBatchLimit)
	}
}

// TestPressureReturnsExactlyTheSlotsThisPoolMaterialised is A4 in the form the plan asks for: the pool is materialised
// first, then the same demand is settled once without pressure and once with it, and the assertion reads THIS pool's
// snapshot. It closes the gap the earlier pressure case had - a release hook proves the branch ran, not how many slots
// the branch actually gave back.
func TestPressureReturnsExactlyTheSlotsThisPoolMaterialised(t *testing.T) {
	var pressure atomic.Int32
	engine := newSynchronousEngine(t, func() MemoryPressure { return MemoryPressure(pressure.Load()) })
	controlled, ok := engine.platformIO.(*controlledIO)
	if !ok {
		t.Fatal("the synchronous engine is not using the controlled IO")
	}

	settle := func(frames int) {
		engine.readWindowStart = 1
		engine.readWindowFrames = frames
		engine.readBuffersHeld = true
		engine.readWindowSettlePending = true
		engine.settleReadWindowIfDue()
	}

	// Materialise sixteen slots of this pool, as a burst would.
	controlled.slots.configure(goReadBatch, 1500)
	for index := range 16 {
		_ = controlled.slots.slot(index)
	}
	materialisedBefore, releasedBefore := controlled.slots.snapshot()
	if materialisedBefore < 16 {
		t.Fatalf("the fixture did not materialise the pool (%d)", materialisedBefore)
	}

	// Same demand, no pressure: the pool already matches it and must be left alone.
	settle(64)
	materialised, released := controlled.slots.snapshot()
	if released != releasedBefore {
		t.Fatalf("a no-pressure settlement gave back %d slots", released-releasedBefore)
	}
	if materialised != materialisedBefore {
		t.Fatalf("a no-pressure settlement materialised %d more slots", materialised-materialisedBefore)
	}
	if engine.readBatchLimit != goReadBatch {
		t.Fatalf("a no-pressure settlement changed the pool to %d", engine.readBatchLimit)
	}

	// Same demand under pressure: exactly the slots this pool held come back, and the pool lands on the floor.
	pressure.Store(int32(MemoryPressureWarning))
	settle(64)
	_, releasedUnder := controlled.slots.snapshot()
	if got := releasedUnder - releasedBefore; got != materialisedBefore {
		t.Fatalf("pressure returned %d slots, want the %d this pool materialised", got, materialisedBefore)
	}
	if engine.readBatchLimit != goReadBatchFloor {
		t.Fatalf("pressure left the pool at %d, want the floor %d", engine.readBatchLimit, goReadBatchFloor)
	}

	// An already-empty pool must not report a second release.
	settle(0)
	if _, releasedAfterEmpty := controlled.slots.snapshot(); releasedAfterEmpty != releasedUnder {
		t.Fatalf("an empty pool reported another %d slots released", releasedAfterEmpty-releasedUnder)
	}

	// And traffic still grows the pool afterwards: the reclaim is not a ratchet.
	pressure.Store(int32(MemoryPressureNone))
	settle(64)
	if engine.readBatchLimit != goReadBatch {
		t.Fatalf("traffic after the pressure settlement left the pool at %d", engine.readBatchLimit)
	}
}

package tun

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestTUNMemoryControlTrimSealsStaleReadWindowDemand is the deterministic reproduction of the
// post-trim rebuild loop. A busy window has already left its demand in the read-window fields
// and has a settlement due; the trim lowers the limit to the floor and frees the slots; the
// settlement for the superseded window then restores the pre-trim target (40 frames -> 64),
// and the next read burst rematerialises slots from demand that the trim already released.
func TestTUNMemoryControlTrimSealsStaleReadWindowDemand(t *testing.T) {
	engine := newSynchronousEngine(t, nil)
	require.Equal(t, goReadBatch, engine.readBatchLimit)
	engine.readWindowStart = 1
	engine.readWindowFrames = 40
	engine.readBuffersHeld = true
	engine.readWindowSettlePending = true
	engine.idleSince = 1

	require.NoError(t, engine.stack.ApplyTUNMemoryDirective(TUNMemoryDirective{Version: 1, TrimActionID: 1}))
	engine.handleMemoryControlMessage()
	receipt, found := engine.stack.TUNMemoryTrimResult(1)
	require.True(t, found)
	require.True(t, receipt.Executed)
	require.Equal(t, goReadBatch, receipt.ReadBatchLimitBefore)
	require.Equal(t, goReadBatchFloor, receipt.ReadBatchLimitAfter)

	// The boundary for the window that predates the trim must not regrow the pool.
	engine.settleReadWindowIfDue()
	require.Equal(t, goReadBatchFloor, engine.readBatchLimit,
		"pre-trim window demand regrew the read limit after the trim")
	require.Zero(t, engine.readWindowFrames)
	require.Zero(t, engine.readWindowNextFrames)
	require.False(t, engine.readWindowSettlePending)

	// Evidence recorded after the trim is still honoured: 32 fresh frames ask for 32 slots.
	engine.readWindowStart = 1
	engine.readWindowFrames = 32
	engine.readBuffersHeld = true
	engine.readWindowSettlePending = true
	engine.settleReadWindowIfDue()
	require.Equal(t, 32, engine.readBatchLimit)
}

// TestTUNMemoryControlTrimFreezeStillCapsFreshDemand pins the interaction with the existing
// FreezeReadGrowth gate: after a trim resets the stale demand, new traffic still cannot grow
// above the frozen floor, and lifting the freeze through a newer directive lets the same kind of
// post-trim demand restore the pool normally.
func TestTUNMemoryControlTrimFreezeStillCapsFreshDemand(t *testing.T) {
	engine := newSynchronousEngine(t, nil)
	engine.readWindowStart = 1
	engine.readWindowFrames = 40
	engine.readBuffersHeld = true
	engine.readWindowSettlePending = true

	require.NoError(t, engine.stack.ApplyTUNMemoryDirective(TUNMemoryDirective{
		Version: 1, ReadBatchCeiling: goReadBatch, FreezeReadGrowth: true, TrimActionID: 1,
	}))
	engine.handleMemoryControlMessage()
	receipt, found := engine.stack.TUNMemoryTrimResult(1)
	require.True(t, found)
	require.True(t, receipt.Executed)
	require.Equal(t, goReadBatchFloor, receipt.ReadBatchLimitAfter)

	engine.settleReadWindowIfDue()
	require.Equal(t, goReadBatchFloor, engine.readBatchLimit)

	// Fresh demand while frozen is bounded by the current limit (the floor left by the trim).
	engine.readWindowStart = 1
	engine.readWindowFrames = 32
	engine.readBuffersHeld = true
	engine.readWindowSettlePending = true
	engine.settleReadWindowIfDue()
	require.Equal(t, goReadBatchFloor, engine.readBatchLimit, "FreezeReadGrowth must still cap growth after a trim")

	// A newer directive lifting the freeze lets post-trim demand restore the pool.
	require.NoError(t, engine.stack.ApplyTUNMemoryDirective(TUNMemoryDirective{Version: 2, ReadBatchCeiling: goReadBatch}))
	engine.readWindowStart = 1
	engine.readWindowFrames = 32
	engine.readBuffersHeld = true
	engine.readWindowSettlePending = true
	engine.settleReadWindowIfDue()
	require.Equal(t, 32, engine.readBatchLimit)
}

// TestTUNMemoryControlTrimDoesNotRebuildFromStaleWindowOnLiveEngine drives the same loop through
// the running single-engine fixture and its real parking/read/timer machinery. Forty frames are
// read, the trim runs at the safe point, then ONE new frame arrives. Before the fix that frame
// joins the pre-trim window and the next boundary settles 41 frames into a 64-slot limit; after
// the fix it opens a one-frame window that settles at the floor. New traffic after the trim
// still grows the pool normally (and is the only evidence allowed to do so).
func TestTUNMemoryControlTrimDoesNotRebuildFromStaleWindowOnLiveEngine(t *testing.T) {
	fixture := newEnginePoolFixture(t, nil)
	for range 40 {
		fixture.io.inject(poolPacket(64))
	}
	require.Eventually(t, func() bool {
		return fixture.stack.TUNMemorySnapshot().ReadSlotsLive >= 16
	}, 3*time.Second, time.Millisecond, "the busy burst was not read into live slots")

	require.NoError(t, fixture.stack.ApplyTUNMemoryDirective(TUNMemoryDirective{Version: 1, TrimActionID: 1}))
	receipt := waitTUNMemoryReceipt(t, fixture.stack, 1)
	require.True(t, receipt.Executed)
	require.Equal(t, goReadBatchFloor, receipt.ReadBatchLimitAfter)
	require.Zero(t, fixture.stack.TUNMemorySnapshot().ReadSlotsLive)

	// Drain anything the pre-trim window already produced: the next settlement must be the one
	// caused by traffic arriving after the trim.
	for len(fixture.settles) > 0 {
		<-fixture.settles
	}

	fixture.io.inject(poolPacket(64))
	settlement := fixture.waitSettle(t)
	require.Equal(t, 1, settlement.frames, "the boundary after the trim counted pre-trim window demand")
	require.Equal(t, goReadBatchFloor, settlement.target)
	require.Equal(t, goReadBatchFloor, fixture.stack.TUNMemorySnapshot().ReadBatchLimit)

	// Only fresh post-trim evidence may restore the pool; 64 new frames legitimately ask for 64.
	for range goReadBatch {
		fixture.io.inject(poolPacket(64))
	}
	for {
		settlement = fixture.waitSettle(t)
		if settlement.target == goReadBatch {
			break
		}
	}
	require.Equal(t, goReadBatch, settlement.target)
}

package tun

import (
	"runtime"
	"testing"
	"time"

	"github.com/sagernet/sing/common/logger"
	"github.com/sagernet/sing/common/metadata"
	"net/netip"
)

// The bucket-array reclaim of ForwardStage.table.
//
// Go never shrinks a map when entries are deleted, so a burst of short flows leaves a stage
// holding the bucket array sized for the peak while it holds a small fraction of those entries.
// shrinkTable rebuilds the map once the table has drained to a quarter of the high-water it
// reached. These tests pin the three properties that make it safe and the one number that makes
// it worth doing.

func newSweepTestStage(t *testing.T) *ForwardStage {
	t.Helper()
	dispatcher := NewForwardDispatcher(nil, nil, logger.NOP(), UDPNatOptions{}, 0)
	stage := dispatcher.NewStage(nil, nil)
	if stage == nil {
		t.Fatal("NewStage returned nil")
	}
	return stage
}

func sweepTestKey(index int) flowKey {
	return flowKey{
		protocol:    6,
		source:      metadata.SocksaddrFrom(netip.MustParseAddr("10.0.0.1"), uint16(1024+index%60000)).AddrPort(),
		destination: metadata.SocksaddrFrom(netip.MustParseAddr("203.0.113.7"), 443).AddrPort(),
	}
}

// fillStage inserts count entries that will not expire during the test.
func fillStage(stage *ForwardStage, count int, now int64) {
	for index := 0; index < count; index++ {
		stage.insertEntry(sweepTestKey(index), &flowEntry{
			action:   ActionDrop,
			deadline: now + int64(time.Hour),
		}, now)
	}
}

func dropStageEntries(stage *ForwardStage, keep int) {
	for key := range stage.table {
		if len(stage.table) <= keep {
			return
		}
		delete(stage.table, key)
	}
}

func heapAllocAfterGC() uint64 {
	runtime.GC()
	runtime.GC()
	var stats runtime.MemStats
	runtime.ReadMemStats(&stats)
	return stats.HeapAlloc
}

// TestShrinkTableReclaimsThePeakBucketArray is the value assertion. It measures the live heap of
// a table that peaked at flowTableCapacity and then drained to flowTableRebuildFloor entries,
// before and after the rebuild. The threshold is deliberately loose (half the measured delta of
// the pre-rebuild state) so it is a "the buckets really went away" assertion rather than a
// precise allocation count, which would be flaky across Go versions.
func TestShrinkTableReclaimsThePeakBucketArray(t *testing.T) {
	stage := newSweepTestStage(t)
	now := stage.dispatcher.now()

	const peak = flowTableCapacity
	fillStage(stage, peak, now)
	if stage.tableHighWater != peak {
		t.Fatalf("high water is %d after inserting %d entries, want %d", stage.tableHighWater, peak, peak)
	}

	dropStageEntries(stage, flowTableRebuildFloor)
	if len(stage.table) != flowTableRebuildFloor {
		t.Fatalf("table holds %d entries after the drop, want %d", len(stage.table), flowTableRebuildFloor)
	}

	before := heapAllocAfterGC()
	stage.access.Lock()
	stage.shrinkTable()
	stage.access.Unlock()
	after := heapAllocAfterGC()

	if len(stage.table) != flowTableRebuildFloor {
		t.Fatalf("rebuild lost entries: %d, want %d", len(stage.table), flowTableRebuildFloor)
	}
	if stage.tableHighWater != flowTableRebuildFloor {
		t.Fatalf("high water is %d after the rebuild, want %d", stage.tableHighWater, flowTableRebuildFloor)
	}
	if after >= before {
		t.Fatalf("rebuild reclaimed nothing: HeapAlloc %d -> %d", before, after)
	}
	reclaimed := before - after
	t.Logf("heap after GC: %d B before the rebuild, %d B after; reclaimed %d B (%.1f KiB)",
		before, after, reclaimed, float64(reclaimed)/1024)
	if reclaimed < 1<<19 {
		t.Fatalf("rebuild reclaimed only %d B, expected at least 512 KiB for a %d-entry peak", reclaimed, peak)
	}
}

// TestShrinkTableKeepsEveryLiveEntry proves the rebuild is a re-insert and not a recreate: the
// surviving entries must be the same *flowEntry pointers, with the same deadlines.
func TestShrinkTableKeepsEveryLiveEntry(t *testing.T) {
	stage := newSweepTestStage(t)
	now := stage.dispatcher.now()

	fillStage(stage, flowTableCapacity, now)
	dropStageEntries(stage, flowTableRebuildFloor)

	type expectation struct {
		entry    *flowEntry
		deadline int64
	}
	before := make(map[flowKey]expectation, len(stage.table))
	for key, entry := range stage.table {
		before[key] = expectation{entry: entry, deadline: entry.deadline}
	}

	stage.access.Lock()
	stage.shrinkTable()
	stage.access.Unlock()

	if len(stage.table) != len(before) {
		t.Fatalf("table holds %d entries after the rebuild, want %d", len(stage.table), len(before))
	}
	for key, want := range before {
		got := stage.table[key]
		if got != want.entry {
			t.Fatalf("entry for %v was replaced by the rebuild", key)
		}
		if got.deadline != want.deadline {
			t.Fatalf("entry for %v changed deadline %d -> %d", key, want.deadline, got.deadline)
		}
	}
}

// TestShrinkTableRespectsItsOwnHysteresis pins the two guards: it must not rebuild a small table,
// and it must not rebuild while the table is still above a quarter of its high-water.
func TestShrinkTableRespectsItsOwnHysteresis(t *testing.T) {
	now := NewForwardDispatcher(nil, nil, logger.NOP(), UDPNatOptions{}, 0).now()

	// The peak sizes below are LITERALS on purpose. A test that derives its data from
	// flowTableRebuildFloor cannot fail when flowTableRebuildFloor moves: lowering the floor to 1
	// also lowers "floor-1" to 0, the table stays empty, and every assertion passes vacuously.
	// An independent reviewer found exactly that gap, so these two cases pin the floor against
	// numbers that do not move with it.
	t.Run("a small table is never rebuilt", func(t *testing.T) {
		const peak = 512
		stage := newSweepTestStage(t)
		fillStage(stage, peak, now)
		dropStageEntries(stage, 0)
		stage.access.Lock()
		stage.shrinkTable()
		stage.access.Unlock()
		if stage.tableHighWater != peak {
			t.Fatalf("a %d-entry peak below the floor was rebuilt: high water %d, want %d",
				peak, stage.tableHighWater, peak)
		}
	})

	// ...and the complement: at the floor (a literal too), with the same full drain, it must happen.
	t.Run("a table at the floor is rebuilt", func(t *testing.T) {
		const peak = 1024
		stage := newSweepTestStage(t)
		fillStage(stage, peak, now)
		dropStageEntries(stage, 0)
		stage.access.Lock()
		stage.shrinkTable()
		stage.access.Unlock()
		if stage.tableHighWater != 0 {
			t.Fatalf("a %d-entry peak at the floor was not rebuilt: high water %d, want 0",
				peak, stage.tableHighWater)
		}
	})

	// The peaking-then-halving case: the table is still above a quarter of its high-water.
	t.Run("above the ratio", func(t *testing.T) {
		stage := newSweepTestStage(t)
		fillStage(stage, flowTableCapacity, now)
		// Half the peak is still more than a quarter, so the hysteresis must hold.
		dropStageEntries(stage, flowTableCapacity/2)
		highWater := stage.tableHighWater
		stage.access.Lock()
		stage.shrinkTable()
		stage.access.Unlock()
		if stage.tableHighWater != highWater {
			t.Fatalf("table at %d of a %d peak was rebuilt; the ratio guard did not hold",
				len(stage.table), highWater)
		}
	})
}

// TestSweepRunsTheReclaim is the integration assertion: the reclaim must be reached from the
// production sweep, not only from a direct call. A build that drops the shrinkTable() call from
// sweep fails this test while TestShrinkTableReclaimsThePeakBucketArray still passes - which is
// exactly the mutation the call site needs a test for.
func TestSweepRunsTheReclaim(t *testing.T) {
	stage := newSweepTestStage(t)
	now := stage.dispatcher.now()

	fillStage(stage, flowTableCapacity, now)
	dropStageEntries(stage, flowTableRebuildFloor)

	stage.access.Lock()
	stage.sweep(now)
	stage.access.Unlock()

	if stage.tableHighWater != flowTableRebuildFloor {
		t.Fatalf("sweep left the high water at %d; it did not reach shrinkTable", stage.tableHighWater)
	}
}

package tun

// The directory's flow map is a Go map, and a Go map never gives its bucket array back when
// entries are deleted. A burst of short flows grew it to goFlowCapacity and the stack kept those
// buckets afterwards; on a darwin desktop build goFlowCapacity is 16384, which is 2.6 MiB of
// retained buckets, and on iOS it is 1024, which is 173 KiB. shrinkFlowTable rebuilds the map
// once it has drained to a quarter of the peak, from the engine goroutine, under the directory
// lock the map's other readers use.
//
// These tests cover the mechanism, its hysteresis, and the one thing that is specific to this
// map: with a single queue every engine holds its own copy of the map header, so a rebuild that
// does not repoint the aliases would leave the engine reading the old map.

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/require"
)

func flowDirectoryTestKey(index int) flowKey {
	return flowKey{
		protocol:    6,
		source:      netip.AddrPortFrom(netip.MustParseAddr("10.0.0.1"), uint16(1024+index%60000)),
		destination: netip.AddrPortFrom(netip.MustParseAddr("203.0.113.7"), 443),
	}
}

func newTestFlowDirectory() *goFlowDirectory {
	return &goFlowDirectory{
		flows:     make(map[flowKey]*GoConn),
		tcpLocals: make(map[netip.AddrPort]uint32),
	}
}

// fillFlowDirectory inserts count connections through the production path, so the high-water
// bookkeeping in insertLocked is exercised rather than reproduced.
func fillFlowDirectory(directory *goFlowDirectory, count int) {
	engine := &goEngine{stack: &Go{}}
	for index := 0; index < count; index++ {
		directory.insert(flowDirectoryTestKey(index), &GoConn{engine: engine})
	}
}

// drainFlowsTo removes entries until the table holds at most keep of them.
func drainFlowsTo(directory *goFlowDirectory, keep int) {
	for key, conn := range directory.flows {
		if len(directory.flows) <= keep {
			return
		}
		directory.remove(key, conn)
	}
}

// TestRebuildFlowsLockedReclaimsTheBucketArray is the value assertion: a map that peaked at
// goFlowCapacity and drained to a quarter of it still holds the peak's buckets, and the rebuild
// hands them back.
func TestRebuildFlowsLockedReclaimsTheBucketArray(t *testing.T) {
	directory := newTestFlowDirectory()
	const peak = flowTableCapacity
	fillFlowDirectory(directory, peak)
	require.Equal(t, peak, directory.flowsHighWater, "the high-water mark was not tracked")

	drainFlowsTo(directory, peak/flowTableRebuildRatio)
	kept := len(directory.flows)

	before := heapAllocAfterGC()
	directory.access.Lock()
	rebuilt := directory.rebuildFlowsLocked()
	directory.access.Unlock()
	after := heapAllocAfterGC()

	require.NotNil(t, rebuilt, "the rebuild did not run at a quarter of the peak")
	require.Equal(t, kept, len(directory.flows), "the rebuild lost entries")
	if after >= before {
		t.Fatalf("rebuild reclaimed nothing: HeapAlloc %d -> %d", before, after)
	}
	reclaimed := before - after
	t.Logf("heap after GC: %d B before the rebuild, %d B after; reclaimed %d B (%.1f KiB) from a %d-entry peak",
		before, after, reclaimed, float64(reclaimed)/1024, peak)
	if reclaimed < 1<<19 {
		t.Fatalf("rebuild reclaimed only %d B, expected at least 512 KiB for a %d-entry peak", reclaimed, peak)
	}
}

// TestRebuildFlowsLockedKeepsEveryLiveEntry proves the rebuild re-inserts rather than recreates.
func TestRebuildFlowsLockedKeepsEveryLiveEntry(t *testing.T) {
	directory := newTestFlowDirectory()
	fillFlowDirectory(directory, flowTableCapacity)
	drainFlowsTo(directory, flowTableCapacity/flowTableRebuildRatio)

	before := make(map[flowKey]*GoConn, len(directory.flows))
	for key, conn := range directory.flows {
		before[key] = conn
	}
	directory.access.Lock()
	rebuilt := directory.rebuildFlowsLocked()
	directory.access.Unlock()
	require.NotNil(t, rebuilt)
	for key, want := range before {
		require.Same(t, want, directory.flows[key], "the rebuild replaced the connection for %v", key)
	}
}

// TestRebuildFlowsLockedRespectsItsOwnHysteresis pins both guards against literals, so moving a
// constant fails the test instead of moving the test's own data with it.
func TestRebuildFlowsLockedRespectsItsOwnHysteresis(t *testing.T) {
	t.Run("a small table is never rebuilt", func(t *testing.T) {
		const peak = 512
		directory := newTestFlowDirectory()
		fillFlowDirectory(directory, peak)
		drainFlowsTo(directory, 0)
		directory.access.Lock()
		rebuilt := directory.rebuildFlowsLocked()
		directory.access.Unlock()
		require.Nilf(t, rebuilt, "a %d-entry peak below the floor was rebuilt", peak)
		require.Equal(t, peak, directory.flowsHighWater, "the high-water mark moved")
	})

	t.Run("above the ratio", func(t *testing.T) {
		const peak = flowTableCapacity
		directory := newTestFlowDirectory()
		fillFlowDirectory(directory, peak)
		drainFlowsTo(directory, peak/2)
		directory.access.Lock()
		rebuilt := directory.rebuildFlowsLocked()
		directory.access.Unlock()
		require.Nil(t, rebuilt, "a table at half of its peak was rebuilt; the ratio guard did not hold")
	})
}

// TestShrinkFlowTableRepointsTheEngineAlias is the wiring assertion. With one queue every engine
// holds its own copy of the map header, aliasing directory.flows; after a rebuild they must still
// be the SAME map, or the engine would keep looking flows up in the old one.
//
// The stack here is assembled by hand rather than started: the assertion is about the two map
// headers, and a started stack would need real connections (a synthetic *GoConn in the live map
// makes the engine's shutdown try to tear down connections that never existed).
func TestShrinkFlowTableRepointsTheEngineAlias(t *testing.T) {
	stack := &Go{directory: goFlowDirectory{
		flows:     make(map[flowKey]*GoConn),
		tcpLocals: make(map[netip.AddrPort]uint32),
	}}
	engine := &goEngine{stack: stack}
	engine.flows = stack.directory.flows
	stack.engines = []*goEngine{engine}

	fillFlowDirectory(&stack.directory, flowTableCapacity)
	drainFlowsTo(&stack.directory, flowTableCapacity/flowTableRebuildRatio)
	require.True(t, stack.directory.flowsHighWater >= flowTableRebuildFloor,
		"the high-water mark was not tracked through the production insert path")

	engine.shrinkFlowTable()
	afterRebuild := len(stack.directory.flows)
	require.Equal(t, afterRebuild, stack.directory.flowsHighWater,
		"the high-water mark was not reset by the rebuild")

	// Map identity is observed through the alias: a write through the engine's handle is only
	// visible through the directory's handle when both point at the same rebuilt map.
	sentinel := flowDirectoryTestKey(flowTableCapacity + 1)
	engine.flows[sentinel] = &GoConn{engine: engine}
	require.NotNil(t, stack.directory.flows[sentinel],
		"the engine still holds the pre-rebuild map; the alias was not repointed")
}

// TestUpdateLoadReclaimsTheFlowTable is the call-site assertion. The mechanism tests above would
// all still pass if the shrinkFlowTable() call were dropped from updateLoad - an independent
// reviewer found exactly that gap - so this drives the production entry point instead.
func TestUpdateLoadReclaimsTheFlowTable(t *testing.T) {
	stack := &Go{directory: goFlowDirectory{
		flows:     make(map[flowKey]*GoConn),
		tcpLocals: make(map[netip.AddrPort]uint32),
	}}
	engine := &goEngine{stack: stack}
	engine.flows = stack.directory.flows
	stack.engines = []*goEngine{engine}

	fillFlowDirectory(&stack.directory, flowTableCapacity)
	drainFlowsTo(&stack.directory, flowTableCapacity/flowTableRebuildRatio)
	peak := stack.directory.flowsHighWater
	require.Equal(t, flowTableCapacity, peak, "the high-water mark was not tracked")

	// updateLoad only acts once a full load window has elapsed.
	engine.loadWindowStart = 0
	engine.updateLoad(int64(2 * goEngineLoadWindow))

	if stack.directory.flowsHighWater == peak {
		t.Fatalf("updateLoad left the high water at %d; it never called shrinkFlowTable", peak)
	}
	require.Equal(t, len(stack.directory.flows), stack.directory.flowsHighWater,
		"the high-water mark was not reset to the surviving entry count")
}

// TestShrinkFlowTableDoesNotRepointAPrivateEngineMap pins the single-queue guard. With more than
// one queue each engine owns a private map and the directory's map is the aggregate; replacing an
// engine's private map with the aggregate one would drop every flow that engine owns.
func TestShrinkFlowTableDoesNotRepointAPrivateEngineMap(t *testing.T) {
	stack := &Go{directory: goFlowDirectory{
		flows:     make(map[flowKey]*GoConn),
		tcpLocals: make(map[netip.AddrPort]uint32),
	}}
	first := &goEngine{stack: stack}
	first.flows = make(map[flowKey]*GoConn)
	second := &goEngine{stack: stack}
	second.flows = make(map[flowKey]*GoConn)
	stack.engines = []*goEngine{first, second}

	fillFlowDirectory(&stack.directory, flowTableCapacity)
	drainFlowsTo(&stack.directory, flowTableCapacity/flowTableRebuildRatio)

	first.shrinkFlowTable()

	sentinel := flowDirectoryTestKey(flowTableCapacity + 1)
	first.flows[sentinel] = &GoConn{engine: first}
	if stack.directory.flows[sentinel] != nil {
		t.Fatal("an engine's private map was replaced by the aggregate map; the single-queue guard did not hold")
	}
}

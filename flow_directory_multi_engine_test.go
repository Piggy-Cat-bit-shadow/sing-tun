package tun

// TD-D5: with multi_queue each engine owns a private flow map, and the directory's map is only the
// aggregate. The directory rebuild (single-engine alias repoint) reclaimed the aggregate but left
// both engines holding bucket arrays sized for their own peak, so an explicit multi-queue stack kept
// the memory after a burst of short flows drained.
//
// The fix gives each engine its own high-water mark and rebuilds its private map from its own
// updateLoad window. These tests fill both engines through the production insert path, drain them
// through the production remove path, and drive the production entry point (updateLoad), then
// assert the private maps really were replaced and that every surviving connection pointer is the
// same object.

import (
	"net/netip"
	"testing"
)

func newMultiEngineFlowStack(engineCount int) (*Go, []*goEngine) {
	stack := &Go{directory: goFlowDirectory{
		flows:     make(map[flowKey]*GoConn),
		tcpLocals: make(map[netip.AddrPort]uint32),
	}}
	engines := make([]*goEngine, engineCount)
	for index := range engines {
		engines[index] = &goEngine{
			stack: stack,
			flows: make(map[flowKey]*GoConn),
		}
	}
	stack.engines = engines
	return stack, engines
}

// fillMultiEngineFlows inserts count connections through directory.insert, alternating engines, so
// the private maps and the directory's high-water are both driven by the production path.
func fillMultiEngineFlows(directory *goFlowDirectory, engines []*goEngine, count int) {
	for index := 0; index < count; index++ {
		engine := engines[index%len(engines)]
		directory.insert(flowDirectoryTestKey(index), &GoConn{engine: engine})
	}
}

// drainEngineFlows removes this engine's entries until it holds at most keep.
func drainEngineFlows(directory *goFlowDirectory, engine *goEngine, keep int) {
	for key, conn := range directory.flows {
		if len(engine.flows) <= keep {
			return
		}
		if conn.engine == engine {
			directory.remove(key, conn)
		}
	}
}

func runLoadWindow(engine *goEngine) {
	engine.loadWindowStart = 0
	engine.updateLoad(int64(2 * goEngineLoadWindow))
}

func TestMultiEngineFlowMapsAreReclaimed(t *testing.T) {
	const engineCount = 2
	stack, engines := newMultiEngineFlowStack(engineCount)
	peak := flowTableCapacity
	perEnginePeak := peak / engineCount
	keep := perEnginePeak / flowTableRebuildRatio

	fillMultiEngineFlows(&stack.directory, engines, peak)
	for index, engine := range engines {
		if engine.flowsHighWater != perEnginePeak {
			t.Fatalf("engine %d high water is %d, want %d", index, engine.flowsHighWater, perEnginePeak)
		}
	}
	for _, engine := range engines {
		drainEngineFlows(&stack.directory, engine, keep)
	}
	if len(engines[0].flows) != keep || len(engines[1].flows) != keep {
		t.Fatalf("drained maps hold %d/%d entries, want %d each",
			len(engines[0].flows), len(engines[1].flows), keep)
	}
	oldMaps := []map[flowKey]*GoConn{engines[0].flows, engines[1].flows}

	before := heapAllocAfterGC()
	for _, engine := range engines {
		runLoadWindow(engine)
	}
	after := heapAllocAfterGC()

	for index, engine := range engines {
		if len(engine.flows) != keep {
			t.Fatalf("engine %d holds %d entries after the rebuild, want %d", index, len(engine.flows), keep)
		}
		if engine.flowsHighWater != keep {
			t.Fatalf("engine %d high water is %d after the rebuild, want %d", index, engine.flowsHighWater, keep)
		}
		// The pre-rebuild map is retained by this test. A write to it must not be visible through
		// the engine any more, which proves the engine switched to the rebuilt map.
		sentinel := flowDirectoryTestKey(peak + 1 + index)
		oldMaps[index][sentinel] = &GoConn{engine: engine}
		if engine.flows[sentinel] != nil {
			t.Fatalf("engine %d still uses its pre-rebuild map", index)
		}
	}
	reclaimed := int64(before) - int64(after)
	t.Logf("heap after GC: %d B before the rebuild, %d B after; reclaimed %d B (%.1f KiB) from two %d-entry peaks",
		before, after, reclaimed, float64(reclaimed)/1024, perEnginePeak)
	if reclaimed < 1<<17 {
		t.Fatalf("two private maps reclaimed only %d B, expected at least 128 KiB", reclaimed)
	}
}

func TestMultiEngineFlowMapsKeepLiveEntries(t *testing.T) {
	const engineCount = 2
	stack, engines := newMultiEngineFlowStack(engineCount)
	perEnginePeak := flowTableCapacity / engineCount
	keep := perEnginePeak / flowTableRebuildRatio

	fillMultiEngineFlows(&stack.directory, engines, flowTableCapacity)
	for _, engine := range engines {
		drainEngineFlows(&stack.directory, engine, keep)
	}
	type expectation struct {
		engine *goEngine
		conn   *GoConn
	}
	survivors := make(map[flowKey]expectation, len(stack.directory.flows))
	for key, conn := range stack.directory.flows {
		survivors[key] = expectation{engine: conn.engine, conn: conn}
	}
	for _, engine := range engines {
		runLoadWindow(engine)
	}
	for key, want := range survivors {
		if got := stack.directory.flows[key]; got != want.conn {
			t.Fatalf("the directory replaced the connection for %v", key)
		}
		if got := want.engine.flows[key]; got != want.conn {
			t.Fatalf("engine %p replaced the connection for %v", want.engine, key)
		}
	}
}

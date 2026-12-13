package tun

import (
	"runtime"
	"testing"
	"unsafe"
)

// TestSpliceSlotTableResidentCost quantifies A6: what does the engine's splice slot table keep resident,
// and is it worth shrinking?
//
// The table is grown on demand (allocateSpliceToken appends) and never shrunk. Each slot is a fixed-size
// struct holding two pointers and a generation; the free list holds one uint32 per released slot. A slot
// does NOT own a buffer: spliceReadPeer borrows the connection's transmit chain and caps one read at
// goSpliceReadChunk (64 KiB), so the 64 KiB is a transfer budget, not per-slot storage. That distinction is
// the point of the measurement: the resident cost is the table, not a hidden buffer per slot.
//
// This test prints the numbers it computes from the live objects and cross-checks them against a heap delta
// around a fill/release cycle. It makes no product change; the decision to shrink belongs to the A6 report.
func TestSpliceSlotTableResidentCost(t *testing.T) {
	const slots = 1 << 16
	var sample goSpliceSlot
	perSlot := uint64(unsafe.Sizeof(sample))
	perFreeIndex := uint64(unsafe.Sizeof(uint32(0)))

	engine := &goEngine{}
	tokens := make([]uint32, slots)

	var before runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	for index := range tokens {
		tokens[index] = engine.allocateSpliceToken(nil, nil)
	}
	filledCap := cap(engine.spliceSlots)
	filledLen := len(engine.spliceSlots)
	var afterFill runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&afterFill)

	for _, token := range tokens {
		engine.releaseSpliceToken(token)
	}
	tokens = nil
	freeLen := len(engine.spliceFree)
	freeCap := cap(engine.spliceFree)

	// The table is not shrunk by a release, and reusing a free slot must not grow it either.
	reused := engine.allocateSpliceToken(nil, nil)
	if cap(engine.spliceSlots) != filledCap {
		t.Fatalf("reusing a released slot grew spliceSlots from %d to %d", filledCap, cap(engine.spliceSlots))
	}
	engine.releaseSpliceToken(reused)

	tableBytes := uint64(cap(engine.spliceSlots))*perSlot + uint64(cap(engine.spliceFree))*perFreeIndex
	liveAtPeak := uint64(filledLen) * perSlot
	t.Logf("splice slot table: slots=%d struct=%d B; cap(spliceSlots)=%d (len at peak %d) -> live struct bytes=%d; cap(spliceFree)=%d -> free index bytes=%d; retained table=%d B (%.1f KiB)",
		slots, perSlot, filledCap, filledLen, liveAtPeak, freeCap, uint64(freeLen)*perFreeIndex, tableBytes, float64(tableBytes)/1024)
	t.Logf("heap cross-check: HeapAlloc %d -> %d after fill (+%d B, builtin includes the token/tokens slices), after release %d B",
		before.HeapAlloc, afterFill.HeapAlloc, int64(afterFill.HeapAlloc)-int64(before.HeapAlloc), func() uint64 {
			var afterRelease runtime.MemStats
			runtime.GC()
			runtime.ReadMemStats(&afterRelease)
			return afterRelease.HeapAlloc
		}())
	t.Logf("per-slot resident: %d B at peak, %d B after release (struct + free-list index); slice growth keeps capacity >= len, so the table retains at least this much until the engine exits",
		perSlot, perSlot+perFreeIndex)

	// The hard ceiling is the token layout, not a policy constant: index lives in the high 24 bits
	// (goSpliceTokenShift), so the largest addressable slot is 1<<24-1.
	const maxSlots = 1 << 24
	ceiling := uint64(maxSlots) * (perSlot + perFreeIndex)
	t.Logf("token ceiling: %d addressable slots (24-bit index) -> %d MiB if every slot were resident; a slot needs a live splice, so this is a bound, not an expected size",
		maxSlots, ceiling/(1<<20))
}

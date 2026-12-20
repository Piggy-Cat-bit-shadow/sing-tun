//go:build linux

package tun

// Round 24 Arena / read-pool slab lifecycle probes (Linux only: the arena store is built
// on mmap/madvise and does not exist on other platforms).
//
// goArenaEnabled is a sync.OnceValue gated on low-memory availability on Linux, which a
// normal test host does not have. These probes set the package gate to true so the real
// goArenaSlabStore / goReadSlots arena branches run; the gate is restored on cleanup.

import (
	"testing"
)

func round24EnableArena(t *testing.T) {
	t.Helper()
	previous := goArenaEnabled
	goArenaEnabled = func() bool { return true }
	t.Cleanup(func() { goArenaEnabled = previous })
}

// TestRound24ArenaSlabStoreShrinksAfterPeak: acquire 100 slabs (4 chunks of 32), release
// them (8 cached, the rest parked reusable), purge (all but one idle chunk unmapped), and
// close (every chunk unmapped). Re-acquiring after the purge must reuse parked slabs, not
// mmap more chunks.
func TestRound24ArenaSlabStoreShrinksAfterPeak(t *testing.T) {
	round24EnableArena(t)
	store := newGoSlabStore(8)
	arena, ok := store.(*goArenaSlabStore)
	if !ok {
		t.Fatalf("newGoSlabStore with the arena gate on returned %T, want *goArenaSlabStore", store)
	}
	slabs := make([]*goSlab, 0, 100)
	for index := 0; index < 100; index++ {
		slabs = append(slabs, store.acquire())
	}
	if got := len(arena.chunks); got != 4 {
		t.Fatalf("100 slabs occupy %d chunks, want 4", got)
	}
	for _, slab := range slabs {
		store.release(slab, false)
	}
	if got := len(arena.cached); got != 8 {
		t.Fatalf("cached slabs after release = %d, want lowWater 8", got)
	}
	if arena.inUseLen() != 0 {
		t.Fatalf("live slabs after releasing all = %d, want 0", arena.inUseLen())
	}
	store.purge()
	if got := len(arena.chunks); got != 1 {
		t.Fatalf("chunks after purge = %d, want the one idle low-water chunk", got)
	}
	// Re-acquire after the purge: the parked (reusable) slabs of the kept chunk must be
	// reused without mapping a new chunk.
	reused := make([]*goSlab, 0, 32)
	for index := 0; index < 32; index++ {
		reused = append(reused, store.acquire())
	}
	if got := len(arena.chunks); got != 1 {
		t.Fatalf("re-acquiring 32 slabs after purge mapped %d chunks, want reuse of the 1 kept chunk", got)
	}
	for _, slab := range reused {
		store.release(slab, false)
	}
	store.purge()
	store.close()
	if got := len(arena.chunks); got != 0 {
		t.Fatalf("chunks after close = %d, want every chunk unmapped", got)
	}
	if got := len(arena.cached); got != 0 {
		t.Fatalf("cached slabs after close = %d, want 0", got)
	}
	t.Logf("arena slabs: peakChunks=4 cached=8 afterPurge=1 afterReuse=1 afterClose=0")
}

// arena.inUseLen counts non-nil live/cached slabs by walking the chunk states, for the
// watermark assertion.
func (s *goArenaSlabStore) inUseLen() int {
	live := 0
	for _, chunk := range s.chunks {
		live += chunk.live
	}
	return live
}

// TestRound24ArenaReadSlotsSleepReleases exercises the read-pool arena path: slots are
// backed by a mmap region, sleep parks them (released counter), wake re-arms them, and
// release unmaps the whole region and returns the held gauge.
func TestRound24ArenaReadSlotsSleepReleases(t *testing.T) {
	round24EnableArena(t)
	slots := &goReadSlots{}
	const count = 8
	slots.configure(count, goPageSize)
	heldBefore := goReadSlotHeld.Load()
	for index := 0; index < count; index++ {
		buffer := slots.slot(index)
		if buffer == nil || buffer.Cap() == 0 {
			t.Fatalf("slot %d was not materialised", index)
		}
	}
	materialized, released := slots.snapshot()
	if materialized != count || released != 0 {
		t.Fatalf("after materialising: materialized=%d released=%d, want %d/0", materialized, released, count)
	}
	if got := goReadSlotHeld.Load() - heldBefore; got != count {
		t.Fatalf("held gauge after wake = +%d, want +%d", got, count)
	}
	slots.sleep()
	if slots.woken != 0 {
		t.Fatalf("woken after sleep = %d, want 0", slots.woken)
	}
	materialized, released = slots.snapshot()
	if released != count {
		t.Fatalf("released after sleep = %d, want %d", released, count)
	}
	if got := goReadSlotHeld.Load() - heldBefore; got != 0 {
		t.Fatalf("held gauge after sleep = +%d, want 0", got)
	}
	slots.wake(count / 2)
	if got := goReadSlotHeld.Load() - heldBefore; got != count/2 {
		t.Fatalf("held gauge after half wake = +%d, want +%d", got, count/2)
	}
	slots.release()
	if slots.region != nil || slots.buffers != nil || slots.woken != 0 {
		t.Fatal("release left arena state behind")
	}
	if got := goReadSlotHeld.Load() - heldBefore; got != 0 {
		t.Fatalf("held gauge after release = +%d, want 0", got)
	}
	t.Logf("arena read slots: materialized=%d released=%d held=%d->%d", materialized, released, heldBefore, goReadSlotHeld.Load())
}

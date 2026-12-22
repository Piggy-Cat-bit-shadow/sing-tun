package tun

import (
	"os"
	"sync/atomic"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
)

var goPageSize = os.Getpagesize()

type goSlabStore interface {
	acquire() *goSlab
	release(slab *goSlab, discard bool)
	purge()
	close()
	usage() goSlabStoreUsage
}

type goSlabStoreUsage struct {
	CachedSlabs   int64
	ReusableSlabs int64
	MappedBytes   int64
}

type goHeapSlabStore struct{}

func (goHeapSlabStore) acquire() *goSlab {
	return (*goSlab)(buf.Get(goSlabSize))
}

func (goHeapSlabStore) release(slab *goSlab, discard bool) {
	if discard {
		return
	}
	common.Must(buf.Put(slab[:]))
}

func (goHeapSlabStore) purge() {
}

func (goHeapSlabStore) close() {
}

func (goHeapSlabStore) usage() goSlabStoreUsage {
	return goSlabStoreUsage{}
}

// The read pool's own accounting, for tests and for the metric a deployment would want: how many slots were
// materialised, and how many times the pool was actually given back. They are monotonic counters rather than gauges
// because the interesting question is whether a release ever happens, not what the size is at an instant.
var (
	goReadSlotMaterialized atomic.Int64
	goReadSlotReleased     atomic.Int64
	// goReadSlotHeld is the read pool's live slot count across the process. A test that asks "was the pool given back"
	// needs this gauge: the allocator's own active count also covers buffers that live connections still own.
	goReadSlotHeld atomic.Int64
)

type goReadSlots struct {
	// materialized and released are this pool's own accounting, for a test that must assert on one instance rather
	// than on the package counters (which mix every pool in the process). They are atomic because the test goroutine
	// reads them while the engine goroutine writes them.
	materialized atomic.Int64
	released     atomic.Int64
	buffers      []*buf.Buffer
	region       []byte
	stride       int
	woken        int
	// Live logical capacity, updated only at wake/sleep/materialisation boundaries. The
	// monotonic materialized/released counters above cannot answer "how many are held now"
	// after an arena slot is parked and re-woken, so the control observation has its own gauge.
	liveSlots atomic.Int64
	liveBytes atomic.Int64
}

func (s *goReadSlots) configure(count int, stride int) {
	if s.buffers != nil && len(s.buffers) == count && s.stride == stride {
		return
	}
	s.release()
	s.buffers = make([]*buf.Buffer, count)
	s.stride = stride
}

func (s *goReadSlots) wake(count int) {
	if !goArenaEnabled() {
		return
	}
	if s.region == nil {
		s.region = goRegionMap(len(s.buffers) * s.stride)
	}
	if count <= s.woken {
		return
	}
	// Waking re-enables slots the sleep parked, so the live-slot gauge has to go back up by exactly that many.
	goReadSlotHeld.Add(int64(count - s.woken))
	s.liveSlots.Add(int64(count - s.woken))
	s.liveBytes.Add(int64(count-s.woken) * int64(s.stride))
	start := s.woken * s.stride &^ (goPageSize - 1)
	end := min((count*s.stride+goPageSize-1)&^(goPageSize-1), len(s.region))
	goRegionReuse(s.region[start:end])
	s.woken = count
}

func (s *goReadSlots) slot(index int) *buf.Buffer {
	if goArenaEnabled() && index >= s.woken {
		s.wake(index + 1)
	}
	buffer := s.buffers[index]
	if buffer != nil {
		return buffer
	}
	if goArenaEnabled() {
		buffer = buf.With(s.region[index*s.stride : (index+1)*s.stride])
	} else {
		buffer = buf.NewSize(s.stride)
		s.liveSlots.Add(1)
		s.liveBytes.Add(int64(s.stride))
	}
	goReadSlotMaterialized.Add(1)
	if !goArenaEnabled() {
		// The arena's slots are counted by wake/sleep as a region; counting them again here would double the gauge.
		goReadSlotHeld.Add(1)
	}
	s.materialized.Add(1)
	s.buffers[index] = buffer
	return buffer
}

func (s *goReadSlots) sleep() {
	if !goArenaEnabled() {
		released := 0
		for _, buffer := range s.buffers {
			if buffer != nil {
				released++
			}
		}
		if released > 0 {
			goReadSlotReleased.Add(int64(released))
			goReadSlotHeld.Add(-int64(released))
			s.released.Add(int64(released))
			s.liveSlots.Add(-int64(released))
			s.liveBytes.Add(-int64(released) * int64(s.stride))
		}
		buf.ReleaseMulti(s.buffers)
		clear(s.buffers)
		return
	}
	if s.woken == 0 {
		// Nothing was materialised in this window, so this call gives nothing back and must not be counted: a
		// release that released nothing is not evidence of reclaim.
		return
	}
	goReadSlotReleased.Add(int64(s.woken))
	goReadSlotHeld.Add(-int64(s.woken))
	s.released.Add(int64(s.woken))
	s.liveSlots.Add(-int64(s.woken))
	s.liveBytes.Add(-int64(s.woken) * int64(s.stride))
	end := min((s.woken*s.stride+goPageSize-1)&^(goPageSize-1), len(s.region))
	goRegionPark(s.region[:end])
	s.woken = 0
}

// snapshot reports this pool's materialisations and releases, for a test that must not read package-wide counters.
func (s *goReadSlots) snapshot() (materialized int64, released int64) {
	return s.materialized.Load(), s.released.Load()
}

type goReadSlotUsage struct {
	LiveSlots    int64
	LiveBytes    int64
	Materialized int64
	Released     int64
}

func (s *goReadSlots) usage() goReadSlotUsage {
	return goReadSlotUsage{
		LiveSlots:    s.liveSlots.Load(),
		LiveBytes:    s.liveBytes.Load(),
		Materialized: s.materialized.Load(),
		Released:     s.released.Load(),
	}
}

func (s *goReadSlots) release() {
	if goArenaEnabled() {
		if s.region != nil {
			// The region goes away entirely, so every slot it was counting stops being live.
			if s.woken > 0 {
				goReadSlotHeld.Add(-int64(s.woken))
			}
			goRegionUnmap(s.region)
			s.region = nil
		}
	} else {
		live := 0
		for _, buffer := range s.buffers {
			if buffer != nil {
				live++
			}
		}
		if live > 0 {
			goReadSlotHeld.Add(-int64(live))
		}
		buf.ReleaseMulti(s.buffers)
	}
	s.buffers = nil
	s.stride = 0
	s.woken = 0
	s.liveSlots.Store(0)
	s.liveBytes.Store(0)
}

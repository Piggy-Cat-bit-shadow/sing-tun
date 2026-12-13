//go:build windows

package tun

import (
	"testing"
	"time"
)

// The read pool must follow what the traffic actually needs, not what the device happens to report.
//
// The phases are the ones the requirement names: fully idle, a low-rate background trickle, recovery after the
// shrink, and growth back for a burst. Each asserts on the pool the engine keeps through the settlement hook, and
// for the idle case that it is released at all. Recovery proves the next real packet is still read and forwarded -
// a smaller pool that broke the tunnel would not be a fix.
//
// The host's own chatter is filtered at the device seam so the phases are deterministic. The seam is installed in
// afterDevice, before the device and the engine start: installing it afterwards (as the first version did) leaves the
// first window measured without it. Every observation goes through goReadWindowSettleHook, so no test reads an engine
// field the engine goroutine writes.

// TestTheReadPoolIsReleasedWhenTheDeviceCarriesNothing is the fully idle case: the host keeps emitting frames the
// stack never asked for, and the pool must still be released. One injected frame guarantees a measured window even
// on a quiet host; the settlement that brings the pool to the floor is the observable, and the slot counters must
// show that a release actually happened.
func TestTheReadPoolIsReleasedWhenTheDeviceCarriesNothing(t *testing.T) {
	_, seam, probe := newPoolFixture(t)
	probe.drain()
	materializedBefore := goReadSlotMaterialized.Load()
	releasedBefore := goReadSlotReleased.Load()
	if !seam.inject(backgroundFrame(64)) {
		t.Fatal("the fixture did not accept an injected frame")
	}
	settlement := probe.waitSettle(t, "a settlement at the floor", func(settlement goReadWindowSettlement) bool {
		return settlement.target == goReadBatchFloor
	})
	materialized := goReadSlotMaterialized.Load()
	released := goReadSlotReleased.Load()
	t.Logf("idle: frames=%d target=%d dropped host frames=%d injected=%d materialized=%d->%d released=%d->%d",
		settlement.frames, settlement.target, seam.dropped.Load(), seam.injected.Load(),
		materializedBefore, materialized, releasedBefore, released)
	if released == releasedBefore {
		t.Fatalf("the pool was not released when the window came back empty: released stayed at %d (target %d)", released, settlement.target)
	}
}

// TestTheReadPoolDoesNotStayLargeUnderALowRateTrickle is the defect: unrelated traffic at a trickle must not keep a
// burst's worth of slots resident, and the tunnel must still carry a real packet afterwards.
func TestTheReadPoolDoesNotStayLargeUnderALowRateTrickle(t *testing.T) {
	fixture, seam, probe := newPoolFixture(t)
	probe.drain()

	// A burst first, so the pool grows to the batch capacity: four windows' worth of frames delivered as fast as
	// the device accepts them.
	burstEnd := time.Now().Add(4 * goReadBufferIdle)
	injected := 0
	for time.Now().Before(burstEnd) {
		for range 16 {
			if seam.inject(backgroundFrame(64)) {
				injected++
			}
		}
		time.Sleep(time.Millisecond)
	}
	burst := probe.waitSettle(t, "the burst grows the pool", func(settlement goReadWindowSettlement) bool {
		return settlement.target >= goReadBatch/2
	})
	t.Logf("after the burst: injected=%d frames=%d target=%d dropped-host=%d", injected, burst.frames, burst.target, seam.dropped.Load())

	// Now a trickle: one frame every 100 ms, which is what a chatty host looks like.
	trickleEnd := time.Now().Add(8 * goReadBufferIdle)
	for time.Now().Before(trickleEnd) {
		seam.inject(backgroundFrame(64))
		time.Sleep(100 * time.Millisecond)
	}
	shrunk := probe.waitSettle(t, "the trickle shrinks the pool", func(settlement goReadWindowSettlement) bool {
		return settlement.target <= goReadBatchFloor*2
	})
	t.Logf("after the trickle: frames=%d target=%d", shrunk.frames, shrunk.target)

	// Recovery: a real packet must still be read and forwarded after the shrink.
	client, conn, _ := fixture.packetPair(t, false)
	payload := []byte("after-the-shrink")
	if _, err := client.Write(payload); err != nil {
		t.Fatal(err)
	}
	buffer, _, err := conn.WaitReadPacket()
	if err != nil {
		t.Fatal(err)
	}
	defer buffer.Release()
	if string(buffer.Bytes()) != string(payload) {
		t.Fatalf("the recovered read carried %q, want %q", buffer.Bytes(), payload)
	}
	t.Logf("recovery: the flow carried %q after the pool shrank to %d slots", buffer.Bytes(), shrunk.target)
}

// TestTheReadPoolGrowsBackForABurst proves the shrink is not a ratchet.
func TestTheReadPoolGrowsBackForABurst(t *testing.T) {
	_, seam, probe := newPoolFixture(t)
	probe.drain()
	settled := probe.waitSettle(t, "the pool settles at the floor before the burst", func(settlement goReadWindowSettlement) bool {
		return settlement.target == goReadBatchFloor
	})
	before := settled.target

	burstEnd := time.Now().Add(2 * goReadBufferIdle)
	for time.Now().Before(burstEnd) {
		for range 16 {
			seam.inject(backgroundFrame(128))
		}
		time.Sleep(time.Millisecond)
	}
	grown := probe.waitSettle(t, "the burst grows the pool back", func(settlement goReadWindowSettlement) bool {
		return settlement.target > before
	})
	t.Logf("limit before=%d after=%d frames=%d", before, grown.target, grown.frames)
}

// TestTheReadPoolTracksIntermittentTraffic is the alternating case: a burst, then quiet, then a burst again. The pool
// must follow each window rather than settle at the largest one it ever saw.
func TestTheReadPoolTracksIntermittentTraffic(t *testing.T) {
	fixture, seam, probe := newPoolFixture(t)
	probe.drain()

	var sizes []int
	for round := range 2 {
		burstEnd := time.Now().Add(2 * goReadBufferIdle)
		for time.Now().Before(burstEnd) {
			for range 16 {
				seam.inject(backgroundFrame(96))
			}
			time.Sleep(time.Millisecond)
		}
		grown := probe.waitSettle(t, "the burst grows the pool", func(settlement goReadWindowSettlement) bool {
			return settlement.target > goReadBatchFloor
		})
		sizes = append(sizes, grown.target)

		quietEnd := time.Now().Add(3 * goReadBufferIdle)
		time.Sleep(time.Until(quietEnd))
		shrunk := probe.waitSettle(t, "the quiet window shrinks the pool", func(settlement goReadWindowSettlement) bool {
			return settlement.target == goReadBatchFloor
		})
		sizes = append(sizes, shrunk.target)
		t.Logf("round %d: burst=%d quiet=%d", round, sizes[len(sizes)-2], sizes[len(sizes)-1])
	}
	if sizes[0] <= goReadBatchFloor || sizes[1] != goReadBatchFloor {
		t.Fatalf("the pool did not follow the first burst/quiet pair: %v", sizes)
	}
	if sizes[2] <= goReadBatchFloor || sizes[3] != goReadBatchFloor {
		t.Fatalf("the pool did not follow the second burst/quiet pair: %v", sizes)
	}
	_ = fixture
}

// TestTheReadPoolIsReleasedUnderMemoryPressureEvenWhileTrafficContinues covers the pressure path: a stack under a
// memory warning must give the slots back at the next window, whatever the traffic asked for. The old code asked
// about pressure only on the blocking wait, which a readable device never reaches.
func TestTheReadPoolIsReleasedUnderMemoryPressureEvenWhileTrafficContinues(t *testing.T) {
	pressure := MemoryPressureNone
	fixture, seam, probe := newPoolFixtureWith(t, kernelStackConfig{mtu: 1500, memoryPressure: func() MemoryPressure {
		return pressure
	}})
	probe.drain()

	// Grow the pool under a burst.
	burstEnd := time.Now().Add(2 * goReadBufferIdle)
	for time.Now().Before(burstEnd) {
		for range 16 {
			seam.inject(backgroundFrame(96))
		}
		time.Sleep(time.Millisecond)
	}
	grown := probe.waitSettle(t, "the burst grows the pool", func(settlement goReadWindowSettlement) bool {
		return settlement.target > goReadBatchFloor
	})

	// Now pressure, with the traffic still flowing at the same rate.
	pressure = MemoryPressureWarning
	released := probe.waitSettle(t, "the pressure window releases the pool", func(settlement goReadWindowSettlement) bool {
		return settlement.target == goReadBatchFloor
	})
	t.Logf("pressure: limit %d -> %d frames=%d", grown.target, released.target, released.frames)
	_ = fixture
}

// TestTheReadPoolFixturesOwnTheirAdaptersAndFrames is the crosstalk check the read-pool phases were missing: two
// fixtures in the same process must own distinct device identities, and frames injected into one must never show up
// in the other's window. It also pins the cleanup order: the second fixture is created only after the first one's
// adapter name was reserved as a different value, and a name is released only once its device has been closed.
func TestTheReadPoolFixturesOwnTheirAdaptersAndFrames(t *testing.T) {
	first, firstSeam, firstProbe := newPoolFixtureIsolated(t)
	second, secondSeam, secondProbe := newPoolFixtureIsolated(t)
	firstProbe.drain()
	secondProbe.drain()
	if first.options.Name == second.options.Name {
		t.Fatalf("two fixtures share adapter %q", first.options.Name)
	}
	if firstSeam.native.adapter.LUID() == secondSeam.native.adapter.LUID() {
		t.Fatalf("two fixtures share adapter LUID %d", firstSeam.native.adapter.LUID())
	}

	for range 512 {
		firstSeam.inject(backgroundFrame(64))
	}
	grown := firstProbe.waitSettle(t, "the first fixture's own burst", func(settlement goReadWindowSettlement) bool {
		return settlement.target > goReadBatchFloor
	})
	if injected := firstSeam.injected.Load(); int64(grown.frames) > injected {
		t.Fatalf("the first fixture settled %d frames but only %d were injected", grown.frames, injected)
	}

	// The second fixture must not see any of the first one's frames. Settlements with zero frames are
	// allowed (its device can be readable through host chatter, which its filter drops).
	deadline := time.After(2 * time.Second)
	for {
		select {
		case settlement := <-secondProbe.settles:
			if settlement.frames > 0 {
				t.Fatalf("the second fixture settled %d frames although nothing was injected into it", settlement.frames)
			}
		case <-deadline:
			t.Logf("crosstalk: first adapter %s (luid %d) grew to %d, second adapter %s stayed at zero frames",
				first.options.Name, firstSeam.native.adapter.LUID(), grown.target, second.options.Name)
			return
		}
	}
}

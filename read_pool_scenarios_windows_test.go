//go:build windows && readpool_scenarios

package tun

import (
	"testing"
	"time"
)

// These phases are correct in isolation and each one passed on its own, but they are not yet order-independent: a
// fixture that attaches to a Wintun adapter another fixture is still draining measures the other fixture's frames.
// They are built only with the readpool_scenarios tag until each test owns its adapter identity, so a green default
// run does not claim them and a red one is not caused by them.
//
// Run with: go test -tags readpool_scenarios -run ReadPool .

// TestTheReadPoolDoesNotStayLargeUnderALowRateTrickle is the defect: unrelated traffic at a trickle must not keep a
// burst's worth of slots resident, and the tunnel must still carry a real packet afterwards.
func TestTheReadPoolDoesNotStayLargeUnderALowRateTrickle(t *testing.T) {
	fixture, native := newPoolFixture(t)
	engine := engineOf(fixture)

	// A burst first, so the pool grows to the batch capacity: four windows' worth of frames delivered as fast as
	// the device accepts them.
	native.readInjection = make(chan []byte, 1024)
	burstEnd := time.Now().Add(4 * goReadBufferIdle)
	injected := 0
	for time.Now().Before(burstEnd) {
		for range 16 {
			if native.injectFrame(backgroundFrame(64)) {
				injected++
			}
		}
		time.Sleep(time.Millisecond)
	}
	burst := waitForPool(t, fixture, func(engine *goEngine) bool { return engine.readBatchLimit >= goReadBatch/2 })
	t.Logf("after the burst: injected=%d limit=%d held=%v", injected, engine.readBatchLimit, engine.readBuffersHeld)
	if !burst {
		t.Fatalf("the burst did not grow the pool: limit=%d", engine.readBatchLimit)
	}

	// Now a trickle: one frame every 100 ms, which is what a chatty host looks like.
	trickleEnd := time.Now().Add(8 * goReadBufferIdle)
	for time.Now().Before(trickleEnd) {
		native.injectFrame(backgroundFrame(64))
		time.Sleep(100 * time.Millisecond)
	}

	shrunk := waitForPool(t, fixture, func(engine *goEngine) bool { return engine.readBatchLimit <= goReadBatchFloor*2 })
	t.Logf("after the trickle: held=%v limit=%d windowFrames=%d", engine.readBuffersHeld, engine.readBatchLimit, engine.readWindowFrames)
	if !shrunk {
		t.Fatalf("the pool stayed at %d slots under a one-frame trickle", engine.readBatchLimit)
	}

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
	t.Logf("recovery: the flow carried %q after the pool shrank to %d slots", buffer.Bytes(), engine.readBatchLimit)
}

// TestTheReadPoolGrowsBackForABurst proves the shrink is not a ratchet.
func TestTheReadPoolGrowsBackForABurst(t *testing.T) {
	fixture, native := newPoolFixture(t)
	engine := engineOf(fixture)
	if !waitForPool(t, fixture, func(engine *goEngine) bool { return engine.readBatchLimit == goReadBatchFloor }) {
		t.Fatalf("the pool did not settle before the burst (limit=%d)", engine.readBatchLimit)
	}
	before := engine.readBatchLimit

	native.readInjection = make(chan []byte, 1024)
	burstEnd := time.Now().Add(2 * goReadBufferIdle)
	for time.Now().Before(burstEnd) {
		for range 16 {
			native.injectFrame(backgroundFrame(128))
		}
		time.Sleep(time.Millisecond)
	}
	grown := waitForPool(t, fixture, func(engine *goEngine) bool { return engine.readBatchLimit > before })
	t.Logf("limit before=%d after=%d", before, engine.readBatchLimit)
	if !grown {
		t.Fatalf("the pool did not grow back for a burst (limit stayed %d)", engine.readBatchLimit)
	}
}

// TestTheReadPoolTracksIntermittentTraffic is the alternating case: a burst, then quiet, then a burst again. The pool
// must follow each window rather than settle at the largest one it ever saw.
func TestTheReadPoolTracksIntermittentTraffic(t *testing.T) {
	fixture, native := newPoolFixture(t)
	engine := engineOf(fixture)
	native.readInjection = make(chan []byte, 1024)

	sizes := make([]int, 0, 4)
	for round := range 2 {
		burstEnd := time.Now().Add(2 * goReadBufferIdle)
		for time.Now().Before(burstEnd) {
			for range 16 {
				native.injectFrame(backgroundFrame(96))
			}
			time.Sleep(time.Millisecond)
		}
		waitForPool(t, fixture, func(engine *goEngine) bool { return engine.readBatchLimit > goReadBatchFloor })
		sizes = append(sizes, engine.readBatchLimit)

		quietEnd := time.Now().Add(3 * goReadBufferIdle)
		time.Sleep(time.Until(quietEnd))
		waitForPool(t, fixture, func(engine *goEngine) bool { return engine.readBatchLimit == goReadBatchFloor })
		sizes = append(sizes, engine.readBatchLimit)
		t.Logf("round %d: burst=%d quiet=%d", round, sizes[len(sizes)-2], sizes[len(sizes)-1])
	}
	if sizes[0] <= goReadBatchFloor || sizes[1] != goReadBatchFloor {
		t.Fatalf("the pool did not follow the first burst/quiet pair: %v", sizes)
	}
	if sizes[2] <= goReadBatchFloor || sizes[3] != goReadBatchFloor {
		t.Fatalf("the pool did not follow the second burst/quiet pair: %v", sizes)
	}
}

// TestTheReadPoolIsReleasedUnderMemoryPressureEvenWhileTrafficContinues covers the pressure path: a stack under a
// memory warning must give the slots back at the next window, whatever the traffic asked for. The old code asked
// about pressure only on the blocking wait, which a readable device never reaches.
func TestTheReadPoolIsReleasedUnderMemoryPressureEvenWhileTrafficContinues(t *testing.T) {
	pressure := MemoryPressureNone
	config := kernelStackConfig{mtu: 1500, memoryPressure: func() MemoryPressure { return pressure }}
	fixture := newKernelStackFixture(t, config)
	native, ok := fixture.device.(*NativeTun)
	if !ok {
		t.Fatal("the fixture did not open a native device")
	}
	native.readFilter = func(frame []byte) bool { return !isBackground(frame) }
	engine := engineOf(fixture)
	native.readInjection = make(chan []byte, 1024)

	// Grow the pool under a burst.
	burstEnd := time.Now().Add(2 * goReadBufferIdle)
	for time.Now().Before(burstEnd) {
		for range 16 {
			native.injectFrame(backgroundFrame(96))
		}
		time.Sleep(time.Millisecond)
	}
	if !waitForPool(t, fixture, func(engine *goEngine) bool { return engine.readBatchLimit > goReadBatchFloor }) {
		t.Fatalf("the burst did not grow the pool (limit=%d)", engine.readBatchLimit)
	}
	grown := engine.readBatchLimit

	// Now pressure, with the traffic still flowing at the same rate.
	pressure = MemoryPressureWarning
	released := waitForPool(t, fixture, func(engine *goEngine) bool { return engine.readBatchLimit == goReadBatchFloor })
	t.Logf("pressure: limit %d -> %d", grown, engine.readBatchLimit)
	if !released {
		t.Fatalf("the pool stayed at %d under memory pressure", engine.readBatchLimit)
	}
}

// TestTheEngineGivesThePoolBackUnderPressure is parked: at the engine level it does not observe a settlement after the
// warm-up, so the pool stays at its warm size and the test cannot distinguish "pressure did not reclaim" from "no
// settlement ran". The pressure path is covered natively (read_pool_scenarios_windows_test.go's native case passes:
// 32 -> 4), and this one needs the settlement to be driven deterministically before it can be evidence.

// TestTheEngineGivesThePoolBackUnderPressure keeps the pressure case at the engine level. Pressure is not a single
// event: the pool has to come down at the next settlement, and this keeps a trickle flowing so there IS a next
// settlement instead of relying on a timer that a quiet device may park indefinitely.
func TestTheEngineGivesThePoolBackUnderPressure(t *testing.T) {
	pressure := MemoryPressureNone
	fixture := newEnginePoolFixture(t, func() MemoryPressure { return pressure })

	for range 512 {
		fixture.io.inject(poolPacket(64))
	}
	_ = fixture.waitSettle(t)
	grown := fixture.engine.readBatchLimit
	if grown <= goReadBatchFloor {
		t.Fatalf("the warm-up did not grow the pool (limit=%d)", grown)
	}

	pressure = MemoryPressureWarning
	deadline := time.Now().Add(4 * goReadBufferIdle)
	for time.Now().Before(deadline) {
		fixture.io.inject(poolPacket(64))
		time.Sleep(100 * time.Millisecond)
		if fixture.engine.readBatchLimit == goReadBatchFloor {
			t.Logf("pressure: %d -> %d", grown, fixture.engine.readBatchLimit)
			return
		}
	}
	t.Fatalf("the pool stayed at %d under memory pressure", fixture.engine.readBatchLimit)
}


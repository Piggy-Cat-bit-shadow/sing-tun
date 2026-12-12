//go:build windows

package tun

import (
	"testing"
	"time"
)

// The read pool must follow what the traffic actually needs, not what the device happens to report.
//
// The phases are the ones the requirement names: fully idle, a low-rate background trickle, recovery after the
// shrink, and growth back for a burst. Each asserts on the pool the engine keeps (readBatchLimit, and for the idle
// case that it is released at all), and recovery proves the next real packet is still read and forwarded - a smaller
// pool that broke the tunnel would not be a fix.
//
// The host's own chatter is filtered at the device seam so the phases are deterministic. Without that filter the same
// test measures whatever MLD/IGMP/NetBIOS the machine emits, which is exactly why the native idle case could not be
// observed before; the synthetic background below reproduces the shape under the test's control.
const (
	poolPhaseBudget = 6 * goReadBufferIdle
	poolPoll        = 10 * time.Millisecond
)

// engineOf is the single engine a fixture's stack runs with (one queue unless the config asked for more).
func engineOf(fixture *kernelStackFixture) *goEngine {
	return fixture.stack.engines[0]
}

// newPoolFixture opens a native device whose host chatter is dropped. What the phases deliver is what they inject.
func newPoolFixture(t *testing.T) (*kernelStackFixture, *NativeTun) {
	t.Helper()
	config := kernelStackConfig{mtu: 1500}
	fixture := newKernelStackFixture(t, config)
	native, ok := fixture.device.(*NativeTun)
	if !ok {
		t.Fatal("the fixture did not open a native device")
	}
	native.readFilter = func(frame []byte) bool { return !isBackground(frame) }
	return fixture, native
}

func waitForPool(t *testing.T, fixture *kernelStackFixture, predicate func(*goEngine) bool) bool {
	t.Helper()
	deadline := time.Now().Add(poolPhaseBudget)
	for time.Now().Before(deadline) {
		if predicate(engineOf(fixture)) {
			return true
		}
		time.Sleep(poolPoll)
	}
	return false
}

// TestTheReadPoolIsReleasedWhenTheDeviceCarriesNothing is the fully idle case: no frame is ever usable, and the pool
// must still be released. This is the case the old reclaim could not handle once the interface reported anything.
func TestTheReadPoolIsReleasedWhenTheDeviceCarriesNothing(t *testing.T) {
	fixture, native := newPoolFixture(t)
	// Host chatter passes the seam as "not background" here, which is what made the old path spin forever; instead,
	// nothing at all is delivered after the fixture starts.
	native.readFilter = func([]byte) bool { return false }
	if !waitForPool(t, fixture, func(engine *goEngine) bool {
		return !engine.readBuffersHeld && engine.readBatchLimit == goReadBatchFloor
	}) {
		engine := engineOf(fixture)
		t.Fatalf("the pool was not released on a silent device: held=%v limit=%d", engine.readBuffersHeld, engine.readBatchLimit)
	}
}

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

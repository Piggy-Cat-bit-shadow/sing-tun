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
	// Nothing at all is delivered: the filter is installed before the engine starts, so the first window is measured
	// with it already in place.
	config := kernelStackConfig{mtu: 1500, afterDevice: func(device Tun) {
		if tun, ok := device.(*NativeTun); ok {
			tun.readFilter = func([]byte) bool { return false }
		}
	}}
	fixture := newKernelStackFixture(t, config)
	if !waitForPool(t, fixture, func(engine *goEngine) bool {
		return !engine.readBuffersHeld && engine.readBatchLimit == goReadBatchFloor
	}) {
		engine := engineOf(fixture)
		t.Fatalf("the pool was not released on a silent device: held=%v limit=%d", engine.readBuffersHeld, engine.readBatchLimit)
	}
}

package tun

// What the parked path owes, measured instead of argued.
//
// # Why these tests exist
//
// T06 is the memory device's positive-timeout park: with no traffic and an empty inbound ring the
// engine still has to return at the read-buffer release instant, and the historical complaint was
// that every one of those parks creates or re-arms a timer. The engine parks after every burst, so
// the property is a COUNT per park, not a shape in the source: a suite that only proves "the wait
// returns at the deadline" is green on the implementation that re-arms on every park, which is the
// behaviour under test. These cases therefore pin the count directly, and a separate case pins the
// deadline itself so the count cannot be met by not waiting at all.
//
// The count is read through the seams in stack_go_io_memory.go, so the same suite runs before and
// after the implementation change and only the numbers move.

import (
	"net/netip"
	"runtime"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
)

// withWaitTimerStats installs a counter for the duration of one test. The counter is published
// through an atomic pointer rather than by swapping the seam functions, because the engine goroutine
// reads the seams concurrently.
func withWaitTimerStats(t *testing.T) *goWaitTimerStats {
	t.Helper()
	stats := new(goWaitTimerStats)
	if !goWaitTimerCounter.CompareAndSwap(nil, stats) {
		t.Fatal("another test already installed a wait-timer counter")
	}
	t.Cleanup(func() { goWaitTimerCounter.CompareAndSwap(stats, nil) })
	return stats
}

func newParkTimerTestStack(t *testing.T) (*Go, *MemoryTun, *goEngine) {
	t.Helper()
	device := NewMemoryTun(MemoryTunOptions{
		MTU:      1500,
		Outbound: func(packets []*buf.Buffer) { buf.ReleaseMulti(packets) },
	})
	stack := wakeupTestStack(t, device, nil)
	return stack, device, stack.engines[0]
}

// TestGoEngineParkDoesNotCreateOrStopTheDeviceTimer is the T06 property: the engine parks after every
// burst, and a park must not build a timer.
//
// Two numbers separate the implementation that owns one deadline timer from the one that builds a
// timer per parked wait:
//
//   - created at Start: the device's deadline timer belongs to the device's start, not to a wait. A
//     lazily created timer is created by whichever park happens to need it first.
//   - stopped during the window: a park that stops a timer on every wake-up is re-arming per wait.
//     A deadline that outlives the wake does not need stopping, because the deadline did not move.
//
// The resets are deliberately not asserted to zero here: while the engine holds read buffers the
// release instant moves with each burst, so a re-arm per park is correct for that path. The
// unchanged-instant case is pinned by TestMemoryIOArmWaitDeadlineRearmsOnlyWhenTheInstantChanges.
func TestGoEngineParkDoesNotCreateOrStopTheDeviceTimer(t *testing.T) {
	if testing.Short() {
		t.Skip("park-cycle timing")
	}
	previous := runtime.GOMAXPROCS(1)
	defer runtime.GOMAXPROCS(previous)

	stats := withWaitTimerStats(t)
	_, device, engine := newParkTimerTestStack(t)

	if created := stats.created.Load(); created != 1 {
		t.Fatalf("Start created %d device deadline timers, want exactly 1", created)
	}
	if reset, stopped := stats.reset.Load(), stats.stopped.Load(); reset != 0 || stopped != 0 {
		t.Fatalf("Start already reset %d and stopped %d timers, want 0 and 0", reset, stopped)
	}

	clientAddress := netip.MustParseAddr("172.19.0.2")
	localAddress := netip.MustParseAddr("172.19.0.1")

	// The first frame makes the engine read, and reading is what makes the next park a
	// positive-timeout park: the engine then holds read buffers and waits for the release instant.
	wakeupWaitParked(t, engine, device)
	if err := device.WaitWritePackets([][]byte{wakeupICMPEcho(clientAddress, localAddress, 0)}); err != nil {
		t.Fatalf("inject the first frame: %v", err)
	}

	const cycles = 24
	for sequence := 1; sequence <= cycles; sequence++ {
		wakeupWaitParked(t, engine, device)
		if err := device.WaitWritePackets([][]byte{wakeupICMPEcho(clientAddress, localAddress, uint16(sequence))}); err != nil {
			t.Fatalf("inject frame %d: %v", sequence, err)
		}
	}

	created := stats.created.Load()
	stopped := stats.stopped.Load()
	if created != 1 {
		t.Errorf("the parked path created %d extra timers over %d park cycles, want 0 (total 1)",
			created-1, cycles)
	}
	if stopped != 0 {
		t.Errorf("the parked path stopped the deadline timer %d times over %d park cycles; a wake-up "+
			"that does not move the deadline must not stop it", stopped, cycles)
	}
}

// TestGoEngineWakesAtTheReadBufferDeadline pins the deadline the parked path exists for: after a
// burst the engine holds read buffers, parks with a positive timeout, and must return at the release
// instant. A count of zero timers is satisfiable by never waiting; this case is what makes that
// impossible.
func TestGoEngineWakesAtTheReadBufferDeadline(t *testing.T) {
	if testing.Short() {
		t.Skip("waits one read-buffer idle interval")
	}
	_, device, engine := newParkTimerTestStack(t)

	released := make(chan struct{}, 4)
	hook := func() {
		select {
		case released <- struct{}{}:
		default:
		}
	}
	goReadBufferReleaseHook.Store(&hook)
	t.Cleanup(func() { goReadBufferReleaseHook.CompareAndSwap(&hook, nil) })

	wakeupWaitParked(t, engine, device)
	start := time.Now()
	if err := device.WaitWritePackets([][]byte{wakeupICMPEcho(
		netip.MustParseAddr("172.19.0.2"), netip.MustParseAddr("172.19.0.1"), 0)}); err != nil {
		t.Fatalf("inject the frame that starts the idle interval: %v", err)
	}

	select {
	case <-released:
	case <-time.After(5 * time.Second):
		t.Fatal("the engine never released its read buffers: the positive-timeout park did not return at the deadline")
	}
	elapsed := time.Since(start)
	if elapsed < goReadBufferIdle/2 {
		t.Fatalf("the read buffers were released after %v, before the %v idle interval: the park did not wait for its deadline",
			elapsed, goReadBufferIdle)
	}
	if elapsed > 4*time.Second {
		t.Fatalf("the read buffers were released only after %v; the deadline is %v", elapsed, goReadBufferIdle)
	}
}

// TestGoEngineCloseIsNotHeldUpByAParkedDeadline pins the close half of the same contract: a park
// waiting on a deadline must return as soon as the device closes, not when the deadline expires.
func TestGoEngineCloseIsNotHeldUpByAParkedDeadline(t *testing.T) {
	if testing.Short() {
		t.Skip("park-cycle timing")
	}
	_, device, engine := newParkTimerTestStack(t)

	wakeupWaitParked(t, engine, device)
	start := time.Now()
	if err := device.Close(); err != nil {
		t.Fatalf("close the device under a parked engine: %v", err)
	}
	elapsed := time.Since(start)
	if elapsed > time.Second {
		t.Fatalf("closing the device under a parked wait took %v; the wait did not return on the close signal",
			elapsed)
	}
}

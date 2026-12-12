package tun

// The mechanism behind the parked path's count, case by case.
//
// stack_go_memory_park_timer_test.go pins the count through a real engine and is readable before and
// after the change. These cases pin the pieces that only exist after it: the instant name that lets
// a park skip re-arming, the fallback for a caller that waits without publishing one, and the stop
// at close. Without them the engine-level count could be satisfied by a mechanism that re-arms for
// every distinct instant but never fires.

import (
	"errors"
	"os"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
)

func newBareMemoryIO(t *testing.T) (*goMemoryIO, *MemoryTun) {
	t.Helper()
	device := NewMemoryTun(MemoryTunOptions{
		MTU:      1500,
		Outbound: func(packets []*buf.Buffer) { buf.ReleaseMulti(packets) },
	})
	memoryIO := &goMemoryIO{
		stack:   nil,
		tun:     device,
		handed:  make([]*buf.Buffer, 0, goReadBatch),
		blocked: make(map[*OutboundQueue]*goBlockedWriters),
	}
	if err := memoryIO.start(); err != nil {
		t.Fatalf("start the memory IO: %v", err)
	}
	t.Cleanup(func() {
		_ = memoryIO.close()
		_ = device.Close()
	})
	return memoryIO, device
}

// TestMemoryIOArmWaitDeadlineRearmsOnlyWhenTheInstantChanges is the property the count rests on: a
// park publishes an instant, and publishing the same instant again costs no timer operation.
func TestMemoryIOArmWaitDeadlineRearmsOnlyWhenTheInstantChanges(t *testing.T) {
	stats := withWaitTimerStats(t)
	memoryIO, _ := newBareMemoryIO(t)

	if created := stats.created.Load(); created != 1 {
		t.Fatalf("start created %d deadline timers, want exactly 1", created)
	}
	if memoryIO.armedUntil != goWaitDeadlineNone {
		t.Fatalf("start left the timer armed at %d, want no deadline", memoryIO.armedUntil)
	}

	first := goWaitDeadline{at: memoryIO.nowNanos() + int64(time.Hour), after: time.Hour}
	memoryIO.armWaitDeadline(first)
	if reset := stats.reset.Load(); reset != 1 {
		t.Fatalf("arming the first deadline performed %d resets, want 1", reset)
	}

	memoryIO.armWaitDeadline(first)
	if reset := stats.reset.Load(); reset != 1 {
		t.Fatalf("re-publishing the same instant performed %d resets, want still 1: a park that "+
			"does not move the deadline must not touch the timer", reset)
	}
	if memoryIO.armedUntil != first.at {
		t.Fatalf("armedUntil = %d, want the published instant %d", memoryIO.armedUntil, first.at)
	}

	second := goWaitDeadline{at: first.at + int64(time.Minute), after: time.Hour - time.Minute}
	memoryIO.armWaitDeadline(second)
	if reset := stats.reset.Load(); reset != 2 {
		t.Fatalf("moving the deadline performed %d resets in total, want 2", reset)
	}

	// An indefinite wait owns no deadline, so the armed one has to go: leaving it would wake the
	// engine at an instant it is not waiting for.
	memoryIO.armWaitDeadline(goWaitDeadline{at: 0, after: goWaitIndefinite})
	if stopped := stats.stopped.Load(); stopped != 1 {
		t.Fatalf("an indefinite wait stopped the timer %d times, want 1", stopped)
	}
	if memoryIO.armedUntil != goWaitDeadlineNone {
		t.Fatalf("an indefinite wait left armedUntil = %d, want no deadline", memoryIO.armedUntil)
	}
	if created := stats.created.Load(); created != 1 {
		t.Fatalf("the whole sequence created %d timers, want exactly 1", created)
	}
}

// TestMemoryIOCloseStopsTheDeadlineTimer pins the stop half: the one timer the device owns is stopped
// by close, not by a wait.
func TestMemoryIOCloseStopsTheDeadlineTimer(t *testing.T) {
	stats := withWaitTimerStats(t)
	memoryIO, _ := newBareMemoryIO(t)
	memoryIO.armWaitDeadline(goWaitDeadline{at: memoryIO.nowNanos() + int64(time.Hour), after: time.Hour})
	if stopped := stats.stopped.Load(); stopped != 0 {
		t.Fatalf("arming a deadline stopped the timer %d times, want 0", stopped)
	}
	if err := memoryIO.close(); err != nil {
		t.Fatalf("close the memory IO: %v", err)
	}
	if stopped := stats.stopped.Load(); stopped != 1 {
		t.Fatalf("close stopped the deadline timer %d times, want 1", stopped)
	}
	if memoryIO.armedUntil != goWaitDeadlineNone {
		t.Fatalf("close left armedUntil = %d, want no deadline", memoryIO.armedUntil)
	}
}

// TestMemoryIOWaitReturnsAtTheArmedDeadline pins the deadline the count must not remove: publishing
// an instant makes the following wait return at it, not later.
func TestMemoryIOWaitReturnsAtTheArmedDeadline(t *testing.T) {
	memoryIO, _ := newBareMemoryIO(t)

	const waitFor = 60 * time.Millisecond
	memoryIO.armWaitDeadline(goWaitDeadline{
		at:    memoryIO.nowNanos() + int64(waitFor),
		after: waitFor,
	})
	start := time.Now()
	ready, count, err := memoryIO.wait(waitFor, nil)
	elapsed := time.Since(start)
	if err != nil || ready || count != 0 {
		t.Fatalf("wait returned ready=%v count=%d err=%v on an empty ring, want not-ready", ready, count, err)
	}
	if elapsed < waitFor-waitFor/10 {
		t.Fatalf("wait returned after %v, before the armed deadline %v", elapsed, waitFor)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("wait returned after %v, long past the armed deadline %v", elapsed, waitFor)
	}
}

// TestMemoryIOWaitFallsBackWhenNothingIsArmed pins the safety net. A wait with a positive timeout and
// no published instant must still return at its timeout: the alternative is a wait that blocks until
// an unrelated event, which is a hang for a caller that forgot the publication.
func TestMemoryIOWaitFallsBackWhenNothingIsArmed(t *testing.T) {
	stats := withWaitTimerStats(t)
	memoryIO, _ := newBareMemoryIO(t)
	if memoryIO.armedUntil != goWaitDeadlineNone {
		t.Fatalf("a freshly started device is already armed at %d", memoryIO.armedUntil)
	}

	const waitFor = 40 * time.Millisecond
	start := time.Now()
	if ready, _, err := memoryIO.wait(waitFor, nil); err != nil || ready {
		t.Fatalf("wait returned ready=%v err=%v on an empty ring, want not-ready", ready, err)
	}
	elapsed := time.Since(start)
	if elapsed < waitFor-waitFor/10 {
		t.Fatalf("the fallback returned after %v, before the timeout %v", elapsed, waitFor)
	}
	if reset := stats.reset.Load(); reset != 1 {
		t.Fatalf("the fallback performed %d resets, want exactly 1 (no new timer)", reset)
	}
	if created := stats.created.Load(); created != 1 {
		t.Fatalf("the fallback created %d timers in total, want the 1 from start", created)
	}
}

// TestMemoryIOWaitReturnsOnPacketAndClose pins the two wake-ups that are not deadlines: a frame and a
// close must both beat a far deadline.
func TestMemoryIOWaitReturnsOnPacketAndClose(t *testing.T) {
	t.Run("packet", func(t *testing.T) {
		memoryIO, device := newBareMemoryIO(t)
		memoryIO.armWaitDeadline(goWaitDeadline{at: memoryIO.nowNanos() + int64(time.Minute), after: time.Minute})
		go func() {
			time.Sleep(10 * time.Millisecond)
			_ = device.WaitWritePackets([][]byte{{0x45, 0, 0, 20}})
		}()
		start := time.Now()
		ready, _, err := memoryIO.wait(time.Minute, nil)
		if err != nil {
			t.Fatalf("wait on a frame: %v", err)
		}
		if !ready {
			t.Fatal("wait returned not-ready although a frame arrived")
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("a frame took %v to wake the wait", elapsed)
		}
	})
	t.Run("close", func(t *testing.T) {
		memoryIO, device := newBareMemoryIO(t)
		memoryIO.armWaitDeadline(goWaitDeadline{at: memoryIO.nowNanos() + int64(time.Minute), after: time.Minute})
		go func() {
			time.Sleep(10 * time.Millisecond)
			_ = device.Close()
		}()
		start := time.Now()
		ready, _, err := memoryIO.wait(time.Minute, nil)
		if !errors.Is(err, os.ErrClosed) {
			t.Fatalf("wait returned err=%v after close, want os.ErrClosed", err)
		}
		if ready {
			t.Fatal("wait reported a readable ring after close")
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("a close took %v to wake the wait", elapsed)
		}
	})
}

// TestMemoryIOWaitDoesNotAccumulateWakes pins the residual-wake half: a wake consumed by one wait
// must not satisfy the next one. A stale token would make the second wait return immediately with an
// empty ring, and an engine would spin instead of parking.
func TestMemoryIOWaitDoesNotAccumulateWakes(t *testing.T) {
	memoryIO, device := newBareMemoryIO(t)
	memoryIO.armWaitDeadline(goWaitDeadline{at: memoryIO.nowNanos() + int64(time.Minute), after: time.Minute})
	go func() {
		time.Sleep(10 * time.Millisecond)
		_ = device.WaitWritePackets([][]byte{{0x45, 0, 0, 20}})
	}()
	if ready, _, err := memoryIO.wait(time.Minute, nil); err != nil || !ready {
		t.Fatalf("the first wait returned ready=%v err=%v, want a frame", ready, err)
	}

	// Drain the frame the first wait reported, so the ring really is empty for the second wait.
	memoryIO.tun.inboundAccess.Lock()
	for !memoryIO.tun.inbound.empty() {
		frame, _, _ := memoryIO.tun.inbound.pop()
		memoryIO.tun.releaseQueuedBytesLocked(int64(frame.Cap()))
		frame.Release()
	}
	memoryIO.tun.inboundAccess.Unlock()

	const waitFor = 120 * time.Millisecond
	memoryIO.armWaitDeadline(goWaitDeadline{at: memoryIO.nowNanos() + int64(waitFor), after: waitFor})
	start := time.Now()
	if ready, _, err := memoryIO.wait(waitFor, nil); err != nil || ready {
		t.Fatalf("the second wait returned ready=%v err=%v with an empty ring, want not-ready", ready, err)
	}
	if elapsed := time.Since(start); elapsed < waitFor-waitFor/10 {
		t.Fatalf("the second wait returned after %v of its %v deadline: a wake leaked into it", elapsed, waitFor)
	}
}

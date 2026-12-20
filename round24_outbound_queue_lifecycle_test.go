package tun

// Round 24 lifecycle attack on OutboundQueue.Close.
//
// OutboundQueue.Close clears the three rings, unregisters the queue and closes its
// closeSignal. It does not wait for loopHandle: a handler that is blocked when Close runs
// keeps running, and the buffers it was handed remain its own to release. That is the
// established contract (TestMemoryTunQueuedBytesReturnToZeroOnClose closes a queue whose
// handler is blocked). These tests pin that contract with a controlled blocking handler,
// and attack the two gaps around it:
//
//   - a batch that drain() already popped (and whose byte reservation it returned) but
//     that loopHandle has not dispatched yet when Close returns must not reach the handler
//     after Close returned and the caller may already have released the transport;
//   - NewOutboundQueue on a device that is already closed must not register an orphan
//     worker (and registry entry) that no device action can ever stop.

import (
	"errors"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
)

func countGoRoutinesMatching(marker string) int {
	buffer := make([]byte, 1<<20)
	for {
		n := runtime.Stack(buffer, true)
		if n < len(buffer) {
			return strings.Count(string(buffer[:n]), marker)
		}
		buffer = make([]byte, len(buffer)*2)
	}
}

func waitForCondition(t *testing.T, what string, timeout time.Duration, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if condition() {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// TestRound24QueueCloseWhileHandlerBlockedKeepsHandlerOwnership pins the established
// contract on the blocking-handler path: Close returns, the in-flight invocation keeps
// the buffers it was given, no second invocation follows, and the worker exits as soon as
// the handler returns.
func TestRound24QueueCloseWhileHandlerBlockedKeepsHandlerOwnership(t *testing.T) {
	entered := make(chan struct{})
	hold := make(chan struct{})
	var enteredOnce sync.Once
	var inHandler atomic.Bool
	var calls atomic.Int32
	var held []*buf.Buffer
	var heldAccess sync.Mutex
	handler := func(packets []*buf.Buffer) {
		calls.Add(1)
		inHandler.Store(true)
		enteredOnce.Do(func() { close(entered) })
		<-hold
		heldAccess.Lock()
		held = append(held, packets...)
		heldAccess.Unlock()
		buf.ReleaseMulti(packets)
		inHandler.Store(false)
	}
	beforeWorkers := countGoRoutinesMatching("(*OutboundQueue).loopHandle")
	device := NewMemoryTun(MemoryTunOptions{MTU: 1500, BatchSize: 4, MaxQueuedBytes: 1 << 20, Outbound: func([]*buf.Buffer) {}})
	t.Cleanup(func() { _ = device.Close() })
	waitForCondition(t, "the default queue worker to start", 2*time.Second, func() bool {
		return countGoRoutinesMatching("(*OutboundQueue).loopHandle") >= beforeWorkers+1
	})
	baselineWorkers := beforeWorkers + 1
	queue := device.NewOutboundQueue(handler)
	packet := buf.NewSize(100)
	if err := queue.enqueue(packet, nil, goOutboundDatagram, nil, 0); err != nil {
		t.Fatalf("enqueue: %v", err)
	}
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("handler never entered")
	}
	closeDone := make(chan struct{})
	go func() {
		_ = queue.Close()
		close(closeDone)
	}()
	select {
	case <-closeDone:
	case <-time.After(2 * time.Second):
		t.Fatal("queue Close did not return while the handler was blocked")
	}
	if !inHandler.Load() {
		t.Fatal("the handler is no longer active after Close returned")
	}
	if got := device.QueuedBytes(); got != 0 {
		t.Fatalf("device queued bytes %d after Close, want 0", got)
	}
	// The in-flight buffer is not touched by Close: the handler owns it until it returns.
	if packet.Cap() == 0 {
		t.Fatal("the in-flight buffer was released while the handler still owned it")
	}
	heldAccess.Lock()
	if len(held) != 0 {
		t.Fatalf("handler recorded %d buffers while still blocked", len(held))
	}
	heldAccess.Unlock()
	if got := countGoRoutinesMatching("(*OutboundQueue).loopHandle"); got != baselineWorkers+1 {
		t.Fatalf("loopHandle goroutines %d while blocked, want %d", got, baselineWorkers+1)
	}

	// Refused submissions after Close release their buffers and never wake the worker.
	late := buf.NewSize(80)
	late.Write(make([]byte, 80))
	if err := queue.enqueue(late, nil, goOutboundDatagram, nil, 0); !errors.Is(err, errGoFrameDropped) {
		t.Fatalf("enqueue after Close = %v, want errGoFrameDropped", err)
	}
	if late.Cap() != 0 {
		t.Fatal("enqueue after Close did not release its buffer")
	}
	written := buf.NewSize(90)
	written.Write(make([]byte, 90))
	queue.WriteBuffers([]*buf.Buffer{written})
	if written.Cap() != 0 {
		t.Fatal("WriteBuffers after Close did not release its buffer")
	}

	// A new queue on the same device is a new generation: it works while the old handler
	// is still blocked, and the two handler invocations are independent.
	newDelivered := make(chan int, 1)
	newQueue := device.NewOutboundQueue(func(packets []*buf.Buffer) {
		newDelivered <- len(packets)
		buf.ReleaseMulti(packets)
	})
	t.Cleanup(func() { _ = newQueue.Close() })
	if err := newQueue.enqueue(buf.NewSize(64), nil, goOutboundDatagram, nil, 0); err != nil {
		t.Fatalf("enqueue on the new generation: %v", err)
	}
	select {
	case count := <-newDelivered:
		if count != 1 {
			t.Fatalf("new queue delivered %d packets, want 1", count)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the new queue did not deliver while the old handler was blocked")
	}

	close(hold)
	waitForCondition(t, "the old handler to return", 2*time.Second, func() bool { return !inHandler.Load() })
	select {
	case <-queue.loopDone:
	case <-time.After(2 * time.Second):
		t.Fatal("the closed queue worker did not exit after its handler returned")
	}
	// baselineWorkers + the new-generation queue created above and still open.
	if got := countGoRoutinesMatching("(*OutboundQueue).loopHandle"); got != baselineWorkers+1 {
		t.Fatalf("loopHandle goroutines after the old worker exited = %d, want %d", got, baselineWorkers+1)
	}
	if packet.Cap() != 0 {
		t.Fatalf("the handler did not release the in-flight buffer (cap %d)", packet.Cap())
	}
	if calls.Load() != 1 {
		t.Fatalf("handler calls %d, want exactly the one invocation that was already running", calls.Load())
	}
}

// TestRound24QueueCloseDoesNotDispatchAnAlreadyDrainedBatch is the drain -> dispatch
// attack: the worker has popped a batch and returned its byte reservation, then Close
// runs (and returns) before the handler is called. The batch must be released by the
// worker, not handed to a handler of a generation that is already closed.
func TestRound24QueueCloseDoesNotDispatchAnAlreadyDrainedBatch(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	var delivered atomic.Int32
	handler := func(packets []*buf.Buffer) {
		delivered.Add(1)
		buf.ReleaseMulti(packets)
	}
	beforeWorkers := countGoRoutinesMatching("(*OutboundQueue).loopHandle")
	device := NewMemoryTun(MemoryTunOptions{MTU: 1500, BatchSize: 4, MaxQueuedBytes: 1 << 20, Outbound: func([]*buf.Buffer) {}})
	t.Cleanup(func() { _ = device.Close() })
	waitForCondition(t, "the default queue worker to start", 2*time.Second, func() bool {
		return countGoRoutinesMatching("(*OutboundQueue).loopHandle") >= beforeWorkers+1
	})
	baselineWorkers := beforeWorkers + 1
	queue := device.NewOutboundQueue(handler)

	var hookCalls atomic.Int32
	hook := func() {
		if hookCalls.Add(1) > 1 {
			return
		}
		close(entered)
		<-release
	}
	outboundQueueDrainHook.Store(&hook)
	t.Cleanup(func() { outboundQueueDrainHook.Store(nil) })

	packet := buf.NewSize(100)
	if err := queue.enqueue(packet, nil, goOutboundDatagram, nil, 0); err != nil {
		t.Fatalf("enqueue: %v", err)
	}
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("the worker never reached the drain -> dispatch window")
	}
	if err := queue.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if got := device.QueuedBytes(); got != 0 {
		t.Fatalf("device queued bytes %d after Close, want 0", got)
	}
	close(release)
	select {
	case <-queue.loopDone:
	case <-time.After(2 * time.Second):
		t.Fatal("the closed queue worker did not exit")
	}
	if got := countGoRoutinesMatching("(*OutboundQueue).loopHandle"); got != baselineWorkers {
		t.Fatalf("loopHandle goroutines after the closed worker exited = %d, want %d", got, baselineWorkers)
	}
	if got := delivered.Load(); got != 0 {
		t.Fatalf("the handler was invoked %d time(s) after Close returned for a batch drained before Close", got)
	}
	if packet.Cap() != 0 {
		t.Fatalf("the dropped drained batch was not released (cap %d)", packet.Cap())
	}
}

// TestRound24NewOutboundQueueAfterDeviceCloseIsAlreadyClosed: a queue created on a closed
// device has no work it could ever do. It must come back closed (no worker, no registry
// entry) instead of starting a loopHandle that only the caller's queue.Close can end.
func TestRound24NewOutboundQueueAfterDeviceCloseIsAlreadyClosed(t *testing.T) {
	beforeWorkers := countGoRoutinesMatching("(*OutboundQueue).loopHandle")
	device := NewMemoryTun(MemoryTunOptions{MTU: 1500, BatchSize: 4, MaxQueuedBytes: 1 << 20, Outbound: func([]*buf.Buffer) {}})
	waitForCondition(t, "the default queue worker to start", 2*time.Second, func() bool {
		return countGoRoutinesMatching("(*OutboundQueue).loopHandle") >= beforeWorkers+1
	})
	if err := device.Close(); err != nil {
		t.Fatalf("device Close: %v", err)
	}
	waitForCondition(t, "the default queue worker to exit after device Close", 2*time.Second, func() bool {
		return countGoRoutinesMatching("(*OutboundQueue).loopHandle") == beforeWorkers
	})
	before := countGoRoutinesMatching("(*OutboundQueue).loopHandle")
	beforeRegistry := device.queueCountForTest()
	late := device.NewOutboundQueue(func(packets []*buf.Buffer) { buf.ReleaseMulti(packets) })
	if got := countGoRoutinesMatching("(*OutboundQueue).loopHandle"); got != before {
		t.Errorf("NewOutboundQueue on a closed device started %d extra worker(s)", got-before)
	}
	if got := device.queueCountForTest(); got != beforeRegistry {
		t.Errorf("NewOutboundQueue on a closed device registered %d extra queue(s)", got-beforeRegistry)
	}
	if !late.closed.Load() {
		t.Error("a queue created on a closed device is not closed")
	}
	if err := late.enqueue(buf.NewSize(64), nil, goOutboundDatagram, nil, 0); !errors.Is(err, errGoFrameDropped) {
		t.Fatalf("enqueue on a queue created after device Close = %v, want errGoFrameDropped", err)
	}
	buffer := buf.NewSize(64)
	late.WriteBuffers([]*buf.Buffer{buffer})
	if buffer.Cap() != 0 {
		t.Fatal("WriteBuffers on a queue created after device Close did not release the buffer")
	}
	if err := late.Close(); err != nil {
		t.Fatalf("late queue Close: %v", err)
	}
}

func (t *MemoryTun) queueCountForTest() int {
	t.queuesAccess.Lock()
	defer t.queuesAccess.Unlock()
	return len(t.queues)
}

package tun

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing/common/logger"
	"github.com/stretchr/testify/require"
)

// failingControlledIO is the single-engine fixture with a device-failure seam: once fail is set,
// the next park returns an error, so the engine goroutine leaves its run loop without Go.Close
// being called. That is the unexpected-exit shape the TunFailureHandler sink observes.
type failingControlledIO struct {
	*controlledIO
	fail atomic.Bool
}

func (o *failingControlledIO) wait(timeout time.Duration, events []goSocketEvent) (bool, int, error) {
	if o.fail.Load() {
		return false, 0, errors.New("injected device failure")
	}
	return o.controlledIO.wait(timeout, events)
}

type failingEngineFixture struct {
	stack   *Go
	io      *failingControlledIO
	failed  chan struct{}
	release func()
}

func newFailingEngineFixture(t *testing.T) *failingEngineFixture {
	t.Helper()
	device := NewMemoryTun(MemoryTunOptions{MTU: 1500})
	t.Cleanup(func() { _ = device.Close() })
	failed := make(chan struct{})
	releaseCh := make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(releaseCh) }) }
	ctx := WithTunFailureHandler(context.Background(), func(Tun, error) {
		close(failed)
		<-releaseCh
	})
	stack, err := NewGo(StackOptions{
		Context:    ctx,
		Tun:        device,
		TunOptions: Options{MTU: 1500},
		Logger:     logger.NOP(),
	})
	require.NoError(t, err)
	fixture := &failingEngineFixture{stack: stack, failed: failed, release: release}
	stack.queueFactory = func(current *Go) ([]goPlatformIO, error) {
		fixture.io = &failingControlledIO{controlledIO: newControlledIO(current, 1500, device)}
		return []goPlatformIO{fixture.io}, nil
	}
	require.NoError(t, stack.Start())
	t.Cleanup(func() {
		release()
		_ = stack.Close()
	})
	return fixture
}

// failEngine drives the real run loop to its unexpected-exit path. When it returns, the engine is
// blocked inside the TunFailureHandler after the return decision was taken, but before the run
// loop's deferred exit() has published the engine as exited.
func (f *failingEngineFixture) failEngine(t *testing.T) {
	t.Helper()
	f.io.fail.Store(true)
	f.io.wake()
	select {
	case <-f.failed:
	case <-time.After(5 * time.Second):
		t.Fatal("the engine did not report its injected device failure")
	}
}

// TestTUNMemoryControlPendingTrimTerminatesOnEngineExit publishes a trim while the engine is
// leaving on a device failure. The directive is accepted (the stack is not closed and the exit
// has not been published yet), but the only engine that could claim it returns without draining
// the control queue. An accepted action must still reach a terminal receipt: silence would make
// the owner wait until its timeout and then keep the TUN's exclusive "previous trim outstanding"
// record forever.
func TestTUNMemoryControlPendingTrimTerminatesOnEngineExit(t *testing.T) {
	fixture := newFailingEngineFixture(t)
	require.True(t, fixture.stack.TUNMemorySnapshot().Running)
	fixture.failEngine(t)

	require.NoError(t, fixture.stack.ApplyTUNMemoryDirective(TUNMemoryDirective{Version: 1, TrimActionID: 1}))

	fixture.release()
	require.Eventually(t, func() bool {
		return !fixture.stack.TUNMemorySnapshot().Running
	}, 3*time.Second, time.Millisecond, "the engine did not publish its exit")

	receipt, found := fixture.stack.TUNMemoryTrimResult(1)
	require.True(t, found, "an accepted trim must reach a terminal receipt when its engine exits")
	require.False(t, receipt.Executed)
	require.Equal(t, TUNMemoryTrimReasonEngineExited, receipt.Reason)
	require.EqualValues(t, 1, receipt.ActionID)
	require.EqualValues(t, 1, receipt.DirectiveVersion)
	require.Zero(t, receipt.ReleasedLogicalBytes)
}

// TestTUNMemoryControlRejectsDirectiveAfterEngineExit covers the stable state after that exit:
// the stack is still published (Close was never called) but no running engine exists. Publishing
// a directive that cannot be executed must be refused with the unsupported error rather than
// accepted without a receipt, and a replacement stack must be a fresh generation.
func TestTUNMemoryControlRejectsDirectiveAfterEngineExit(t *testing.T) {
	fixture := newFailingEngineFixture(t)
	fixture.failEngine(t)
	fixture.release()
	require.Eventually(t, func() bool {
		return !fixture.stack.TUNMemorySnapshot().Running
	}, 3*time.Second, time.Millisecond, "the engine did not publish its exit")

	err := fixture.stack.ApplyTUNMemoryDirective(TUNMemoryDirective{Version: 1, TrimActionID: 1})
	require.ErrorIs(t, err, ErrTUNMemoryControlUnsupported)
	_, found := fixture.stack.TUNMemoryTrimResult(1)
	require.False(t, found, "an unsupported publication must not leave a phantom receipt")

	replacement := newEnginePoolFixture(t, nil)
	require.NoError(t, replacement.stack.ApplyTUNMemoryDirective(TUNMemoryDirective{Version: 1, TrimActionID: 1}))
	receipt := waitTUNMemoryReceipt(t, replacement.stack, 1)
	require.True(t, receipt.Executed)
	_, oldFound := fixture.stack.TUNMemoryTrimResult(1)
	require.False(t, oldFound, "the replacement generation cannot see the old stack's receipts")
}

// TestTUNMemoryControlUnsupportedMultiQueueDropsGate publishes a gate before Start, when the
// queue count is not known yet, and starts a two-queue stack (the shape used by Linux
// multi_queue). Such a stack is documented as unsupported for this control: its pending trim is
// refused, and the gate must not silently stay applied to every engine after every later
// publish is rejected with ErrTUNMemoryControlUnsupported (it would be an unresettable ceiling).
func TestTUNMemoryControlUnsupportedMultiQueueDropsGate(t *testing.T) {
	devices := []*MemoryTun{
		NewMemoryTun(MemoryTunOptions{MTU: 1500}),
		NewMemoryTun(MemoryTunOptions{MTU: 1500}),
	}
	t.Cleanup(func() {
		for _, device := range devices {
			_ = device.Close()
		}
	})
	stack, err := NewGo(StackOptions{
		Context:    context.Background(),
		Tun:        devices[0],
		TunOptions: Options{MTU: 1500},
		Logger:     logger.NOP(),
	})
	require.NoError(t, err)
	stack.queueFactory = func(current *Go) ([]goPlatformIO, error) {
		return []goPlatformIO{
			newControlledIO(current, 1500, devices[0]),
			newControlledIO(current, 1500, devices[1]),
		}, nil
	}
	require.NoError(t, stack.ApplyTUNMemoryDirective(TUNMemoryDirective{
		Version: 1, ReadBatchCeiling: 8, FreezeReadGrowth: true, TrimActionID: 1,
	}))
	require.NoError(t, stack.Start())
	t.Cleanup(func() { _ = stack.Close() })
	require.Len(t, stack.engines, 2)

	receipt := waitTUNMemoryReceipt(t, stack, 1)
	require.False(t, receipt.Executed)
	require.Equal(t, TUNMemoryTrimReasonUnsupportedStack, receipt.Reason)
	require.Zero(t, receipt.ReleasedLogicalBytes)

	snapshot := stack.TUNMemorySnapshot()
	require.False(t, snapshot.Running)
	require.Equal(t, goReadBatch, snapshot.ReadBatchCeiling)
	require.False(t, snapshot.FreezeReadGrowth)
	for index, engine := range stack.engines {
		require.Equal(t, goReadBatch, engine.readBatchLimit, "engine %d kept a gate for an unsupported stack", index)
	}
	require.ErrorIs(t, stack.ApplyTUNMemoryDirective(TUNMemoryDirective{Version: 2, TrimActionID: 2}), ErrTUNMemoryControlUnsupported)
	_, found := stack.TUNMemoryTrimResult(2)
	require.False(t, found)
}

// TestTUNMemoryControlCloseWhileSettleBlockedWithdrawsPendingTrim holds the engine inside the
// settlement hook (loop boundary, before the next drain) while a trim is published and Close
// runs. Close must withdraw the still-pending action with a not-executed stack-closed receipt;
// when the hook is released the engine must not claim it and no trim side effect may follow.
func TestTUNMemoryControlCloseWhileSettleBlockedWithdrawsPendingTrim(t *testing.T) {
	fixture := newEnginePoolFixture(t, nil)

	entered := make(chan struct{})
	release := make(chan struct{})
	var enteredOnce sync.Once
	hook := func(settlement goReadWindowSettlement) {
		if settlement.engine != fixture.engine {
			return
		}
		enteredOnce.Do(func() { close(entered) })
		<-release
	}
	goReadWindowSettleHook.Store(&hook)

	fixture.io.inject(poolPacket(64))
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the engine did not reach a blocked settlement")
	}

	require.NoError(t, fixture.stack.ApplyTUNMemoryDirective(TUNMemoryDirective{Version: 1, TrimActionID: 1}))
	closed := make(chan error, 1)
	go func() { closed <- fixture.stack.Close() }()

	require.Eventually(t, func() bool {
		_, found := fixture.stack.TUNMemoryTrimResult(1)
		return found
	}, 3*time.Second, time.Millisecond, "Close did not withdraw the pending trim")
	withdrawn, found := fixture.stack.TUNMemoryTrimResult(1)
	require.True(t, found)
	require.False(t, withdrawn.Executed)
	require.Equal(t, TUNMemoryTrimReasonStackClosed, withdrawn.Reason)
	require.Zero(t, withdrawn.ReleasedLogicalBytes)

	close(release)
	select {
	case err := <-closed:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not return after the blocked settlement was released")
	}

	after, found := fixture.stack.TUNMemoryTrimResult(1)
	require.True(t, found)
	require.False(t, after.Executed, "a withdrawn action must never become executed later")
	require.Equal(t, TUNMemoryTrimReasonStackClosed, after.Reason)
	require.False(t, fixture.stack.TUNMemorySnapshot().Running)
	require.ErrorIs(t, fixture.stack.ApplyTUNMemoryDirective(TUNMemoryDirective{Version: 2, TrimActionID: 2}), ErrTUNMemoryControlUnsupported)
}

// TestTUNMemoryControlCloseRaceLeavesOneTerminalReceipt lets Close race the engine's claim
// repeatedly. Whichever side wins, the accepted action must end in exactly one terminal
// receipt: either the engine actually ran the trim (executed) or Close withdrew it
// (not executed, stack-closed). A missing receipt or an executed stack-closed answer would let
// the owner mis-credit or hang on an exclusive outstanding record.
func TestTUNMemoryControlCloseRaceLeavesOneTerminalReceipt(t *testing.T) {
	for iteration := range 8 {
		fixture := newEnginePoolFixture(t, nil)
		for range 8 {
			fixture.io.inject(poolPacket(64))
		}
		require.NoError(t, fixture.stack.ApplyTUNMemoryDirective(TUNMemoryDirective{Version: 1, TrimActionID: 1}))
		require.NoError(t, fixture.stack.Close())

		receipt, found := fixture.stack.TUNMemoryTrimResult(1)
		require.True(t, found, "iteration %d: no terminal receipt after Close", iteration)
		if receipt.Executed {
			require.Equal(t, TUNMemoryTrimReasonTrimmed, receipt.Reason, "iteration %d", iteration)
			require.Equal(t, receipt.ReadSlotBytesBefore-receipt.ReadSlotBytesAfter+
				receipt.HandedReadBytesBefore-receipt.HandedReadBytesAfter+
				receipt.SlabsReleased*goSlabSize, receipt.ReleasedLogicalBytes)
			require.False(t, receipt.PagesReturnedKnown)
		} else {
			require.Equal(t, TUNMemoryTrimReasonStackClosed, receipt.Reason, "iteration %d", iteration)
			require.Zero(t, receipt.ReleasedLogicalBytes, "iteration %d", iteration)
		}

		fixture.stack.memoryControl.mu.Lock()
		require.Zero(t, fixture.stack.memoryControl.state.pendingActionID)
		require.Zero(t, fixture.stack.memoryControl.state.activeActionID)
		fixture.stack.memoryControl.mu.Unlock()
	}
}

// TestTUNMemoryControlReceiptHistoryIsBounded keeps the long-lived control state honest: one
// trim produces one receipt, and a tunnel that trims twice an hour for weeks must not retain
// every receipt it ever produced. The newest window stays readable; revoked-pending receipts
// share the same bound.
func TestTUNMemoryControlReceiptHistoryIsBounded(t *testing.T) {
	control := newGoMemoryControl()
	var version uint64
	for range goMemoryReceiptHistory + 37 {
		version++
		require.NoError(t, control.apply(TUNMemoryDirective{Version: version, TrimActionID: version}))
		action, claimedVersion, ok := control.claimTrim()
		require.True(t, ok)
		require.EqualValues(t, version, action)
		require.EqualValues(t, version, claimedVersion)
		control.finishTrim(TUNMemoryTrimReceipt{
			ActionID: action, DirectiveVersion: claimedVersion, Executed: true, Reason: TUNMemoryTrimReasonTrimmed,
		})
	}
	control.mu.Lock()
	retained, ordered := len(control.state.results), len(control.state.resultOrder)
	control.mu.Unlock()
	require.LessOrEqual(t, retained, goMemoryReceiptHistory)
	require.Equal(t, retained, ordered)
	_, oldestFound := control.receipt(1)
	require.False(t, oldestFound, "a long-finished receipt must be evicted instead of retained forever")
	newest, found := control.receipt(version)
	require.True(t, found)
	require.True(t, newest.Executed)

	for range 300 {
		version++
		require.NoError(t, control.apply(TUNMemoryDirective{Version: version, TrimActionID: version}))
		version++
		require.NoError(t, control.apply(TUNMemoryDirective{Version: version}))
		revoked, revokedFound := control.receipt(version - 1)
		require.True(t, revokedFound)
		require.False(t, revoked.Executed)
		require.Equal(t, TUNMemoryTrimReasonPermissionRevoked, revoked.Reason)
	}
	control.mu.Lock()
	retained, ordered = len(control.state.results), len(control.state.resultOrder)
	control.mu.Unlock()
	require.LessOrEqual(t, retained, goMemoryReceiptHistory)
	require.Equal(t, retained, ordered)
}

// TestTUNMemoryControlTrimPreservesLiveFlowIdentity checks that the one-shot trim rebuilds the
// flow map around the exact live entries. Counts are not enough here: the directory and the
// single engine alias the same map, so both must point at the rebuilt map with the same values.
func TestTUNMemoryControlTrimPreservesLiveFlowIdentity(t *testing.T) {
	engine := newSynchronousEngine(t, nil)
	directory := &engine.stack.directory
	fillFlowDirectory(directory, 40)
	drainFlowsTo(directory, 6)
	require.Equal(t, 6, len(engine.flows))
	live := make(map[flowKey]*GoConn, len(engine.flows))
	for key, conn := range engine.flows {
		live[key] = conn
	}

	require.NoError(t, engine.stack.ApplyTUNMemoryDirective(TUNMemoryDirective{Version: 1, TrimActionID: 1}))
	engine.handleMemoryControlMessage()
	receipt, found := engine.stack.TUNMemoryTrimResult(1)
	require.True(t, found)
	require.True(t, receipt.FlowMapRebuilt)
	require.Equal(t, 6, receipt.FlowsBefore)
	require.Equal(t, 6, receipt.FlowsAfter)
	require.Equal(t, 40, receipt.FlowMapHighWaterBefore)
	require.Equal(t, 6, receipt.FlowMapHighWaterAfter)

	require.Equal(t, 6, len(directory.flows))
	require.Equal(t, 6, len(engine.flows))
	for key, conn := range live {
		require.Same(t, conn, directory.flows[key], "trim dropped or replaced a live flow")
		require.Same(t, conn, engine.flows[key], "engine map lost the live flow %v", key)
	}
	require.Equal(t, 6, directory.flowsHighWater)
	require.Equal(t, 6, engine.flowsHighWater)
}

// TestTUNMemoryControlConcurrentSnapshotDuringTrim runs the observation path the memory
// director uses while the real engine is materialising slots and executing successive trims.
// Snapshot and receipt reads are documented as safe from another goroutine; the race detector
// is the assertion.
func TestTUNMemoryControlConcurrentSnapshotDuringTrim(t *testing.T) {
	fixture := newEnginePoolFixture(t, nil)
	stop := make(chan struct{})
	var snapshots sync.WaitGroup
	snapshots.Add(1)
	go func() {
		defer snapshots.Done()
		for {
			select {
			case <-stop:
				return
			default:
				_ = fixture.stack.TUNMemorySnapshot()
			}
		}
	}()
	for iteration := range 16 {
		for range 4 {
			fixture.io.inject(poolPacket(64))
		}
		action := uint64(iteration + 1)
		require.NoError(t, fixture.stack.ApplyTUNMemoryDirective(TUNMemoryDirective{
			Version: action, TrimActionID: action, ReadBatchCeiling: goReadBatch,
		}))
		receipt := waitTUNMemoryReceipt(t, fixture.stack, action)
		require.True(t, receipt.Executed)
		require.Equal(t, action, receipt.ActionID)
		require.Equal(t, action, receipt.DirectiveVersion)
	}
	close(stop)
	snapshots.Wait()
}

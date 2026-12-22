package tun

import (
	"context"
	"testing"
	"time"

	"github.com/sagernet/sing/common/logger"
	"github.com/stretchr/testify/require"
)

func (o *controlledIO) memoryReadBufferUsage() goMemoryReadBufferUsage {
	usage := o.slots.usage()
	return goMemoryReadBufferUsage{SlotsLive: usage.LiveSlots, SlotBytes: usage.LiveBytes}
}

func settleControlWindow(engine *goEngine, frames int) {
	engine.readWindowStart = 1
	engine.readWindowFrames = frames
	engine.readBuffersHeld = true
	engine.readWindowSettlePending = true
	engine.settleReadWindowIfDue()
}

// TestTUNMemoryControlStateMachine pins the permission boundary independently of a platform:
// a newer Version revokes an unclaimed TrimActionID without side effects; a claimed action is
// allowed to finish and keeps its actual receipt; stale versions/action ids are rejected.
func TestTUNMemoryControlStateMachine(t *testing.T) {
	control := newGoMemoryControl()
	require.NoError(t, control.apply(TUNMemoryDirective{Version: 1, TrimActionID: 11}))
	require.ErrorIs(t, control.apply(TUNMemoryDirective{Version: 1}), ErrTUNMemoryDirectiveStale)
	require.ErrorIs(t, control.apply(TUNMemoryDirective{Version: 2, TrimActionID: 11}), ErrTUNMemoryDirectiveStale)

	action, version, ok := control.claimTrim()
	require.True(t, ok)
	require.EqualValues(t, 11, action)
	require.EqualValues(t, 1, version)
	require.NoError(t, control.apply(TUNMemoryDirective{Version: 3, TrimActionID: 12}))

	// Version 3 is newer but action 11 was already claimed. The claim is allowed to finish and
	// writes its actual receipt; the new pending action remains separate.
	control.finishTrim(TUNMemoryTrimReceipt{
		ActionID: 11, DirectiveVersion: 1, Executed: true, Reason: TUNMemoryTrimReasonTrimmed,
		ReleasedLogicalBytes: 4096,
	})
	first, found := control.receipt(11)
	require.True(t, found)
	require.True(t, first.Executed)
	require.EqualValues(t, 4096, first.ReleasedLogicalBytes)

	// A newer version before action 12 is claimed revokes it and returns not executed.
	require.NoError(t, control.apply(TUNMemoryDirective{Version: 4}))
	revoked, found := control.receipt(12)
	require.True(t, found)
	require.False(t, revoked.Executed)
	require.Equal(t, TUNMemoryTrimReasonPermissionRevoked, revoked.Reason)
	require.EqualValues(t, 3, revoked.DirectiveVersion)
	_, _, ok = control.claimTrim()
	require.False(t, ok, "a revoked trim must never become claimable later")

	// A pending action at stack close is terminal-not-executed too, not silently executable.
	require.NoError(t, control.apply(TUNMemoryDirective{Version: 5, TrimActionID: 13}))
	control.failPending(TUNMemoryTrimReasonStackClosed)
	closed, found := control.receipt(13)
	require.True(t, found)
	require.False(t, closed.Executed)
	require.Equal(t, TUNMemoryTrimReasonStackClosed, closed.Reason)
	_, _, ok = control.claimTrim()
	require.False(t, ok)
}

// TestTUNMemoryControlGateFreezeAndReset drives the real settlement state machine without a
// goroutine. A ceiling shrinks the existing pool at the safe boundary; Freeze blocks regrowth at
// the current limit; superseding the directive without freeze lets normal demand restore it.
func TestTUNMemoryControlGateFreezeAndReset(t *testing.T) {
	engine := newSynchronousEngine(t, nil)
	stack := engine.stack
	require.Equal(t, goReadBatch, engine.readBatchLimit)

	require.NoError(t, stack.ApplyTUNMemoryDirective(TUNMemoryDirective{Version: 1, ReadBatchCeiling: 16}))
	settleControlWindow(engine, goReadBatch)
	require.Equal(t, 16, engine.readBatchLimit)

	require.NoError(t, stack.ApplyTUNMemoryDirective(TUNMemoryDirective{Version: 2, ReadBatchCeiling: goReadBatch, FreezeReadGrowth: true}))
	settleControlWindow(engine, goReadBatch)
	require.Equal(t, 16, engine.readBatchLimit, "FreezeReadGrowth must reject growth above the current limit")

	// A lower explicit ceiling may still shrink while frozen: freeze is a growth ceiling, not a
	// reset or a reason to ignore the lower authorized limit.
	require.NoError(t, stack.ApplyTUNMemoryDirective(TUNMemoryDirective{Version: 3, ReadBatchCeiling: 8, FreezeReadGrowth: true}))
	settleControlWindow(engine, goReadBatch)
	require.Equal(t, 8, engine.readBatchLimit)

	// Revoking freeze through a newer version restores normal demand-sized capacity.
	require.NoError(t, stack.ApplyTUNMemoryDirective(TUNMemoryDirective{Version: 4, ReadBatchCeiling: goReadBatch}))
	settleControlWindow(engine, goReadBatch)
	require.Equal(t, goReadBatch, engine.readBatchLimit)
}

func waitTUNMemoryReceipt(t *testing.T, stack *Go, actionID uint64) TUNMemoryTrimReceipt {
	t.Helper()
	var receipt TUNMemoryTrimReceipt
	require.Eventually(t, func() bool {
		var found bool
		receipt, found = stack.TUNMemoryTrimResult(actionID)
		return found
	}, 3*time.Second, time.Millisecond, "trim action %d did not reach a terminal receipt", actionID)
	return receipt
}

// TestTUNMemoryControlTrimBoundaryReceiptAndRecovery runs the real Go engine over controlled
// platform IO. It first materialises receive slots, then proves the trim is claimed at the
// engine boundary, releases the observed logical capacity, returns a precise receipt, preserves
// the next packet, and lets ordinary demand restore the pool after the one-shot trim.
func TestTUNMemoryControlTrimBoundaryReceiptAndRecovery(t *testing.T) {
	fixture := newEnginePoolFixture(t, nil)
	for range 12 {
		fixture.io.inject(poolPacket(64))
	}
	require.Eventually(t, func() bool {
		return fixture.stack.TUNMemorySnapshot().ReadSlotsLive >= 12
	}, 3*time.Second, time.Millisecond, "fixture did not materialise receive slots")
	snapshot := fixture.stack.TUNMemorySnapshot()
	require.Equal(t, goReadBatch, snapshot.ReadBatchLimit)
	require.GreaterOrEqual(t, snapshot.ReadSlotBytes, int64(12))

	require.NoError(t, fixture.stack.ApplyTUNMemoryDirective(TUNMemoryDirective{Version: 1, TrimActionID: 1}))
	receipt := waitTUNMemoryReceipt(t, fixture.stack, 1)
	require.True(t, receipt.Executed)
	require.Equal(t, TUNMemoryTrimReasonTrimmed, receipt.Reason)
	require.Equal(t, goReadBatch, receipt.ReadBatchLimitBefore)
	require.Equal(t, goReadBatchFloor, receipt.ReadBatchLimitAfter)
	require.GreaterOrEqual(t, receipt.ReadSlotsLiveBefore, int64(12))
	require.Zero(t, receipt.ReadSlotsLiveAfter)
	require.EqualValues(t, receipt.ReadSlotsLiveBefore, receipt.ReadSlotsReleased)
	require.Greater(t, receipt.ReleasedLogicalBytes, int64(0))
	require.Equal(t, receipt.ReadSlotBytesBefore-receipt.ReadSlotBytesAfter+
		receipt.HandedReadBytesBefore-receipt.HandedReadBytesAfter+
		receipt.SlabsReleased*goSlabSize, receipt.ReleasedLogicalBytes)
	require.False(t, receipt.PagesReturnedKnown)
	require.Zero(t, receipt.PagesReturnedBytes)

	after := fixture.stack.TUNMemorySnapshot()
	require.Equal(t, goReadBatchFloor, after.ReadBatchLimit)
	require.Zero(t, after.ReadSlotsLive)
	require.Equal(t, after.Flows, receipt.FlowsAfter)
	require.Equal(t, after.FlowMapHighWater, receipt.FlowMapHighWaterAfter)

	// The trim must not kill the engine: the next packet is still consumed.
	for range goReadBatchFloor {
		fixture.io.inject(poolPacket(64))
	}
	require.Eventually(t, func() bool {
		return fixture.stack.TUNMemorySnapshot().ReadSlotsLive >= int64(goReadBatchFloor)
	}, 3*time.Second, time.Millisecond, "next packets were not read after trim")
	require.Equal(t, goReadBatchFloor, fixture.stack.TUNMemorySnapshot().ReadBatchLimit)

	// Drain stale settlement notifications, then let real demand rebuild capacity. The one-shot
	// trim did not leave a permanent ceiling in force.
	for len(fixture.settles) > 0 {
		<-fixture.settles
	}
	for range 16 {
		settlement := fixture.settleWithTraffic(t, 32)
		if settlement.target == goReadBatch {
			require.Equal(t, goReadBatch, fixture.stack.TUNMemorySnapshot().ReadBatchLimit)
			return
		}
	}
	t.Fatal("normal demand did not restore the read pool after a one-shot trim")
}

// TestTUNMemoryControlMemoryTunFallback covers the actual goMemoryIO path used by the Apple
// PacketFlow fallback: it owns no goReadSlots, but hands decoded MemoryTun buffers to the engine.
// The same directive/claim/receipt path must release those real handed buffers and preserve the
// next packet.
func TestTUNMemoryControlMemoryTunFallback(t *testing.T) {
	device := NewMemoryTun(MemoryTunOptions{MTU: 1500})
	stack, err := NewGo(StackOptions{
		Context:    context.Background(),
		Tun:        device,
		TunOptions: Options{MTU: 1500},
		Logger:     logger.NOP(),
	})
	require.NoError(t, err)
	require.NoError(t, stack.Start())
	t.Cleanup(func() {
		_ = stack.Close()
		_ = device.Close()
	})
	_, err = device.WritePackets([][]byte{poolPacket(64)})
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		return stack.TUNMemorySnapshot().HandedReadBuffers >= 1
	}, 3*time.Second, time.Millisecond, "fallback did not hand a MemoryTun buffer to goMemoryIO")

	before := stack.TUNMemorySnapshot()
	require.Zero(t, before.ReadSlotsLive, "goMemoryIO has no reusable goReadSlots")
	require.Greater(t, before.HandedReadBytes, int64(0))
	require.NoError(t, stack.ApplyTUNMemoryDirective(TUNMemoryDirective{Version: 1, TrimActionID: 1}))
	receipt := waitTUNMemoryReceipt(t, stack, 1)
	require.True(t, receipt.Executed)
	require.Equal(t, TUNMemoryTrimReasonTrimmed, receipt.Reason)
	require.GreaterOrEqual(t, receipt.HandedReadBuffersBefore, int64(1))
	require.Zero(t, receipt.HandedReadBuffersAfter)
	require.EqualValues(t, receipt.HandedReadBuffersBefore, receipt.HandedBuffersReleased)
	require.Equal(t, receipt.HandedReadBytesBefore, receipt.ReleasedLogicalBytes)
	require.Equal(t, goReadBatchFloor, receipt.ReadBatchLimitAfter)
	require.Zero(t, stack.TUNMemorySnapshot().HandedReadBuffers)

	_, err = device.WritePackets([][]byte{poolPacket(64)})
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		return stack.TUNMemorySnapshot().HandedReadBuffers >= 1
	}, 3*time.Second, time.Millisecond, "fallback did not read the next packet after trim")

	// Rejecting a stale directive leaves the already accepted version and gate in place. No
	// trim receipt exists for an action id that was refused at publication.
	snapshot := stack.TUNMemorySnapshot()
	err = stack.ApplyTUNMemoryDirective(TUNMemoryDirective{Version: snapshot.DirectiveVersion})
	require.ErrorIs(t, err, ErrTUNMemoryDirectiveStale)
	_, found := stack.TUNMemoryTrimResult(99)
	require.False(t, found)
}

// TestTUNMemoryControlFlowMapReceipt runs the safe-boundary trim on a real engine whose map once
// held 100 entries and now holds 10. The live entries remain exactly those entries; the high
// water is reset and the rebuild is recorded, without inventing a bucket-byte or RSS claim.
func TestTUNMemoryControlFlowMapReceipt(t *testing.T) {
	engine := newSynchronousEngine(t, nil)
	directory := &engine.stack.directory
	fillFlowDirectory(directory, 100)
	drainFlowsTo(directory, 10)
	require.Equal(t, 100, directory.flowsHighWater)
	require.NoError(t, engine.stack.ApplyTUNMemoryDirective(TUNMemoryDirective{Version: 1, TrimActionID: 1}))

	engine.handleMemoryControlMessage()
	receipt, found := engine.stack.TUNMemoryTrimResult(1)
	require.True(t, found)
	require.True(t, receipt.Executed)
	require.True(t, receipt.FlowMapRebuilt)
	require.Equal(t, 10, receipt.FlowsBefore)
	require.Equal(t, 10, receipt.FlowsAfter)
	require.Equal(t, 100, receipt.FlowMapHighWaterBefore)
	require.Equal(t, 10, receipt.FlowMapHighWaterAfter)
	require.Equal(t, 10, len(engine.flows))
	require.Equal(t, 10, len(directory.flows))
	require.Equal(t, 10, directory.flowsHighWater)
	require.EqualValues(t, 1, engine.stack.flowMapRebuilds.Load())
	require.EqualValues(t, 1, engine.stack.TUNMemorySnapshot().FlowMapRebuilds)

	// A second trim with no new idle capacity reports executed but zero flow rebuild/release.
	require.NoError(t, engine.stack.ApplyTUNMemoryDirective(TUNMemoryDirective{Version: 2, TrimActionID: 2}))
	engine.handleMemoryControlMessage()
	empty, found := engine.stack.TUNMemoryTrimResult(2)
	require.True(t, found)
	require.True(t, empty.Executed)
	require.False(t, empty.FlowMapRebuilt)
	require.Equal(t, TUNMemoryTrimReasonNoIdleCapacity, empty.Reason)
	require.Zero(t, empty.ReleasedLogicalBytes)
	require.EqualValues(t, 1, engine.stack.flowMapRebuilds.Load())
}

//go:build (linux && !android) || (darwin && !ios) || windows

package tun

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// enterWriter used to leave app-limited accounting to exitWriter, where `writing` was already
// true for the check and the empty-buffer branch ran only after the writer had let go. The BBR
// accounting now runs as the writer is admitted: entering must immediately reset the app-limited
// mark from the currently sent/sampled state even while writing is true.
func TestEnterWriterUpdatesAppLimitedWhileWriting(t *testing.T) {
	conn := &GoConn{}
	conn.effectiveMSS.Store(1200)
	conn.sendPermit.Store(1 << 20)
	conn.sendPacketPermit.Store(16)
	conn.dataSegmentsOut.Store(2)
	conn.deliveryState.Store(goPackDelivery(5, 1))
	conn.appLimited.Store(99)

	require.True(t, conn.enterWriter())
	require.True(t, conn.writing)
	require.EqualValues(t, 7, conn.appLimited.Load(),
		"enterWriter must record delivered(5)+inFlight(2) as app-limited while writing is true")
	conn.exitWriter()
}

// A writer that was blocked at a tail (parkWriter) or a splice whose read stalled for lack of
// budget has data the application already supplied. That is not an application-limited moment,
// even when the numeric permits would otherwise satisfy the old check.
func TestCheckAppLimitedHonoursWriteBlockedTail(t *testing.T) {
	conn := &GoConn{}
	conn.effectiveMSS.Store(1200)
	conn.sendPermit.Store(1 << 20)
	conn.sendPacketPermit.Store(16)
	conn.dataSegmentsOut.Store(2)
	conn.deliveryState.Store(goPackDelivery(5, 1))
	conn.sendUnacked.Store(3)
	conn.writeBlockedTail.Store(4)
	conn.appLimited.Store(99)

	conn.checkAppLimited()
	require.EqualValues(t, 99, conn.appLimited.Load(),
		"unacked data below the blocked writer's tail must not be called application-limited")

	conn.sendUnacked.Store(4)
	conn.checkAppLimited()
	require.EqualValues(t, 7, conn.appLimited.Load(),
		"once the blocked tail is acknowledged the same state must be recorded")
}

// spliceReadPeer got no budget at the blocked tail. It must stamp that tail so the app-limited
// check cannot later mistake the writer-blocked bytes for an idle application, and drop read
// interest until the writable event resumes the download.
func TestSpliceReadPeerStampsBlockedWriterTail(t *testing.T) {
	fixture := newSpliceFixture(t, 0)
	fixture.engage()
	conn := fixture.conn

	conn.access.Lock()
	conn.transmitCapacity = 0
	conn.access.Unlock()
	conn.bufferedTail.Store(4096)

	fixture.engine.spliceReadPeer(conn)

	require.True(t, conn.splice.readStalled, "the empty budget must stall the peer read")
	require.EqualValues(t, 4096, conn.writeBlockedTail.Load(),
		"the blocked download tail must be stamped for the app-limited gate")
	require.Zero(t, conn.splice.interest&goInterestRead,
		"read interest must be dropped until the writer wakes it")
}

// Paced accounting: a paced stall is credited only up to the time really spent stalled, and the
// first unpaced gap credits half an interval (the observed-rate smoothing in advancePacing).
// takeStall consumes the stamp exactly once.
func TestAdvancePacingAccountsStallsAndLimitedTime(t *testing.T) {
	conn := &GoConn{}
	conn.pacingRate.Store(uint64(time.Second)) // 1000 bytes == 1000 ns
	conn.dataSegmentsOut.Store(goPacingUnpacedSegments)

	conn.pacingStamp.Store(1000)
	conn.pacingLimited.Store(false)
	conn.advancePacing(5000, 1000, 0)
	require.EqualValues(t, 5500, conn.pacingStamp.Load(),
		"an unpaced gap must subtract the bounded half-interval credit from the next stamp")

	conn.pacingStamp.Store(1000)
	conn.pacingLimited.Store(true)
	conn.advancePacing(5000, 1000, 200)
	require.EqualValues(t, 2200, conn.pacingStamp.Load(),
		"a paced stall must extend the stamp only by the stalled time, not the whole idle gap")

	conn.stallStamp = 100
	require.EqualValues(t, 50, conn.takeStall(150))
	require.Zero(t, conn.takeStall(150), "takeStall must reset the stamp")
}

// wakeTransmitter with nothing to send is the reset point for the paced-limited mark; without it
// the next burst after an idle gap would be treated as continuously pacing-limited forever.
func TestWakeTransmitterClearsPacingLimitedWhenThereIsNothingToSend(t *testing.T) {
	conn := &GoConn{}
	conn.pacingLimited.Store(true)
	conn.wakeTransmitter()
	require.False(t, conn.pacingLimited.Load(),
		"an empty wake must clear pacingLimited")
}

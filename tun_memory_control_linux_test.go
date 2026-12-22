//go:build linux

package tun

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestTUNMemoryControlArenaSlabReceipt uses the real Linux mmap arena branch. It caches a
// slab through the production pool, materialises read slots, then verifies the one-shot trim
// reports exactly the cached-slab and slot logical changes it observed. Mapped virtual bytes are
// not claimed as returned: at most one idle chunk is retained and MADV/GC page state is not RSS.
func TestTUNMemoryControlArenaSlabReceipt(t *testing.T) {
	round24EnableArena(t)
	fixture := newEnginePoolFixture(t, nil)

	slab := fixture.engine.slabPool.acquire()
	fixture.engine.slabPool.release(slab)
	require.GreaterOrEqual(t, fixture.engine.slabPool.usage().CachedSlabs, int64(1))
	for range 6 {
		fixture.io.inject(poolPacket(64))
	}
	require.Eventually(t, func() bool {
		return fixture.stack.TUNMemorySnapshot().ReadSlotsLive >= 6
	}, 3*time.Second, time.Millisecond)

	before := fixture.stack.TUNMemorySnapshot()
	require.GreaterOrEqual(t, before.SlabsCached, int64(1))
	require.Greater(t, before.SlabMappedBytes, int64(0), "arena should expose virtual mapping separately")
	require.Equal(t, (before.SlabsLive+before.SlabsCached)*goSlabSize, before.SlabLogicalBytes)

	require.NoError(t, fixture.stack.ApplyTUNMemoryDirective(TUNMemoryDirective{Version: 1, TrimActionID: 1}))
	receipt := waitTUNMemoryReceipt(t, fixture.stack, 1)
	require.True(t, receipt.Executed)
	require.Equal(t, TUNMemoryTrimReasonTrimmed, receipt.Reason)
	require.GreaterOrEqual(t, receipt.SlabsReleased, int64(1))
	require.Equal(t, before.SlabsCached-receipt.SlabsReleased, receipt.SlabsCachedAfter)
	require.Equal(t, receipt.SlabsReleased*goSlabSize, receipt.SlabLogicalBytesReleased)
	require.Equal(t, receipt.ReadSlotBytesBefore-receipt.ReadSlotBytesAfter+
		receipt.SlabLogicalBytesReleased, receipt.ReleasedLogicalBytes)
	require.False(t, receipt.PagesReturnedKnown)

	after := fixture.stack.TUNMemorySnapshot()
	require.Zero(t, after.SlabsCached)
	require.GreaterOrEqual(t, after.SlabsReusable, int64(1), "cached slabs become reusable after purge")
	require.Equal(t, before.SlabMappedBytes, after.SlabMappedBytes,
		"the at-most-one retained idle chunk stays virtually mapped; receipts must not call it unmapped/RSS")
}

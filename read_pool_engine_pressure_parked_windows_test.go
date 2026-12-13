//go:build windows && readpool_parked

package tun

import (
	"testing"
	"time"
)

// TestTheEngineGivesThePoolBackUnderPressure is parked, and only built with the readpool_parked tag.
//
// At the engine level it does not observe a settlement after the warm-up (the fixture drives the memory
// device directly, so the window the settlement needs is not produced), which means it cannot distinguish
// "pressure did not reclaim" from "no settlement ran". The pressure path is covered natively by
// TestTheReadPoolIsReleasedUnderMemoryPressureEvenWhileTrafficContinues, which starts from a real device and
// does observe the settlement. This file keeps the engine-level attempt so the next round can give it a
// deterministic settlement driver instead of deleting the idea; it must not run in the default build, where
// its failure would be attributed to the product.
//
// Run with: go test -tags readpool_parked -run TestTheEngineGivesThePoolBackUnderPressure .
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

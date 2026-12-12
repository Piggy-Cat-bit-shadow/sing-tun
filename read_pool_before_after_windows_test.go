//go:build windows

package tun

import (
	"encoding/binary"
	"testing"
	"time"

)

// goReadPoolFloorForTest is the floor the new policy leaves behind; the comparison spells it out so this file
// also compiles against the old policy, which has no such constant.
const goReadPoolFloorForTest = 4

// backgroundFrame builds an unrelated IPv4 UDP packet: 203.0.113.0/24 is TEST-NET-3, so nothing the stack holds
// will ever match it.
func backgroundFrame(size int) []byte {
	frame := make([]byte, 28+size)
	frame[0] = 0x45
	binary.BigEndian.PutUint16(frame[2:], uint16(len(frame)))
	frame[8] = 64
	frame[9] = 17
	copy(frame[12:16], []byte{203, 0, 113, 7})
	copy(frame[16:20], []byte{203, 0, 113, 8})
	binary.BigEndian.PutUint16(frame[20:], 40000)
	binary.BigEndian.PutUint16(frame[22:], 40001)
	binary.BigEndian.PutUint16(frame[24:], uint16(8+size))
	return frame
}

func isBackground(frame []byte) bool {
	return len(frame) >= 16 && frame[12] == 203 && frame[13] == 0 && frame[14] == 113
}

// A version-independent measurement of the read pool: how many slots a burst materialises, and whether a trickle
// that follows ever gives them back. The counters live in goReadSlots, so the same test runs against the old policy
// and the new one and its numbers are directly comparable.
func TestTheReadPoolHeldAfterABurstThenATrickle(t *testing.T) {
	var native *NativeTun
	config := kernelStackConfig{mtu: 1500, afterDevice: func(device Tun) {
		var ok bool
		native, ok = device.(*NativeTun)
		if !ok {
			t.Fatal("the fixture did not open a native device")
		}
		native.readFilter = isBackground
		native.readInjection = make(chan []byte, 1024)
	}}
	_ = newKernelStackFixture(t, config)
	if native == nil {
		t.Fatal("the device seams were not installed")
	}

	materializedBefore := goReadSlotMaterialized.Load()
	releasedBefore := goReadSlotReleased.Load()

	// A burst: enough frames, delivered as fast as the device accepts them.
	burstEnd := time.Now().Add(2 * goReadBufferIdle)
	for time.Now().Before(burstEnd) {
		for range 16 {
			native.injectFrame(backgroundFrame(64))
		}
		time.Sleep(time.Millisecond)
	}
	time.Sleep(goReadBufferIdle)
	materializedAfterBurst := goReadSlotMaterialized.Load() - materializedBefore
	releasedAfterBurst := goReadSlotReleased.Load() - releasedBefore

	// Then a trickle for four windows: one frame every 250 ms, which is what a chatty host looks like. The baseline is
	// taken HERE, at the start of the trickle: measured from before the burst, the burst's own releases would be enough
	// to satisfy the assertion even if the trickle released nothing. The sample is also taken while the frames are
	// still arriving, so it cannot be the tail silence after them.
	trickleStart := goReadSlotReleased.Load()
	releasedDuringTrickle := int64(0)
	trickleEnd := time.Now().Add(4 * goReadBufferIdle)
	for time.Now().Before(trickleEnd) {
		native.injectFrame(backgroundFrame(64))
		time.Sleep(250 * time.Millisecond)
		if delta := goReadSlotReleased.Load() - trickleStart; delta > releasedDuringTrickle {
			releasedDuringTrickle = delta
		}
	}
	releasedAfterTrickle := releasedDuringTrickle

	t.Logf("RESULT materializedAfterBurst=%d releasesAfterBurst=%d releasesDuringTrickle=%d",
		materializedAfterBurst, releasedAfterBurst, releasedAfterTrickle)
	if materializedAfterBurst == 0 {
		t.Fatal("the burst did not reach the pool")
	}
	// The requirement: the pool must be given back while traffic continues. Before the fix no release ever happened
	// under a trickle (the release needed a traffic-free window), so releasesAfterTrickle stayed at zero.
	if releasedAfterTrickle == 0 {
		t.Fatalf("the pool was never released under a trickle (materialised %d, releases %d)",
			materializedAfterBurst, releasedAfterTrickle)
	}
}

package tun

import (
	"context"
	"encoding/binary"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"
	N "github.com/sagernet/sing/common/network"
)

// These cases drive the engine through a controlled platform IO instead of a real device: the frames, and therefore
// the windows, are exactly what the test delivers. That is what makes them usable as merge evidence - a native device
// adds the host's own traffic and its adapter lifecycle, which is why the same assertions on a real Wintun could pass
// or fail depending on what ran before them.
//
// The IO owns its goReadSlots, so the assertions read THAT pool's counters (snapshot), not the package-wide ones:
// "this engine gave nothing back" is a different claim from "nothing in the process was given back".

type controlledIO struct {
	*goMemoryIO
	slots  goReadSlots
	frames chan []byte
	mtuVal int
}

func newControlledIO(stack *Go, mtu int, device *MemoryTun) *controlledIO {
	return &controlledIO{
		goMemoryIO: &goMemoryIO{stack: stack, tun: device, blocked: make(map[*OutboundQueue]*goBlockedWriters)},
		frames:     make(chan []byte, 8192),
		mtuVal:     mtu,
	}
}

func (o *controlledIO) wait(timeout time.Duration, events []goSocketEvent) (bool, int, error) {
	if len(o.frames) > 0 {
		// Readable without blocking: the engine reads what was queued, and a park with frames waiting must not sleep.
		return true, 0, nil
	}
	readable, count, err := o.goMemoryIO.wait(timeout, events)
	if len(o.frames) > 0 {
		// Re-check after the wake: a frame enqueued while this wait was blocking has to be seen by the return, or the
		// engine parks again and the window is never measured.
		return true, count, err
	}
	return readable, count, err
}

func (o *controlledIO) readBurst(frames []goFrame, options N.ReadWaitOptions) (int, bool, error) {
	limit := min(len(frames), goReadBatch)
	o.slots.configure(limit, o.mtuVal+options.FrontHeadroom+options.RearHeadroom)
	count := 0
	for count < limit {
		select {
		case packet := <-o.frames:
			buffer := o.slots.slot(count)
			buffer.Reset()
			buffer.Resize(options.FrontHeadroom, 0)
			buffer.Reserve(options.RearHeadroom)
			copy(buffer.FreeBytes(), packet)
			buffer.Truncate(len(packet))
			options.PostReturn(buffer)
			frames[count] = goFrame{buffer: buffer}
			count++
		default:
			return count, true, nil
		}
	}
	return count, false, nil
}

func (o *controlledIO) releaseReadBuffers() {
	o.slots.sleep()
}

func (o *controlledIO) inject(packet []byte) {
	o.frames <- packet
	// A parked engine has to be woken: the queue alone does not wake it, which is why the grow-back case could sit
	// waiting for a window that never came.
	o.wake()
}

type enginePoolFixture struct {
	stack  *Go
	io     *controlledIO
	engine *goEngine
	settles chan goReadWindowSettlement
}

func newEnginePoolFixture(t *testing.T, pressure func() MemoryPressure) *enginePoolFixture {
	t.Helper()
	device := NewMemoryTun(MemoryTunOptions{MTU: 1500})
	t.Cleanup(func() { device.Close() })
	fixture := &enginePoolFixture{settles: make(chan goReadWindowSettlement, 64)}
	stack, err := NewGo(StackOptions{
		Context:        context.Background(),
		Tun:            device,
		TunOptions:     Options{MTU: 1500},
		Logger:         logger.NOP(),
		MemoryPressure: pressure,
	})
	if err != nil {
		t.Fatal(err)
	}
	fixture.stack = stack
	stack.queueFactory = func(current *Go) ([]goPlatformIO, error) {
		fixture.io = newControlledIO(current, 1500, device)
		return []goPlatformIO{fixture.io}, nil
	}
	if err := stack.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stack.Close() })
	fixture.engine = stack.engines[0]
	hook := func(settlement goReadWindowSettlement) {
		if settlement.engine != fixture.engine {
			return
		}
		fixture.settles <- settlement
	}
	goReadWindowSettleHook.Store(&hook)
	t.Cleanup(func() { goReadWindowSettleHook.Store(nil) })
	return fixture
}


// settleWithTraffic waits for a settlement while keeping a trickle flowing, so a boundary that expires between waits is
// still observed. It returns the frame count of the window that settled.
func (f *enginePoolFixture) settleWithTraffic(t *testing.T, batch int) int {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		for range batch {
			f.io.inject(poolPacket(64))
		}
		select {
		case settlement := <-f.settles:
			return settlement.frames
		case <-time.After(200 * time.Millisecond):
		}
	}
	t.Fatal("no window settled")
	return 0
}

func (f *enginePoolFixture) waitSettle(t *testing.T) int {
	t.Helper()
	select {
	case settlement := <-f.settles:
		return settlement.frames
	case <-time.After(5 * time.Second):
		t.Fatal("no window was settled within the budget")
		return 0
	}
}

// poolPacket is a valid IPv4/UDP frame the stack will read and then drop (TEST-NET-3 source, no session behind it).
func poolPacket(size int) []byte {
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

// TestTheEngineSettlesAWindowWithItsOwnFrames is R57's first reverse case at the engine level: a window that carried
// one frame is settled as one frame even when a frame arrives in the same round the boundary expires.
func TestTheEngineSettlesAWindowWithItsOwnFrames(t *testing.T) {
	fixture := newEnginePoolFixture(t, nil)

	// Warm the pool with a heavy window.
	for range 512 {
		fixture.io.inject(poolPacket(64))
	}
	frames := fixture.waitSettle(t)
	if frames < 8 {
		t.Fatalf("the warm-up window carried %d frames, expected a burst", frames)
	}
	warm := fixture.engine.readBatchLimit

	// One frame, then let the boundary pass, then one frame right at the boundary.
	fixture.io.inject(poolPacket(64))
	time.Sleep(goReadBufferIdle + 100*time.Millisecond)
	fixture.io.inject(poolPacket(64))
	second := fixture.waitSettle(t)
	t.Logf("warm=%d firstWindow=%d secondWindow=%d limit=%d", warm, frames, second, fixture.engine.readBatchLimit)
	if second > 2 {
		t.Fatalf("the window carried %d frames, expected at most the two that were delivered", second)
	}
	if fixture.engine.readBatchLimit > goReadBatchFloor*2 {
		t.Fatalf("the one-frame window left the pool at %d slots", fixture.engine.readBatchLimit)
	}
}

// TestTheEngineGivesSlotsBackUnderAContinuousTrickle is the reclaim claim itself, under traffic that never stops.
func TestTheEngineGivesSlotsBackUnderAContinuousTrickle(t *testing.T) {
	fixture := newEnginePoolFixture(t, nil)

	for range 512 {
		fixture.io.inject(poolPacket(64))
	}
	_ = fixture.waitSettle(t)

	beforeMaterialised, beforeReleased := fixture.io.slots.snapshot()
	releasedUnderTrickle := int64(0)
	trickleEnd := time.Now().Add(3 * goReadBufferIdle)
	for time.Now().Before(trickleEnd) {
		fixture.io.inject(poolPacket(64))
		time.Sleep(200 * time.Millisecond)
		if _, released := fixture.io.slots.snapshot(); released-beforeReleased > releasedUnderTrickle {
			releasedUnderTrickle = released - beforeReleased
		}
	}
	materialised, released := fixture.io.slots.snapshot()
	t.Logf("trickle: materialisedDelta=%d releasedDelta=%d limit=%d",
		materialised-beforeMaterialised, released-beforeReleased, fixture.engine.readBatchLimit)
	if releasedUnderTrickle == 0 {
		t.Fatal("the pool was never given back while the trickle was still delivering frames")
	}
	if fixture.engine.readBatchLimit > goReadBatchFloor*2 {
		t.Fatalf("the trickle left the pool at %d slots", fixture.engine.readBatchLimit)
	}
}

// TestTheEngineGrowsBackAfterATrickle proves the shrink is not a ratchet. Both transitions are observed through the
// settlement hook rather than assumed from a sleep: the test waits for the window it is about to judge.
func TestTheEngineGrowsBackAfterATrickle(t *testing.T) {
	fixture := newEnginePoolFixture(t, nil)

	for range 512 {
		fixture.io.inject(poolPacket(64))
	}
	_ = fixture.waitSettle(t)

	// A trickle long enough to be settled as a small window.
	if frames := fixture.settleWithTraffic(t, 1); frames > 64 {
		t.Fatalf("the trickle window carried %d frames", frames)
	}
	shrunk := fixture.engine.readBatchLimit

	// A burst, judged by the window it produces.
	burstFrames := fixture.settleWithTraffic(t, 64)
	grown := fixture.engine.readBatchLimit
	t.Logf("trickle=%d burstWindow=%d afterBurst=%d", shrunk, burstFrames, grown)
	if burstFrames < 32 {
		t.Fatalf("the burst window carried only %d frames", burstFrames)
	}
	if grown <= shrunk {
		t.Fatalf("the burst did not grow the pool back (%d -> %d)", shrunk, grown)
	}
}

// TestTheEngineDoesNotRebuildAPoolThatIsAlreadyRight is R57's criterion 5 in the form it can be signed: the snapshot
// is this pool's, the settlements are observed rather than inferred, and the three windows are confirmed to have
// carried frames with the same target.
func TestTheEngineDoesNotRebuildAPoolThatIsAlreadyRight(t *testing.T) {
	fixture := newEnginePoolFixture(t, nil)

	// Warm-up: first a full batch delivered at once, so every slot of the target size is materialised before the
	// measured windows. Without this the measurement counts a slot's first touch as a rebuild, which it is not.
	for range 4 * goReadBatch {
		fixture.io.inject(poolPacket(64))
	}
	_ = fixture.waitSettle(t)
	perWindow := 64
	deliver := func() {
		for range perWindow {
			fixture.io.inject(poolPacket(64))
			time.Sleep(2 * time.Millisecond)
		}
	}
	for range 2 {
		deliver()
		time.Sleep(goReadBufferIdle)
	}
	settled := fixture.engine.readBatchLimit
	if settled == 0 {
		t.Fatal("the pool never settled")
	}

	// Discard one window before measuring: the pool materialises a slot the first time a burst reaches that index, and
	// that first touch is warm-up, not a rebuild.
	deliver()
	_ = fixture.waitSettle(t)
	materialisedBefore, releasedBefore := fixture.io.slots.snapshot()
	windowFrames := make([]int, 0, 3)
	for range 3 {
		deliver()
		windowFrames = append(windowFrames, fixture.waitSettle(t))
	}
	materialised, released := fixture.io.slots.snapshot()
	t.Logf("steady: limit=%d windows=%v materialisedDelta=%d releasedDelta=%d",
		settled, windowFrames, materialised-materialisedBefore, released-releasedBefore)
	for index, frames := range windowFrames {
		if frames == 0 {
			t.Fatalf("window %d settled with no frames; the settlement did not observe real reads", index)
		}
	}
	if limit := fixture.engine.readBatchLimit; limit != settled {
		t.Fatalf("the target changed under a steady demand (%d -> %d)", settled, limit)
	}
	if delta := materialised - materialisedBefore; delta != 0 {
		t.Fatalf("the pool materialised %d slots under a steady demand", delta)
	}
	if delta := released - releasedBefore; delta != 0 {
		t.Fatalf("the pool gave back %d slots under a steady demand", delta)
	}
}

var _ = sync.Mutex{}
var _ = atomic.Int64{}
var _ = buf.NewSize

// TestTheEngineGivesThePoolBackUnderPressure is the pressure comparison Codex verified by hand, in the default engine
// suite: the same 64-frame demand must leave the pool alone without pressure and bring it to the floor with it. The
// assertion reads the settlement that was APPLIED (the hook reports after the fact), so it cannot pass on a window that
// merely started.
func TestTheEngineGivesThePoolBackUnderPressure(t *testing.T) {
	// The pressure function is called from the engine goroutine, so the test must publish the value atomically - the
	// race detector caught exactly this when it was a plain variable.
	var pressure atomic.Int32
	fixture := newEnginePoolFixture(t, func() MemoryPressure { return MemoryPressure(pressure.Load()) })

	// Warm the pool to the batch capacity with a steady demand.
	for range 4 * goReadBatch {
		fixture.io.inject(poolPacket(64))
	}
	_ = fixture.waitSettle(t)
	warm := fixture.engine.readBatchLimit
	if warm <= goReadBatchFloor {
		t.Fatalf("the warm-up did not grow the pool (limit=%d)", warm)
	}

	// Same demand, no pressure: the next settlement must keep the size.
	if frames := fixture.settleWithTraffic(t, 64); frames == 0 {
		t.Fatal("the no-pressure window carried no frames")
	}
	if limit := fixture.engine.readBatchLimit; limit != warm {
		t.Fatalf("the no-pressure window changed the pool (%d -> %d)", warm, limit)
	}
	_, releasedWithout := fixture.io.slots.snapshot()

	// Same demand, under pressure: the settlement must land on the floor.
	pressure.Store(int32(MemoryPressureWarning))
	deadline := time.Now().Add(6 * goReadBufferIdle)
	for time.Now().Before(deadline) {
		fixture.io.inject(poolPacket(64))
		select {
		case settlement := <-fixture.settles:
			if settlement.target != goReadBatchFloor {
				continue
			}
			_, releasedUnder := fixture.io.slots.snapshot()
			t.Logf("pressure: warm=%d settled target=%d releasedWithout=%d releasedUnder=%d",
				warm, settlement.target, releasedWithout, releasedUnder)
			if releasedUnder <= releasedWithout {
				t.Fatalf("pressure gave nothing back (%d -> %d)", releasedWithout, releasedUnder)
			}
			return
		case <-time.After(200 * time.Millisecond):
		}
	}
	t.Fatalf("pressure never brought the pool to the floor (limit=%d)", fixture.engine.readBatchLimit)
}

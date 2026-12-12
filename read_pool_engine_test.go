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
	// lastTimeout is what the last wait was asked to block for, so a test can assert park did not decide to block.
	lastTimeout atomic.Int64
}

func newControlledIO(stack *Go, mtu int, device *MemoryTun) *controlledIO {
	return &controlledIO{
		goMemoryIO: &goMemoryIO{stack: stack, tun: device, blocked: make(map[*OutboundQueue]*goBlockedWriters)},
		frames:     make(chan []byte, 8192),
		mtuVal:     mtu,
	}
}

func (o *controlledIO) wait(timeout time.Duration, events []goSocketEvent) (bool, int, error) {
	o.lastTimeout.Store(int64(timeout))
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
func (f *enginePoolFixture) settleWithTraffic(t *testing.T, batch int) goReadWindowSettlement {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		for range batch {
			f.io.inject(poolPacket(64))
		}
		select {
		case settlement := <-f.settles:
			return settlement
		case <-time.After(200 * time.Millisecond):
		}
	}
	t.Fatal("no window settled")
	return goReadWindowSettlement{}
}

func (f *enginePoolFixture) waitSettle(t *testing.T) goReadWindowSettlement {
	t.Helper()
	select {
	case settlement := <-f.settles:
		return settlement
	case <-time.After(5 * time.Second):
		t.Fatal("no window was settled within the budget")
		return goReadWindowSettlement{}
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
	if frames.frames < 8 {
		t.Fatalf("the warm-up window carried %d frames, expected a burst", frames.frames)
	}
	warm := frames.target

	// One frame, then let the boundary pass, then one frame right at the boundary.
	fixture.io.inject(poolPacket(64))
	time.Sleep(goReadBufferIdle + 100*time.Millisecond)
	fixture.io.inject(poolPacket(64))
	second := fixture.waitSettle(t)
	t.Logf("warm=%d firstWindow=%d secondWindow=%d target=%d", warm, frames.frames, second.frames, second.target)
	if second.frames > 2 {
		t.Fatalf("the window carried %d frames, expected at most the two that were delivered", second.frames)
	}
	if second.target > goReadBatchFloor*2 {
		t.Fatalf("the one-frame window left the pool at %d slots", second.target)
	}
}




var _ = sync.Mutex{}
var _ = atomic.Int64{}
var _ = buf.NewSize


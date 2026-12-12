package tun

// The three defects an independent review of the T06/T02/T08 candidate reproduced, as permanent
// regressions.
//
// They are kept separate from the positive controls on purpose: each one is a case where the
// implementation satisfied the criterion the change was written against and still lost a fact the
// caller depends on - a pending wake consumed by a wait that was only supposed to hold off
// readiness, a truncated frame delivered as if it were a packet, and segmentation facts that never
// reached the device. A count of zero timers, a bounded backoff and a declared capability are all
// satisfiable without honouring those, which is exactly why they are pinned here.

import (
	"bytes"
	"testing"
	"time"

	N "github.com/sagernet/sing/common/network"
)

// TestMemoryIODeadlineWaitKeepsAPendingWake pins that the backoff wait does not swallow a wake it
// did not produce. engineWake is the one channel every wake uses - a frame, a control message, a
// close - so a wait that drained it to protect its own backoff would hold a Close back for the rest
// of the delay.
func TestMemoryIODeadlineWaitKeepsAPendingWake(t *testing.T) {
	memoryIO, device := newBareMemoryIO(t)
	const deadline = 800 * time.Millisecond
	memoryIO.armWaitDeadline(goWaitDeadline{at: memoryIO.nowNanos() + int64(deadline), after: deadline})

	// A wake that arrived before the wait started, which is what a control message posted between the
	// engine's head check and this wait looks like.
	device.engineWake.notify()
	start := time.Now()
	if err := memoryIO.waitDeadline(deadline); err != nil {
		t.Fatalf("waitDeadline: %v", err)
	}
	if elapsed := time.Since(start); elapsed >= deadline/2 {
		t.Fatalf("a pending wake was consumed without resuming the engine: the wait took %v of its %v deadline",
			elapsed, deadline)
	}
}

// TestMemoryIOShortFrameIsNotDelivered pins the inbound half of the device header: a frame that is
// not longer than the header carries no packet, and handing it to the engine would have it parsed as
// a truncated IP header.
func TestMemoryIOShortFrameIsNotDelivered(t *testing.T) {
	memoryIO, device := newBareMemoryIO(t)
	device.capabilities = MemoryTunCapabilities{DeviceHeader: 10}
	if written, err := device.WritePackets([][]byte{{1, 2, 3, 4}}); err != nil || written != 1 {
		t.Fatalf("enqueue a four-byte frame: %d, %v", written, err)
	}
	frames := make([]goFrame, 1)
	count, _, err := memoryIO.readBurst(frames, N.ReadWaitOptions{})
	if err != nil {
		t.Fatalf("readBurst: %v", err)
	}
	if count != 0 {
		t.Fatalf("readBurst delivered a %d-byte frame that cannot carry the 10-byte device header",
			frames[0].buffer.Len())
	}
	if device.QueuedBytes() != 0 {
		t.Fatalf("the dropped frame left %d reserved bytes on the device budget", device.QueuedBytes())
	}
}

// TestMemoryIODeviceHeaderCarriesTheSegmentationFacts pins the outbound half of the same contract:
// a device that declares a header learns the frame's segmentation and checksum facts from the header,
// so an offloaded frame and a plain one cannot leave as the same bytes.
func TestMemoryIODeviceHeaderCarriesTheSegmentationFacts(t *testing.T) {
	const header = 10
	device, recorder := newCapabilityDevice(t, MemoryTunCapabilities{
		DeviceHeader:    header,
		ChecksumOffload: true,
		SegmentOffload:  true,
	})
	stack := newCapabilityStack(t, device)
	platform := stack.engines[0].platformIO

	segment := bytes.Repeat([]byte{0x11}, 60)
	payload := [][]byte{segment, segment}
	if err := platform.writeData(payload, ForwardFrameMeta{}, nil, 0); err != nil {
		t.Fatalf("plain write: %v", err)
	}
	offloaded := ForwardFrameMeta{gsoType: goGSOTypeIPv4, gsoSize: 60}
	if err := platform.writeData(payload, offloaded, nil, 0); err != nil {
		t.Fatalf("offloaded write: %v", err)
	}
	frames := recorder.waitFrames(t, 2)
	if bytes.Equal(frames[0], frames[1]) {
		t.Fatal("the device received the same bytes for a plain write and for a GSO write with MSS 60")
	}
	plainHeader, gsoHeader := frames[0][:header], frames[1][:header]
	if gsoHeader[1] != goGSOTypeIPv4 {
		t.Fatalf("the offloaded frame's header gso type is %#x, want %#x", gsoHeader[1], goGSOTypeIPv4)
	}
	if got := int(gsoHeader[4]) | int(gsoHeader[5])<<8; got != 60 {
		t.Fatalf("the offloaded frame's header gso size is %d, want 60", got)
	}
	if plainHeader[1] != 0 {
		t.Fatalf("a plain frame's header claims gso type %#x", plainHeader[1])
	}
	// The plain frame must still be a well-formed frame: header plus payload, nothing else.
	if len(frames[0]) != header+2*len(segment) {
		t.Fatalf("the plain frame is %d bytes, want the header plus %d", len(frames[0]), 2*len(segment))
	}
}

// TestMemoryTunOffloadNeedsAHeaderRoom pins the normalisation: an offload claim without room for the
// facts that describe it is dropped, because the device would be told a frame is offloaded and given
// no way to know how.
func TestMemoryTunOffloadNeedsAHeaderRoom(t *testing.T) {
	device := NewMemoryTun(MemoryTunOptions{
		MTU: 1500,
		Capabilities: MemoryTunCapabilities{
			DeviceHeader:    4,
			ChecksumOffload: true,
			SegmentOffload:  true,
		},
	})
	defer device.Close()
	capabilities := device.Capabilities()
	if capabilities.DeviceHeader != 4 {
		t.Fatalf("the declared header normalised to %d, want the 4 that was declared", capabilities.DeviceHeader)
	}
	if capabilities.ChecksumOffload || capabilities.SegmentOffload {
		t.Fatal("a 4-byte header cannot carry the segmentation facts, so the offload claims must be dropped")
	}
}

// TestMemoryIOShortFrameDropWakesAByteWaiter pins the half the first fix missed: dropping a frame
// returns its device-budget reservation, and a writer parked on that budget has to be told. Releasing
// bytes without notifying is a wake-up that never happens - the writer stays parked with room
// available.
func TestMemoryIOShortFrameDropWakesAByteWaiter(t *testing.T) {
	memoryIO, device := newBareMemoryIO(t)
	device.capabilities = MemoryTunCapabilities{DeviceHeader: 10}
	device.mtu.Store(1500)

	// Fill the device budget with a blocking write that cannot fit until the short frame is dropped.
	held := make([]byte, memoryTunMaxPacketSize-100)
	held[0] = 0x45
	if _, err := device.WritePackets([][]byte{held}); err != nil {
		t.Fatalf("hold the budget: %v", err)
	}
	if _, err := device.WritePackets([][]byte{{1, 2, 3, 4}}); err != nil {
		t.Fatalf("queue the short frame: %v", err)
	}

	packet := make([]byte, 24)
	packet[0] = 0x45
	done := make(chan error, 1)
	go func() { done <- device.WaitWritePackets([][]byte{packet}) }()

	// Drop the short frame through the real read path; its reservation is what frees the budget the
	// parked writer needs.
	frames := make([]goFrame, 2)
	if _, _, err := memoryIO.readBurst(frames, N.ReadWaitOptions{}); err != nil {
		t.Fatalf("readBurst: %v", err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("the parked writer returned %v after the drop", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("dropping a short frame released device bytes without waking the parked writer")
	}
}

// TestMemoryIOGSOFrameIsHandedOverWhole pins the second half of the same finding: when the device
// declares segment offload, an aggregate frame larger than the MTU leaves as ONE frame with the
// device header, not as IP fragments. Fragmenting it would hand the device the opposite of what it
// declared.
func TestMemoryIOGSOFrameIsHandedOverWhole(t *testing.T) {
	const header = 10
	device, recorder := newCapabilityDevice(t, MemoryTunCapabilities{
		DeviceHeader:    header,
		ChecksumOffload: true,
		SegmentOffload:  true,
	})
	stack := newCapabilityStack(t, device)
	platform := stack.engines[0].platformIO

	// 2400 bytes of payload in one GSO frame: larger than the 1500-byte MTU, so a stack that did not
	// trust the declaration would cut it up.
	payload := bytes.Repeat([]byte{0x22}, 2400)
	meta := ForwardFrameMeta{gsoType: goGSOTypeIPv4, gsoSize: 1200}
	if err := platform.writeData([][]byte{payload}, meta, nil, 0); err != nil {
		t.Fatalf("write an aggregate frame: %v", err)
	}
	frames := recorder.waitFrames(t, 1)
	time.Sleep(50 * time.Millisecond)
	if got := len(recorder.snapshot()); got != 1 {
		t.Fatalf("an aggregate GSO frame left as %d frames, want 1", got)
	}
	if len(frames[0]) != header+len(payload) {
		t.Fatalf("the frame is %d bytes, want %d (header plus the whole aggregate)", len(frames[0]), header+len(payload))
	}
	if got := int(frames[0][4]) | int(frames[0][5])<<8; got != 1200 {
		t.Fatalf("the frame's gso size is %d, want 1200", got)
	}
}
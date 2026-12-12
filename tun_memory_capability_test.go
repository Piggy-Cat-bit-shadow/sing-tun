package tun

// What a memory device may declare, and the two directions that have to honour it (T08).
//
// # Why this exists
//
// A kernel TUN can carry a virtio-net header and offload checksums and segmentation; the Go engine
// asks its platform IO for exactly those three facts before it builds a frame
// (transmitPrefix/transmitChecksumOffload/transmitSegmentOffload). The memory device answered
// 0/false/false because it had no way to say anything else, which made it unable to stand in for a
// userspace device that does carry a header - the case a bridge or a virtio shim is.
//
// The controls below are positive and negative on purpose: a device that declares nothing must be
// the historical device byte for byte, and the declarations must be visible in the frames rather
// than only in the getters.
//
// # What these cases deliberately do NOT claim
//
// The offload win is a CPU/throughput measurement, and this host cannot make one: a real TUN and a
// stable CPU baseline are external. The engine-level segment count (how many segments leave per
// frame through the TCP output path) needs a routed TCP harness and is recorded as the same
// difference. What is pinned here is the contract the engine reads and the bytes the device sees.

import (
	"bytes"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
)

// frameRecorder is the device side of the controls. The device delivers on its own goroutine, so the
// recorded frames are taken under a lock and read through a snapshot: the assertions below are about
// the frames, not about which goroutine happened to append them.
type frameRecorder struct {
	access sync.Mutex
	frames [][]byte
}

func (r *frameRecorder) record(packets []*buf.Buffer) {
	r.access.Lock()
	for _, packet := range packets {
		r.frames = append(r.frames, bytes.Clone(packet.Bytes()))
	}
	r.access.Unlock()
	buf.ReleaseMulti(packets)
}

func (r *frameRecorder) snapshot() [][]byte {
	r.access.Lock()
	defer r.access.Unlock()
	return append([][]byte(nil), r.frames...)
}

// waitFrames blocks until at least want frames were recorded, so an assertion about a frame is a
// statement about a delivered frame rather than about a sample taken too early.
func (r *frameRecorder) waitFrames(t *testing.T, want int) [][]byte {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		frames := r.snapshot()
		if len(frames) >= want {
			return frames
		}
		if time.Now().After(deadline) {
			t.Fatalf("the device received %d frames, want %d", len(frames), want)
		}
		time.Sleep(time.Millisecond)
	}
}

func newCapabilityDevice(t *testing.T, capabilities MemoryTunCapabilities) (*MemoryTun, *frameRecorder) {
	t.Helper()
	recorder := new(frameRecorder)
	device := NewMemoryTun(MemoryTunOptions{
		MTU:          1500,
		Capabilities: capabilities,
		Outbound:     recorder.record,
	})
	return device, recorder
}

func newCapabilityStack(t *testing.T, device *MemoryTun) *Go {
	t.Helper()
	return wakeupTestStack(t, device, nil)
}

// TestMemoryTunDeclaredCapabilitiesReachTheEngine is the positive control at the getter level: what
// the device declares is what the engine reads, without a translation table in between.
func TestMemoryTunDeclaredCapabilitiesReachTheEngine(t *testing.T) {
	device, _ := newCapabilityDevice(t, MemoryTunCapabilities{
		DeviceHeader:    10,
		ChecksumOffload: true,
		SegmentOffload:  true,
	})
	stack := newCapabilityStack(t, device)

	platform := stack.engines[0].platformIO
	if prefix := platform.transmitPrefix(); prefix != 10 {
		t.Fatalf("transmitPrefix = %d, want the declared 10", prefix)
	}
	if !platform.transmitChecksumOffload() {
		t.Fatal("transmitChecksumOffload = false, want the declared true")
	}
	if !platform.transmitSegmentOffload() {
		t.Fatal("transmitSegmentOffload = false, want the declared true")
	}
	// ReturnHeadroom is how the dispatcher learns to leave the device header room: it is the same
	// number by construction, and pinning it keeps the two from drifting apart.
	if headroom := (&goWriteback{platformIO: platform}).ReturnHeadroom(); headroom != 10 {
		t.Fatalf("ReturnHeadroom = %d, want the declared header 10", headroom)
	}
}

// TestMemoryTunWithoutCapabilitiesIsTheHistoricalDevice is the negative control: the zero value has
// to be the device every existing caller has, not a device with an implicit header.
func TestMemoryTunWithoutCapabilitiesIsTheHistoricalDevice(t *testing.T) {
	device, recorder := newCapabilityDevice(t, MemoryTunCapabilities{})
	stack := newCapabilityStack(t, device)

	platform := stack.engines[0].platformIO
	if prefix := platform.transmitPrefix(); prefix != 0 {
		t.Fatalf("transmitPrefix = %d for an undeclared device, want 0", prefix)
	}
	if platform.transmitChecksumOffload() || platform.transmitSegmentOffload() {
		t.Fatal("an undeclared device reported an offload it never declared")
	}

	// An echo request, so the device is driven through the real stack path and the reply is a frame
	// the device receives.
	client := netip.MustParseAddr("172.19.0.2")
	local := netip.MustParseAddr("172.19.0.1")
	if err := device.WaitWritePackets([][]byte{wakeupICMPEcho(client, local, 1)}); err != nil {
		t.Fatalf("inject the echo request: %v", err)
	}
	frames := recorder.waitFrames(t, 1)
	if version := frames[0][0] >> 4; version != 4 {
		t.Fatalf("the first byte of an undeclared device's frame is %#x, want an IPv4 header", frames[0][0])
	}
}

// TestMemoryTunOutboundFramesCarryTheDeviceHeader pins the outbound half: every frame the device
// receives starts with the header it declared, and the IP packet starts right after it.
func TestMemoryTunOutboundFramesCarryTheDeviceHeader(t *testing.T) {
	const header = 10
	device, recorder := newCapabilityDevice(t, MemoryTunCapabilities{DeviceHeader: header})
	stack := newCapabilityStack(t, device)

	platform := stack.engines[0].platformIO
	echo := wakeupICMPEcho(netip.MustParseAddr("172.19.0.2"), netip.MustParseAddr("172.19.0.1"), 2)
	if err := platform.writePacket(echo, ForwardFrameMeta{}); err != nil {
		t.Fatalf("write a packet through the platform IO: %v", err)
	}
	frame := recorder.waitFrames(t, 1)[0]
	if len(frame) != header+len(echo) {
		t.Fatalf("frame length = %d, want the %d-byte header plus the %d-byte packet", len(frame), header, len(echo))
	}
	if !bytes.Equal(frame[:header], make([]byte, header)) {
		t.Fatalf("the device header region is %x, want the reserved zeroes the device fills", frame[:header])
	}
	if !bytes.Equal(frame[header:], echo) {
		t.Fatal("the IP packet did not start at the declared header offset")
	}
}

// TestMemoryTunInboundFramesAreParsedPastTheDeviceHeader pins the inbound half: the device puts the
// same header in front of the packets it delivers, and the stack must read the IP packet, not the
// header. The echo round trip is the proof: a stack that parsed the header as an IP header would
// never answer.
func TestMemoryTunInboundFramesAreParsedPastTheDeviceHeader(t *testing.T) {
	const header = 10
	device, recorder := newCapabilityDevice(t, MemoryTunCapabilities{DeviceHeader: header})
	newCapabilityStack(t, device)

	echo := wakeupICMPEcho(netip.MustParseAddr("172.19.0.2"), netip.MustParseAddr("172.19.0.1"), 3)
	framed := make([]byte, header+len(echo))
	copy(framed[header:], echo)
	if err := device.WaitWritePackets([][]byte{framed}); err != nil {
		t.Fatalf("inject a framed echo request: %v", err)
	}
	frame := recorder.waitFrames(t, 1)[0]
	if !bytes.Equal(frame[:header], make([]byte, header)) {
		t.Fatal("the reply left the device without the declared header")
	}
}

// TestMemoryTunDeviceHeaderSurvivesFragmentation pins the interaction that makes the header a
// hand-off concern rather than a frame-construction one: a packet larger than the MTU leaves as
// several fragments, and the header belongs to each frame, once.
func TestMemoryTunDeviceHeaderSurvivesFragmentation(t *testing.T) {
	const header = 10
	device, recorder := newCapabilityDevice(t, MemoryTunCapabilities{DeviceHeader: header})
	stack := newCapabilityStack(t, device)
	platform := stack.engines[0].platformIO

	// 4000 bytes of IPv4: larger than the 1500-byte MTU by a factor of three.
	payload := make([]byte, 4000-28)
	packet := make([]byte, 4000)
	packet[0] = 0x45
	packet[2] = byte(len(packet) >> 8)
	packet[3] = byte(len(packet))
	packet[8] = 64
	packet[9] = 17
	copy(packet[28:], payload)

	if err := platform.writePacket(packet, ForwardFrameMeta{}); err != nil {
		t.Fatalf("write an oversized packet: %v", err)
	}
	frames := recorder.waitFrames(t, 2)
	for index, frame := range frames {
		if len(frame) <= header {
			t.Fatalf("fragment %d is %d bytes, too short to carry a %d-byte header", index, len(frame), header)
		}
		if !bytes.Equal(frame[:header], make([]byte, header)) {
			t.Fatalf("fragment %d did not start with the device header: %x", index, frame[:header])
		}
		if version := frame[header] >> 4; version != 4 {
			t.Fatalf("fragment %d starts with %#x after the header, want an IPv4 header", index, frame[header])
		}
		total := int(frame[header+2])<<8 | int(frame[header+3])
		if total != len(frame)-header {
			t.Fatalf("fragment %d declares %d IP bytes but carries %d", index, total, len(frame)-header)
		}
	}
}

// TestMemoryTunSegmentCountIsOneFramePerWrite pins the counting half at the boundary the stack
// builds: a frame made of several segments leaves the device as ONE frame whose payload is the
// segments in order. That is what makes an offload declaration meaningful - the device is told it
// may receive several segments at once, and it does.
func TestMemoryTunSegmentCountIsOneFramePerWrite(t *testing.T) {
	const header = 10
	device, recorder := newCapabilityDevice(t, MemoryTunCapabilities{DeviceHeader: header, SegmentOffload: true})
	stack := newCapabilityStack(t, device)
	platform := stack.engines[0].platformIO

	segments := [][]byte{
		bytes.Repeat([]byte{0x11}, 40),
		bytes.Repeat([]byte{0x22}, 40),
		bytes.Repeat([]byte{0x33}, 40),
	}
	if err := platform.writeFrame(segments, ForwardFrameMeta{}); err != nil {
		t.Fatalf("write a three-segment frame: %v", err)
	}
	frame := recorder.waitFrames(t, 1)[0]
	time.Sleep(50 * time.Millisecond)
	if frames := recorder.snapshot(); len(frames) != 1 {
		t.Fatalf("three segments left as %d frames, want 1 frame of 120 payload bytes", len(frames))
	}
	if len(frame) != header+120 {
		t.Fatalf("the frame is %d bytes, want the header plus 120", len(frame))
	}
	want := bytes.Join(segments, nil)
	if !bytes.Equal(frame[header:], want) {
		t.Fatal("the segments did not leave in order inside one frame")
	}
}

// TestMemoryTunRejectsAnUnusableDeviceHeader pins the bound: a header long enough to be a copy per
// frame is normalised away rather than honoured.
func TestMemoryTunRejectsAnUnusableDeviceHeader(t *testing.T) {
	for _, declared := range []int{-1, memoryTunMaxDeviceHeader + 1} {
		device, _ := newCapabilityDevice(t, MemoryTunCapabilities{DeviceHeader: declared})
		if got := device.Capabilities().DeviceHeader; got != 0 {
			t.Fatalf("a declared header of %d normalised to %d, want 0", declared, got)
		}
		_ = device.Close()
	}
	if got := memoryTunMaxDeviceHeader; got < 12 {
		t.Fatalf("the header bound %d cannot even hold a virtio-net header", got)
	}
}

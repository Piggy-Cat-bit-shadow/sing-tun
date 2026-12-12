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
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
)

type recordedFrame struct {
	bytes []byte
}

func newCapabilityDevice(t *testing.T, capabilities MemoryTunCapabilities) (*MemoryTun, *[]recordedFrame) {
	t.Helper()
	frames := make([]recordedFrame, 0, 16)
	device := NewMemoryTun(MemoryTunOptions{
		MTU:          1500,
		Capabilities: capabilities,
		Outbound: func(packets []*buf.Buffer) {
			for _, packet := range packets {
				frames = append(frames, recordedFrame{bytes: bytes.Clone(packet.Bytes())})
			}
			buf.ReleaseMulti(packets)
		},
	})
	return device, &frames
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
	_ = stack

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
	device, frames := newCapabilityDevice(t, MemoryTunCapabilities{})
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
	deadline := time.Now().Add(3 * time.Second)
	for len(*frames) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the stack never answered the echo request")
		}
		time.Sleep(time.Millisecond)
	}
	if version := (*frames)[0].bytes[0] >> 4; version != 4 {
		t.Fatalf("the first byte of an undeclared device's frame is %#x, want an IPv4 header", (*frames)[0].bytes[0])
	}
}

// TestMemoryTunOutboundFramesCarryTheDeviceHeader pins the outbound half: every frame the device
// receives starts with the header it declared, and the IP packet starts right after it.
func TestMemoryTunOutboundFramesCarryTheDeviceHeader(t *testing.T) {
	const header = 10
	device, frames := newCapabilityDevice(t, MemoryTunCapabilities{DeviceHeader: header})
	stack := newCapabilityStack(t, device)

	platform := stack.engines[0].platformIO
	echo := wakeupICMPEcho(netip.MustParseAddr("172.19.0.2"), netip.MustParseAddr("172.19.0.1"), 2)
	if err := platform.writePacket(echo, ForwardFrameMeta{}); err != nil {
		t.Fatalf("write a packet through the platform IO: %v", err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for len(*frames) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the device never received the frame")
		}
		time.Sleep(time.Millisecond)
	}
	frame := (*frames)[0].bytes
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
	device, frames := newCapabilityDevice(t, MemoryTunCapabilities{DeviceHeader: header})
	stack := newCapabilityStack(t, device)
	_ = stack

	echo := wakeupICMPEcho(netip.MustParseAddr("172.19.0.2"), netip.MustParseAddr("172.19.0.1"), 3)
	framed := make([]byte, header+len(echo))
	copy(framed[header:], echo)
	if err := device.WaitWritePackets([][]byte{framed}); err != nil {
		t.Fatalf("inject a framed echo request: %v", err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for len(*frames) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the stack did not answer an echo request framed with a device header")
		}
		time.Sleep(time.Millisecond)
	}
	if !bytes.Equal((*frames)[0].bytes[:header], make([]byte, header)) {
		t.Fatal("the reply left the device without the declared header")
	}
}

// TestMemoryTunDeviceHeaderSurvivesFragmentation pins the interaction that makes the header a
// hand-off concern rather than a frame-construction one: a packet larger than the MTU leaves as
// several fragments, and the header belongs to each frame, once.
func TestMemoryTunDeviceHeaderSurvivesFragmentation(t *testing.T) {
	const header = 10
	device, frames := newCapabilityDevice(t, MemoryTunCapabilities{DeviceHeader: header})
	stack := newCapabilityStack(t, device)
	platform := stack.engines[0].platformIO

	// 4000 bytes of IPv4 with a UDP header: larger than the 1500-byte MTU by a factor of three.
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
	deadline := time.Now().Add(3 * time.Second)
	for len(*frames) < 2 {
		if time.Now().After(deadline) {
			t.Fatalf("the device received %d frames, want the packet fragmented", len(*frames))
		}
		time.Sleep(time.Millisecond)
	}
	for index, frame := range *frames {
		if len(frame.bytes) <= header {
			t.Fatalf("fragment %d is %d bytes, too short to carry a %d-byte header", index, len(frame.bytes), header)
		}
		if !bytes.Equal(frame.bytes[:header], make([]byte, header)) {
			t.Fatalf("fragment %d did not start with the device header: %x", index, frame.bytes[:header])
		}
		if version := frame.bytes[header] >> 4; version != 4 {
			t.Fatalf("fragment %d starts with %#x after the header, want an IPv4 header", index, frame.bytes[header])
		}
		total := int(frame.bytes[header+2])<<8 | int(frame.bytes[header+3])
		if total != len(frame.bytes)-header {
			t.Fatalf("fragment %d declares %d IP bytes but carries %d", index, total, len(frame.bytes)-header)
		}
	}
}

// TestMemoryTunSegmentCountIsOneFramePerWrite pins the counting half at the boundary the stack
// builds: a frame made of several segments leaves the device as ONE frame whose payload is the
// segments in order. That is what makes an offload declaration meaningful - the device is told it
// may receive several segments at once, and it does.
func TestMemoryTunSegmentCountIsOneFramePerWrite(t *testing.T) {
	const header = 10
	device, frames := newCapabilityDevice(t, MemoryTunCapabilities{DeviceHeader: header, SegmentOffload: true})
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
	deadline := time.Now().Add(3 * time.Second)
	for len(*frames) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the device never received the frame")
		}
		time.Sleep(time.Millisecond)
	}
	if len(*frames) != 1 {
		t.Fatalf("three segments left as %d frames, want 1 frame of 120 payload bytes", len(*frames))
	}
	frame := (*frames)[0].bytes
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

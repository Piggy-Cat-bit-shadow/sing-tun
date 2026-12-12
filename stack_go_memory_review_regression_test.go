package tun

// What an independent review of the T06/T02/T08 candidate reproduced, as permanent regressions.
//
// Each case is one place where the implementation satisfied the criterion it was written against and
// still lost a fact the caller depends on: a pending wake consumed by a wait that was only supposed to
// hold off readiness, a truncated frame delivered as if it were a packet, segmentation facts that never
// reached the device, a drop that released device budget without waking the waiter, and an aggregate
// frame fragmented after the device said it could segment.
//
// Two of them were reworked after a second review point out that they could pass on the old code: a
// control that is green before and after proves nothing, so the shapes here are deliberate (see the
// comments on the two cases).

import (
	"bytes"
	"net/netip"
	"testing"
	"time"

	gtcpipchecksum "github.com/sagernet/sing-tun/gtcpip/checksum"
	gtcpipheader "github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/buf"
	N "github.com/sagernet/sing/common/network"
)

// TestMemoryIODeadlineWaitKeepsAPendingWake pins that the backoff wait does not swallow a wake it did
// not produce. engineWake is the one channel every wake uses - a frame, a control message, a close - so
// a wait that drained it to protect its own backoff would hold a Close back for the rest of the delay.
func TestMemoryIODeadlineWaitKeepsAPendingWake(t *testing.T) {
	memoryIO, device := newBareMemoryIO(t)
	const deadline = 800 * time.Millisecond
	memoryIO.armWaitDeadline(goWaitDeadline{at: memoryIO.nowNanos() + int64(deadline), after: deadline})

	// A wake that arrived before the wait started, which is what a control message posted between the
	// engine's head check and this wait looks like.
	device.engineWake.notify()
	start := time.Now()
	if _, err := memoryIO.waitDeadline(deadline, nil); err != nil {
		t.Fatalf("waitDeadline: %v", err)
	}
	if elapsed := time.Since(start); elapsed >= deadline/2 {
		t.Fatalf("a pending wake was consumed without resuming the engine: the wait took %v of its %v deadline",
			elapsed, deadline)
	}
}

// TestMemoryIOShortFrameIsNotDelivered pins the inbound half of the device header: a frame that is not
// longer than the header carries no packet, and handing it to the engine would have it parsed as a
// truncated IP header.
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

// TestMemoryIOShortFrameDropWakesAByteWaiter pins the half the first fix missed: dropping a frame
// returns its device-budget reservation, and a writer parked on that budget has to be told.
//
// The shape is what makes it a control. The writer is confirmed parked BEFORE the drop, and nothing is
// written afterwards, so the only thing that can wake it is the release the drop performed. An earlier
// version read an ordinary frame after the drop and passed on the old code, because that frame's
// release woke the writer instead of the drop's.
func TestMemoryIOShortFrameDropWakesAByteWaiter(t *testing.T) {
	// The ring is filled entirely with frames that cannot carry the device header, so a read drops all
	// of them and delivers nothing - the one shape where the release has no delivery to ride on. The
	// writer parked on the full ring can only wake if the drop notifies.
	const batchSize = 2
	device := NewMemoryTun(MemoryTunOptions{
		MTU:       1500,
		BatchSize: batchSize,
		Outbound:  func(packets []*buf.Buffer) { buf.ReleaseMulti(packets) },
	})
	memoryIO := &goMemoryIO{
		tun:     device,
		handed:  make([]*buf.Buffer, 0, goReadBatch),
		blocked: make(map[*OutboundQueue]*goBlockedWriters),
	}
	if err := memoryIO.start(); err != nil {
		t.Fatalf("start the memory IO: %v", err)
	}
	defer func() { _ = memoryIO.close(); _ = device.Close() }()
	// Declared after construction: every reservation in this case is then the same on the old and the
	// new code, so it can only be red about the missing wake.
	device.capabilities = MemoryTunCapabilities{DeviceHeader: 10}

	capacity := 4 * batchSize
	for queued := 0; queued < capacity; queued++ {
		if written, err := device.WritePackets([][]byte{{1, 2, 3, 4}}); err != nil || written != 1 {
			t.Fatalf("queue a short frame: %d, %v", written, err)
		}
	}

	packet := make([]byte, 64)
	packet[0] = 0x45
	done := make(chan error, 1)
	go func() { done <- device.WaitWritePackets([][]byte{packet}) }()
	select {
	case err := <-done:
		t.Fatalf("the writer was not parked on a full ring: %v", err)
	case <-time.After(100 * time.Millisecond):
	}

	// Drop every queued frame. Nothing is delivered, so the release the drop performs is the only wake.
	frames := make([]goFrame, capacity)
	count, _, err := memoryIO.readBurst(frames, N.ReadWaitOptions{})
	if err != nil {
		t.Fatalf("readBurst: %v", err)
	}
	if count != 0 {
		t.Fatalf("readBurst delivered %d frames, want every short frame dropped", count)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("the parked writer returned %v after the drop", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("dropping short frames freed ring slots without waking the parked writer")
	}
}

// TestMemoryIOGSOFrameIsHandedOverWhole pins the outbound half of the same contract: when the device
// declares segment offload, an aggregate frame larger than the MTU leaves as ONE frame with the device
// header and the segmentation facts, not as IP fragments.
//
// The frame is a valid IPv4/TCP segment so the old code fails on the assertion - an aggregate arriving
// as a 1510-byte first fragment - rather than on a parse error, which would make the case red for the
// wrong reason.
func TestMemoryIOGSOFrameIsHandedOverWhole(t *testing.T) {
	const header = 10
	device, recorder := newCapabilityDevice(t, MemoryTunCapabilities{
		DeviceHeader:   header,
		SegmentOffload: true,
	})
	stack := newCapabilityStack(t, device)
	platform := stack.engines[0].platformIO

	packet := goodGSOAggregate(2400, 1200)
	meta := ForwardFrameMeta{gsoType: goGSOTypeIPv4, gsoSize: 1200}
	if err := platform.writeData([][]byte{packet}, meta, nil, 0); err != nil {
		t.Fatalf("write an aggregate frame: %v", err)
	}
	frames := recorder.waitFrames(t, 1)
	time.Sleep(50 * time.Millisecond)
	if got := len(recorder.snapshot()); got != 1 {
		t.Fatalf("a %d-byte aggregate left as %d frames, want 1: the stack fragmented a frame the "+
			"device said it could segment", len(packet), got)
	}
	if len(frames[0]) != header+len(packet) {
		t.Fatalf("the frame is %d bytes, want %d (header plus the whole aggregate)", len(frames[0]), header+len(packet))
	}
	if got := int(frames[0][4]) | int(frames[0][5])<<8; got != 1200 {
		t.Fatalf("the frame's gso size is %d, want 1200", got)
	}
	if !bytes.Equal(frames[0][header:], packet) {
		t.Fatal("the aggregate's bytes changed between the write and the device")
	}
}

// goodGSOAggregate builds a valid IPv4/TCP packet of totalLen bytes, so a control that parses the frame
// reads a header it can trust.
func goodGSOAggregate(totalLen int, _ uint16) []byte {
	packet := make([]byte, totalLen)
	ip := gtcpipheader.IPv4(packet)
	ip.Encode(&gtcpipheader.IPv4Fields{
		TotalLength: uint16(totalLen),
		TTL:         64,
		Protocol:    uint8(gtcpipheader.TCPProtocolNumber),
		SrcAddr:     netip.MustParseAddr("172.19.0.2"),
		DstAddr:     netip.MustParseAddr("203.0.113.7"),
	})
	tcp := gtcpipheader.TCP(ip.Payload())
	tcp.Encode(&gtcpipheader.TCPFields{
		SrcPort:    23456,
		DstPort:    443,
		SeqNum:     1,
		AckNum:     1,
		DataOffset: gtcpipheader.TCPMinimumSize,
		Flags:      gtcpipheader.TCPFlagAck,
		WindowSize: 65535,
	})
	pseudo := gtcpipheader.PseudoHeaderChecksum(gtcpipheader.TCPProtocolNumber,
		ip.SourceAddressSlice(), ip.DestinationAddressSlice(), uint16(len(ip.Payload())))
	tcp.SetChecksum(0)
	tcp.SetChecksum(^gtcpipchecksum.Checksum(tcp, pseudo))
	ip.SetChecksum(0)
	ip.SetChecksum(^ip.CalculateChecksum())
	return packet
}

// TestMemoryIODeviceHeaderCarriesTheSegmentationFacts pins the outbound metadata: a device that
// declares a header learns the frame's segmentation and checksum facts from the header, so an offloaded
// frame and a plain one cannot leave as the same bytes.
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
	if len(frames[0]) != header+2*len(segment) {
		t.Fatalf("the plain frame is %d bytes, want the header plus %d", len(frames[0]), 2*len(segment))
	}
}

// TestMemoryTunOffloadNeedsAHeaderRoom pins the normalisation: an offload claim without room for the
// facts that describe it is dropped, because the device would be told a frame is offloaded and given no
// way to know how.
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

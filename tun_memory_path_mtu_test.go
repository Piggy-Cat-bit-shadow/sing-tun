package tun

import (
	"bytes"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/buf"
)

func clearIPv4DontFragment(packet []byte) []byte {
	cloned := bytes.Clone(packet)
	ipHdr := header.IPv4(cloned)
	ipHdr.SetFlagsFragmentOffset(ipHdr.Flags()&^header.IPv4FlagDontFragment, ipHdr.FragmentOffset())
	ipHdr.SetChecksum(0)
	ipHdr.SetChecksum(^ipHdr.CalculateChecksum())
	return cloned
}

func buildIPv6UDPPacket(source, destination netip.Addr, payloadLength int) []byte {
	udpLength := header.UDPMinimumSize + payloadLength
	packet := make([]byte, header.IPv6MinimumSize+udpLength)
	ipHdr := header.IPv6(packet)
	ipHdr.Encode(&header.IPv6Fields{
		PayloadLength:     uint16(udpLength),
		TransportProtocol: header.UDPProtocolNumber,
		HopLimit:          64,
		SrcAddr:           source,
		DstAddr:           destination,
	})
	udpHdr := header.UDP(ipHdr.Payload())
	udpHdr.Encode(&header.UDPFields{
		SrcPort: 1000,
		DstPort: 2000,
		Length:  uint16(udpLength),
	})
	for index := header.UDPMinimumSize; index < udpLength; index++ {
		ipHdr.Payload()[index] = byte(index)
	}
	return packet
}

// A path MTU smaller than an IPv4 DF datagram must reject the datagram (not hand it to the device
// full size). The valid datagrams around it prove the queue is alive and the frames counted are
// exactly the ones that should have left.
func TestMemoryTunOutboundQueuePathMTUDropsOversizedDF(t *testing.T) {
	device, recorder := newCapabilityDevice(t, MemoryTunCapabilities{})
	defer device.Close()
	device.outbound.SetMTU(600)
	source := netip.MustParseAddrPort("10.0.0.2:1000")
	destination := netip.MustParseAddrPort("10.0.0.3:2000")
	valid := buildOversizedUDP(t, source, destination, 600-header.IPv4MinimumSize-header.UDPMinimumSize)
	oversized := buildOversizedUDP(t, source, destination, 1000)
	if len(valid) != 600 || len(oversized) != 1028 {
		t.Fatalf("precondition: packet lengths are %d and %d", len(valid), len(oversized))
	}
	for _, packet := range [][]byte{valid, oversized, valid} {
		buffer := buf.NewSize(len(packet))
		buffer.Write(packet)
		device.outbound.WriteBuffers([]*buf.Buffer{buffer})
	}
	frames := recorder.waitFrames(t, 2)
	time.Sleep(50 * time.Millisecond)
	frames = recorder.snapshot()
	if len(frames) != 2 {
		t.Fatalf("the device received %d frames, want 2 valid datagrams and no oversized DF frame", len(frames))
	}
	for index, frame := range frames {
		if len(frame) != len(valid) || !bytes.Equal(frame, valid) {
			t.Fatalf("frame %d is %d bytes, want the %d-byte valid datagram", index, len(frame), len(valid))
		}
	}
}

// Without DF the same oversized datagram is legally fragmented down to the path MTU, and the
// fragments carry the original payload bytes with offsets that reassemble to it.
func TestMemoryTunOutboundQueuePathMTUFragmentsWhenAllowed(t *testing.T) {
	device, recorder := newCapabilityDevice(t, MemoryTunCapabilities{})
	defer device.Close()
	device.outbound.SetMTU(600)
	source := netip.MustParseAddrPort("10.0.0.2:1000")
	destination := netip.MustParseAddrPort("10.0.0.3:2000")
	original := clearIPv4DontFragment(buildOversizedUDP(t, source, destination, 1000))
	originalPayload := bytes.Clone(header.IPv4(original).Payload())
	buffer := buf.NewSize(len(original))
	buffer.Write(original)
	device.outbound.WriteBuffers([]*buf.Buffer{buffer})
	frames := recorder.waitFrames(t, 2)
	time.Sleep(20 * time.Millisecond)
	if got := len(recorder.snapshot()); got != len(frames) {
		t.Fatalf("fragmentation produced %d frames, want the reported %d", got, len(frames))
	}
	var reassembled []byte
	expectedOffset := 0
	for index, frame := range frames {
		if len(frame) > 600 {
			t.Fatalf("fragment %d is %d bytes, over the 600-byte path MTU", index, len(frame))
		}
		ipHdr := header.IPv4(frame)
		if int(ipHdr.FragmentOffset()) != expectedOffset {
			t.Fatalf("fragment %d starts at %d, want %d", index, ipHdr.FragmentOffset(), expectedOffset)
		}
		payload := ipHdr.Payload()
		reassembled = append(reassembled, payload...)
		expectedOffset += len(payload)
		if index < len(frames)-1 {
			if !ipHdr.More() {
				t.Fatalf("fragment %d is missing the more-fragments flag", index)
			}
		} else if ipHdr.More() {
			t.Fatal("the last fragment still has the more-fragments flag")
		}
	}
	if !bytes.Equal(reassembled, originalPayload) {
		t.Fatal("the fragments do not reassemble to the original payload")
	}
}

// IPv6 may only be fragmented when the stack itself is the source. A forwarded IPv6 datagram over
// the path MTU is rejected; a locally generated one is split into fragment headers and payloads
// that fit the path MTU.
func TestMemoryTunOutboundQueuePathMTUIPv6(t *testing.T) {
	local := netip.MustParseAddr("fd00::2")
	remote := netip.MustParseAddr("fd00::3")
	recorder := new(frameRecorder)
	device := NewMemoryTun(MemoryTunOptions{
		MTU:            1500,
		Outbound:       recorder.record,
		IsLocalAddress: func(address netip.Addr) bool { return address == local },
	})
	defer device.Close()
	device.outbound.SetMTU(600)
	packet := buildIPv6UDPPacket(local, remote, 1000)
	buffer := buf.NewSize(len(packet))
	buffer.Write(packet)
	device.outbound.WriteBuffers([]*buf.Buffer{buffer})
	frames := recorder.waitFrames(t, 2)
	time.Sleep(20 * time.Millisecond)
	if got := len(recorder.snapshot()); got != len(frames) {
		t.Fatalf("local IPv6 fragmentation produced %d frames, want %d", got, len(frames))
	}
	originalPayload := bytes.Clone(header.IPv6(packet).Payload())
	var reassembled []byte
	for index, frame := range frames {
		if len(frame) > 600 {
			t.Fatalf("IPv6 fragment %d is %d bytes, over the path MTU", index, len(frame))
		}
		ipHdr := header.IPv6(frame)
		if ipHdr.NextHeader() != header.IPv6FragmentHeader {
			t.Fatalf("IPv6 fragment %d has next header %d, want the fragment header", index, ipHdr.NextHeader())
		}
		fragmentHdr := header.IPv6Fragment(ipHdr.Payload())
		if !fragmentHdr.IsValid() {
			t.Fatalf("IPv6 fragment %d carries an invalid fragment header", index)
		}
		reassembled = append(reassembled, fragmentHdr.Payload()...)
	}
	if !bytes.Equal(reassembled, originalPayload) {
		t.Fatal("the IPv6 fragments do not reassemble to the original payload")
	}

	// The same datagram with a non-local source is forwarded traffic: IPv6 routers do not fragment
	// it and the local device must not either. It has to be rejected, not emitted oversized.
	before := len(recorder.snapshot())
	forwarded := buildIPv6UDPPacket(remote, local, 1000)
	buffer = buf.NewSize(len(forwarded))
	buffer.Write(forwarded)
	device.outbound.WriteBuffers([]*buf.Buffer{buffer})
	time.Sleep(100 * time.Millisecond)
	if got := len(recorder.snapshot()); got != before {
		t.Fatalf("forwarded oversized IPv6 datagram emitted %d extra frame(s)", got-before)
	}
}

// WriteBuffers is public and accepts bare IP buffers. With a declared device header, the frame the
// callback sees must start with that header and the IP packet must begin at the declared offset.
func TestMemoryTunWriteBuffersAddsDeviceHeaderToBareBuffer(t *testing.T) {
	const deviceHeader = 10
	device, recorder := newCapabilityDevice(t, MemoryTunCapabilities{DeviceHeader: deviceHeader})
	defer device.Close()
	packet := buildOversizedUDP(t,
		netip.MustParseAddrPort("10.0.0.2:1000"),
		netip.MustParseAddrPort("10.0.0.3:2000"),
		20,
	)
	buffer := buf.NewSize(len(packet))
	buffer.Write(packet)
	device.outbound.WriteBuffers([]*buf.Buffer{buffer})
	frame := recorder.waitFrames(t, 1)[0]
	if len(frame) != len(packet)+deviceHeader {
		t.Fatalf("frame length = %d, want %d-byte device header plus %d-byte packet", len(frame), deviceHeader, len(packet))
	}
	if !bytes.Equal(frame[:deviceHeader], make([]byte, deviceHeader)) {
		t.Fatalf("device header = %x, want zeroed bytes", frame[:deviceHeader])
	}
	if !bytes.Equal(frame[deviceHeader:], packet) {
		t.Fatal("the IP packet did not start at the declared device header offset")
	}
}

// A batch may mix buffers that already carry the header reservation (the internal frame builder)
// with bare buffers from a public writer. Every frame must still arrive headed, in order, with a
// pre-encoded buffer's metadata preserved and a bare one getting a zero header.
func TestMemoryTunWriteBuffersMixedReservedAndBare(t *testing.T) {
	const deviceHeader = 10
	device, recorder := newCapabilityDevice(t, MemoryTunCapabilities{DeviceHeader: deviceHeader})
	defer device.Close()
	reservedPacket := buildOversizedUDP(t,
		netip.MustParseAddrPort("10.0.0.2:1000"),
		netip.MustParseAddrPort("10.0.0.3:2000"),
		21,
	)
	barePacket := buildOversizedUDP(t,
		netip.MustParseAddrPort("10.0.0.2:1000"),
		netip.MustParseAddrPort("10.0.0.3:2000"),
		22,
	)
	reserved := device.newOutboundPacket(len(reservedPacket))
	_, _ = reserved.Write(reservedPacket)
	device.encodeDeviceHeader(reserved, ForwardFrameMeta{needsChecksum: true})
	if reserved.Start() != deviceHeader {
		t.Fatalf("precondition: reserved buffer Start = %d, want %d", reserved.Start(), deviceHeader)
	}
	bare := buf.NewSize(len(barePacket))
	_, _ = bare.Write(barePacket)
	device.outbound.WriteBuffers([]*buf.Buffer{reserved, bare})
	frames := recorder.waitFrames(t, 2)
	if len(frames[0]) != deviceHeader+len(reservedPacket) || len(frames[1]) != deviceHeader+len(barePacket) {
		t.Fatalf("mixed batch frame lengths = %d,%d", len(frames[0]), len(frames[1]))
	}
	if frames[0][0] != memoryTunVirtioFlagNeedsCsum {
		t.Fatalf("the pre-encoded checksum flag was lost: header[0]=%#x", frames[0][0])
	}
	if !bytes.Equal(frames[0][deviceHeader:], reservedPacket) {
		t.Fatal("the reserved frame's IP packet moved")
	}
	if !bytes.Equal(frames[1][:deviceHeader], make([]byte, deviceHeader)) {
		t.Fatalf("the bare buffer got a non-zero header: %x", frames[1][:deviceHeader])
	}
	if !bytes.Equal(frames[1][deviceHeader:], barePacket) {
		t.Fatal("the bare buffer's IP packet did not start at the header offset")
	}
}

// Oversized bare buffers on the fragmenting path must still produce headed fragments through the
// public WriteBuffers entry point.
func TestMemoryTunWriteBuffersFragmentsCarryDeviceHeader(t *testing.T) {
	const deviceHeader = 10
	device, recorder := newCapabilityDevice(t, MemoryTunCapabilities{DeviceHeader: deviceHeader})
	defer device.Close()
	packet := clearIPv4DontFragment(buildOversizedUDP(t,
		netip.MustParseAddrPort("10.0.0.2:1000"),
		netip.MustParseAddrPort("10.0.0.3:2000"),
		2000,
	))
	buffer := buf.NewSize(len(packet))
	buffer.Write(packet)
	device.outbound.WriteBuffers([]*buf.Buffer{buffer})
	frames := recorder.waitFrames(t, 2)
	for index, frame := range frames {
		if len(frame) <= deviceHeader {
			t.Fatalf("fragment %d is too short to hold a header", index)
		}
		if !bytes.Equal(frame[:deviceHeader], make([]byte, deviceHeader)) {
			t.Fatalf("fragment %d lacks the zeroed device header: %x", index, frame[:deviceHeader])
		}
		ipHdr := header.IPv4(frame[deviceHeader:])
		if int(ipHdr.TotalLength()) != len(frame)-deviceHeader {
			t.Fatalf("fragment %d declares %d IP bytes but carries %d", index, ipHdr.TotalLength(), len(frame)-deviceHeader)
		}
	}
}

// A closed queue accepts nothing: buffers of both shapes are released without reaching the
// device callback.
func TestMemoryTunWriteBuffersClosedQueueDropsHeadedInput(t *testing.T) {
	const deviceHeader = 10
	device, recorder := newCapabilityDevice(t, MemoryTunCapabilities{DeviceHeader: deviceHeader})
	device.outbound.Close()
	packet := buildOversizedUDP(t,
		netip.MustParseAddrPort("10.0.0.2:1000"),
		netip.MustParseAddrPort("10.0.0.3:2000"),
		20,
	)
	bare := buf.NewSize(len(packet))
	bare.Write(packet)
	reserved := device.newOutboundPacket(len(packet))
	reserved.Write(packet)
	device.encodeDeviceHeader(reserved, ForwardFrameMeta{})
	device.outbound.WriteBuffers([]*buf.Buffer{bare, reserved})
	time.Sleep(50 * time.Millisecond)
	if got := len(recorder.snapshot()); got != 0 {
		t.Fatalf("a closed queue delivered %d frame(s)", got)
	}
	device.Close()
}

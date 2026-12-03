package tun

import "encoding/binary"

// The packet-flow wire format.
//
// A handed-over utun descriptor prepends a 4-byte big-endian address family to every packet, and
// a PacketFlow bridge speaks the same format on its socketpair: one frame per datagram, one
// datagram per frame. The constants are the Darwin values because that is the platform this
// contract exists for (Options.FileDescriptor with a non-utun transport is the Apple PacketFlow
// fallback); they are deliberately not the local GOOS's AF_* values, which differ on other
// systems.
const (
	packetFlowHeaderSize = 4
	packetFlowFamilyIPv4 = 2  // Darwin AF_INET
	packetFlowFamilyIPv6 = 30 // Darwin AF_INET6
)

// packetFlowFamilyForVersion returns the wire family for an IP version nibble.
func packetFlowFamilyForVersion(version byte) (uint32, bool) {
	switch version {
	case 4:
		return packetFlowFamilyIPv4, true
	case 6:
		return packetFlowFamilyIPv6, true
	default:
		return 0, false
	}
}

// packetFlowVersionForFamily is the inverse: it rejects a frame whose family header does not
// describe an IP packet.
func packetFlowVersionForFamily(family uint32) (byte, bool) {
	switch family {
	case packetFlowFamilyIPv4:
		return 4, true
	case packetFlowFamilyIPv6:
		return 6, true
	default:
		return 0, false
	}
}

// packetFlowDecodeFrame validates a frame from the flow and returns its IP packet.
//
// A frame is malformed when it is shorter than the header plus one byte, longer than one MTU
// (a datagram larger than the read buffer is truncated, so oversize is also how truncation
// shows up), carries a family other than IPv4/IPv6, or carries a family that disagrees with the
// version nibble of the packet. Malformed frames are dropped instead of being handed to the
// stack, because an address family mismatch is exactly the kind of framing bug that otherwise
// becomes a mysterious packet on the wrong stack.
func packetFlowDecodeFrame(frame []byte, mtu int) ([]byte, bool) {
	if len(frame) <= packetFlowHeaderSize || len(frame) > packetFlowHeaderSize+mtu {
		return nil, false
	}
	family := binary.BigEndian.Uint32(frame[:packetFlowHeaderSize])
	version, known := packetFlowVersionForFamily(family)
	if !known {
		return nil, false
	}
	packet := frame[packetFlowHeaderSize:]
	if packet[0]>>4 != version {
		return nil, false
	}
	return packet, true
}

// packetFlowEncodeFrame writes scratch to hold one frame and returns the frame. It fails when
// scratch is too small or the packet is empty or is not an IP packet, so the caller drops the
// packet instead of putting an unusable frame on the flow.
func packetFlowEncodeFrame(scratch []byte, packet []byte) ([]byte, bool) {
	if len(packet) == 0 {
		return nil, false
	}
	family, known := packetFlowFamilyForVersion(packet[0] >> 4)
	if !known {
		return nil, false
	}
	frameLength := packetFlowHeaderSize + len(packet)
	if len(scratch) < frameLength {
		return nil, false
	}
	frame := scratch[:frameLength]
	binary.BigEndian.PutUint32(frame[:packetFlowHeaderSize], family)
	copy(frame[packetFlowHeaderSize:], packet)
	return frame, true
}

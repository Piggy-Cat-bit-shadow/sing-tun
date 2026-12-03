package tun

// Unit tests for the packet-flow wire format. The framing is the contract with the platform side
// of the bridge (the Apple PacketFlow adapter), so it is pinned here rather than only through the
// bridge's data path.

import (
	"bytes"
	"testing"
)

func TestPacketFlowFrameRoundTrip(t *testing.T) {
	for _, version := range []byte{4, 6} {
		packet := packetFlowTestPacket(version, 128, 0x9a)
		scratch := make([]byte, packetFlowHeaderSize+len(packet))
		frame, ok := packetFlowEncodeFrame(scratch, packet)
		if !ok {
			t.Fatalf("IPv%d: encode failed", version)
		}
		if len(frame) != packetFlowHeaderSize+len(packet) {
			t.Fatalf("IPv%d: frame length %d, want %d", version, len(frame), packetFlowHeaderSize+len(packet))
		}
		wantFamily := uint32(packetFlowFamilyIPv4)
		if version == 6 {
			wantFamily = packetFlowFamilyIPv6
		}
		if family := uint32(frame[0])<<24 | uint32(frame[1])<<16 | uint32(frame[2])<<8 | uint32(frame[3]); family != wantFamily {
			t.Fatalf("IPv%d: family = %d, want %d", version, family, wantFamily)
		}
		decoded, ok := packetFlowDecodeFrame(frame, 1500)
		if !ok {
			t.Fatalf("IPv%d: decode rejected its own frame", version)
		}
		if !bytes.Equal(decoded, packet) {
			t.Fatalf("IPv%d: payload changed in the round trip", version)
		}
	}
}

func TestPacketFlowEncodeFrameRejects(t *testing.T) {
	scratch := make([]byte, 64)
	if _, ok := packetFlowEncodeFrame(scratch, nil); ok {
		t.Fatal("an empty packet was framed")
	}
	notIP := []byte{0x00, 1, 2, 3}
	if _, ok := packetFlowEncodeFrame(scratch, notIP); ok {
		t.Fatal("a non-IP packet was framed")
	}
	packet := packetFlowTestPacket(4, 100, 0)
	if _, ok := packetFlowEncodeFrame(make([]byte, packetFlowHeaderSize+10), packet); ok {
		t.Fatal("a frame was encoded into a scratch buffer that cannot hold it")
	}
}

func TestPacketFlowDecodeFrameRejects(t *testing.T) {
	valid := packetFlowTestFrame(4, 40, 0x01)
	badFamily := append([]byte(nil), valid...)
	badFamily[3] = 99
	mismatch := append([]byte(nil), valid...)
	mismatch[3] = packetFlowFamilyIPv6
	oversize := packetFlowTestFrame(4, 41, 0x01)
	for name, testCase := range map[string]struct {
		frame []byte
		mtu   int
	}{
		"empty":            {nil, 1500},
		"header only":      {valid[:packetFlowHeaderSize], 1500},
		"short of header":  {valid[:packetFlowHeaderSize-1], 1500},
		"unknown family":   {badFamily, 1500},
		"family mismatch":  {mismatch, 1500},
		"oversize packet":  {oversize, 40},
		"zero mtu":         {valid, 0},
		"truncated family": {valid[:2], 1500},
	} {
		if _, ok := packetFlowDecodeFrame(testCase.frame, testCase.mtu); ok {
			t.Fatalf("%s: frame was accepted", name)
		}
	}
	if packet, ok := packetFlowDecodeFrame(valid, 40); !ok || len(packet) != 40 {
		t.Fatal("a frame of exactly one MTU was rejected")
	}
}

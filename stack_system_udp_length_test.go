package tun

import (
	"context"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type udpLengthCaptureHandler struct {
	Handler
	payloads chan []byte
	sessions atomic.Int32
}

func newUDPLengthCaptureHandler() *udpLengthCaptureHandler {
	return &udpLengthCaptureHandler{payloads: make(chan []byte, 16)}
}

func (h *udpLengthCaptureHandler) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, _ M.Socksaddr, _ M.Socksaddr, _ N.CloseHandlerFunc) {
	h.sessions.Add(1)
	natConn, loaded := conn.(*UDPNatConn)
	if !loaded {
		return
	}
	go func() {
		for {
			buffer, _, err := natConn.WaitReadPacket()
			if err != nil {
				return
			}
			payload := append([]byte(nil), buffer.Bytes()...)
			buffer.Release()
			select {
			case h.payloads <- payload:
			case <-ctx.Done():
				return
			}
		}
	}()
}

func newUDPReceiveSystem(t *testing.T, handler *udpLengthCaptureHandler) *System {
	t.Helper()
	nat := NewUDPNat(UDPNatOptions{
		Handler: handler,
		Timeout: time.Minute,
		Prepare: func(source, destination M.Socksaddr, userData any) (bool, context.Context, N.PacketWriter, N.CloseHandlerFunc) {
			return true, context.Background(), discardingWriter{}, nil
		},
	})
	if err := nat.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = nat.Close() })
	return &System{ctx: context.Background(), logger: logger.NOP(), udpNat: nat}
}

func (h *udpLengthCaptureHandler) expectPayload(t *testing.T, want []byte) {
	t.Helper()
	select {
	case got := <-h.payloads:
		if string(got) != string(want) {
			t.Fatalf("NAT received %q (%d bytes), want %q (%d bytes)", got, len(got), want, len(want))
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("NAT received no payload, want %q", want)
	}
}

func (h *udpLengthCaptureHandler) expectNoPayload(t *testing.T) {
	t.Helper()
	select {
	case got := <-h.payloads:
		t.Fatalf("NAT received %q for a packet that must have been rejected or bounded", got)
	case <-time.After(80 * time.Millisecond):
	}
}

// buildSystemUDPLengthPacket builds a syntactically valid IPv4 or IPv6 UDP packet with an explicit
// UDP length field. actualData is the number of bytes after the UDP header in the IP payload;
// ipPadding is included inside the IP length after the UDP datagram; framePadding is outside the
// IP total/payload length and is what a link layer may hand to a TUN device.
func buildSystemUDPLengthPacket(
	t *testing.T,
	ipv6 bool,
	source, destination netip.AddrPort,
	payload []byte,
	declaredLength, ipPadding, framePadding int,
) []byte {
	t.Helper()
	actualData := len(payload)
	udpPayloadLength := actualData + ipPadding
	udpBytes := header.UDPMinimumSize + udpPayloadLength
	var packet []byte
	var ipHeaderLength int
	if ipv6 {
		ipHeaderLength = header.IPv6MinimumSize
		packet = make([]byte, ipHeaderLength+udpBytes+framePadding)
		ipHdr := header.IPv6(packet)
		ipHdr.Encode(&header.IPv6Fields{
			PayloadLength:     uint16(udpBytes),
			TransportProtocol: header.UDPProtocolNumber,
			HopLimit:          64,
			SrcAddr:           source.Addr(),
			DstAddr:           destination.Addr(),
		})
	} else {
		ipHeaderLength = header.IPv4MinimumSize
		packet = make([]byte, ipHeaderLength+udpBytes+framePadding)
		ipHdr := header.IPv4(packet)
		ipHdr.Encode(&header.IPv4Fields{
			TotalLength: uint16(ipHeaderLength + udpBytes),
			ID:          7,
			TTL:         64,
			Protocol:    uint8(header.UDPProtocolNumber),
			SrcAddr:     source.Addr(),
			DstAddr:     destination.Addr(),
		})
		ipHdr.SetChecksum(^ipHdr.CalculateChecksum())
	}
	udpHdr := header.UDP(packet[ipHeaderLength : ipHeaderLength+udpBytes])
	udpHdr.Encode(&header.UDPFields{
		SrcPort: source.Port(),
		DstPort: destination.Port(),
		Length:  uint16(declaredLength),
	})
	for index := range payload {
		udpPayloadStart := ipHeaderLength + header.UDPMinimumSize
		packet[udpPayloadStart+index] = payload[index]
	}
	for index := range ipPadding {
		packet[ipHeaderLength+header.UDPMinimumSize+actualData+index] = byte(0xa0 + index)
	}
	for index := range framePadding {
		packet[len(packet)-framePadding+index] = byte(0xf0 + index)
	}
	return packet
}

func TestSystemIPv4UDPRespectsDeclaredLength(t *testing.T) {
	handler := newUDPLengthCaptureHandler()
	system := newUDPReceiveSystem(t, handler)
	source := netip.MustParseAddrPort("10.0.0.2:40000")
	destination := netip.MustParseAddrPort("93.184.216.34:443")
	payload := []byte("declared-payload")

	// Normal datagram: UDP length equals the IP payload length. The full payload reaches the NAT.
	packet := buildSystemUDPLengthPacket(t, false, source, destination, payload, header.UDPMinimumSize+len(payload), 0, 0)
	if system.processPacket(packet) {
		t.Fatal("an accepted UDP packet must not be written back")
	}
	handler.expectPayload(t, payload)

	// IP payload padding after the UDP datagram: only the declared bytes may reach the NAT.
	paddedSource := netip.MustParseAddrPort("10.0.0.2:40001")
	packet = buildSystemUDPLengthPacket(t, false, paddedSource, destination, payload, header.UDPMinimumSize+len(payload), 6, 0)
	system.processPacket(packet)
	handler.expectPayload(t, payload)

	// Trailing bytes outside the IP total length are link padding and must not matter either.
	outerSource := netip.MustParseAddrPort("10.0.0.2:40002")
	packet = buildSystemUDPLengthPacket(t, false, outerSource, destination, payload, header.UDPMinimumSize+len(payload), 0, 9)
	system.processPacket(packet)
	handler.expectPayload(t, payload)

	// A declared length shorter than the UDP header plus actual data is a valid datagram whose
	// payload is the declared prefix; padding after it is not part of the UDP datagram.
	shortSource := netip.MustParseAddrPort("10.0.0.2:40003")
	packet = buildSystemUDPLengthPacket(t, false, shortSource, destination, payload, header.UDPMinimumSize+4, 0, 0)
	system.processPacket(packet)
	handler.expectPayload(t, payload[:4])

	// Declared length longer than the IP payload is a truncated datagram and must not reach the NAT.
	longSource := netip.MustParseAddrPort("10.0.0.2:40004")
	packet = buildSystemUDPLengthPacket(t, false, longSource, destination, payload, header.UDPMinimumSize+len(payload)+10, 0, 0)
	system.processPacket(packet)
	handler.expectNoPayload(t)
	// A packet with a UDP header shorter than the minimum is rejected before NAT too.
	tinySource := netip.MustParseAddrPort("10.0.0.2:40005")
	packet = buildSystemUDPLengthPacket(t, false, tinySource, destination, nil, header.UDPMinimumSize-1, 0, 0)
	system.processPacket(packet)
	handler.expectNoPayload(t)
	// A declared length below the minimum is invalid even when the actual data is large.
	minSource := netip.MustParseAddrPort("10.0.0.2:40006")
	packet = buildSystemUDPLengthPacket(t, false, minSource, destination, payload, header.UDPMinimumSize-1, 0, 0)
	system.processPacket(packet)
	handler.expectNoPayload(t)
	if got := handler.sessions.Load(); got != 4 {
		t.Fatalf("UDP sessions = %d, want 4 (valid normal, padded, outer-padded and short-length packets only)", got)
	}
}

func TestSystemIPv6UDPRespectsDeclaredLength(t *testing.T) {
	handler := newUDPLengthCaptureHandler()
	system := newUDPReceiveSystem(t, handler)
	source := netip.MustParseAddrPort("[fd00::2]:40000")
	destination := netip.MustParseAddrPort("[2001:db8::9]:443")
	payload := []byte("declared-payload")

	packet := buildSystemUDPLengthPacket(t, true, source, destination, payload, header.UDPMinimumSize+len(payload), 0, 0)
	system.processPacket(packet)
	handler.expectPayload(t, payload)

	paddedSource := netip.MustParseAddrPort("[fd00::2]:40001")
	packet = buildSystemUDPLengthPacket(t, true, paddedSource, destination, payload, header.UDPMinimumSize+len(payload), 6, 0)
	system.processPacket(packet)
	handler.expectPayload(t, payload)

	outerSource := netip.MustParseAddrPort("[fd00::2]:40002")
	packet = buildSystemUDPLengthPacket(t, true, outerSource, destination, payload, header.UDPMinimumSize+len(payload), 0, 9)
	system.processPacket(packet)
	handler.expectPayload(t, payload)

	shortSource := netip.MustParseAddrPort("[fd00::2]:40003")
	packet = buildSystemUDPLengthPacket(t, true, shortSource, destination, payload, header.UDPMinimumSize+4, 0, 0)
	system.processPacket(packet)
	handler.expectPayload(t, payload[:4])

	longSource := netip.MustParseAddrPort("[fd00::2]:40004")
	packet = buildSystemUDPLengthPacket(t, true, longSource, destination, payload, header.UDPMinimumSize+len(payload)+10, 0, 0)
	system.processPacket(packet)
	handler.expectNoPayload(t)
	tinySource := netip.MustParseAddrPort("[fd00::2]:40005")
	packet = buildSystemUDPLengthPacket(t, true, tinySource, destination, nil, header.UDPMinimumSize-1, 0, 0)
	system.processPacket(packet)
	handler.expectNoPayload(t)
	minSource := netip.MustParseAddrPort("[fd00::2]:40006")
	packet = buildSystemUDPLengthPacket(t, true, minSource, destination, payload, header.UDPMinimumSize-1, 0, 0)
	system.processPacket(packet)
	handler.expectNoPayload(t)
	if got := handler.sessions.Load(); got != 4 {
		t.Fatalf("UDP sessions = %d, want 4 (valid normal, padded, outer-padded and short-length packets only)", got)
	}
}

func TestUDPHeaderPayloadRespectsDeclaredLength(t *testing.T) {
	packet := make([]byte, header.UDPMinimumSize+12)
	udpHdr := header.UDP(packet)
	udpHdr.SetLength(header.UDPMinimumSize + 5)
	for index := header.UDPMinimumSize; index < len(packet); index++ {
		packet[index] = byte(index)
	}
	if got := udpHdr.Payload(); len(got) != 5 || string(got) != string(packet[header.UDPMinimumSize:header.UDPMinimumSize+5]) {
		t.Fatalf("UDP.Payload() returned %d bytes %v, want the 5 declared bytes", len(got), got)
	}
	// Empty declared payload is legal and yields an empty, non-nil slice view.
	udpHdr.SetLength(header.UDPMinimumSize)
	if got := udpHdr.Payload(); len(got) != 0 {
		t.Fatalf("an empty UDP datagram has %d payload bytes", len(got))
	}
	// Invalid declared lengths must not panic: below the header size there is no payload.
	udpHdr.SetLength(header.UDPMinimumSize - 1)
	if got := udpHdr.Payload(); len(got) != 0 {
		t.Fatalf("an invalid UDP length returned %d payload bytes", len(got))
	}
	// A truncated buffer can only expose what it actually carries.
	udpHdr.SetLength(0xffff)
	if got := udpHdr.Payload(); len(got) != 12 {
		t.Fatalf("a declared-too-long header exposed %d bytes from a %d-byte buffer", len(got), len(packet)-header.UDPMinimumSize)
	}
}

func buildShortUDPHeaderPacket(t *testing.T, ipv6 bool, source, destination netip.AddrPort, payloadLength int) []byte {
	t.Helper()
	if ipv6 {
		packet := make([]byte, header.IPv6MinimumSize+payloadLength)
		ipHdr := header.IPv6(packet)
		ipHdr.Encode(&header.IPv6Fields{
			PayloadLength:     uint16(payloadLength),
			TransportProtocol: header.UDPProtocolNumber,
			HopLimit:          64,
			SrcAddr:           source.Addr(),
			DstAddr:           destination.Addr(),
		})
		for index := range payloadLength {
			packet[header.IPv6MinimumSize+index] = byte(index)
		}
		return packet
	}
	packet := make([]byte, header.IPv4MinimumSize+payloadLength)
	ipHdr := header.IPv4(packet)
	ipHdr.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(packet)),
		ID:          8,
		TTL:         64,
		Protocol:    uint8(header.UDPProtocolNumber),
		SrcAddr:     source.Addr(),
		DstAddr:     destination.Addr(),
	})
	ipHdr.SetChecksum(^ipHdr.CalculateChecksum())
	for index := range payloadLength {
		packet[header.IPv4MinimumSize+index] = byte(index)
	}
	return packet
}

// Invalid short UDP headers are rejected by IsValid without reading fields the packet does not
// contain. Reading Length() in the error path used to panic for a 4- or 5-byte transport.
func TestSystemUDPShortHeaderIsRejectedWithoutPanic(t *testing.T) {
	for _, ipv6 := range []bool{false, true} {
		for _, payloadLength := range []int{0, 1, 4, 5, 7} {
			name := "ipv4"
			source := netip.MustParseAddrPort("10.0.0.2:40000")
			destination := netip.MustParseAddrPort("93.184.216.34:443")
			if ipv6 {
				name = "ipv6"
				source = netip.MustParseAddrPort("[fd00::2]:40000")
				destination = netip.MustParseAddrPort("[2001:db8::9]:443")
			}
			t.Run(name+"-"+itoaReturn(payloadLength), func(t *testing.T) {
				handler := newUDPLengthCaptureHandler()
				system := newUDPReceiveSystem(t, handler)
				packet := buildShortUDPHeaderPacket(t, ipv6, source, destination, payloadLength)
				// Must return (false) safely; a panic fails the test as a crash.
				if system.processPacket(packet) {
					t.Fatal("an invalid short UDP header must not be written back")
				}
				handler.expectNoPayload(t)
				if got := handler.sessions.Load(); got != 0 {
					t.Fatalf("a %d-byte UDP transport opened %d NAT session(s)", payloadLength, got)
				}
				if ipv6 {
					if err := system.processIPv6UDP(header.IPv6(packet), header.IPv6(packet).Payload()); err == nil {
						t.Fatal("processIPv6UDP accepted a short UDP header")
					}
				} else {
					if err := system.processIPv4UDP(header.IPv4(packet), header.IPv4(packet).Payload()); err == nil {
						t.Fatal("processIPv4UDP accepted a short UDP header")
					}
				}
			})
		}
	}
}

func TestParseForwardPacketTrimsUDPTransportToDeclaredLength(t *testing.T) {
	source := netip.MustParseAddrPort("10.0.0.2:40000")
	destination := netip.MustParseAddrPort("93.184.216.34:443")
	packet := buildSystemUDPLengthPacket(t, false, source, destination, []byte("0123456789"), header.UDPMinimumSize+4, 0, 0)
	parsed, ok := parseForwardPacket(packet)
	if !ok || !parsed.hasFlow {
		t.Fatal("a shortened-but-valid UDP datagram was not parsed as a flow")
	}
	if len(parsed.transport) != header.UDPMinimumSize+4 {
		t.Fatalf("parsed UDP transport length = %d, want %d (declared, without trailing padding)", len(parsed.transport), header.UDPMinimumSize+4)
	}
	if got := header.UDP(parsed.transport).Payload(); len(got) != 4 {
		t.Fatalf("parsed UDP payload length = %d, want 4", len(got))
	}

	truncated := buildSystemUDPLengthPacket(t, false, source, destination, []byte("0123456789"), header.UDPMinimumSize+100, 0, 0)
	parsed, ok = parseForwardPacket(truncated)
	if !ok {
		t.Fatal("the IP packet itself is valid")
	}
	if parsed.hasFlow {
		t.Fatal("a UDP datagram whose declared length exceeds the IP payload was treated as a flow")
	}
}

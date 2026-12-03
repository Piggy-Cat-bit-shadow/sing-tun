package tun

// The ICMP forwarder is registered as the stack's ICMP transport handler, so every echo request
// that reaches the Go stack - including one addressed to a forwarding destination - arrives here.
// A verdict that does not provide a port cannot be forwarded anywhere. The pre-fix code fell
// through to the local echo-reply synthesis in that case, so the stack answered a ping on behalf
// of a host it never reached: the sender saw a healthy peer that does not exist.
//
// The same switch also flattened ActionReject into ActionDrop: a rejected flow was silently
// discarded instead of producing the unreachable error the route decision asked for.
//
// Both behaviours are asserted over the in-memory device, so no TUN device or privilege is
// needed. The packets are real IP/ICMP bytes and the stack's own receive path processes them.

import (
	"context"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-tun/gtcpip/checksum"
	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"
)

type icmpVerdictHandler struct {
	Handler
	verdict FlowVerdict
	judged  *atomic.Int32
}

func (h icmpVerdictHandler) JudgeFlow(uint8, netip.AddrPort, netip.AddrPort, []byte) FlowVerdict {
	if h.judged != nil {
		h.judged.Add(1)
	}
	return h.verdict
}

func newICMPForwardingPeer(t *testing.T, verdict FlowVerdict) (*Go, *MemoryTun, chan []byte, *atomic.Int32) {
	t.Helper()
	outbound := make(chan []byte, 64)
	judged := new(atomic.Int32)
	device := NewMemoryTun(MemoryTunOptions{MTU: 1500, Outbound: func(packets []*buf.Buffer) {
		for _, packet := range packets {
			select {
			case outbound <- append([]byte(nil), packet.Bytes()...):
			default:
			}
		}
		buf.ReleaseMulti(packets)
	}})
	stack, err := NewGo(StackOptions{
		Context: context.Background(),
		Tun:     device,
		TunOptions: Options{
			Name:                      "icmp-forwarding",
			MTU:                       1500,
			Inet4Address:              []netip.Prefix{netip.MustParsePrefix("172.19.0.1/30")},
			EXP_ExternalConfiguration: true,
			Logger:                    logger.NOP(),
		},
		Handler:     icmpVerdictHandler{verdict: verdict, judged: judged},
		Logger:      logger.NOP(),
		UDPTimeout:  time.Minute,
		ICMPTimeout: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = stack.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stack.Close() })
	return stack, device, outbound, judged
}

// waitJudged proves the injected packet actually reached the flow judge. Without it a "no reply"
// assertion would also pass when the packet was dropped before any verdict.
func waitJudged(t *testing.T, judged *atomic.Int32) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for judged.Load() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the echo request never reached JudgeFlow; the packet was dropped before classification")
		}
		time.Sleep(time.Millisecond)
	}
}

func icmpEchoRequest(t *testing.T, source netip.Addr, destination netip.Addr, identifier uint16, sequence uint16, payload []byte) []byte {
	t.Helper()
	packet := make([]byte, header.IPv4MinimumSize+header.ICMPv4MinimumSize+len(payload))
	ipHdr := header.IPv4(packet)
	ipHdr.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(packet)),
		ID:          7,
		TTL:         64,
		Protocol:    uint8(header.ICMPv4ProtocolNumber),
		SrcAddr:     source,
		DstAddr:     destination,
	})
	ipHdr.SetChecksum(0)
	ipHdr.SetChecksum(^ipHdr.CalculateChecksum())
	icmpHdr := header.ICMPv4(packet[header.IPv4MinimumSize:])
	icmpHdr.SetType(header.ICMPv4Echo)
	icmpHdr.SetCode(0)
	icmpHdr.SetIdent(identifier)
	icmpHdr.SetSequence(sequence)
	copy(icmpHdr.Payload(), payload)
	icmpHdr.SetChecksum(0)
	icmpHdr.SetChecksum(header.ICMPv4Checksum(icmpHdr[:header.ICMPv4MinimumSize], checksum.Checksum(payload, 0)))
	return packet
}

// icmpUnreachableInReplyTo reports whether packet is an ICMP destination-unreachable whose quoted
// datagram is the echo request with this identifier. An ICMP error has no identifier of its own:
// the identifier the sender can match is inside the quoted IP/ICMP header.
func icmpUnreachableInReplyTo(packet []byte, identifier uint16) bool {
	if len(packet) < header.IPv4MinimumSize || header.IPVersion(packet) != header.IPv4Version {
		return false
	}
	ipHdr := header.IPv4(packet)
	if !ipHdr.IsValid(len(packet)) || ipHdr.TransportProtocol() != header.ICMPv4ProtocolNumber {
		return false
	}
	icmpHdr := header.ICMPv4(ipHdr.Payload())
	if icmpHdr.Type() != header.ICMPv4DstUnreachable {
		return false
	}
	inner := icmpHdr.Payload()
	if len(inner) < header.IPv4MinimumSize+header.ICMPv4MinimumSize {
		return false
	}
	innerIPHdr := header.IPv4(inner)
	if !innerIPHdr.IsValid(len(inner)) || innerIPHdr.TransportProtocol() != header.ICMPv4ProtocolNumber {
		return false
	}
	innerICMPHdr := header.ICMPv4(inner[innerIPHdr.HeaderLength():])
	return innerICMPHdr.Type() == header.ICMPv4Echo && innerICMPHdr.Ident() == identifier
}

func injectPacket(t *testing.T, device *MemoryTun, packet []byte) {
	t.Helper()
	accepted, err := device.WritePackets([][]byte{packet})
	if err != nil || accepted != 1 {
		t.Fatalf("packet was not accepted: %d %v", accepted, err)
	}
}

func icmpReplyOf(t *testing.T, packet []byte) (header.ICMPv4Type, uint16) {
	t.Helper()
	if len(packet) < header.IPv4MinimumSize || header.IPVersion(packet) != header.IPv4Version {
		return 0, 0
	}
	ipHdr := header.IPv4(packet)
	if !ipHdr.IsValid(len(packet)) || ipHdr.TransportProtocol() != header.ICMPv4ProtocolNumber {
		return 0, 0
	}
	icmpHdr := header.ICMPv4(ipHdr.Payload())
	return icmpHdr.Type(), icmpHdr.Ident()
}

// collectUntil returns every packet the stack wrote out within window.
func collectUntil(outbound chan []byte, window time.Duration) [][]byte {
	deadline := time.Now().Add(window)
	var packets [][]byte
	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return packets
		}
		select {
		case packet := <-outbound:
			packets = append(packets, packet)
		case <-time.After(remaining):
			return packets
		}
	}
}

// TestICMPForwarderDoesNotAnswerAPingItCannotForward covers the no-port flow verdict: there is no
// route to forward the echo request to, so the only correct answer is no answer at all.
func TestICMPForwarderDoesNotAnswerAPingItCannotForward(t *testing.T) {
	_, device, outbound, judged := newICMPForwardingPeer(t, FlowVerdict{Action: ActionBypass})
	const identifier = 0x4242
	injectPacket(t, device, icmpEchoRequest(t,
		netip.MustParseAddr("172.19.0.2"), netip.MustParseAddr("203.0.113.9"),
		identifier, 1, []byte("unforwardable")))
	waitJudged(t, judged)

	for _, packet := range collectUntil(outbound, 500*time.Millisecond) {
		replyType, replyIdentifier := icmpReplyOf(t, packet)
		if replyType == header.ICMPv4EchoReply && replyIdentifier == identifier {
			t.Fatalf("the stack answered an echo request it had no port to forward; the sender now "+
				"believes %s is reachable: reply bytes %x", "203.0.113.9", packet)
		}
	}
}

// TestICMPForwarderSendsUnreachableForARejectedFlow covers the other half: a reject verdict means
// "cannot reach", and the sender must be told so, but never with an echo reply.
func TestICMPForwarderSendsUnreachableForARejectedFlow(t *testing.T) {
	_, device, outbound, judged := newICMPForwardingPeer(t, FlowVerdict{Action: ActionReject})
	const identifier = 0x4343
	injectPacket(t, device, icmpEchoRequest(t,
		netip.MustParseAddr("172.19.0.2"), netip.MustParseAddr("203.0.113.10"),
		identifier, 2, []byte("rejected")))
	waitJudged(t, judged)

	var (
		sawUnreachable bool
		sawEchoReply   bool
	)
	for _, packet := range collectUntil(outbound, 500*time.Millisecond) {
		if icmpUnreachableInReplyTo(packet, identifier) {
			sawUnreachable = true
		}
		replyType, replyIdentifier := icmpReplyOf(t, packet)
		if replyType == header.ICMPv4EchoReply && replyIdentifier == identifier {
			sawEchoReply = true
		}
	}
	if sawEchoReply {
		t.Fatal("a rejected ping was answered with an echo reply; the reject verdict was flattened into a drop")
	}
	if !sawUnreachable {
		t.Fatal("a rejected ping produced no ICMP destination-unreachable; the sender learns nothing")
	}
}

// The embedded interface supplies the handler methods this test does not drive.
var _ Handler = icmpVerdictHandler{}

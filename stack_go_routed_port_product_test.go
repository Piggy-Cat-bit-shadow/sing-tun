package tun

// Product-path regression for the pieces B2-06 was asked to cover: NewForwardDispatcher serving a
// routed port from the real Go stack, the port's PortMTU being honoured on both a forwarded TCP
// SYN (MSS clamp) and an oversized IPv4/UDP datagram (ICMP fragmentation-needed), and the
// dispatcher's own EMSGSIZE reply being written back through the stack's writeback.
//
// The existing flow_dispatch tests drive the dispatcher directly. This one drives the production
// entry point: a real MemoryTun, a real Go stack, and a Handler whose verdict hands the flow to a
// routed Port. It is the path a routed transport (for example WireGuard or a Tailscale peer) uses.

import (
	"context"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"
)

type routedProductHandler struct {
	Handler
	port   *routedPortStub
	judged *atomic.Int32
}

func (h routedProductHandler) JudgeFlow(_ uint8, _ netip.AddrPort, destination netip.AddrPort, _ []byte) FlowVerdict {
	if h.judged != nil {
		h.judged.Add(1)
	}
	return FlowVerdict{Action: ActionFlow, Port: h.port, Destination: destination}
}

func newRoutedProductStack(t *testing.T, portMTU uint32) (*MemoryTun, *routedPortStub, chan []byte, *atomic.Int32) {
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
	port := &routedPortStub{mtu: portMTU}
	stack, err := NewGo(StackOptions{
		Context: context.Background(),
		Tun:     device,
		TunOptions: Options{
			Name:                      "routed-port-product",
			MTU:                       1500,
			Inet4Address:              []netip.Prefix{netip.MustParsePrefix("172.19.0.1/30")},
			EXP_ExternalConfiguration: true,
			Logger:                    logger.NOP(),
		},
		Handler:     routedProductHandler{port: port, judged: judged},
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
	return device, port, outbound, judged
}

func waitRoutedJudged(t *testing.T, judged *atomic.Int32, what string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for judged.Load() == 0 {
		if time.Now().After(deadline) {
			t.Fatalf("%s never reached JudgeFlow", what)
		}
		time.Sleep(time.Millisecond)
	}
}

func waitForRoutedPacket(t *testing.T, port *routedPortStub, description string) []byte {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for port.packetCount() == 0 {
		if time.Now().After(deadline) {
			t.Fatalf("the routed port received no packet (%s)", description)
		}
		time.Sleep(time.Millisecond)
	}
	return port.firstPacket()
}

// tcpMSS returns the MSS option value announced by packet, or zero when there is none.
func tcpMSS(packet []byte) uint16 {
	ipHdr := header.IPv4(packet)
	tcpHdr := header.TCP(ipHdr.Payload())
	options := tcpHdr[header.TCPMinimumSize:tcpHdr.DataOffset()]
	for len(options) >= 4 {
		kind := options[0]
		if kind == 0 {
			break
		}
		if kind == 2 && len(options) >= 4 {
			return uint16(options[2])<<8 | uint16(options[3])
		}
		length := int(options[1])
		if length < 2 || length > len(options) {
			break
		}
		options = options[length:]
	}
	return 0
}

func buildOversizedUDP(t *testing.T, source, destination netip.AddrPort, payloadLength int) []byte {
	t.Helper()
	packet := make([]byte, header.IPv4MinimumSize+header.UDPMinimumSize+payloadLength)
	ipHdr := header.IPv4(packet)
	ipHdr.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(packet)),
		ID:          11,
		Flags:       header.IPv4FlagDontFragment,
		TTL:         64,
		Protocol:    uint8(header.UDPProtocolNumber),
		SrcAddr:     source.Addr(),
		DstAddr:     destination.Addr(),
	})
	ipHdr.SetChecksum(0)
	ipHdr.SetChecksum(^ipHdr.CalculateChecksum())
	udpHdr := header.UDP(ipHdr.Payload())
	udpHdr.Encode(&header.UDPFields{
		SrcPort: source.Port(),
		DstPort: destination.Port(),
		Length:  uint16(header.UDPMinimumSize + payloadLength),
	})
	for index := header.UDPMinimumSize; index < len(ipHdr.Payload()); index++ {
		ipHdr.Payload()[index] = byte(index)
	}
	// IPv4 permits a zero UDP checksum, and the stack accepts it for IPv4.
	udpHdr.SetChecksum(0)
	return packet
}

func buildSYNWithMSS(t *testing.T, source, destination netip.AddrPort, mss uint16) []byte {
	t.Helper()
	const tcpHeaderLength = header.TCPMinimumSize + 4
	packet := make([]byte, header.IPv4MinimumSize+tcpHeaderLength)
	ipHdr := header.IPv4(packet)
	ipHdr.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(packet)),
		ID:          9,
		TTL:         64,
		Protocol:    uint8(header.TCPProtocolNumber),
		SrcAddr:     source.Addr(),
		DstAddr:     destination.Addr(),
	})
	ipHdr.SetChecksum(0)
	ipHdr.SetChecksum(^ipHdr.CalculateChecksum())
	tcpHdr := header.TCP(ipHdr.Payload())
	tcpHdr.Encode(&header.TCPFields{
		SrcPort:    source.Port(),
		DstPort:    destination.Port(),
		SeqNum:     1000,
		DataOffset: tcpHeaderLength,
		Flags:      header.TCPFlagSyn,
		WindowSize: 65535,
	})
	tcpHdr[header.TCPMinimumSize] = 2 // MSS option
	tcpHdr[header.TCPMinimumSize+1] = 4
	tcpHdr[header.TCPMinimumSize+2] = byte(mss >> 8)
	tcpHdr[header.TCPMinimumSize+3] = byte(mss)
	pseudo := header.PseudoHeaderChecksum(header.TCPProtocolNumber, ipHdr.SourceAddressSlice(), ipHdr.DestinationAddressSlice(), uint16(tcpHeaderLength))
	tcpHdr.SetChecksum(0)
	tcpHdr.SetChecksum(^tcpHdr.CalculateChecksum(pseudo))
	return packet
}

// TestGoStackForwardedSYNCarriesTheRoutedPortMSS proves the port's MTU reaches the wire on the
// production path: a SYN exceeding it is clamped before the port sees it.
func TestGoStackForwardedSYNCarriesTheRoutedPortMSS(t *testing.T) {
	const portMTU = 1000
	device, port, _, judged := newRoutedProductStack(t, portMTU)

	source := netip.MustParseAddrPort("172.19.0.2:40000")
	destination := netip.MustParseAddrPort("203.0.113.9:443")
	injectPacket(t, device, buildSYNWithMSS(t, source, destination, 1460))

	forwarded := waitForRoutedPacket(t, port, "forwarded SYN")
	waitRoutedJudged(t, judged, "the SYN")
	if forwarded == nil {
		t.Fatal("no forwarded SYN")
	}
	ipHdr := header.IPv4(forwarded)
	if !ipHdr.IsValid(len(forwarded)) || ipHdr.TransportProtocol() != header.TCPProtocolNumber {
		t.Fatalf("the routed port received a non-TCP packet: %x", forwarded[:min(20, len(forwarded))])
	}
	gotMSS := tcpMSS(forwarded)
	if gotMSS == 0 {
		t.Fatalf("the forwarded SYN carries no MSS option: %x", forwarded)
	}
	wantMSS := uint16(portMTU - header.IPv4MinimumSize - header.TCPMinimumSize)
	if gotMSS > wantMSS {
		t.Fatalf("forwarded SYN advertises MSS %d, want at most %d for a port MTU of %d", gotMSS, wantMSS, portMTU)
	}
}

// TestGoStackOversizedDatagramGetsFragmentationNeeded proves PortMTU also produces the EMSGSIZE
// reply on the stack's writeback instead of silently fragmenting a DF datagram.
func TestGoStackOversizedDatagramGetsFragmentationNeeded(t *testing.T) {
	const portMTU = 1000
	device, _, outbound, judged := newRoutedProductStack(t, portMTU)

	source := netip.MustParseAddrPort("172.19.0.2:40001")
	destination := netip.MustParseAddrPort("203.0.113.10:53")
	injectPacket(t, device, buildOversizedUDP(t, source, destination, portMTU))
	waitRoutedJudged(t, judged, "the oversized datagram")

	var fragmentationNeeded []byte
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) && fragmentationNeeded == nil {
		select {
		case packet := <-outbound:
			if len(packet) < header.IPv4MinimumSize || header.IPVersion(packet) != header.IPv4Version {
				continue
			}
			ipHdr := header.IPv4(packet)
			if ipHdr.TransportProtocol() != header.ICMPv4ProtocolNumber {
				continue
			}
			icmpHdr := header.ICMPv4(ipHdr.Payload())
			if icmpHdr.Type() == header.ICMPv4DstUnreachable && icmpHdr.Code() == header.ICMPv4FragmentationNeeded {
				fragmentationNeeded = packet
			}
		case <-time.After(10 * time.Millisecond):
		}
	}
	if fragmentationNeeded == nil {
		t.Fatal("an oversized DF datagram forwarded to a port with a smaller MTU produced no ICMP fragmentation-needed")
	}
	icmpHdr := header.ICMPv4(header.IPv4(fragmentationNeeded).Payload())
	if gotMTU := icmpHdr.MTU(); gotMTU != portMTU {
		t.Fatalf("fragmentation-needed carries MTU %d, want the port's %d", gotMTU, portMTU)
	}
}

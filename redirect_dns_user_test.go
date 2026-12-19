package tun

import (
	"net/netip"
	"sync"
	"testing"

	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type dnsJudgeCall struct {
	user        string
	network     uint8
	source      netip.AddrPort
	destination netip.AddrPort
	firstPacket []byte
}

type dnsPacketCall struct {
	user        string
	payload     []byte
	source      M.Socksaddr
	destination M.Socksaddr
}

type dnsUserRecorder struct {
	Handler
	access          sync.Mutex
	judges          []dnsJudgeCall
	packets         []dnsPacketCall
	plainJudgeCalls int
	plainDNSCalls   int
	verdict         func(user string) FlowVerdict
}

func (h *dnsUserRecorder) JudgeFlow(network uint8, source netip.AddrPort, destination netip.AddrPort, firstPacket []byte) FlowVerdict {
	h.access.Lock()
	h.plainJudgeCalls++
	h.access.Unlock()
	return h.JudgeFlowWithUser("", network, source, destination, firstPacket)
}

func (h *dnsUserRecorder) JudgeFlowWithUser(user string, network uint8, source netip.AddrPort, destination netip.AddrPort, firstPacket []byte) FlowVerdict {
	h.access.Lock()
	h.judges = append(h.judges, dnsJudgeCall{
		user:        user,
		network:     network,
		source:      source,
		destination: destination,
		firstPacket: append([]byte(nil), firstPacket...),
	})
	verdict := h.verdict
	h.access.Unlock()
	if verdict != nil {
		return verdict(user)
	}
	return FlowVerdict{Action: ActionAccept}
}

func (h *dnsUserRecorder) NewDNSPacket([]byte, M.Socksaddr, M.Socksaddr, N.PacketWriter) {}

func (h *dnsUserRecorder) NewDNSPacketWithUser(user string, payload []byte, source M.Socksaddr, destination M.Socksaddr, writer N.PacketWriter) {
	h.access.Lock()
	h.packets = append(h.packets, dnsPacketCall{
		user:        user,
		payload:     append([]byte(nil), payload...),
		source:      source,
		destination: destination,
	})
	h.access.Unlock()
	// Exercise the writer wrapper too: the sink must see the original destination.
	if writer != nil {
		buffer := buf.NewSize(len(payload))
		_, _ = buffer.Write(payload)
		_ = writer.WritePacket(buffer, destination)
	}
}

var _ UserHandler = (*dnsUserRecorder)(nil)

type plainDNSRecorder struct {
	Handler
	access      sync.Mutex
	judges      []dnsJudgeCall
	packets     []dnsPacketCall
	userMethods int
}

func (h *plainDNSRecorder) JudgeFlow(network uint8, source netip.AddrPort, destination netip.AddrPort, firstPacket []byte) FlowVerdict {
	h.access.Lock()
	h.judges = append(h.judges, dnsJudgeCall{network: network, source: source, destination: destination, firstPacket: append([]byte(nil), firstPacket...)})
	h.access.Unlock()
	return FlowVerdict{Action: ActionAccept}
}

func (h *plainDNSRecorder) NewDNSPacket(payload []byte, source M.Socksaddr, destination M.Socksaddr, writer N.PacketWriter) {
	h.access.Lock()
	h.packets = append(h.packets, dnsPacketCall{payload: append([]byte(nil), payload...), source: source, destination: destination})
	h.access.Unlock()
	if writer != nil {
		buffer := buf.NewSize(len(payload))
		_, _ = buffer.Write(payload)
		_ = writer.WritePacket(buffer, destination)
	}
}

type dnsSinkWriter struct {
	access       sync.Mutex
	payloads     [][]byte
	destinations []M.Socksaddr
}

func (w *dnsSinkWriter) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	w.access.Lock()
	w.payloads = append(w.payloads, append([]byte(nil), buffer.Bytes()...))
	w.destinations = append(w.destinations, destination)
	w.access.Unlock()
	buffer.Release()
	return nil
}

func newDNSHijackTestWrapper(handler Handler) (*dnsHijackHandler, netip.Addr) {
	dnsServer := netip.MustParseAddr("fd00::1")
	return &dnsHijackHandler{
		Handler: handler,
		tunOptions: Options{
			Inet6Address: []netip.Prefix{netip.MustParsePrefix("fd00::/64")},
		},
		dnsServer6: dnsServer,
	}, dnsServer
}

func TestDNSHijackWrapperPreservesUserIdentityAndRewrite(t *testing.T) {
	recorder := &dnsUserRecorder{
		verdict: func(user string) FlowVerdict {
			switch user {
			case "alice":
				return FlowVerdict{Action: ActionFlow, Destination: netip.MustParseAddrPort("192.0.2.1:443")}
			case "bob":
				return FlowVerdict{Action: ActionFlow, Destination: netip.MustParseAddrPort("192.0.2.2:443")}
			default:
				return FlowVerdict{Action: ActionAccept}
			}
		},
	}
	wrapper, dnsServer := newDNSHijackTestWrapper(recorder)
	if _, loaded := any(wrapper).(UserHandler); !loaded {
		t.Fatal("the DNS hijack wrapper lost the UserHandler capability")
	}
	udp := uint8(header.UDPProtocolNumber)
	aliceSource := netip.MustParseAddrPort("[fd00::2]:40000")
	bobSource := netip.MustParseAddrPort("[fd00::3]:40001")
	anonymousSource := netip.MustParseAddrPort("[fd00::4]:40002")
	original := netip.MustParseAddrPort("[2001:db8::9]:53")

	type probe struct {
		user   string
		source netip.AddrPort
		want   netip.AddrPort
	}
	for index, current := range []probe{
		{user: "alice", source: aliceSource, want: netip.MustParseAddrPort("192.0.2.1:443")},
		{user: "bob", source: bobSource, want: netip.MustParseAddrPort("192.0.2.2:443")},
		{user: "", source: anonymousSource},
	} {
		firstPacket := []byte{byte(index), 1, 2, 3}
		verdict := wrapper.JudgeFlowWithUser(current.user, udp, current.source, original, firstPacket)
		if current.want.IsValid() && verdict.Destination != current.want {
			t.Fatalf("user %q verdict destination = %v, want the user's own policy %v", current.user, verdict.Destination, current.want)
		}
		call := recorder.judges[index]
		if call.user != current.user {
			t.Fatalf("call %d reached JudgeFlowWithUser as %q, want %q", index, call.user, current.user)
		}
		if call.destination != netip.AddrPortFrom(dnsServer, 53) {
			t.Fatalf("user %q destination was not rewritten to the IPv6 DNS server: %v", current.user, call.destination)
		}
		if call.source != current.source || string(call.firstPacket) != string(firstPacket) {
			t.Fatalf("user %q source or first packet changed passing through the wrapper", current.user)
		}
		if current.want == (netip.AddrPort{}) && !verdict.Destination.IsValid() && verdict.Action == ActionAccept {
			// anonymous policy remains the wrapper's pass-through accept
		}
	}
	if recorder.plainJudgeCalls != 0 {
		t.Fatalf("the wrapper called anonymous JudgeFlow %d time(s) for named/anonymous users", recorder.plainJudgeCalls)
	}

	// Loopback resolver and non-DNS port are not hijacked, and their user still reaches the handler.
	loopback := netip.MustParseAddrPort("[::1]:53")
	if verdict := wrapper.JudgeFlowWithUser("alice", udp, aliceSource, loopback, nil); verdict.Destination != netip.MustParseAddrPort("192.0.2.1:443") {
		t.Fatalf("a loopback DNS query got a different user policy: %v", verdict.Destination)
	}
	last := recorder.judges[len(recorder.judges)-1]
	if last.user != "alice" || last.destination != loopback {
		t.Fatalf("loopback DNS destination = %v user=%q, want unchanged loopback for alice", last.destination, last.user)
	}
	plainPort := netip.MustParseAddrPort("[2001:db8::9]:5353")
	wrapper.JudgeFlowWithUser("bob", udp, bobSource, plainPort, nil)
	last = recorder.judges[len(recorder.judges)-1]
	if last.user != "bob" || last.destination != plainPort {
		t.Fatalf("non-53 destination = %v user=%q, want unchanged for bob", last.destination, last.user)
	}
	ipv4Source := netip.MustParseAddrPort("10.0.0.2:40000")
	ipv4Dest := netip.MustParseAddrPort("8.8.8.8:53")
	wrapper.JudgeFlowWithUser("alice", udp, ipv4Source, ipv4Dest, nil)
	last = recorder.judges[len(recorder.judges)-1]
	if last.user != "alice" || last.destination != ipv4Dest {
		t.Fatalf("IPv4 DNS destination = %v user=%q, want unchanged for alice", last.destination, last.user)
	}
}

func TestDNSHijackWrapperPreservesUserDNSPackets(t *testing.T) {
	recorder := &dnsUserRecorder{}
	wrapper, dnsServer := newDNSHijackTestWrapper(recorder)
	source := M.SocksaddrFrom(netip.MustParseAddr("fd00::2"), 40000)
	original := M.SocksaddrFrom(netip.MustParseAddr("2001:db8::9"), 53)
	payload := []byte{0xaa, 0xbb, 0xcc, 0xdd}

	for index, user := range []string{"alice", "bob", ""} {
		sink := &dnsSinkWriter{}
		wrapper.NewDNSPacketWithUser(user, payload, source, original, sink)
		call := recorder.packets[index]
		if call.user != user {
			t.Fatalf("DNS packet %d reached handler as user %q, want %q", index, call.user, user)
		}
		if call.destination != M.SocksaddrFrom(dnsServer, 53) {
			t.Fatalf("DNS packet for %q destination = %v, want the IPv6 server", user, call.destination)
		}
		if string(call.payload) != string(payload) || call.source != source {
			t.Fatalf("DNS packet for %q changed its payload or source", user)
		}
		if len(sink.payloads) != 1 || string(sink.payloads[0]) != string(payload) {
			t.Fatalf("DNS reply for %q was not delivered to the original writer", user)
		}
		if sink.destinations[0] != original {
			t.Fatalf("DNS reply destination for %q = %v, want the original %v", user, sink.destinations[0], original)
		}
	}

	// The anonymous entry point is the same path with the empty identity.
	sink := &dnsSinkWriter{}
	wrapper.NewDNSPacket(payload, source, original, sink)
	if call := recorder.packets[len(recorder.packets)-1]; call.user != "" {
		t.Fatalf("anonymous NewDNSPacket reached the handler as %q", call.user)
	}
	if len(sink.destinations) != 1 || sink.destinations[0] != original {
		t.Fatal("anonymous DNS packet's reply destination was not preserved")
	}

	// A plain Handler (the overwhelming majority) keeps its behaviour and gets the rewritten
	// destination without being asked to implement UserHandler.
	plain := &plainDNSRecorder{}
	plainWrapper, _ := newDNSHijackTestWrapper(plain)
	plainSink := &dnsSinkWriter{}
	plainWrapper.NewDNSPacketWithUser("alice", payload, source, original, plainSink)
	if len(plain.packets) != 1 || plain.packets[0].destination != M.SocksaddrFrom(dnsServer, 53) {
		t.Fatalf("plain Handler DNS call = %+v, want the rewritten destination", plain.packets)
	}
	if len(plainSink.destinations) != 1 || plainSink.destinations[0] != original {
		t.Fatal("plain Handler DNS reply lost its original destination")
	}
	if verdict := plainWrapper.JudgeFlowWithUser("alice", uint8(header.UDPProtocolNumber), netip.MustParseAddrPort("[fd00::2]:40000"), netip.MustParseAddrPort("[2001:db8::9]:53"), nil); verdict.Action != ActionAccept {
		t.Fatalf("plain Handler verdict = %+v", verdict)
	}
	if len(plain.judges) != 1 || plain.judges[0].destination != netip.MustParseAddrPort("[fd00::1]:53") {
		t.Fatalf("plain Handler judge call = %+v, want rewritten destination", plain.judges)
	}
}

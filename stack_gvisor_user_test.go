//go:build with_gvisor

package tun

// gVisor user-mark tests.
//
// A gVisor packet carries the authenticated user as PacketBuffer.Mark: Users is indexed by Mark,
// so only marks in [0, len(Users)) are valid. Invalid marks (including the reserved ^uint32(0)
// sentinel, and every mark when Users is nil/empty) fall back to the forwarder's default Handler
// with the anonymous user name "". They must never index Users and panic, and they must never
// look like a real user.
//
// The verdict reuse lookup is part of the same rule: it is keyed by five-tuple + user, so an
// anonymous accepted verdict cannot skip the named user's judgement.

import (
	"context"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/gvisor/pkg/buffer"
	"github.com/sagernet/gvisor/pkg/tcpip/header/parse"
	"github.com/sagernet/gvisor/pkg/tcpip/link/channel"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
	"github.com/sagernet/sing-tun/gtcpip/checksum"
	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func prepareUserDimensionPacket(t *testing.T, forwarder *UDPForwarder, source, destination M.Socksaddr, mark uint32) (bool, context.Context) {
	t.Helper()
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData([]byte("user-dimension-payload")),
		Mark:    mark,
	})
	defer pkt.DecRef()
	handled, ctx, writer, _ := forwarder.PreparePacketConnection(source, destination, pkt)
	if writer != nil {
		backWriter, ok := writer.(*UDPBackWriter)
		if !ok {
			t.Fatalf("PreparePacketConnection returned writer %T, want *UDPBackWriter", writer)
		}
		if err := backWriter.HandshakeSuccess(); err != nil {
			t.Fatal("release the returned packet buffer: ", err)
		}
	}
	return handled, ctx
}

// TestGVisorUDPVerdictIsIsolatedByUser is the review's pre-fix failure: the anonymous accepted
// verdict for the same five-tuple must not skip alice's own JudgeFlow, while bob and alice still
// get their own verdicts and anonymous traffic keeps using the anonymous handler.
func TestGVisorUDPVerdictIsIsolatedByUser(t *testing.T) {
	anonymous := &userDimensionHandler{
		verdict: func(string) FlowVerdict {
			return FlowVerdict{Action: ActionAccept, Destination: userDimensionMarker("")}
		},
	}
	dispatcher := NewForwardDispatcher(anonymous, nil, logger.NOP(), UDPNatOptions{}, 0)
	t.Cleanup(dispatcher.Close)
	stage := dispatcher.NewStage(nil, nil)

	source := M.SocksaddrFrom(netip.MustParseAddr("10.0.0.2"), 40000)
	destination := M.SocksaddrFrom(netip.MustParseAddr("203.0.113.9"), 443)
	packet := buildReturnPacket(source.AddrPort(), destination.AddrPort(), []byte("gvisor-udp"))
	parsed, ok := parseForwardPacket(packet)
	if !ok {
		t.Fatal("the test packet did not parse")
	}
	if !stage.DispatchParsed(packet, ForwardFrameMeta{}, &parsed) {
		t.Fatal("the anonymous flow was not dispatched")
	}
	waitAcceptedVerdict(t, dispatcher, uint8(header.UDPProtocolNumber), source.AddrPort(), destination.AddrPort(), "")

	alice := &userDimensionHandler{
		verdict: func(string) FlowVerdict {
			return FlowVerdict{Action: ActionDrop}
		},
	}
	bob := &userDimensionHandler{
		verdict: func(string) FlowVerdict {
			return FlowVerdict{Action: ActionAccept}
		},
	}
	type contextKey string
	const userKey contextKey = "user-dimension-context"
	anonymousCtx := context.WithValue(context.Background(), userKey, "anonymous")
	bobCtx := context.WithValue(context.Background(), userKey, "bob")
	users := []GVisorUser{
		{UserHandler: alice, Name: "alice", Context: context.WithValue(context.Background(), userKey, "alice")},
		{UserHandler: bob, Name: "bob", Context: bobCtx},
	}
	forwarder := &UDPForwarder{
		Users:      users,
		ctx:        anonymousCtx,
		handler:    anonymous,
		dispatcher: dispatcher,
	}

	// Mark 0 is alice. Her own JudgeFlow must run (the anonymous verdict is not hers) and return
	// ActionDrop, so the packet must not be accepted.
	handled, _ := prepareUserDimensionPacket(t, forwarder, source, destination, 0)
	if handled {
		t.Fatal("alice's packet was accepted by reusing the anonymous verdict; her JudgeFlow never decided it")
	}
	if judged := alice.judgedUsers(); len(judged) != 1 || judged[0] != "alice" {
		t.Fatalf("alice's JudgeFlowWithUser calls = %v, want [alice]", judged)
	}

	// Mark 1 is bob. His own verdict is ActionAccept and his context must reach the connection.
	handled, ctx := prepareUserDimensionPacket(t, forwarder, source, destination, 1)
	if !handled {
		t.Fatal("bob's accepted packet was not accepted")
	}
	if ctx != bobCtx {
		t.Fatal("bob's packet did not carry bob's context")
	}
	if judged := bob.judgedUsers(); len(judged) != 1 || judged[0] != "bob" {
		t.Fatalf("bob's JudgeFlowWithUser calls = %v, want [bob]", judged)
	}

	// Invalid marks fall back to the anonymous handler and context. The anonymous accepted
	// verdict for this five-tuple is already recorded, so no extra JudgeFlow runs.
	for _, mark := range []uint32{uint32(len(users)), ^uint32(0)} {
		handled, ctx = prepareUserDimensionPacket(t, forwarder, source, destination, mark)
		if !handled {
			t.Fatalf("mark %d fell back to the anonymous handler but was not accepted", mark)
		}
		if ctx != anonymousCtx {
			t.Fatalf("mark %d did not fall back to the anonymous context", mark)
		}
	}
	if judged := anonymous.judgedUsers(); len(judged) != 1 || judged[0] != "" {
		t.Fatalf("anonymous JudgeFlowWithUser calls = %v, want the single installation call", judged)
	}

	// A fresh five-tuple with an invalid mark reaches the anonymous JudgeFlow itself, for both an
	// out-of-range mark and the reserved sentinel.
	for _, mark := range []uint32{uint32(len(users)), ^uint32(0)} {
		source := M.SocksaddrFrom(netip.MustParseAddr("10.0.0.2"), uint16(40000+mark%1000))
		destination := M.SocksaddrFrom(netip.MustParseAddr("203.0.113.10"), 443)
		handled, ctx := prepareUserDimensionPacket(t, forwarder, source, destination, mark)
		if !handled || ctx != anonymousCtx {
			t.Fatalf("fresh tuple with invalid mark %d: handled=%v anonymous context=%v", mark, handled, ctx == anonymousCtx)
		}
	}
	if judged := anonymous.judgedUsers(); len(judged) != 3 {
		t.Fatalf("anonymous JudgeFlowWithUser calls = %v, want installation plus two fallbacks", judged)
	}
	if judged := alice.judgedUsers(); len(judged) != 1 {
		t.Fatalf("alice was called for an invalid mark: %v", judged)
	}
	if judged := bob.judgedUsers(); len(judged) != 1 {
		t.Fatalf("bob was called for an invalid mark: %v", judged)
	}

	// The anonymous compatibility path: no Users slice means every mark is anonymous.
	noUsers := &UDPForwarder{
		ctx:        anonymousCtx,
		handler:    anonymous,
		dispatcher: dispatcher,
	}
	source = M.SocksaddrFrom(netip.MustParseAddr("10.0.0.2"), 41000)
	destination = M.SocksaddrFrom(netip.MustParseAddr("203.0.113.11"), 443)
	handled, ctx = prepareUserDimensionPacket(t, noUsers, source, destination, 7)
	if !handled || ctx != anonymousCtx {
		t.Fatalf("no-Users forwarder did not use the anonymous handler: handled=%v context=%v", handled, ctx == anonymousCtx)
	}
	if judged := anonymous.judgedUsers(); len(judged) != 4 {
		t.Fatalf("anonymous JudgeFlowWithUser calls = %v, want one more for the no-Users packet", judged)
	}
}

type gvisorSessionCounter struct {
	count atomic.Int32
}

func (h *gvisorSessionCounter) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, _ M.Socksaddr, _ M.Socksaddr, _ N.CloseHandlerFunc) {
	h.count.Add(1)
	<-ctx.Done()
	_ = conn.Close()
}

// TestGVisorUDPHandlePacketResolvesUserMark pins HandlePacket itself: it must not index Users
// out of range, alice and bob must get distinct NAT sessions for the same five-tuple, and every
// invalid mark must collapse into the one anonymous session.
func TestGVisorUDPHandlePacketResolvesUserMark(t *testing.T) {
	handler := &gvisorSessionCounter{}
	nat := NewUDPNat(UDPNatOptions{
		Handler: handler,
		Timeout: time.Minute,
		MaxSize: 16,
		Prepare: func(M.Socksaddr, M.Socksaddr, any) (bool, context.Context, N.PacketWriter, N.CloseHandlerFunc) {
			return true, context.Background(), discardingWriter{}, nil
		},
	})
	if err := nat.Start(); err != nil {
		t.Fatal("start: ", err)
	}
	t.Cleanup(func() { _ = nat.Close() })

	forwarder := &UDPForwarder{
		Users: []GVisorUser{
			{Name: "alice"},
			{Name: "bob"},
		},
		ctx:        context.Background(),
		handler:    &userDimensionHandler{},
		udpNat:     nat,
		dispatcher: nil,
	}
	id := stack.TransportEndpointID{
		RemoteAddress: AddressFromAddr(netip.MustParseAddr("10.0.0.2")),
		RemotePort:    40000,
		LocalAddress:  AddressFromAddr(netip.MustParseAddr("203.0.113.9")),
		LocalPort:     443,
	}
	cases := []struct {
		mark uint32
		want int64
	}{
		{0, 1},
		{1, 2},
		{0, 2},
		{2, 3},
		{^uint32(0), 3},
		{1, 3},
	}
	for index, testCase := range cases {
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
			Payload: buffer.MakeWithData([]byte("udp-user-dimension")),
			Mark:    testCase.mark,
		})
		if !forwarder.HandlePacket(id, pkt) {
			t.Fatalf("case %d: HandlePacket did not consume the packet", index)
		}
		pkt.DecRef()
		if got := int64(nat.sessionsCreated.Load()); got != testCase.want {
			t.Fatalf("case %d: mark %d created %d sessions, want %d", index, testCase.mark, got, testCase.want)
		}
	}
	deadline := time.Now().Add(2 * time.Second)
	for handler.count.Load() < 3 {
		if time.Now().After(deadline) {
			t.Fatalf("the NAT handler saw %d sessions, want 3", handler.count.Load())
		}
		time.Sleep(time.Millisecond)
	}
}

// TestGVisorICMPInvalidMarkFallsBackToAnonymous drives the ICMP path's mark lookup with valid and
// invalid marks over real echo request packets: valid marks select the user handler, while
// out-of-range and reserved marks must not panic and must use the anonymous handler.
func TestGVisorICMPInvalidMarkFallsBackToAnonymous(t *testing.T) {
	drop := func(string) FlowVerdict {
		return FlowVerdict{Action: ActionDrop}
	}
	anonymous := &userDimensionHandler{verdict: drop}
	alice := &userDimensionHandler{verdict: drop}
	bob := &userDimensionHandler{verdict: drop}
	forwarder := &ICMPForwarder{
		handler: anonymous,
		Users: []GVisorUser{
			{UserHandler: alice, Name: "alice", Context: context.Background()},
			{UserHandler: bob, Name: "bob", Context: context.Background()},
		},
		flows:  make(map[icmpFlowKey]*icmpFlow),
		logger: logger.NOP(),
	}
	cases := []struct {
		mark uint32
		want string
	}{
		{0, "alice"},
		{1, "bob"},
		{2, ""},
		{^uint32(0), ""},
	}
	for index, testCase := range cases {
		raw := icmpEchoRequest(t,
			netip.MustParseAddr("172.19.0.2"), netip.MustParseAddr("203.0.113.9"),
			0x4242, uint16(index+1), []byte("ping"))
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
			Payload: buffer.MakeWithData(raw),
			Mark:    testCase.mark,
		})
		if !parse.IPv4(pkt) {
			t.Fatal("the ICMP test packet did not parse as IPv4")
		}
		if _, consumed := pkt.TransportHeader().Consume(header.ICMPv4MinimumSize); !consumed {
			t.Fatal("the ICMP test packet has no transport header")
		}
		id := stack.TransportEndpointID{
			RemoteAddress: AddressFromAddr(netip.MustParseAddr("172.19.0.2")),
			LocalAddress:  AddressFromAddr(netip.MustParseAddr("203.0.113.9")),
		}
		if !forwarder.HandlePacket(id, pkt) {
			t.Fatalf("case %d: HandlePacket did not consume the echo request", index)
		}
		pkt.DecRef()
		switch testCase.want {
		case "alice":
			if judged := alice.judgedUsers(); len(judged) != 1 || judged[0] != "alice" {
				t.Fatalf("case %d: alice's calls = %v", index, judged)
			}
		case "bob":
			if judged := bob.judgedUsers(); len(judged) != 1 || judged[0] != "bob" {
				t.Fatalf("case %d: bob's calls = %v", index, judged)
			}
		default:
			if judged := anonymous.judgedUsers(); len(judged) < 1 {
				t.Fatalf("case %d: invalid mark did not reach the anonymous handler", index)
			}
		}
	}
	if judged := anonymous.judgedUsers(); len(judged) != 2 {
		t.Fatalf("anonymous handler calls = %v, want two (out-of-range and reserved marks)", judged)
	}
	if judged := alice.judgedUsers(); len(judged) != 1 {
		t.Fatalf("alice handler calls = %v, want one", judged)
	}
	if judged := bob.judgedUsers(); len(judged) != 1 {
		t.Fatalf("bob handler calls = %v, want one", judged)
	}
}

// gvisorICMPTestPort is a zero-address port so the ICMP forwarder accepts it as a flow port. It
// records whatever reaches it so a named request that must not be forwarded stays observable.
type gvisorICMPTestPort struct {
	access    atomic.Int32
	forwarded [][]byte
}

func (p *gvisorICMPTestPort) PortAddresses() (netip.Addr, netip.Addr) {
	return netip.IPv4Unspecified(), netip.IPv6Unspecified()
}
func (p *gvisorICMPTestPort) PortMTU() uint32           { return 1500 }
func (p *gvisorICMPTestPort) AttachReturn(Return) error { return nil }
func (p *gvisorICMPTestPort) DetachReturn(Return) error { return nil }
func (p *gvisorICMPTestPort) WritePackets(packets [][]byte) error {
	p.access.Add(1)
	p.forwarded = append(p.forwarded, packets...)
	return nil
}

func newGVisorForwardTestStack(t *testing.T) (*stack.Stack, *channel.Endpoint) {
	t.Helper()
	endpoint := channel.New(32, 1500, "")
	ipStack, err := NewGVisorStack(endpoint)
	if err != nil {
		t.Fatal("create gVisor test stack: ", err)
	}
	t.Cleanup(func() {
		ipStack.Close()
		endpoint.Close()
	})
	return ipStack, endpoint
}

func sendGVisorICMPEcho(t *testing.T, forwarder *ICMPForwarder, mark uint32, sequence uint16) {
	t.Helper()
	raw := icmpEchoRequest(t,
		netip.MustParseAddr("172.19.0.2"), netip.MustParseAddr("203.0.113.9"),
		0x4242, sequence, []byte("ping"))
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(raw),
		Mark:    mark,
	})
	defer pkt.DecRef()
	if !parse.IPv4(pkt) {
		t.Fatal("the ICMP test packet did not parse as IPv4")
	}
	if _, consumed := pkt.TransportHeader().Consume(header.ICMPv4MinimumSize); !consumed {
		t.Fatal("the ICMP test packet has no transport header")
	}
	id := stack.TransportEndpointID{
		RemoteAddress: AddressFromAddr(netip.MustParseAddr("172.19.0.2")),
		LocalAddress:  AddressFromAddr(netip.MustParseAddr("203.0.113.9")),
	}
	if !forwarder.HandlePacket(id, pkt) {
		t.Fatalf("mark %d: HandlePacket did not consume the echo request", mark)
	}
}

func gVisorICMPEchoReply(t *testing.T, identifier, sequence uint16, payload []byte) []byte {
	t.Helper()
	packet := icmpEchoRequest(t,
		netip.MustParseAddr("203.0.113.9"), netip.MustParseAddr("172.19.0.2"),
		identifier, sequence, payload)
	ipHdr := header.IPv4(packet)
	icmpHdr := header.ICMPv4(ipHdr.Payload())
	icmpHdr.SetType(header.ICMPv4EchoReply)
	icmpHdr.SetCode(0)
	icmpHdr.SetChecksum(0)
	icmpHdr.SetChecksum(header.ICMPv4Checksum(icmpHdr[:header.ICMPv4MinimumSize], checksum.Checksum(payload, 0)))
	return packet
}

func drainGVisorChannel(endpoint *channel.Endpoint) [][]byte {
	var packets [][]byte
	for {
		pkt := endpoint.Read()
		if pkt == nil {
			return packets
		}
		view := pkt.ToView()
		packets = append(packets, append([]byte(nil), view.AsSlice()...))
		view.Release()
		pkt.DecRef()
	}
}

// TestGVisorICMPNamedFlowIsRejectedAndNotShared is the review's alternating-user case for ICMP:
// alice and bob send echo requests over the same (addresses, identifier) tuple. The return path
// can only look that key up without a user, so named mode must be refused, the requests are
// rejected with an ICMP error, no shared flow is installed, and the late replies are not
// delivered to either user.
func TestGVisorICMPNamedFlowIsRejectedAndNotShared(t *testing.T) {
	ipStack, endpoint := newGVisorForwardTestStack(t)
	port := &gvisorICMPTestPort{}
	verdictForFlow := func(string) FlowVerdict {
		return FlowVerdict{Action: ActionFlow, Port: port}
	}
	anonymous := &userDimensionHandler{verdict: verdictForFlow}
	alice := &userDimensionHandler{verdict: verdictForFlow}
	bob := &userDimensionHandler{verdict: verdictForFlow}
	forwarder := NewICMPForwarder(ipStack, anonymous, nil, logger.NOP())
	forwarder.Users = []GVisorUser{
		{UserHandler: alice, Name: "alice", Context: context.Background()},
		{UserHandler: bob, Name: "bob", Context: context.Background()},
	}

	sendGVisorICMPEcho(t, forwarder, 0, 1) // alice
	sendGVisorICMPEcho(t, forwarder, 1, 2) // bob, same tuple

	if judged := alice.judgedUsers(); len(judged) != 1 || judged[0] != "alice" {
		t.Fatalf("alice's calls = %v, want [alice]", judged)
	}
	if judged := bob.judgedUsers(); len(judged) != 1 || judged[0] != "bob" {
		t.Fatalf("bob's calls = %v, want [bob]", judged)
	}
	if judged := anonymous.judgedUsers(); len(judged) != 0 {
		t.Fatalf("named requests were anonymized: anonymous calls = %v", judged)
	}
	if port.access.Load() != 0 {
		t.Fatal("a named ICMP request was forwarded to a port")
	}
	forwarder.flowAccess.Lock()
	flowCount := len(forwarder.flows)
	forwarder.flowAccess.Unlock()
	if flowCount != 0 {
		t.Fatalf("named ICMP requests installed %d shared flows, want 0", flowCount)
	}

	rejections := 0
	for _, packet := range drainGVisorChannel(endpoint) {
		if header.IPVersion(packet) != header.IPv4Version {
			continue
		}
		ipHdr := header.IPv4(packet)
		if !ipHdr.IsValid(len(packet)) || ipHdr.TransportProtocol() != header.ICMPv4ProtocolNumber {
			continue
		}
		icmpHdr := header.ICMPv4(ipHdr.Payload())
		if icmpHdr.Type() == header.ICMPv4EchoReply {
			t.Fatal("a named ICMP request was answered with an echo reply")
		}
		if icmpHdr.Type() == header.ICMPv4DstUnreachable {
			rejections++
		}
	}
	if rejections != 2 {
		t.Fatalf("named ICMP requests produced %d destination-unreachable errors, want 2", rejections)
	}

	// The late replies for both requests arrive after both judgments. Neither is consumed by the
	// return path: there is no flow, and a named one would be refused by lookupFlow as well.
	replies := [][]byte{
		gVisorICMPEchoReply(t, 0x4242, 1, []byte("late-alice")),
		gVisorICMPEchoReply(t, 0x4242, 2, []byte("late-bob")),
	}
	if unconsumed := forwarder.returnPath.ReturnPackets(replies); len(unconsumed) != 2 {
		t.Fatalf("late replies: %d of 2 were consumed, want none", 2-len(unconsumed))
	}
	if port.access.Load() != 0 {
		t.Fatal("a late reply reached a peer port")
	}

	// Even a named flow inserted behind the installer's back must not receive a reply.
	forwarder.flowAccess.Lock()
	forwarder.flows[icmpFlowKey{
		source:      netip.MustParseAddr("172.19.0.2"),
		destination: netip.MustParseAddr("203.0.113.9"),
		identifier:  0x4242,
	}] = &icmpFlow{mark: 0, port: port, deadline: time.Now().Add(time.Minute)}
	forwarder.flowAccess.Unlock()
	if unconsumed := forwarder.returnPath.ReturnPackets(replies[:1]); len(unconsumed) != 1 {
		t.Fatal("the return path delivered into a named ICMP flow")
	}
}

// TestGVisorTCPNamedRequestIsNotAnonymized pins the TCP guard: TCP keeps its anonymous-only delta,
// but a request whose mark selects a configured user is refused before the anonymous verdict or
// handler can be consulted. The forwarder is deliberately left incomplete: a refusal must happen
// before it is touched.
func TestGVisorTCPNamedRequestIsNotAnonymized(t *testing.T) {
	anonymous := &userDimensionHandler{verdict: func(string) FlowVerdict {
		return FlowVerdict{Action: ActionAccept}
	}}
	alice := &userDimensionHandler{verdict: func(string) FlowVerdict {
		return FlowVerdict{Action: ActionAccept}
	}}
	dispatcher := NewForwardDispatcher(anonymous, nil, logger.NOP(), UDPNatOptions{}, 0)
	t.Cleanup(dispatcher.Close)
	forwarder := &TCPForwarder{
		Users: []GVisorUser{
			{UserHandler: alice, Name: "alice", Context: context.Background()},
		},
		handler:    anonymous,
		dispatcher: dispatcher,
		// forwarder and stack intentionally nil: the named guard must run first.
	}
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData([]byte("tcp-syn")),
		Mark:    0, // alice
	})
	defer pkt.DecRef()
	id := stack.TransportEndpointID{
		RemoteAddress: AddressFromAddr(netip.MustParseAddr("10.0.0.2")),
		RemotePort:    40000,
		LocalAddress:  AddressFromAddr(netip.MustParseAddr("203.0.113.9")),
		LocalPort:     443,
	}
	if !forwarder.HandlePacket(id, pkt) {
		t.Fatal("a named TCP SYN was not consumed fail-closed")
	}
	if judged := anonymous.judgedUsers(); len(judged) != 0 {
		t.Fatalf("the named TCP request reached the anonymous handler: %v", judged)
	}
	if judged := alice.judgedUsers(); len(judged) != 0 {
		t.Fatalf("the named TCP request reached the named handler anonymously: %v", judged)
	}
}

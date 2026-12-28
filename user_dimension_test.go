package tun

// User dimension tests.
//
// The tunnel keeps authenticated users apart in three places that are easy to overlook:
//
//   - the flow dispatcher's recorded verdict, which the gVisor forwarders reuse;
//   - the UDP NAT session table, keyed by the client five-tuple;
//   - the IPv4/IPv6 fragment reassembly tables, keyed by the fragment header.
//
// The fork carries the user through the go stack as frame metadata. These tests pin that the
// user is part of every key (not only of the handler call): an anonymous verdict must not answer
// for a named user, two named users must not share a NAT session or a reassembly entry, and the
// anonymous default must keep working when no user is present.

import (
	"bytes"
	"context"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-tun/gtcpip/checksum"
	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// userDimensionHandler is a minimal Handler/UserHandler. The embedded nil Handler supplies the
// connection callbacks these tests never drive, while JudgeFlow/JudgeFlowWithUser record which
// identity the caller used.
type userDimensionHandler struct {
	Handler
	access  sync.Mutex
	judged  []string
	verdict func(user string) FlowVerdict
}

func (h *userDimensionHandler) JudgeFlow(network uint8, source netip.AddrPort, destination netip.AddrPort, firstPacket []byte) FlowVerdict {
	return h.JudgeFlowWithUser("", network, source, destination, firstPacket)
}

func (h *userDimensionHandler) JudgeFlowWithUser(user string, _ uint8, _ netip.AddrPort, _ netip.AddrPort, _ []byte) FlowVerdict {
	h.access.Lock()
	h.judged = append(h.judged, user)
	h.access.Unlock()
	if h.verdict != nil {
		return h.verdict(user)
	}
	return FlowVerdict{Action: ActionAccept}
}

func (h *userDimensionHandler) NewDNSPacket([]byte, M.Socksaddr, M.Socksaddr, N.PacketWriter) {}

func (h *userDimensionHandler) NewDNSPacketWithUser(string, []byte, M.Socksaddr, M.Socksaddr, N.PacketWriter) {
}

func (h *userDimensionHandler) judgedUsers() []string {
	h.access.Lock()
	defer h.access.Unlock()
	return append([]string(nil), h.judged...)
}

var _ UserHandler = (*userDimensionHandler)(nil)

func userDimensionMarker(user string) netip.AddrPort {
	switch user {
	case "alice":
		return netip.MustParseAddrPort("192.0.2.1:10001")
	case "bob":
		return netip.MustParseAddrPort("192.0.2.2:10002")
	default:
		return netip.MustParseAddrPort("192.0.2.3:10003")
	}
}

func waitAcceptedVerdict(t *testing.T, dispatcher *ForwardDispatcher, protocol uint8, source, destination netip.AddrPort, user string) FlowVerdict {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		verdict, loaded := dispatcher.acceptedVerdict(protocol, source, destination, user)
		if loaded {
			return verdict
		}
		if time.Now().After(deadline) {
			t.Fatalf("no accepted verdict was recorded for user %q", user)
		}
		time.Sleep(time.Millisecond)
	}
}

// TestAcceptedVerdictIsIsolatedByUser pins the reuse key: the five-tuple alone is not enough.
// Installing an anonymous verdict must not answer for alice or bob, and installing a named user's
// verdict must not overwrite or leak into any other user's verdict.
func TestAcceptedVerdictIsIsolatedByUser(t *testing.T) {
	handler := &userDimensionHandler{
		verdict: func(user string) FlowVerdict {
			return FlowVerdict{Action: ActionAccept, Destination: userDimensionMarker(user)}
		},
	}
	dispatcher := NewForwardDispatcher(handler, nil, logger.NOP(), UDPNatOptions{}, 0)
	t.Cleanup(dispatcher.Close)
	stage := dispatcher.NewStage(nil, nil)

	source := netip.MustParseAddrPort("10.0.0.2:40000")
	destination := netip.MustParseAddrPort("203.0.113.9:443")
	packet := buildReturnPacket(source, destination, []byte("user-verdict"))
	protocol := uint8(header.UDPProtocolNumber)

	dispatchAs := func(user string) {
		t.Helper()
		parsed, ok := parseForwardPacket(packet)
		if !ok {
			t.Fatal("the test packet did not parse")
		}
		parsed.user = user
		if !stage.DispatchParsed(packet, ForwardFrameMeta{user: user}, &parsed) {
			t.Fatalf("the %q flow was not dispatched", user)
		}
	}

	// Anonymous first: the pre-fix lookup had no user in the key, so this verdict answered for
	// every named user of the same five-tuple.
	dispatchAs("")
	if verdict := waitAcceptedVerdict(t, dispatcher, protocol, source, destination, ""); verdict.Destination != userDimensionMarker("") {
		t.Fatalf("anonymous verdict carries marker %v, want %v", verdict.Destination, userDimensionMarker(""))
	}
	for _, user := range []string{"alice", "bob"} {
		if _, loaded := dispatcher.acceptedVerdict(protocol, source, destination, user); loaded {
			t.Fatalf("the anonymous verdict answered for user %q", user)
		}
	}

	dispatchAs("alice")
	if verdict := waitAcceptedVerdict(t, dispatcher, protocol, source, destination, "alice"); verdict.Destination != userDimensionMarker("alice") {
		t.Fatalf("alice's verdict carries marker %v, want %v", verdict.Destination, userDimensionMarker("alice"))
	}
	if _, loaded := dispatcher.acceptedVerdict(protocol, source, destination, "bob"); loaded {
		t.Fatal("alice's verdict answered for bob")
	}
	if verdict, _ := dispatcher.acceptedVerdict(protocol, source, destination, ""); verdict.Destination != userDimensionMarker("") {
		t.Fatalf("alice's verdict overwrote the anonymous verdict: %v", verdict.Destination)
	}

	dispatchAs("bob")
	if verdict := waitAcceptedVerdict(t, dispatcher, protocol, source, destination, "bob"); verdict.Destination != userDimensionMarker("bob") {
		t.Fatalf("bob's verdict carries marker %v, want %v", verdict.Destination, userDimensionMarker("bob"))
	}
	for user, marker := range map[string]netip.AddrPort{
		"":      userDimensionMarker(""),
		"alice": userDimensionMarker("alice"),
		"bob":   userDimensionMarker("bob"),
	} {
		verdict, loaded := dispatcher.acceptedVerdict(protocol, source, destination, user)
		if !loaded || verdict.Destination != marker {
			t.Fatalf("verdict for user %q = (%v, %v), want marker %v", user, verdict.Destination, loaded, marker)
		}
	}

	judged := handler.judgedUsers()
	counts := make(map[string]int)
	for _, user := range judged {
		counts[user]++
	}
	for _, user := range []string{"", "alice", "bob"} {
		if counts[user] != 1 {
			t.Fatalf("JudgeFlowWithUser ran %d times for user %q, want 1 (calls %v)", counts[user], user, judged)
		}
	}
}

type userDimensionNatHandler struct {
	count atomic.Int32
}

func (h *userDimensionNatHandler) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, _ M.Socksaddr, _ M.Socksaddr, _ N.CloseHandlerFunc) {
	h.count.Add(1)
	<-ctx.Done()
	_ = conn.Close()
}

func waitNatHandlerCount(t *testing.T, handler *userDimensionNatHandler, want int32) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for handler.count.Load() < want {
		if time.Now().After(deadline) {
			t.Fatalf("the UDP NAT handler saw %d sessions, want %d", handler.count.Load(), want)
		}
		time.Sleep(time.Millisecond)
	}
}

// TestUDPNatSessionsAreIsolatedByUser pins the session key: two users opening the same five-tuple
// must get two sessions, while anonymous traffic shares one session with itself.
func TestUDPNatSessionsAreIsolatedByUser(t *testing.T) {
	handler := &userDimensionNatHandler{}
	var prepareCalls atomic.Int32
	nat := NewUDPNat(UDPNatOptions{
		Handler: handler,
		Timeout: time.Minute,
		MaxSize: 16,
		Prepare: func(M.Socksaddr, M.Socksaddr, any) (bool, context.Context, N.PacketWriter, N.CloseHandlerFunc) {
			prepareCalls.Add(1)
			return true, context.Background(), discardingWriter{}, nil
		},
	})
	if err := nat.Start(); err != nil {
		t.Fatal("start: ", err)
	}
	t.Cleanup(func() { _ = nat.Close() })

	source := M.SocksaddrFrom(netip.MustParseAddr("10.0.0.2"), 40000)
	destination := M.SocksaddrFrom(netip.MustParseAddr("203.0.113.9"), 443)
	send := func(user string) {
		t.Helper()
		nat.newPacket(nat.sessionKey(source, destination), [][]byte{[]byte("payload")}, source, destination, nil, user)
	}

	send("alice")
	if got := prepareCalls.Load(); got != 1 {
		t.Fatalf("alice's first packet prepared %d sessions, want 1", got)
	}
	send("bob")
	if got := prepareCalls.Load(); got != 2 {
		t.Fatalf("bob's packet on the same five-tuple prepared %d sessions, want 2 (alice's session was reused)", got)
	}
	send("alice")
	if got := prepareCalls.Load(); got != 2 {
		t.Fatalf("alice's second packet prepared %d sessions, want 2 (alice's session must be reused)", got)
	}
	// Anonymous is a distinct user of its own, and the default NewPacket entry uses it.
	nat.NewPacket([][]byte{[]byte("anonymous")}, source, destination, nil)
	if got := prepareCalls.Load(); got != 3 {
		t.Fatalf("the anonymous packet prepared %d sessions, want 3", got)
	}
	send("")
	if got := prepareCalls.Load(); got != 3 {
		t.Fatalf("the second anonymous packet prepared %d sessions, want 3 (anonymous must be one identity)", got)
	}
	waitNatHandlerCount(t, handler, 3)
	if got := nat.sessionsCreated.Load(); got != 3 {
		t.Fatalf("the NAT created %d sessions, want 3 (alice, bob, anonymous)", got)
	}
}

// TestFragmentTableIsolatesUsers pins the dispatcher-side fragment table key: entries for the
// same datagram identity but different users are distinct.
func TestFragmentTableIsolatesUsers(t *testing.T) {
	table := &fragmentTable{entries: make(map[fragmentKey]*fragmentEntry)}
	source := netip.MustParseAddr("10.0.0.2")
	destination := netip.MustParseAddr("203.0.113.9")
	keyFor := func(user string) fragmentKey {
		return fragmentKey{user: user, source: source, destination: destination, protocol: uint8(header.UDPProtocolNumber), id: 0x4242}
	}
	aliceFlow := &forwardFlow{}
	bobFlow := &forwardFlow{}
	aliceRule := &rewriteRule{}
	bobRule := &rewriteRule{}
	now := int64(1000)
	table.insert(keyFor("alice"), aliceFlow, aliceRule, 100, now)
	table.insert(keyFor("bob"), bobFlow, bobRule, 100, now)

	info := fragmentInfo{offset: 100, more: true, payload: make([]byte, 32)}
	aliceEntry := table.lookup(keyFor("alice"), info, now)
	if aliceEntry == nil || aliceEntry.flow != aliceFlow || aliceEntry.rule != aliceRule {
		t.Fatalf("alice's lookup returned %+v, want her own fragment entry", aliceEntry)
	}
	bobEntry := table.lookup(keyFor("bob"), info, now)
	if bobEntry == nil || bobEntry.flow != bobFlow || bobEntry.rule != bobRule {
		t.Fatalf("bob's lookup returned %+v, want his own fragment entry", bobEntry)
	}
	if entry := table.lookup(keyFor(""), info, now); entry != nil {
		t.Fatal("the anonymous user inherited a named user's fragment entry")
	}
	if entry := table.lookup(keyFor("carol"), info, now); entry != nil {
		t.Fatal("an unknown user inherited a named user's fragment entry")
	}
}

// userReassemblyHandler records JudgeFlowWithUser per user while reusing the echo/recording
// connection handler of the reassembly order tests.
type userReassemblyHandler struct {
	*reassemblyOrderHandler
	access sync.Mutex
	judged map[string][][]byte
}

func newUserReassemblyHandler() *userReassemblyHandler {
	return &userReassemblyHandler{
		reassemblyOrderHandler: new(reassemblyOrderHandler),
		judged:                 make(map[string][][]byte),
	}
}

func (h *userReassemblyHandler) JudgeFlowWithUser(user string, _ uint8, _ netip.AddrPort, _ netip.AddrPort, firstPacket []byte) FlowVerdict {
	h.access.Lock()
	h.judged[user] = append(h.judged[user], bytes.Clone(firstPacket))
	h.access.Unlock()
	return FlowVerdict{Action: ActionAccept}
}

func (h *userReassemblyHandler) NewDNSPacketWithUser(string, []byte, M.Socksaddr, M.Socksaddr, N.PacketWriter) {
}

func (h *userReassemblyHandler) judgedByUser(user string) [][]byte {
	h.access.Lock()
	defer h.access.Unlock()
	packets := h.judged[user]
	result := make([][]byte, len(packets))
	for index := range packets {
		result[index] = bytes.Clone(packets[index])
	}
	return result
}

func (h *userReassemblyHandler) judgedUsers() []string {
	h.access.Lock()
	defer h.access.Unlock()
	var users []string
	for user := range h.judged {
		users = append(users, user)
	}
	return users
}

// userDimensionDatagram builds an IPv4/UDP datagram with the same five-tuple and IP ID the
// reassembly order tests use, but a caller-chosen payload so two users' datagrams differ in every
// byte.
func userDimensionDatagram(t *testing.T, payload []byte) []byte {
	t.Helper()
	source := netip.AddrPortFrom(netip.MustParseAddr(reassemblyOrderSourceAddress), reassemblyOrderSourcePort)
	destination := netip.AddrPortFrom(netip.MustParseAddr(reassemblyOrderDestAddress), reassemblyOrderDestPort)
	packet := make([]byte, header.IPv4MinimumSize+header.UDPMinimumSize+len(payload))
	ipHdr := header.IPv4(packet)
	ipHdr.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(packet)),
		ID:          reassemblyOrderIdentification,
		TTL:         64,
		Protocol:    uint8(header.UDPProtocolNumber),
		SrcAddr:     source.Addr(),
		DstAddr:     destination.Addr(),
	})
	udpHdr := header.UDP(ipHdr.Payload())
	udpHdr.Encode(&header.UDPFields{
		SrcPort: source.Port(),
		DstPort: destination.Port(),
		Length:  uint16(header.UDPMinimumSize + len(payload)),
	})
	copy(udpHdr.Payload(), payload)
	pseudoSum := header.PseudoHeaderChecksum(
		header.UDPProtocolNumber,
		ipHdr.SourceAddressSlice(),
		ipHdr.DestinationAddressSlice(),
		udpHdr.Length(),
	)
	udpSum := ^checksum.Checksum(udpHdr.Payload(), udpHdr.CalculateChecksum(pseudoSum))
	if udpSum == 0 {
		udpSum = 0xffff
	}
	udpHdr.SetChecksum(udpSum)
	ipHdr.SetChecksum(0)
	ipHdr.SetChecksum(^ipHdr.CalculateChecksum())
	return packet
}

func waitUserReassembly(t *testing.T, handler *userReassemblyHandler, wantJudged, wantReceived int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		_, received := handler.snapshot()
		users := handler.judgedUsers()
		judged := 0
		for _, user := range users {
			judged += len(handler.judgedByUser(user))
		}
		if judged >= wantJudged && len(received) >= wantReceived {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the handler saw %d judgements and %d datagrams, want %d and %d", judged, len(received), wantJudged, wantReceived)
		}
		time.Sleep(time.Millisecond)
	}
}

// TestGoReassemblyIsolatesUsers interleaves fragments of the same five-tuple and IP ID from two
// users. The reassembly table must keep one entry per (datagram identity + user): with a shared
// entry the fragments would mix and at most one datagram could complete.
func TestGoReassemblyIsolatesUsers(t *testing.T) {
	device, _ := newCapabilityDevice(t, MemoryTunCapabilities{})
	handler := newUserReassemblyHandler()
	wakeupTestStack(t, device, handler)

	payloadAlice := make([]byte, reassemblyOrderPayloadSize)
	payloadBob := make([]byte, reassemblyOrderPayloadSize)
	for index := range payloadAlice {
		payloadAlice[index] = byte(index*7) ^ 0x5a
		payloadBob[index] = byte(index*13) ^ 0xa5
	}
	fragmentsAlice := fragmentReassemblyOrderDatagram(t, userDimensionDatagram(t, payloadAlice))
	fragmentsBob := fragmentReassemblyOrderDatagram(t, userDimensionDatagram(t, payloadBob))

	// Interleave the two users' fragments so both reassembly entries stay active at once.
	for index := 0; index < len(fragmentsAlice) || index < len(fragmentsBob); index++ {
		if index < len(fragmentsAlice) {
			if err := device.WaitWritePacketsWithUser([][]byte{fragmentsAlice[index]}, "alice"); err != nil {
				t.Fatalf("inject alice's fragment %d: %v", index, err)
			}
		}
		if index < len(fragmentsBob) {
			if err := device.WaitWritePacketsWithUser([][]byte{fragmentsBob[index]}, "bob"); err != nil {
				t.Fatalf("inject bob's fragment %d: %v", index, err)
			}
		}
	}

	waitUserReassembly(t, handler, 2, 2)
	aliceJudged := handler.judgedByUser("alice")
	bobJudged := handler.judgedByUser("bob")
	if len(aliceJudged) != 1 || !bytes.Equal(aliceJudged[0], payloadAlice) {
		t.Fatalf("alice's judgement saw %d payloads, want her %d-byte datagram", len(aliceJudged), len(payloadAlice))
	}
	if len(bobJudged) != 1 || !bytes.Equal(bobJudged[0], payloadBob) {
		t.Fatalf("bob's judgement saw %d payloads, want his %d-byte datagram", len(bobJudged), len(payloadBob))
	}
	if users := handler.judgedUsers(); len(users) != 2 || strings.Join(users, ",") != "alice,bob" && strings.Join(users, ",") != "bob,alice" {
		t.Fatalf("judgements were attributed to users %v, want exactly alice and bob", users)
	}
	_, received := handler.snapshot()
	if len(received) != 2 {
		t.Fatalf("the handler received %d datagrams, want 2", len(received))
	}
	var sawAlice, sawBob bool
	for _, datagram := range received {
		sawAlice = sawAlice || bytes.Equal(datagram, payloadAlice)
		sawBob = sawBob || bytes.Equal(datagram, payloadBob)
	}
	if !sawAlice || !sawBob {
		t.Fatal("the handler did not receive both users' complete datagrams")
	}
}

// TestNamedUserPortFlowIsRejectedAndLateReturnIsNotDelivered pins the fail-closed rule for the
// dispatcher's port-forwarding path: a named judgment that asks for a forwarded flow needs a
// return attribution this dispatcher does not have. The request is rejected (an ICMP
// destination-unreachable is written), no flow is installed, and a late reply for the same
// five-tuple is not delivered to any later user.
func TestNamedUserPortFlowIsRejectedAndLateReturnIsNotDelivered(t *testing.T) {
	port := &routedPortStub{}
	writeback := &routedWriteback{headroom: 9}
	handler := &userDimensionHandler{
		verdict: func(string) FlowVerdict {
			return FlowVerdict{
				Action:      ActionFlow,
				Port:        port,
				Destination: netip.MustParseAddrPort("10.0.0.1:443"),
			}
		},
	}
	dispatcher := NewForwardDispatcher(handler, writeback, logger.NOP(), UDPNatOptions{}, 0)
	t.Cleanup(dispatcher.Close)
	stage := dispatcher.NewStage(writeback, nil)
	if dispatcher.natFor(port) == nil {
		t.Fatal("the routed port was not registered")
	}

	source := netip.MustParseAddrPort("10.0.0.2:40000")
	destination := netip.MustParseAddrPort("203.0.113.9:443")
	packet := buildReturnPacket(source, destination, []byte("named-flow"))
	for index, user := range []string{"alice", "bob", "alice"} {
		parsed, ok := parseForwardPacket(packet)
		if !ok {
			t.Fatal("the test packet did not parse")
		}
		// Only the metadata carries the user; DispatchParsed must not let this become anonymous.
		if !stage.DispatchParsed(packet, ForwardFrameMeta{user: user}, &parsed) {
			t.Fatalf("the %q request was not dispatched", user)
		}
		deadline := time.Now().Add(2 * time.Second)
		for {
			stage.access.Lock()
			staged := len(stage.writebackBatch)
			stage.access.Unlock()
			if staged >= index+1 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("the %q request was not rejected", user)
			}
			time.Sleep(time.Millisecond)
		}
	}

	deadline := time.Now().Add(2 * time.Second)
	for {
		handler.access.Lock()
		judged := len(handler.judged)
		handler.access.Unlock()
		if judged == 3 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("named requests were not all judged: judged=%d", judged)
		}
		time.Sleep(time.Millisecond)
	}
	if judged := handler.judgedUsers(); len(judged) != 3 ||
		judged[0] != "alice" || judged[1] != "bob" || judged[2] != "alice" {
		t.Fatalf("named requests were anonymized or misattributed: judged users = %v", judged)
	}

	stage.access.Lock()
	tableEntries := len(stage.table)
	stage.access.Unlock()
	if tableEntries != 0 {
		t.Fatalf("a named request installed %d flow table entries, want 0", tableEntries)
	}
	nat := dispatcher.natFor(port)
	if nat != nil {
		nat.access.Lock()
		mappingCount := len(nat.mappings)
		nat.access.Unlock()
		flowCount := 0
		nat.access.RLock()
		for index := range nat.shards {
			nat.shards[index].access.RLock()
			flowCount += len(nat.shards[index].flows)
			nat.shards[index].access.RUnlock()
		}
		nat.access.RUnlock()
		if mappingCount != 0 || flowCount != 0 {
			t.Fatalf("a named request installed NAT state: mappings=%d flows=%d", mappingCount, flowCount)
		}
	}

	stage.Flush()
	if len(writeback.packets) != 3 {
		t.Fatalf("writeback received %d packets, want 3 rejections", len(writeback.packets))
	}
	for index, written := range writeback.packets {
		if len(written) < writeback.headroom+header.IPv4MinimumSize {
			t.Fatalf("rejection %d is too short: %d bytes", index, len(written))
		}
		ipHdr := header.IPv4(written[writeback.headroom:])
		if !ipHdr.IsValid(len(written)-writeback.headroom) || ipHdr.TransportProtocol() != header.ICMPv4ProtocolNumber {
			t.Fatalf("rejection %d is not an ICMP error", index)
		}
		icmpHdr := header.ICMPv4(ipHdr.Payload())
		if icmpHdr.Type() != header.ICMPv4DstUnreachable {
			t.Fatalf("rejection %d has ICMP type %d, want destination unreachable", index, icmpHdr.Type())
		}
	}

	late := buildReturnPacket(destination, source, []byte("late-reply"))
	if stage.ReturnParsed(late, ForwardFrameMeta{}, nil) {
		t.Fatal("a late reply was consumed although no named flow may exist")
	}
	if stage.ReturnParsed(late, ForwardFrameMeta{user: "alice"}, nil) {
		t.Fatal("a late reply with named metadata was consumed")
	}
	if len(writeback.packets) != 3 {
		t.Fatalf("the late reply was delivered to a user: writeback now has %d packets", len(writeback.packets))
	}
}

// TestReturnParsedNamedUserDoesNotConsumeAnonymousFlow pins the other half of the fail-closed
// rule: a named return must not fall back to an anonymous flow with the same tuple, and a named
// fragment must not seed the anonymous fragment table.
func TestReturnParsedNamedUserDoesNotConsumeAnonymousFlow(t *testing.T) {
	port := &routedPortStub{}
	writeback := &routedWriteback{headroom: 9}
	dispatcher := NewForwardDispatcher(nil, writeback, logger.NOP(), UDPNatOptions{}, 0)
	t.Cleanup(dispatcher.Close)
	stage := dispatcher.NewStage(writeback, nil)
	if dispatcher.natFor(port) == nil {
		t.Fatal("the routed port was not registered")
	}

	client := netip.MustParseAddrPort("10.0.0.2:40000")
	destination := netip.MustParseAddrPort("203.0.113.9:443")
	request := buildReturnPacket(client, destination, []byte("anonymous-flow"))
	parsed, ok := parseForwardPacket(request)
	if !ok {
		t.Fatal("the test packet did not parse")
	}
	verdict := FlowVerdict{
		Action:      ActionFlow,
		Port:        port,
		Destination: netip.MustParseAddrPort("10.0.0.1:443"),
	}
	stage.access.Lock()
	installed := stage.install(parsed.flowKey(), &parsed, request, nil, verdict, dispatcher.now())
	stage.access.Unlock()
	if !installed {
		t.Fatal("the anonymous flow was not installed")
	}
	stage.Flush()
	stage.access.Lock()
	entry := stage.table[parsed.flowKey()]
	stage.access.Unlock()
	if entry == nil || entry.flow == nil {
		t.Fatal("the anonymous flow is missing from the stage table")
	}
	selector := entry.flow.forwardRule.sourcePort
	portAddress, _ := port.PortAddresses()
	reply := buildReturnPacket(
		netip.MustParseAddrPort("10.0.0.1:443"),
		netip.AddrPortFrom(portAddress, selector),
		[]byte("anonymous-reply-payload-long-enough-to-fragment"),
	)

	fragments, fragmented := fragmentIPv4Packet(header.IPv4(reply), 48)
	if !fragmented || len(fragments) < 2 {
		t.Fatalf("the test reply did not fragment: %d fragments", len(fragments))
	}
	if stage.ReturnParsed(fragments[0], ForwardFrameMeta{user: "alice"}, nil) {
		t.Fatal("a named first fragment was consumed")
	}
	returnPath := dispatcher.routedPort.Load()
	if returnPath == nil {
		t.Fatal("the routed return path is missing")
	}
	returnPath.fragments.access.Lock()
	fragmentEntries := len(returnPath.fragments.entries)
	returnPath.fragments.access.Unlock()
	if fragmentEntries != 0 {
		t.Fatalf("a named fragment seeded %d anonymous fragment entries", fragmentEntries)
	}
	if stage.ReturnParsed(fragments[1], ForwardFrameMeta{}, nil) {
		t.Fatal("a later anonymous fragment matched the named fragment's identity")
	}
	if len(writeback.packets) != 0 {
		t.Fatalf("named fragments reached the anonymous writeback: %d packets", len(writeback.packets))
	}

	if stage.ReturnParsed(reply, ForwardFrameMeta{user: "alice"}, nil) {
		t.Fatal("a named return consumed the anonymous flow")
	}
	if len(writeback.packets) != 0 {
		t.Fatalf("a named return reached the anonymous writeback: %d packets", len(writeback.packets))
	}
	if !stage.ReturnParsed(reply, ForwardFrameMeta{}, nil) {
		t.Fatal("the anonymous return was not consumed")
	}
	if len(writeback.packets) != 1 {
		t.Fatalf("the anonymous return wrote %d packets, want 1", len(writeback.packets))
	}
}

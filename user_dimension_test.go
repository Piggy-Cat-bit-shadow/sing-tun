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
		nat.newPacket([][]byte{[]byte("payload")}, source, destination, nil, user)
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

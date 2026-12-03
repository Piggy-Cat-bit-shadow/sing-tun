package tun

// Three defects found by the upstream-difference ledger and the sniff/stack audit. Each one is a
// case where a timeout or an error path was borrowed from a different mechanism and then behaved as
// if it were the right one.

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// # 1. The DNS address derivation must not index an absent family
//
// An IPv4-only tunnel whose prefix is a /31 or /32 has no address after it and no IPv6 fallback.
// The derivation formatted its error with Inet6Address[0] regardless, which panicked during tunnel
// startup: a configuration mistake reported as a crash. The shape is a normal error now.
func TestInet4DNSAddressWithoutAnIPv6FallbackIsAnError(t *testing.T) {
	options := &Options{
		Inet4Address: []netip.Prefix{netip.MustParsePrefix("10.0.0.1/32")},
	}

	addresses, err := options.Inet4DNSAddress()

	if err == nil {
		t.Fatal("a /32 IPv4 prefix with no IPv6 fallback cannot derive a DNS address")
	}
	if addresses != nil {
		t.Fatalf("a failed derivation returned addresses: %v", addresses)
	}
}

// Every shape that CAN name an address keeps working.
func TestInet4DNSAddressKeepsEveryDerivableShape(t *testing.T) {
	testCases := []struct {
		name    string
		options *Options
		want    netip.Addr
	}{
		{"successor", &Options{Inet4Address: []netip.Prefix{netip.MustParsePrefix("10.0.0.1/30")}}, netip.MustParseAddr("10.0.0.2")},
		{"explicit", &Options{
			Inet4Address: []netip.Prefix{netip.MustParsePrefix("10.0.0.1/32")},
			DNSAddress:   []netip.Addr{netip.MustParseAddr("10.0.0.53")},
		}, netip.MustParseAddr("10.0.0.53")},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			addresses, err := testCase.options.Inet4DNSAddress()
			if err != nil {
				t.Fatal(err)
			}
			if len(addresses) != 1 || addresses[0] != testCase.want {
				t.Fatalf("got %v, want [%v]", addresses, testCase.want)
			}
		})
	}
}

// An IPv6 prefix with a successor is the documented fallback: no IPv4 DNS address is derived, and
// that is not an error.
func TestInet4DNSAddressFallsBackToIPv6(t *testing.T) {
	options := &Options{
		Inet4Address: []netip.Prefix{netip.MustParsePrefix("10.0.0.1/32")},
		Inet6Address: []netip.Prefix{netip.MustParsePrefix("fdfe:dcba:9876::1/126")},
	}

	addresses, err := options.Inet4DNSAddress()
	if err != nil {
		t.Fatal("an IPv6 prefix with a successor is a usable fallback: ", err)
	}
	if addresses != nil {
		t.Fatalf("the IPv4 derivation returned %v; the IPv6 address is derived separately", addresses)
	}
}

// # 2. A TCP mapping must outlive the silent periods of a healthy connection
//
// The system stack built its TCP NATs with the UDP timeout (five minutes by default), so an SSH
// session between commands, a pooled database connection or a long poll lost its mapping while the
// connection was still alive. The next packet was then classified as a new flow.
func TestTCPNatKeepsALiveSessionPastTheUDPTimeout(t *testing.T) {
	nat := newTCPNatWithTimeout(t, tcpNATIdleTimeout)
	source, destination := tcpNatTestAddrs()

	port := nat.Lookup(source, destination, header.TCPFlagSyn)
	if port == 0 {
		t.Fatal("no NAT port allocated for a new session")
	}
	ageTCPSession(nat, port, defaultUDPTimeout+time.Minute)
	nat.checkTimeout()

	nat.portAccess.RLock()
	session := nat.portMap[port]
	nat.portAccess.RUnlock()
	if session == nil {
		t.Fatal("a live TCP session idle for the UDP timeout lost its mapping")
	}
}

// The long timeout is a safety net, not a promise: an abandoned half-open entry is still reaped.
func TestTCPNatStillReapsAnAbandonedSession(t *testing.T) {
	nat := newTCPNatWithTimeout(t, tcpNATIdleTimeout)
	source, destination := tcpNatTestAddrs()

	port := nat.Lookup(source, destination, header.TCPFlagSyn)
	if port == 0 {
		t.Fatal("no NAT port allocated for a new session")
	}
	ageTCPSession(nat, port, tcpNATIdleTimeout+time.Minute)
	nat.checkTimeout()

	nat.portAccess.RLock()
	session := nat.portMap[port]
	nat.portAccess.RUnlock()
	if session != nil {
		t.Fatal("an abandoned TCP session outlived the safety-net timeout")
	}
}

// The system stack must pass the TCP timeout, not the UDP one. This is the assertion that would
// have caught the original call site; it is a constant check because the call site itself needs a
// live TUN to reach.
func TestTCPNatTimeoutIsNotTheUDPTimeout(t *testing.T) {
	if newSystemTCPNat(context.Background()).timeout != tcpNATIdleTimeout {
		t.Fatal("the system stack built its TCP NAT with the wrong timeout")
	}
	if tcpNATIdleTimeout <= 4*defaultUDPTimeout {
		t.Fatalf("tcpNATIdleTimeout = %v; a TCP mapping must outlive ordinary silent periods, and "+
			"the UDP timeout (%v) is what used to kill it", tcpNATIdleTimeout, defaultUDPTimeout)
	}
}

// # 3. Replies count as traffic on the session
//
// The lifetime was refreshed only on egress, so a download or a media stream - which pushes almost
// nothing upstream for the length of the transfer - expired its own mapping mid-stream.
type replyCapturingHandler struct {
	conns chan *UDPNatConn
}

func newReplyCapturingHandler() *replyCapturingHandler {
	return &replyCapturingHandler{conns: make(chan *UDPNatConn, 4)}
}

func (h *replyCapturingHandler) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	natConn, isNatConn := conn.(*UDPNatConn)
	if isNatConn {
		h.conns <- natConn
	}
	<-ctx.Done()
}

func (h *replyCapturingHandler) next(t *testing.T) *UDPNatConn {
	t.Helper()
	select {
	case conn := <-h.conns:
		return conn
	case <-time.After(2 * time.Second):
		t.Fatal("the handler was never given the connection")
		return nil
	}
}

func (h *replyCapturingHandler) waitContextDone(t *testing.T, message string) {
	t.Helper()
	select {
	case <-time.After(2 * time.Second):
		t.Fatal(message)
	case <-time.After(0):
	}
}

// newReplyTestNAT is newTestNAT with the reply-capturing handler this file needs.
func newReplyTestNAT(t *testing.T, handler *replyCapturingHandler, timeout time.Duration) *UDPNat {
	t.Helper()
	nat := NewUDPNat(UDPNatOptions{
		Handler: handler,
		Timeout: timeout,
		MaxSize: 8,
		Prepare: func(source, destination M.Socksaddr, userData any) (bool, context.Context, N.PacketWriter, N.CloseHandlerFunc) {
			return true, context.Background(), discardingWriter{}, nil
		},
	})
	if err := nat.Start(); err != nil {
		t.Fatal("start: ", err)
	}
	t.Cleanup(func() { _ = nat.Close() })
	return nat
}

func TestUDPNatRepliesKeepTheSessionAlive(t *testing.T) {
	handler := newReplyCapturingHandler()
	nat := newReplyTestNAT(t, handler, 250*time.Millisecond)
	source, destination := testFlow(23456)
	nat.NewPacket([][]byte{[]byte("request")}, source, destination, nil)
	conn := handler.next(t)

	// A download: the server keeps sending, the client says nothing after the request. The session
	// must not expire while replies flow.
	for range 6 {
		time.Sleep(100 * time.Millisecond)
		reply := buf.NewSize(1)
		reply.Write([]byte("x"))
		if err := conn.WritePacket(reply, destination); err != nil {
			t.Fatal("reply write failed: ", err)
		}
	}
	// Still the same session: a new packet must not create a second handler.
	nat.NewPacket([][]byte{[]byte("next")}, source, destination, nil)
	select {
	case <-handler.conns:
		t.Fatal("the session expired while replies were arriving: a second handler was created")
	case <-time.After(150 * time.Millisecond):
	}
}

// The control: with no replies at all the same flow does expire, so the test above is measuring the
// refresh and not a timeout that never fires.
func TestUDPNatExpiresASessionWithNoTrafficEitherWay(t *testing.T) {
	handler := newReplyCapturingHandler()
	nat := newReplyTestNAT(t, handler, 250*time.Millisecond)
	source, destination := testFlow(23457)
	nat.NewPacket([][]byte{[]byte("request")}, source, destination, nil)
	_ = handler.next(t)

	time.Sleep(400 * time.Millisecond)
	nat.PurgeExpired()
	nat.NewPacket([][]byte{[]byte("next")}, source, destination, nil)
	select {
	case <-handler.conns:
	case <-time.After(2 * time.Second):
		t.Fatal("the idle session never expired, so the reply test proves nothing")
	}
}

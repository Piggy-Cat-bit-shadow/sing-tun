package tun

// Extra controls for SPEC 205: a deferred FIN at a closed window and an unread
// receive tail must surface the same zero-window timeout without losing the
// bytes already accepted from the peer.

import (
	"bytes"
	"errors"
	"net/netip"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing-tun/gtcpip/header"
)

func TestGoPersistFinPendingVanishedPeer(t *testing.T) {
	setPersistProbeLimit(t, 2)
	peer := newContinuityPeer(t)
	conn := peer.establish(t)
	client := netip.MustParseAddrPort(continuityClient)
	server := netip.MustParseAddrPort(continuityServer)
	peer.writePacket(t, continuityTCPPacket(t, client, server, 1001, conn.sendISN+1,
		header.TCPFlagAck, 0, nil))
	time.Sleep(100 * time.Millisecond)
	if err := conn.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}
	if err := conn.SetReadDeadline(time.Now().Add(30 * time.Second)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, syscall.ETIMEDOUT) {
		t.Fatalf("read after a vanished peer with a deferred FIN: %v, want ETIMEDOUT", err)
	}
}

func TestGoPersistGiveUpKeepsReceivedTailThenTimesOut(t *testing.T) {
	setPersistProbeLimit(t, 2)
	peer := newContinuityPeer(t)
	conn := peer.establish(t)
	client := netip.MustParseAddrPort(continuityClient)
	server := netip.MustParseAddrPort(continuityServer)
	payload := continuityPayload(512, 43205)
	peer.writePacket(t, continuityTCPPacket(t, client, server, 1001, conn.sendISN+1,
		header.TCPFlagAck|header.TCPFlagPsh, 0, payload))
	wantReceived := uint64(1 + len(payload))
	deadline := time.Now().Add(3 * time.Second)
	for conn.receiveNextAck.Load() < wantReceived {
		if time.Now().After(deadline) {
			t.Fatalf("peer payload was not accepted: receiveNextAck=%d want=%d",
				conn.receiveNextAck.Load(), wantReceived)
		}
		time.Sleep(time.Millisecond)
	}
	if err := conn.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}
	if err := conn.SetReadDeadline(time.Now().Add(30 * time.Second)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	buf := make([]byte, len(payload)+16)
	n, err := conn.Read(buf)
	if err != nil || n != len(payload) || !bytes.Equal(buf[:n], payload) {
		t.Fatalf("received tail after persist give-up: n=%d err=%v", n, err)
	}
	n, err = conn.Read(buf)
	if n != 0 || !errors.Is(err, syscall.ETIMEDOUT) {
		t.Fatalf("read after the delivered tail: n=%d err=%v, want 0,ETIMEDOUT", n, err)
	}
}

package tun

import (
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-tun/gtcpip/header"
)

// TestRound24FINAtReceiveWindowEdgeAcknowledgesOurFIN fills the Go stack's receive window
// exactly and delivers the peer FIN piggybacked on the last in-window data segment. The FIN
// occupies sequence space, so receiveNext ends one past the advertised right edge. A pure ACK
// for the FIN we send afterwards is then outside the (stale) edge while its sequence number is
// exactly RCV.NXT; RFC 9293 requires a zero-window receiver to accept such ACKs.
func TestRound24FINAtReceiveWindowEdgeAcknowledgesOurFIN(t *testing.T) {
	peer := newContinuityPeer(t)
	conn := peer.establish(t)
	client := netip.MustParseAddrPort(continuityClient)
	server := netip.MustParseAddrPort(continuityServer)
	const clientISN = 1000
	window := uint32(conn.receiveCapacity)
	if window != 65535 {
		t.Fatalf("unexpected receive capacity %d", window)
	}
	serverAck := conn.sendISN + 1
	// First part of the stream fills all but the last hundred bytes of the window.
	first := continuityPayload(int(window)-100, 0x24)
	peer.writePacket(t, continuityTCPPacket(t, client, server, clientISN+1, serverAck, header.TCPFlagAck|header.TCPFlagPsh, 65535, first))
	// The last hundred bytes and the FIN arrive in the same segment, ending exactly at the
	// advertised right edge.
	last := continuityPayload(100, 0x25)
	peer.writePacket(t, continuityTCPPacket(t, client, server, clientISN+1+uint32(len(first)), serverAck, header.TCPFlagAck|header.TCPFlagPsh|header.TCPFlagFin, 65535, last))
	// Wait until the receive side has accepted the FIN: CloseWrite sends our FIN only on the
	// established/close-wait state machine, and we can see it on the wire.
	deadline := time.Now().Add(3 * time.Second)
	for {
		conn.access.Lock()
		finReceived := conn.finReceived
		conn.access.Unlock()
		if finReceived {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the peer FIN piggybacked at the receive-window edge was not accepted")
		}
		time.Sleep(time.Millisecond)
	}
	if err := conn.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}
	// Wait for our FIN to appear and take its sequence number.
	var finSeq uint32
	waitUntil := time.Now().Add(3 * time.Second)
	for finSeq == 0 {
		select {
		case packet := <-peer.outbound:
			parsed, ok := parseForwardPacket(packet)
			if !ok || parsed.protocol != uint8(header.TCPProtocolNumber) {
				continue
			}
			tcp := header.TCP(parsed.transport)
			if tcp.Flags()&header.TCPFlagFin != 0 {
				finSeq = tcp.SequenceNumber()
			}
		case <-time.After(time.Until(waitUntil)):
			t.Fatal("our FIN was never sent")
		}
	}
	// The peer acknowledges our FIN. Its own sequence number is RCV.NXT: one past the FIN it
	// sent at the right window edge.
	peerNext := uint32(clientISN + 1 + window + 1)
	peer.writePacket(t, continuityTCPPacket(t, client, server, peerNext, finSeq+1, header.TCPFlagAck, 65535, nil))
	select {
	case <-conn.finAckedSignal:
	case <-time.After(500 * time.Millisecond):
		t.Fatalf("ACK of our FIN (seq=%d == RCV.NXT, zero window) was rejected; finAcked never became true", peerNext)
	}
}

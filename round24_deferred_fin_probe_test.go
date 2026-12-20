package tun

import (
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-tun/gtcpip/header"
)

// TestRound24DeferredFINAtZeroWindowArmsPersist closes the write side while the peer has
// advertised a zero receive window. The FIN cannot be sent (it occupies sequence space past the
// window), so the connection has to keep probing with the zero-window persist timer: without a
// probe a lost window update from the peer is never noticed and the FIN waits forever.
func TestRound24DeferredFINAtZeroWindowArmsPersist(t *testing.T) {
	peer := newContinuityPeer(t)
	conn := peer.establish(t)
	client := netip.MustParseAddrPort(continuityClient)
	server := netip.MustParseAddrPort(continuityServer)
	serverAck := conn.sendISN + 1
	// The peer shuts its receive window with a pure ACK. Nothing is outstanding on the Go
	// side, so there is no retransmission timer to fall back on.
	peer.writePacket(t, continuityTCPPacket(t, client, server, 1001, serverAck, header.TCPFlagAck, 0, nil))
	time.Sleep(100 * time.Millisecond)
	if err := conn.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}
	// A zero-window probe is a pure ACK at SND.UNA-1, which is the initial sequence number
	// here because nothing has been sent yet. Waiting 1.5s covers the 300ms floor RTO and the
	// first persist backoff.
	deadline := time.NewTimer(1500 * time.Millisecond)
	defer deadline.Stop()
	for {
		select {
		case packet := <-peer.outbound:
			parsed, ok := parseForwardPacket(packet)
			if !ok || parsed.protocol != uint8(header.TCPProtocolNumber) {
				continue
			}
			tcp := header.TCP(parsed.transport)
			if tcp.Flags() == header.TCPFlagAck && tcp.SequenceNumber() == conn.sendISN {
				return
			}
		case <-deadline.C:
			t.Fatal("no zero-window probe was sent for a FIN deferred at a closed receive window")
		}
	}
}

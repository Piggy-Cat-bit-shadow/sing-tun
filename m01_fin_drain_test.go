package tun

import (
	"bytes"
	"errors"
	"io"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-tun/gtcpip/header"
)

// TestM01FinDrainDeliversReceivedTailBeforeEOF drives the real in-memory Go
// stack through a bidirectional FIN with an unread payload. A peer FIN moves
// the flow to CloseWait; acknowledging the local FIN detaches it as FinLinger
// while the already-received payload is still queued. The reader must receive
// exactly that tail, then observe EOF, and only then may reclaim release the
// connection and its slabs.
func TestM01FinDrainDeliversReceivedTailBeforeEOF(t *testing.T) {
	peer := newReaperPeer(t)
	conn := peer.establishOn(t, 43100)
	client := netip.AddrPortFrom(netip.MustParseAddr("172.19.0.2"), 43100)
	server := netip.MustParseAddrPort(continuityServer)
	payload := continuityPayload(512, 43100)
	peer.writePacket(t, continuityTCPPacket(t, client, server, 1001, conn.sendISN+1,
		header.TCPFlagAck|header.TCPFlagPsh|header.TCPFlagFin, 65535, payload))
	wantReceived := uint64(1 + len(payload) + 1)
	deadline := time.Now().Add(3 * time.Second)
	for {
		conn.access.Lock()
		finReceived := conn.finReceived
		conn.access.Unlock()
		if finReceived && conn.receiveNextAck.Load() == wantReceived {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("peer payload+FIN was not accepted: finReceived=%v receiveNextAck=%d want=%d",
				finReceived, conn.receiveNextAck.Load(), wantReceived)
		}
		time.Sleep(time.Millisecond)
	}
	if err := conn.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}
	localFin := peer.waitTCP(t, header.TCPFlagFin|header.TCPFlagAck, 3*time.Second)
	peer.writePacket(t, continuityTCPPacket(t, client, server, 1001+uint32(len(payload))+1,
		localFin.SequenceNumber()+1, header.TCPFlagAck, 65535, nil))
	deadline = time.Now().Add(3 * time.Second)
	for {
		conn.access.Lock()
		dead, draining := conn.dead, conn.drainable
		conn.access.Unlock()
		if dead && draining {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("final ACK did not detach the flow as FinLinger: dead=%v drainable=%v", dead, draining)
		}
		time.Sleep(time.Millisecond)
	}
	if goConnReleased(conn) {
		t.Fatal("FinLinger reclaimed the connection before its unread tail was delivered")
	}
	tail := make([]byte, len(payload)+16)
	n, err := conn.Read(tail)
	if err != nil || n != len(payload) {
		t.Fatalf("draining FIN tail: n=%d err=%v, want %d bytes and nil", n, err, len(payload))
	}
	if !bytes.Equal(tail[:n], payload) {
		t.Fatal("FIN drain returned corrupted tail bytes")
	}
	n, err = conn.Read(tail)
	if n != 0 || err != io.EOF {
		t.Fatalf("Read after FIN tail: n=%d err=%v, want 0,io.EOF", n, err)
	}
	if !waitGoConnReleased(conn, 3*time.Second) {
		t.Fatal("FinLinger connection was not reclaimed after its tail was drained")
	}
	if held := conn.receiveChain.held.Load(); held != 0 {
		t.Fatalf("FinLinger connection still holds %d receive slabs after reclaim", held)
	}
}

// A reset arriving after the peer's FIN must not override the bytes already
// received before it. The flow becomes drainable because FIN was seen; Read
// must skip the stored reset error while that tail remains, deliver it, and
// then surface the terminal reset error rather than losing data to the error
// short-circuit or hiding the reset behind EOF forever. A genuine graceful FIN
// (no stored error) still yields clean EOF after its tail, as the test above pins.
func TestM01FinTailSurvivesTrailingResetAndSurfacesError(t *testing.T) {
	peer := newReaperPeer(t)
	conn := peer.establishOn(t, 43101)
	client := netip.AddrPortFrom(netip.MustParseAddr("172.19.0.2"), 43101)
	server := netip.MustParseAddrPort(continuityServer)
	payload := continuityPayload(400, 43101)
	peer.writePacket(t, continuityTCPPacket(t, client, server, 1001, conn.sendISN+1,
		header.TCPFlagAck|header.TCPFlagPsh|header.TCPFlagFin, 65535, payload))
	deadline := time.Now().Add(3 * time.Second)
	for {
		conn.access.Lock()
		finReceived := conn.finReceived
		conn.access.Unlock()
		if finReceived && conn.receiveNextAck.Load() == uint64(1+len(payload)+1) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("peer payload+FIN was not accepted: finReceived=%v receiveNextAck=%d", finReceived, conn.receiveNextAck.Load())
		}
		time.Sleep(time.Millisecond)
	}
	peer.writePacket(t, continuityTCPPacket(t, client, server, 1001+uint32(len(payload))+1,
		conn.sendISN+1, header.TCPFlagRst|header.TCPFlagAck, 0, nil))
	deadline = time.Now().Add(3 * time.Second)
	for {
		conn.access.Lock()
		dead, draining := conn.dead, conn.drainable
		conn.access.Unlock()
		if dead {
			if !draining {
				t.Fatal("FIN-received flow with unread tail was not marked drainable after the trailing reset")
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("trailing reset did not detach the flow")
		}
		time.Sleep(time.Millisecond)
	}
	tail := make([]byte, len(payload)+16)
	n, err := conn.Read(tail)
	if err != nil || n != len(payload) {
		t.Fatalf("reading FIN tail after trailing reset: n=%d err=%v, want %d bytes and nil", n, err, len(payload))
	}
	if !bytes.Equal(tail[:n], payload) {
		t.Fatal("tail after FIN+reset was corrupted")
	}
	n, err = conn.Read(tail)
	if n != 0 || !errors.Is(err, errGoReset) {
		t.Fatalf("Read after FIN+reset tail: n=%d err=%v, want 0,errGoReset", n, err)
	}
	if !waitGoConnReleased(conn, 3*time.Second) {
		t.Fatal("FIN+reset flow was not reclaimed after draining its tail")
	}
}

// A peer that resets after its FIN with no queued tail must also surface the
// stored terminal error on the next Read. This is the route half-close
// observer's shape: it has already read EOF for the upload direction, so the
// reset is only visible if a later Read stops reporting EOF.
func TestM01FinThenResetWithoutTailSurfacesError(t *testing.T) {
	peer := newReaperPeer(t)
	conn := peer.establishOn(t, 43102)
	client := netip.AddrPortFrom(netip.MustParseAddr("172.19.0.2"), 43102)
	server := netip.MustParseAddrPort(continuityServer)
	peer.writePacket(t, continuityTCPPacket(t, client, server, 1001, conn.sendISN+1,
		header.TCPFlagAck|header.TCPFlagFin, 65535, nil))
	deadline := time.Now().Add(3 * time.Second)
	for {
		conn.access.Lock()
		finReceived := conn.finReceived
		conn.access.Unlock()
		if finReceived && conn.receiveNextAck.Load() == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("peer FIN was not accepted: finReceived=%v receiveNextAck=%d", finReceived, conn.receiveNextAck.Load())
		}
		time.Sleep(time.Millisecond)
	}
	peer.writePacket(t, continuityTCPPacket(t, client, server, 1002,
		conn.sendISN+1, header.TCPFlagRst|header.TCPFlagAck, 0, nil))
	deadline = time.Now().Add(3 * time.Second)
	for {
		conn.access.Lock()
		dead := conn.dead
		conn.access.Unlock()
		if dead {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("trailing reset did not detach the flow")
		}
		time.Sleep(time.Millisecond)
	}
	if _, err := conn.Read(make([]byte, 16)); !errors.Is(err, errGoReset) {
		t.Fatalf("Read after FIN then reset: err=%v, want errGoReset", err)
	}
	if !waitGoConnReleased(conn, 3*time.Second) {
		t.Fatal("FIN then reset flow was not reclaimed")
	}
}

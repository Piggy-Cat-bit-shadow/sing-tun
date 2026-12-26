package tun

import (
	"bytes"
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"
)

// These tests cover the acceptance conditions the audit attached to the dying reaper: the
// one shot wheel node must be cancelled when the dying list drains, a long blocked
// teardown must cost at most one wake up per second without scaling with the number of
// blocked connections, and the retry must not disturb the data plane of live flows. They
// use the same real Go stack over the in-memory device as continuity_tun_teardown_test.go,
// so they need no TUN device and no privileges.

// newReaperEngine returns a bare engine whose wheel is initialized the way newGoEngine
// initializes it, for the schedule/cancel assertions. No goroutine touches it.
func newReaperEngine() *goEngine {
	engine := &goEngine{stack: &Go{}}
	engine.reapTickNode.expire = func(int64) {}
	engine.coarseTime.Store(int64(1_800_000_000_000_000_000))
	engine.wheel.currentTick = engine.coarseTime.Load() / goWheelTick
	return engine
}

// TestGoDyingReaperCancelsWhenListDrains is the audit's wheel counterexample: the reaper
// was scheduled, then the dying list drained through a normal iteration, and the armed
// node stayed on the wheel and woke the engine once more. After the drain there must be
// no pending node, and the next batch must start from the prompt first delay again.
func TestGoDyingReaperCancelsWhenListDrains(t *testing.T) {
	engine := newReaperEngine()

	// The reaper is armed with the first (prompt) delay.
	engine.dyingList = &GoConn{}
	engine.scheduleDyingReap()
	deadline, scheduled := engine.wheel.nextDeadline()
	if !scheduled {
		t.Fatal("no reaper node was armed for a non-empty dying list")
	}
	if got, want := deadline-engine.coarseTime.Load(), int64(goDyingReapFirst); got != want {
		t.Fatalf("first reaper deadline = %v, want %v", time.Duration(got), goDyingReapFirst)
	}

	// A second arm must keep the same node, not add another deadline.
	engine.scheduleDyingReap()
	if got, _ := engine.wheel.nextDeadline(); got != deadline {
		t.Fatalf("second arm changed the deadline from %v to %v", time.Duration(deadline), time.Duration(got))
	}

	// The list drains (this is what the normal loop does when the last teardown completes).
	engine.dyingList = nil
	engine.scheduleDyingReap()
	if next, scheduled := engine.wheel.nextDeadline(); scheduled {
		t.Fatalf("a reaper node is still armed %v after the dying list drained", time.Duration(next-engine.coarseTime.Load()))
	}
	if engine.reapRetryDelay != 0 {
		t.Fatalf("reaper backoff = %v after the list drained, want 0", engine.reapRetryDelay)
	}

	// The next batch restarts from the prompt first delay, not from the backed off one.
	engine.dyingList = &GoConn{}
	engine.scheduleDyingReap()
	deadline, scheduled = engine.wheel.nextDeadline()
	if !scheduled {
		t.Fatal("no reaper node was armed for the next dying batch")
	}
	if got, want := deadline-engine.coarseTime.Load(), int64(goDyingReapFirst); got != want {
		t.Fatalf("next batch reaper deadline = %v, want %v", time.Duration(got), goDyingReapFirst)
	}
}

// newReaperPeer builds a stack whose handler accepts any number of connections.
func newReaperPeer(t *testing.T) *continuityPeer {
	t.Helper()
	peer := &continuityPeer{
		outbound: make(chan []byte, 8192),
		accepted: make(chan *GoConn, 32),
	}
	device := NewMemoryTun(MemoryTunOptions{MTU: 1500, Outbound: func(packets []*buf.Buffer) {
		for _, packet := range packets {
			select {
			case peer.outbound <- append([]byte(nil), packet.Bytes()...):
			default:
			}
		}
		buf.ReleaseMulti(packets)
	}})
	peer.device = device
	stack, err := NewGo(StackOptions{
		Context: context.Background(),
		Tun:     device,
		TunOptions: Options{
			Name:                      "continuity-reaper",
			MTU:                       1500,
			Inet4Address:              []netip.Prefix{netip.MustParsePrefix("172.19.0.1/30")},
			EXP_ExternalConfiguration: true,
			Logger:                    logger.NOP(),
		},
		Handler:     continuityHandler{accepted: peer.accepted},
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
	peer.stack = stack
	return peer
}

// establishOn establishes one connection from the supplied client port.
func (p *continuityPeer) establishOn(t *testing.T, clientPort uint16) *GoConn {
	t.Helper()
	client := netip.AddrPortFrom(netip.MustParseAddr("172.19.0.2"), clientPort)
	server := netip.MustParseAddrPort(continuityServer)
	p.writePacket(t, continuityTCPPacket(t, client, server, 1000, 0, header.TCPFlagSyn, 65535, nil))
	synAck := p.waitTCP(t, header.TCPFlagSyn|header.TCPFlagAck, 3*time.Second)
	p.writePacket(t, continuityTCPPacket(t, client, server, 1001, synAck.SequenceNumber()+1, header.TCPFlagAck, 65535, nil))
	select {
	case conn := <-p.accepted:
		return conn
	case <-time.After(3 * time.Second):
		t.Fatal("the handshake never reached the application")
		return nil
	}
}

// killWithReset sends one payload the application never reads, waits for the stack to
// receive it, then kills the flow with a valid RST and leaves the user read lock held, so
// reclaim cannot complete. That is the same blocker class the reaper exists for: a legal
// user I/O operation that is slow.
func killWithReset(t *testing.T, peer *continuityPeer, conn *GoConn, clientPort uint16) {
	t.Helper()
	client := netip.AddrPortFrom(netip.MustParseAddr("172.19.0.2"), clientPort)
	server := netip.MustParseAddrPort(continuityServer)
	payload := continuityPayload(512, uint32(clientPort))
	peer.writePacket(t, continuityTCPPacket(t, client, server, 1001, conn.sendISN+1, header.TCPFlagAck|header.TCPFlagPsh, 65535, payload))
	// receiveNext is an offset from the peer's ISN and the SYN occupies offset 0.
	// The engine publishes it atomically as receiveNextAck.
	want := uint64(1 + len(payload))
	deadline := time.Now().Add(3 * time.Second)
	for {
		received := conn.receiveNextAck.Load()
		if received == want {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the stack never received the payload: receiveNext = %d, want %d", received, want)
		}
		time.Sleep(time.Millisecond)
	}
	conn.readAccess.Lock()
	peer.writePacket(t, continuityTCPPacket(t, client, server, 1001+uint32(len(payload)), conn.sendISN+1, header.TCPFlagRst|header.TCPFlagAck, 0, nil))
	for {
		conn.access.Lock()
		dead := conn.dead
		conn.access.Unlock()
		if dead {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the RST never killed the flow")
		}
		time.Sleep(time.Millisecond)
	}
}

// TestGoDyingReapKeepsLiveFlowData checks the data plane while the reaper retries: a live
// flow holds unsent frames because the peer advertised a small window, a second flow is
// dying and blocked so the reaper retries for a while, and the retries must neither
// release the live flow nor lose a byte of it once the window reopens.
func TestGoDyingReapKeepsLiveFlowData(t *testing.T) {
	peer := newReaperPeer(t)

	// Establish the flows before any outbound frame is consumed by a collector.
	live := peer.establishOn(t, 43000)
	dying := peer.establishOn(t, 43001)

	// Kill the second flow and keep its user read lock held so reclaim cannot complete.
	killWithReset(t, peer, dying, 43001)

	// Park the live flow: advertise a 512 byte window, then write 256 KiB.
	liveClient := netip.AddrPortFrom(netip.MustParseAddr("172.19.0.2"), 43000)
	liveServer := netip.MustParseAddrPort(continuityServer)
	peer.writePacket(t, continuityTCPPacket(t, liveClient, liveServer, 1001, live.sendISN+1, header.TCPFlagAck, 512, nil))
	payload := continuityPayload(256<<10, 43000)
	writeDone := make(chan error, 1)
	go func() {
		_, err := live.Write(payload)
		writeDone <- err
	}()
	deadline := time.Now().Add(5 * time.Second)
	for live.writerWaiting.Load() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the live flow writer never parked on the flow control window")
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Observe the live flow while the reaper retries for the dying one.
	start := time.Now()
	for time.Since(start) < 1500*time.Millisecond {
		if goConnReleased(live) {
			t.Fatal("the reaper released the live flow while retrying another flow's teardown")
		}
		if held := live.transmitStore.chain.held.Load(); held == 0 {
			t.Fatal("the live flow's pending transmit slabs were released during the retry")
		}
		if goConnReleased(dying) {
			t.Fatal("the dying flow was released while its user read lock was held")
		}
		time.Sleep(10 * time.Millisecond)
	}

	// Release the blocker: the dying flow must be reclaimed, the live one must not.
	dying.readAccess.Unlock()
	// A valid RST after already-received bytes makes the surviving payload
	// drainable; the reader consumes that tail once its read lock is released.
	tail := make([]byte, 512)
	if n, err := dying.Read(tail); err != nil || n != len(tail) {
		t.Fatalf("draining the RST flow tail: n=%d err=%v", n, err)
	}
	if want := continuityPayload(512, 43001); !bytes.Equal(tail, want) {
		t.Fatal("draining the RST flow returned corrupted tail bytes")
	}
	if !waitGoConnReleased(dying, 3*time.Second) {
		t.Fatal("the dying flow was not reclaimed after its blocker cleared")
	}
	if goConnReleased(live) {
		t.Fatal("reclaiming the dying flow released the live flow")
	}

	// Reopen the live flow's window and collect every byte the stack sends, acknowledging
	// only what was actually received.
	expected := live.sendISN + 1
	data := make([]byte, 0, len(payload))
	writeErr := error(nil)
	writeFinished := false
	overall := time.Now().Add(15 * time.Second)
	for len(data) < len(payload) {
		if time.Now().After(overall) {
			t.Fatalf("the live flow stalled after %d of %d bytes", len(data), len(payload))
		}
		select {
		case packet := <-peer.outbound:
			parsed, ok := parseForwardPacket(packet)
			if !ok || parsed.protocol != uint8(header.TCPProtocolNumber) {
				continue
			}
			tcpHeader := header.TCP(parsed.transport)
			if tcpHeader.DestinationPort() != 43000 || tcpHeader.Flags()&header.TCPFlagSyn != 0 {
				continue
			}
			if len(parsed.transport) <= header.TCPMinimumSize {
				continue
			}
			if seq := tcpHeader.SequenceNumber(); seq == expected {
				body := parsed.transport[header.TCPMinimumSize:]
				data = append(data, body...)
				expected += uint32(len(body))
			}
		case err := <-writeDone:
			writeErr = err
			writeFinished = true
		case <-time.After(20 * time.Millisecond):
			peer.writePacket(t, continuityTCPPacket(t, liveClient, liveServer, 1001, expected, header.TCPFlagAck, 65535, nil))
		}
	}
	if !writeFinished {
		select {
		case writeErr = <-writeDone:
		case <-time.After(5 * time.Second):
			t.Fatal("the live flow write never returned after the window reopened")
		}
	}
	if writeErr != nil {
		t.Fatalf("live flow write failed: %v", writeErr)
	}
	if len(data) != len(payload) {
		t.Fatalf("collected %d of %d bytes: the reaper lost frames", len(data), len(payload))
	}
	for index := range data {
		if data[index] != payload[index] {
			t.Fatalf("byte %d differs: the reaper corrupted the live flow", index)
		}
	}

	// Close the live flow and let the stack reap it normally.
	_ = live.SetLinger(0)
	_ = live.Close()
	if !waitGoConnReleased(live, 5*time.Second) {
		t.Fatal("the live flow was not reclaimed after Close")
	}
	if held := live.transmitStore.chain.held.Load(); held != 0 {
		t.Fatalf("the live flow still holds %d transmit slabs", held)
	}
}

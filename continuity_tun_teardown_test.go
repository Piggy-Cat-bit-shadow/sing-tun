package tun

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"runtime"
	"testing"
	"time"

	"github.com/sagernet/sing-tun/gtcpip/checksum"
	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// These tests drive a real Go stack over the in-memory device with a userspace TCP peer, so they
// need no kernel TUN device and no privileges. The peer speaks just enough TCP (SYN/SYN-ACK/ACK,
// data, FIN, RST) to put the stack in each teardown state and then stops sending anything.
//
// The question they answer: after the last packet, with no further traffic, does the engine wake
// itself to run reapDying/reclaim, or does the GoConn (its receive/transmit slab chains and
// descriptors) stay alive until an unrelated packet happens to wake the engine?

const (
	continuityClient = "172.19.0.2:40000"
	continuityServer = "172.19.0.1:23456"
)

type continuityPeer struct {
	stack    *Go
	device   *MemoryTun
	outbound chan []byte
	accepted chan *GoConn
}

type continuityHandler struct {
	accepted chan *GoConn
}

func (continuityHandler) JudgeFlow(uint8, netip.AddrPort, netip.AddrPort, []byte) FlowVerdict {
	return FlowVerdict{Action: ActionAccept}
}

func (continuityHandler) NewDNSPacket([]byte, M.Socksaddr, M.Socksaddr, N.PacketWriter) {}

func (h continuityHandler) NewConnectionEx(_ context.Context, conn net.Conn, _ M.Socksaddr, _ M.Socksaddr, _ N.CloseHandlerFunc) {
	goConn := conn.(*GoConn)
	if err := goConn.HandshakeSuccess(); err != nil {
		return
	}
	h.accepted <- goConn
}

func (continuityHandler) NewPacketConnectionEx(_ context.Context, conn N.PacketConn, _ M.Socksaddr, _ M.Socksaddr, _ N.CloseHandlerFunc) {
	conn.Close()
}

func newContinuityPeer(t *testing.T) *continuityPeer {
	t.Helper()
	peer := &continuityPeer{
		outbound: make(chan []byte, 8192),
		accepted: make(chan *GoConn, 4),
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
			Name:                      "continuity",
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

func continuityTCPPacket(t *testing.T, source netip.AddrPort, destination netip.AddrPort, seq uint32, ackNum uint32, flags header.TCPFlags, window uint16, payload []byte) []byte {
	t.Helper()
	packet := make([]byte, header.IPv4MinimumSize+header.TCPMinimumSize+len(payload))
	ipHeader := header.IPv4(packet)
	ipHeader.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(packet)),
		ID:          1,
		TTL:         64,
		Protocol:    uint8(header.TCPProtocolNumber),
		SrcAddr:     source.Addr(),
		DstAddr:     destination.Addr(),
	})
	ipHeader.SetChecksum(0)
	ipHeader.SetChecksum(^ipHeader.CalculateChecksum())
	tcpHeader := header.TCP(packet[header.IPv4MinimumSize:])
	tcpHeader.Encode(&header.TCPFields{
		SrcPort:    source.Port(),
		DstPort:    destination.Port(),
		SeqNum:     seq,
		AckNum:     ackNum,
		DataOffset: header.TCPMinimumSize,
		Flags:      flags,
		WindowSize: window,
	})
	copy(tcpHeader[header.TCPMinimumSize:], payload)
	pseudo := header.PseudoHeaderChecksum(header.TCPProtocolNumber, ipHeader.SourceAddressSlice(), ipHeader.DestinationAddressSlice(), uint16(len(tcpHeader)))
	tcpHeader.SetChecksum(0)
	tcpHeader.SetChecksum(^checksum.Checksum(tcpHeader, pseudo))
	return packet
}

func (p *continuityPeer) writePacket(t *testing.T, packet []byte) {
	t.Helper()
	accepted, err := p.device.WritePackets([][]byte{packet})
	if err != nil || accepted != 1 {
		t.Fatalf("peer packet was not accepted: %d %v", accepted, err)
	}
}

// waitTCP returns the outbound TCP header matching flags (flags=0 matches any).
func (p *continuityPeer) waitTCP(t *testing.T, flags header.TCPFlags, timeout time.Duration) header.TCP {
	t.Helper()
	deadline := time.After(timeout)
	for {
		select {
		case packet := <-p.outbound:
			parsed, ok := parseForwardPacket(packet)
			if !ok || parsed.ipVersion != 4 || parsed.protocol != uint8(header.TCPProtocolNumber) {
				continue
			}
			tcpHeader := header.TCP(parsed.transport)
			if flags != 0 && tcpHeader.Flags()&flags != flags {
				continue
			}
			return tcpHeader
		case <-deadline:
			t.Fatalf("no outbound TCP segment with flags %#x", uint8(flags))
			return nil
		}
	}
}

func (p *continuityPeer) establish(t *testing.T) *GoConn {
	t.Helper()
	client := netip.MustParseAddrPort(continuityClient)
	server := netip.MustParseAddrPort(continuityServer)
	p.writePacket(t, continuityTCPPacket(t, client, server, 1000, 0, header.TCPFlagSyn, 65535, nil))
	synAck := p.waitTCP(t, header.TCPFlagSyn|header.TCPFlagAck, 3*time.Second)
	serverSeq := synAck.SequenceNumber()
	p.writePacket(t, continuityTCPPacket(t, client, server, 1001, serverSeq+1, header.TCPFlagAck, 65535, nil))
	select {
	case conn := <-p.accepted:
		return conn
	case <-time.After(3 * time.Second):
		t.Fatal("the handshake never reached the application")
		return nil
	}
}

func continuityPayload(size int, seed uint32) []byte {
	data := make([]byte, size)
	for index := range data {
		seed ^= seed << 13
		seed ^= seed >> 17
		seed ^= seed << 5
		data[index] = byte(seed)
	}
	return data
}

func goConnReleased(conn *GoConn) bool {
	conn.access.Lock()
	defer conn.access.Unlock()
	return conn.released
}

func waitGoConnReleased(conn *GoConn, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if goConnReleased(conn) {
			return true
		}
		time.Sleep(10 * time.Millisecond)
	}
	return false
}

// drainContinuityOutbound discards the currently deliverable outbound frames and returns how many
// there were.
func drainContinuityOutbound(peer *continuityPeer) int {
	count := 0
	for {
		select {
		case <-peer.outbound:
			count++
		default:
			return count
		}
	}
}

// TestGoConnTeardownLingerSelfWakes is the negative control for the counterexample below: a normal
// FIN handshake, then complete silence. The 5 s FIN linger is armed on the engine wheel by
// detachConn, so the engine must wake itself at the deadline and reclaim the connection. No packet
// is injected after the handshake, so a pass here proves the wheel path works when the connection
// dies through finishClose.
func TestGoConnTeardownLingerSelfWakes(t *testing.T) {
	peer := newContinuityPeer(t)
	conn := peer.establish(t)
	client := netip.MustParseAddrPort(continuityClient)
	server := netip.MustParseAddrPort(continuityServer)

	closeDone := make(chan struct{})
	go func() {
		_ = conn.SetLinger(5)
		_ = conn.Close()
		close(closeDone)
	}()
	fin := peer.waitTCP(t, header.TCPFlagFin|header.TCPFlagAck, 3*time.Second)
	finSeq := fin.SequenceNumber()
	peer.writePacket(t, continuityTCPPacket(t, client, server, 1001, finSeq+1, header.TCPFlagAck, 65535, nil))
	peer.writePacket(t, continuityTCPPacket(t, client, server, 1001, finSeq+1, header.TCPFlagFin|header.TCPFlagAck, 65535, nil))
	select {
	case <-closeDone:
	case <-time.After(2 * time.Second):
		t.Fatal("Close did not return after the peer acknowledged the FIN")
	}

	start := time.Now()
	if !waitGoConnReleased(conn, time.Second) {
		t.Fatalf("connection was not reclaimed after the last close packet: the reap that ran in the "+
			"loop iteration after detach did not free it (%v)", time.Since(start))
	}
	reclaimElapsed := time.Since(start)
	if held := conn.receiveChain.held.Load(); held != 0 {
		t.Fatalf("reclaim left %d receive slabs held", held)
	}
	if held := conn.transmitStore.chain.held.Load(); held != 0 {
		t.Fatalf("reclaim left %d transmit slabs held", held)
	}
	// The 5 s FIN linger is the deadline for the flow-key tombstone (removeFlow), which is what
	// answers a duplicate FIN/RST instead of resetting. It is armed on the engine wheel, so with no
	// further packets the entry must still leave the directory at the deadline.
	tombstoneDeadline := time.Now().Add(8 * time.Second)
	for peer.stack.directory.lookup(conn.key) != nil {
		if time.Now().After(tombstoneDeadline) {
			t.Fatal("the FIN linger timer never removed the flow key from the directory")
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Logf("MEASURED: FIN-linger teardown reclaimed the connection after %v and dropped the directory tombstone after %v, with no packet after the handshake", reclaimElapsed, time.Since(start))
}

// TestGoConnTeardownNeedsAWake is the regression test for the missing teardown wake.
//
// A peer stops acknowledging while the application is still writing, which is the ordinary shape of
// "the other side vanished mid-upload". The retransmit limit kills the connection with class
// goDeathImmediate (no linger, so no wheel timer). The user write is parked in parkWriter holding
// writeAccess, and the engine notices that lock at the reap that runs in the same loop iteration as
// the detach. With GOMAXPROCS=1 the writer cannot run until the engine parks, so the failure is
// deterministic rather than a scheduling race: the engine parks, the writer then returns and
// releases the lock, and - before the fix - nothing woke the engine again. Measured on the unpatched
// tree: 3 s after the death, with the engine idle and no packet injected, released=false with 1
// receive slab and 3 transmit slabs (128 KiB) still held; one unrelated packet then released it
// immediately. With scheduleDyingReap the wheel retry reclaims it without any packet.
//
// To keep the test short, the retransmit attempt counter is advanced to one below the limit (and the
// RTO shortened to 1.5 s, past the engine's 1 s idle read-buffer wake), which only time-compresses
// the production path; the death itself still comes from expireRetransmit, not from the test.
func TestGoConnTeardownNeedsAWake(t *testing.T) {
	previous := runtime.GOMAXPROCS(1)
	defer runtime.GOMAXPROCS(previous)

	peer := newContinuityPeer(t)
	conn := peer.establish(t)
	client := netip.MustParseAddrPort(continuityClient)
	server := netip.MustParseAddrPort(continuityServer)

	// The peer sends data the application never reads: one receive slab must be alive at reclaim
	// time, so its retention is visible.
	peer.writePacket(t, continuityTCPPacket(t, client, server, 1001, conn.sendISN+1, header.TCPFlagAck|header.TCPFlagPsh, 65535, continuityPayload(8192, 7)))
	// Let the engine release its read buffers, so the idle-buffer timer cannot act as a reaper
	// retry later: the connection then dies from a wheel timer, not from an inbound packet.
	select {
	case <-peer.outbound:
	case <-time.After(2 * time.Second):
	}
	time.Sleep(1300 * time.Millisecond)

	// One step from the retransmit limit, with an RTO long enough that the engine's idle read-buffer
	// wake (1 s after the last activity) has already passed: at the death there is no read-buffer
	// release left to act as an accidental reaper retry.
	conn.access.Lock()
	conn.retransmitAttempts = goRetransmitLimit - 1
	conn.retransmitTimeout = int32(1500 * time.Millisecond / time.Microsecond)
	conn.access.Unlock()

	writerDone := make(chan error, 1)
	go func() {
		_, err := conn.Write(make([]byte, 256<<10))
		writerDone <- err
	}()
	deadline := time.Now().Add(5 * time.Second)
	for conn.writerWaiting.Load() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the application write never parked on the flow-control window")
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Wait for the retransmit-limit death.
	for {
		conn.access.Lock()
		dead := conn.dead
		conn.access.Unlock()
		if dead {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the retransmit limit never killed the connection")
		}
		time.Sleep(5 * time.Millisecond)
	}
	// The engine must not have reclaimed the connection on its own: the writer was still parked in
	// parkWriter (holding writeAccess) when reapDying ran in the same loop iteration as the detach,
	// and after that the engine has nothing scheduled. The writer and the transmitter goroutine wake
	// and exit afterwards, but neither posts a message to the engine.

	// The engine must now drive teardown to completion on its own: the reaper retry is scheduled on
	// the wheel from the iteration that found the connection blocked, so the connection is reclaimed
	// shortly after the writer releases writeAccess. Nothing is injected.
	// The bytes received before the retransmit death remain drainable; the
	// application consumes its queued tail while the writer is still parked.
	tail := make([]byte, 8192)
	if n, readErr := conn.Read(tail); readErr != nil || n != len(tail) {
		t.Fatalf("draining pre-teardown tail: n=%d err=%v", n, readErr)
	}
	if !bytes.Equal(tail, continuityPayload(8192, 7)) {
		t.Fatal("pre-teardown tail bytes differ")
	}
	start := time.Now()
	if !waitGoConnReleased(conn, 2*time.Second) {
		t.Fatalf("connection was not reclaimed %v after it died with the engine idle: the pending "+
			"teardown has no wake source", time.Since(start))
	}
	elapsed := time.Since(start)
	if elapsed > 1500*time.Millisecond {
		t.Fatalf("reclaim took %v, longer than the reaper retry backoff", elapsed)
	}
	// The retry must not put anything on the wire. Settle the frames that were already in flight
	// before the death (the transmitted window and the RST from expireRetransmit), then watch the
	// wire while the retry path is the only thing the engine runs: it must be silent.
	time.Sleep(200 * time.Millisecond)
	drainContinuityOutbound(peer)
	time.Sleep(300 * time.Millisecond)
	if stray := drainContinuityOutbound(peer); stray != 0 {
		t.Fatalf("teardown emitted %d packet(s) after reclaim", stray)
	}
	if held := conn.receiveChain.held.Load(); held != 0 {
		t.Fatalf("reclaim left %d receive slabs held", held)
	}
	if held := conn.transmitStore.chain.held.Load(); held != 0 {
		t.Fatalf("reclaim left %d transmit slabs held", held)
	}
	if peer.stack.directory.lookup(conn.key) != nil {
		t.Fatal("the dead connection is still referenced by the flow directory")
	}
	t.Logf("MEASURED: reclaimed %v after death with no packet injected and no teardown traffic", elapsed)
}

package tun

// Round 24 controlled regressions for the data-plane audit:
//
//   - TCPNat.Lookup reads addrMap and portMap without holding one lock across both. A sweep can
//     delete the old mapping and the allocator can hand the same port to another flow between the
//     two reads. The old flow's packet is then rewritten onto the new flow's session. This is
//     reachable only after the port index has wrapped (55536 allocations); the test reaches that
//     state through Lookup itself, fills the port space, checks exhaustion, and then pins one
//     Lookup inside session.observe with the session mutex while the sweep/reuse runs.
//
//   - The Go engine reassembly accepted overlapping fragments and copied the later fragment over
//     the bytes already accepted. RFC 8200 section 4.5 requires the whole IPv6 reassembly to be
//     discarded on any overlap; the same ambiguity is unsafe for IPv4. The tests inject the real
//     fragment layout produced by fragmentIPv6Packet/fragmentIPv4Packet through the memory TUN
//     and assert that an overlap is never delivered to the handler or echoed back.

import (
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-tun/gtcpip/checksum"
	"github.com/sagernet/sing-tun/gtcpip/header"
)

const round24TCPNatPorts = 65535 - 10000 + 1

// round24FillTCPNat allocates every port of a TCP NAT. After this loop the allocator index has
// wrapped to zero, so the port released by the next sweep is the next port handed out again.
func round24FillTCPNat(t *testing.T, nat *TCPNat, destination netip.AddrPort) (netip.AddrPort, netip.AddrPort) {
	t.Helper()
	client := netip.MustParseAddr("10.0.0.2")
	for index := 0; index < round24TCPNatPorts; index++ {
		source := netip.AddrPortFrom(client, uint16(10000+index))
		if port := nat.Lookup(source, destination, header.TCPFlagSyn); port != uint16(10000+index) {
			t.Fatalf("lookup %d allocated port %d, want %d", index, port, 10000+index)
		}
	}
	// Flow A owns port 10000 (the first one); port 9999 is unused by the fill.
	return netip.AddrPortFrom(client, 10000), netip.AddrPortFrom(client, 9999)
}

func TestRound24TCPNatLookupDoesNotAliasAReusedPort(t *testing.T) {
	const reusedPort = uint16(10000)
	destination := netip.MustParseAddrPort("93.184.216.34:443")
	nat := newTCPNatWithTimeout(t, time.Hour)
	sourceA, sourceB := round24FillTCPNat(t, nat, destination)

	// The port space is full and the index is back at 10000: a new flow must be refused without
	// disturbing the existing mappings.
	if port := nat.Lookup(netip.MustParseAddrPort("10.0.0.2:9999"), destination, header.TCPFlagSyn); port != 0 {
		t.Fatalf("a full TCP NAT allocated port %d for a new flow, want 0", port)
	}

	// Stop the background ticker; the test drives the sweep transition explicitly.
	_ = nat.Close()

	keyA := tcpNatKey{Source: sourceA, Destination: destination}
	nat.portAccess.RLock()
	sessionA := nat.portMap[reusedPort]
	nat.portAccess.RUnlock()
	if sessionA == nil || sessionA.Source != sourceA {
		t.Fatalf("port %d is not the session of flow A", reusedPort)
	}

	// Pin Lookup(A) inside sessionA.observe: observe takes the session mutex, so holding it here
	// stops the lookup after it has read addrMap[A] = 10000. The old code had already released both
	// map locks at that point; the fixed code still holds the addrMap read lock.
	sessionA.Lock()
	sessionA.LastActive = time.Now().Add(-nat.timeout - time.Second)

	lookedUp := make(chan uint16, 1)
	go func() {
		lookedUp <- nat.Lookup(sourceA, destination, header.TCPFlagAck)
	}()
	time.Sleep(50 * time.Millisecond)

	swapped := make(chan struct{})
	go func() {
		// The map half of checkTimeout's commit for this expired session, followed by the real
		// Lookup that serves flow B from the wrapped port index.
		nat.addrAccess.Lock()
		nat.portAccess.Lock()
		delete(nat.addrMap, keyA)
		delete(nat.portMap, reusedPort)
		nat.portAccess.Unlock()
		nat.addrAccess.Unlock()
		if port := nat.Lookup(sourceB, destination, header.TCPFlagSyn); port != reusedPort {
			t.Errorf("flow B was allocated port %d, want the just-released %d", port, reusedPort)
		}
		close(swapped)
	}()

	select {
	case <-swapped:
		// The sweep and the port reuse ran while Lookup(A) was still in flight. The lookup must
		// not now return the port that belongs to flow B.
		sessionA.Unlock()
		port := <-lookedUp
		if port != reusedPort {
			t.Fatalf("Lookup(A) returned port %d, want the original %d", port, reusedPort)
		}
		if current := nat.LookupBack(reusedPort, 0); current != sessionA {
			t.Fatalf("Lookup(A) returned NAT port %d while that port maps to flow B's session %p, not flow A's %p: an old mapping was associated with the new session",
				port, current, sessionA)
		}
		t.Fatalf("Lookup(A) returned NAT port %d while its in-flight lookup overlapped a sweep and port reuse", port)
	case <-time.After(500 * time.Millisecond):
		// The fixed code: Lookup holds the mapping read lock across session.observe, so the sweep
		// cannot commit and the allocator cannot reuse port 10000 until the lookup has finished.
	}

	sessionA.Unlock()
	if port := <-lookedUp; port != reusedPort {
		t.Fatalf("Lookup(A) returned %d while its mapping was still valid, want %d", port, reusedPort)
	}
	<-swapped

	// The deferred sweep and reuse now ran. Flow B owns the port and flow A no longer resolves to
	// it: the lookup that finished before the swap must not have left the old flow on B's port.
	nat.portAccess.RLock()
	current := nat.portMap[reusedPort]
	nat.portAccess.RUnlock()
	if current == nil || current.Source != sourceB {
		t.Fatalf("port %d belongs to %v after reuse, want flow B %v", reusedPort, current, sourceB)
	}
	if next := nat.Lookup(sourceA, destination, header.TCPFlagSyn); next == reusedPort {
		t.Fatalf("flow A was mapped back onto port %d after that port was reused by flow B", reusedPort)
	}
}

// round24IPv6UDPDatagram builds an unfragmented IPv6/UDP datagram with a valid checksum.
func round24IPv6UDPDatagram(t *testing.T, payloadSize int) ([]byte, []byte) {
	t.Helper()
	source := netip.MustParseAddr("2001:db8:1::2")
	destination := netip.MustParseAddr("2001:db8:1::7")
	payload := make([]byte, payloadSize)
	for index := range payload {
		payload[index] = byte(index*7) ^ 0x33
	}
	packet := make([]byte, header.IPv6MinimumSize+header.UDPMinimumSize+len(payload))
	ipHdr := header.IPv6(packet)
	ipHdr.Encode(&header.IPv6Fields{
		PayloadLength:     uint16(header.UDPMinimumSize + len(payload)),
		TransportProtocol: header.UDPProtocolNumber,
		HopLimit:          64,
		SrcAddr:           source,
		DstAddr:           destination,
	})
	udpHdr := header.UDP(packet[header.IPv6MinimumSize:])
	udpHdr.Encode(&header.UDPFields{
		SrcPort: 40000,
		DstPort: 6000,
		Length:  uint16(header.UDPMinimumSize + len(payload)),
	})
	copy(udpHdr.Payload(), payload)
	pseudoSum := header.PseudoHeaderChecksum(header.UDPProtocolNumber, source.AsSlice(), destination.AsSlice(), udpHdr.Length())
	udpSum := ^checksum.Checksum(udpHdr.Payload(), udpHdr.CalculateChecksum(pseudoSum))
	if udpSum == 0 {
		udpSum = 0xffff
	}
	udpHdr.SetChecksum(udpSum)
	return packet, payload
}

// round24WaitFrames polls for at most wait before returning whatever the device received. It is
// used for the negative half: a rejected datagram produces no frame, so the wait must expire
// rather than assume no frame has arrived yet.
func round24WaitFrames(recorder *frameRecorder, wait time.Duration) [][]byte {
	deadline := time.Now().Add(wait)
	for {
		frames := recorder.snapshot()
		if len(frames) != 0 || time.Now().After(deadline) {
			return frames
		}
		time.Sleep(time.Millisecond)
	}
}

func TestRound24IPv6ReassemblyRejectsOverlappingFragment(t *testing.T) {
	device, recorder := newCapabilityDevice(t, MemoryTunCapabilities{})
	handler := new(reassemblyOrderHandler)
	stack := wakeupTestStack(t, device, handler)

	packet, payload := round24IPv6UDPDatagram(t, 1200)
	fragments, ok := fragmentIPv6Packet(header.IPv6(packet), 600, 0x24242424)
	if !ok || len(fragments) < 3 {
		t.Fatalf("the IPv6 datagram split into %d fragments (ok=%v), want at least 3", len(fragments), ok)
	}
	first := header.IPv6Fragment(header.IPv6(fragments[0]).Payload())
	if first.FragmentOffset() != 0 || !first.More() {
		t.Fatal("the first IPv6 fragment is not the offset-0, more-fragments fragment")
	}
	// The duplicate first fragment covers exactly the same bytes as the original: after an
	// overlap-tolerant merge the payload is identical to the original and its checksum is valid.
	// RFC 8200 nevertheless requires the whole datagram to be discarded on any overlap.
	overlap := [][]byte{fragments[0], fragments[0], fragments[1], fragments[2]}
	if err := device.WaitWritePackets(overlap); err != nil {
		t.Fatalf("inject the overlapping IPv6 fragments: %v", err)
	}
	waitReassemblyEngineParked(t, stack, device)
	if frames := round24WaitFrames(recorder, 500*time.Millisecond); len(frames) != 0 {
		judged, received := handler.snapshot()
		t.Fatalf("overlapping IPv6 fragments were reassembled and forwarded (%d frames, %d judgements, %d handler datagrams); RFC 8200 requires the datagram to be discarded", len(frames), len(judged), len(received))
	}
	if judged, received := handler.snapshot(); len(judged) != 0 || len(received) != 0 {
		t.Fatalf("overlapping IPv6 fragments reached the handler: %d judgements, %d datagrams (want %d-byte payload)", len(judged), len(received), len(payload))
	}
}

func TestRound24IPv4ReassemblyRejectsOverlappingFragment(t *testing.T) {
	device, recorder := newCapabilityDevice(t, MemoryTunCapabilities{})
	handler := new(reassemblyOrderHandler)
	stack := wakeupTestStack(t, device, handler)

	packet, payload := reassemblyOrderDatagram(t)
	fragments := fragmentReassemblyOrderDatagram(t, packet)
	// Same bytes here too, so a last-writer-wins merge still passes the UDP checksum the engine
	// validates for the reassembled datagram.
	overlap := make([][]byte, 0, len(fragments)+1)
	overlap = append(overlap, fragments[0], fragments[0])
	overlap = append(overlap, fragments[1:]...)
	if err := device.WaitWritePackets(overlap); err != nil {
		t.Fatalf("inject the overlapping IPv4 fragments: %v", err)
	}
	waitReassemblyEngineParked(t, stack, device)
	if frames := round24WaitFrames(recorder, 500*time.Millisecond); len(frames) != 0 {
		judged, received := handler.snapshot()
		t.Fatalf("overlapping IPv4 fragments were reassembled and forwarded (%d frames, %d judgements, %d handler datagrams); overlapping fragments must not be merged", len(frames), len(judged), len(received))
	}
	if judged, received := handler.snapshot(); len(judged) != 0 || len(received) != 0 {
		t.Fatalf("overlapping IPv4 fragments reached the handler: %d judgements, %d datagrams (want %d-byte payload)", len(judged), len(received), len(payload))
	}
}

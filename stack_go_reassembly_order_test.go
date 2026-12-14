package tun

// Out-of-order IPv4 fragment reassembly on a forwarded flow.
//
// # Why this exists
//
// The upstream patch "Fix go stack reassembling fragments of forwarded flows" is about a datagram
// whose fragments do not arrive in order. The behaviour it is meant to guarantee is not "a fragment
// is accepted": it is that the engine still completes the datagram when the non-first fragment
// arrives before the first one, forwards that complete datagram as one packet, and never forwards a
// datagram whose first fragment is missing. Both halves are pinned here through the engine's real
// receive path - the memory device's inbound queue, the engine's frame parser and reassembly, the
// forward dispatcher, the handler and the device's outbound side - instead of by calling
// reassemblyAdd directly.
//
// # What a forwarded flow looks like from the test
//
// The reassembled packet is NOT written back to the device: a forwarded UDP flow's payload is
// handed to the Handler, and only the Handler's reply is written to the device. So the complete
// datagram is observed three times on its way through:
//
//   - JudgeFlow sees the payload of the packet the dispatcher judged. For a forwarded flow that is
//     the reassembled datagram's UDP payload, so it contains the bytes only the last-arriving
//     fragment carried;
//   - the handler receives exactly one datagram with that same payload;
//   - the device receives exactly one reply frame, whose IPv4 total length is the full original
//     length, whose addresses/ports are the reverse of the original ones, whose IP and UDP
//     checksums are valid, and whose UDP payload is byte-identical to the original payload.
//
// A truncated datagram (only the fragment that arrived first on the wire) would be short at all
// three points; a duplicated or half-forwarded datagram would show up as a second handler delivery
// or a second frame.
//
// The memory device also makes the engine validate checksums, so delivery to the handler is itself
// an integrity check of the reassembled bytes: the reconstructed UDP checksum covers every fragment's
// payload, and a range that was mis-merged or lost would not pass it.
//
// # The control
//
// The last fragment alone is offered. Nothing may be forwarded, no judgement may be made, and the
// entry must not survive: after goReassemblyTimeout the engine holds no active reassembly entry, and
// a later complete datagram for the same 5-tuple and ID is still forwarded in full. The second half
// is the behavioural half: a leaked range would make the later datagram uncompletable, so the
// engine would fail to forward it.

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-tun/gtcpip/checksum"
	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const (
	reassemblyOrderSourceAddress  = "172.19.0.2"
	reassemblyOrderSourcePort     = uint16(40000)
	reassemblyOrderDestAddress    = "203.0.113.7"
	reassemblyOrderDestPort       = uint16(6000)
	reassemblyOrderIdentification = uint16(0x4242)
	// A datagram noticeably larger than the fragment MTU used below, so it is split into several
	// fragments and the payload bytes of every fragment are distinct.
	reassemblyOrderPayloadSize = 1200
	// fragmentMTU is small enough for three fragments of a 1228-byte datagram, so the last fragment
	// arrives first in the reordered case and is the only one the control offers.
	reassemblyOrderFragmentMTU = 600
)

// reassemblyOrderDatagram builds the original unfragmented IPv4/UDP datagram. Its payload is a
// deterministic byte pattern, so a byte that only one fragment carried is identifiable in the
// observations.
func reassemblyOrderDatagram(t *testing.T) ([]byte, []byte) {
	t.Helper()
	source := netip.AddrPortFrom(netip.MustParseAddr(reassemblyOrderSourceAddress), reassemblyOrderSourcePort)
	destination := netip.AddrPortFrom(netip.MustParseAddr(reassemblyOrderDestAddress), reassemblyOrderDestPort)
	payload := make([]byte, reassemblyOrderPayloadSize)
	for index := range payload {
		payload[index] = byte(index*7) ^ 0x5a
	}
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
	return packet, payload
}

// fragmentReassemblyOrderDatagram splits the datagram with the production fragmenter, so the
// offset/length/flags/checksum of every fragment are the ones the engine itself emits.
func fragmentReassemblyOrderDatagram(t *testing.T, packet []byte) [][]byte {
	t.Helper()
	fragments, built := fragmentIPv4Packet(header.IPv4(packet), reassemblyOrderFragmentMTU)
	if !built {
		t.Fatal("the production fragmenter refused the datagram")
	}
	if len(fragments) < 3 {
		t.Fatalf("the datagram split into %d fragments, want at least 3 for this test", len(fragments))
	}
	offset := 0
	for index, fragment := range fragments {
		ipHdr := header.IPv4(fragment)
		if got := int(ipHdr.FragmentOffset()); got != offset {
			t.Fatalf("fragment %d starts at offset %d, want the contiguous %d", index, got, offset)
		}
		if got := int(ipHdr.TotalLength()); got != len(fragment) {
			t.Fatalf("fragment %d declares %d bytes but carries %d", index, got, len(fragment))
		}
		if !ipHdr.IsChecksumValid() {
			t.Fatalf("fragment %d has an invalid IPv4 checksum", index)
		}
		if index == len(fragments)-1 {
			if ipHdr.More() {
				t.Fatal("the last fragment still carries the more-fragments flag")
			}
		} else if !ipHdr.More() {
			t.Fatalf("fragment %d is not the last one but does not carry the more-fragments flag", index)
		}
		offset += len(ipHdr.Payload())
	}
	if offset != len(packet)-header.IPv4MinimumSize {
		t.Fatalf("the fragments cover %d payload bytes, want %d", offset, len(packet)-header.IPv4MinimumSize)
	}
	return fragments
}

// reassemblyOrderHandler is the forwarded flow's application side: it records the payload the
// dispatcher judged and the payload it was handed, and echoes the datagram back so the reply is
// observable on the device.
type reassemblyOrderHandler struct {
	access   sync.Mutex
	judged   [][]byte
	received [][]byte
}

func (h *reassemblyOrderHandler) JudgeFlow(_ uint8, _ netip.AddrPort, _ netip.AddrPort, firstPacket []byte) FlowVerdict {
	h.access.Lock()
	h.judged = append(h.judged, bytes.Clone(firstPacket))
	h.access.Unlock()
	return FlowVerdict{Action: ActionAccept}
}

func (h *reassemblyOrderHandler) NewDNSPacket([]byte, M.Socksaddr, M.Socksaddr, N.PacketWriter) {}

func (h *reassemblyOrderHandler) NewConnectionEx(context.Context, net.Conn, M.Socksaddr, M.Socksaddr, N.CloseHandlerFunc) {
	// The datagram is UDP; a TCP flow is not part of this test.
}

func (h *reassemblyOrderHandler) NewPacketConnectionEx(_ context.Context, conn N.PacketConn, _ M.Socksaddr, _ M.Socksaddr, _ N.CloseHandlerFunc) {
	go func() {
		defer conn.Close()
		frontHeadroom := N.CalculateFrontHeadroom(conn)
		for {
			buffer := buf.NewSize(frontHeadroom + 65535)
			buffer.Resize(frontHeadroom, 0)
			destination, err := conn.ReadPacket(buffer)
			if err != nil {
				buffer.Release()
				return
			}
			h.access.Lock()
			h.received = append(h.received, bytes.Clone(buffer.Bytes()))
			h.access.Unlock()
			// Echo the datagram back. The reply is what the device sees; it is built by the
			// engine's own packet writer, with the NAT reverse translation already applied.
			if err = conn.WritePacket(buffer, destination); err != nil {
				return
			}
		}
	}()
}

func (h *reassemblyOrderHandler) snapshot() (judged [][]byte, received [][]byte) {
	h.access.Lock()
	defer h.access.Unlock()
	return append([][]byte(nil), h.judged...), append([][]byte(nil), h.received...)
}

// reassemblyOrderFlowHandler records the same judgement payloads as reassemblyOrderHandler, but
// answers with ActionFlow + Port instead of ActionAccept, so the same reordered input exercises the
// dispatcher's direct-to-port branch.
type reassemblyOrderFlowHandler struct {
	*reassemblyOrderHandler
	port *routedPortStub
}

func (h *reassemblyOrderFlowHandler) JudgeFlow(protocol uint8, source netip.AddrPort, destination netip.AddrPort, firstPacket []byte) FlowVerdict {
	h.reassemblyOrderHandler.JudgeFlow(protocol, source, destination, firstPacket)
	return FlowVerdict{Action: ActionFlow, Port: h.port, Destination: destination}
}

// waitHandlerPayload waits until the handler has seen want judged payloads and want datagrams.
func waitHandlerPayload(t *testing.T, handler *reassemblyOrderHandler, wantJudged, wantReceived int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		judged, received := handler.snapshot()
		if len(judged) >= wantJudged && len(received) >= wantReceived {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the handler saw %d judgements and %d datagrams, want %d and %d",
				len(judged), len(received), wantJudged, wantReceived)
		}
		time.Sleep(time.Millisecond)
	}
}

// TestGoReassemblyCompletesOutOfOrderForwardedFragments is the positive case: the last fragment is
// offered first and the first fragment last, and the engine must still forward the complete
// datagram.
func TestGoReassemblyCompletesOutOfOrderForwardedFragments(t *testing.T) {
	device, recorder := newCapabilityDevice(t, MemoryTunCapabilities{})
	handler := new(reassemblyOrderHandler)
	stack := wakeupTestStack(t, device, handler)
	if !stack.validateChecksum {
		t.Fatal("the memory device must enable transport checksum validation for the payload-integrity claim")
	}

	packet, payload := reassemblyOrderDatagram(t)
	fragments := fragmentReassemblyOrderDatagram(t, packet)

	// Feed the fragments last-to-first: the first fragment (offset 0, the one that carries the IP
	// header and the beginning of the payload) is offered after every other fragment.
	reordered := make([][]byte, 0, len(fragments))
	for index := len(fragments) - 1; index >= 0; index-- {
		reordered = append(reordered, fragments[index])
	}
	if err := device.WaitWritePackets(reordered); err != nil {
		t.Fatalf("inject the reordered fragments: %v", err)
	}

	frames := recorder.waitFrames(t, 1)
	waitHandlerPayload(t, handler, 1, 1)
	time.Sleep(50 * time.Millisecond)
	if count := len(recorder.snapshot()); count != 1 {
		t.Fatalf("the device received %d frames for one datagram, want 1", count)
	}

	// The dispatcher must have judged the COMPLETE datagram: the payload it was given contains the
	// bytes only the fragments that arrived first carried.
	judged, received := handler.snapshot()
	if len(judged) != 1 {
		t.Fatalf("JudgeFlow was called %d times, want 1", len(judged))
	}
	if !bytes.Equal(judged[0], payload) {
		t.Fatalf("JudgeFlow saw %d payload bytes that do not match the original %d-byte payload",
			len(judged[0]), len(payload))
	}
	if len(received) != 1 {
		t.Fatalf("the handler received %d datagrams, want 1", len(received))
	}
	if !bytes.Equal(received[0], payload) {
		t.Fatalf("the handler received %d bytes that do not match the original %d-byte payload",
			len(received[0]), len(payload))
	}

	assertForwardedReply(t, frames[0], payload)
}

// TestGoReassemblyCompletesOutOfOrderForwardedFragmentsToPort is the ActionFlow + Port control: the
// same reordered fragments must reassemble into the same complete datagram, but the verdict routes
// the flow directly to a routed Port instead of accepting it into the Handler. The Port must receive
// the complete datagram with the flow's forward rewrite applied, and a later packet of the same
// flow must take the installed flow instead of being judged a second time.
func TestGoReassemblyCompletesOutOfOrderForwardedFragmentsToPort(t *testing.T) {
	device, _ := newCapabilityDevice(t, MemoryTunCapabilities{})
	port := &routedPortStub{}
	handler := &reassemblyOrderFlowHandler{
		reassemblyOrderHandler: new(reassemblyOrderHandler),
		port:                   port,
	}
	stack := wakeupTestStack(t, device, handler)
	if !stack.validateChecksum {
		t.Fatal("the memory device must enable transport checksum validation for the payload-integrity claim")
	}

	packet, payload := reassemblyOrderDatagram(t)
	fragments := fragmentReassemblyOrderDatagram(t, packet)

	reordered := make([][]byte, 0, len(fragments))
	for index := len(fragments) - 1; index >= 0; index-- {
		reordered = append(reordered, fragments[index])
	}
	if err := device.WaitWritePackets(reordered); err != nil {
		t.Fatalf("inject the reordered fragments: %v", err)
	}

	forwarded := waitForRoutedPacket(t, port, "the reassembled datagram")
	waitHandlerPayload(t, handler.reassemblyOrderHandler, 1, 0)
	time.Sleep(50 * time.Millisecond)
	if count := port.packetCount(); count != 1 {
		t.Fatalf("the routed port received %d packets for one datagram, want 1", count)
	}

	judged, received := handler.snapshot()
	if len(judged) != 1 {
		t.Fatalf("JudgeFlow was called %d times, want 1", len(judged))
	}
	if !bytes.Equal(judged[0], payload) {
		t.Fatalf("JudgeFlow saw %d payload bytes that do not match the original %d-byte payload",
			len(judged[0]), len(payload))
	}
	if len(received) != 0 {
		t.Fatalf("the handler was handed %d datagrams for a flow routed to a Port, want 0", len(received))
	}

	// The routed Port is the direct-forward destination: it must have received the complete
	// reassembled datagram with the flow rewrite applied, keeping the original destination and
	// routing the source through the port's address.
	wantLength := header.IPv4MinimumSize + header.UDPMinimumSize + len(payload)
	if len(forwarded) != wantLength {
		t.Fatalf("the routed port received %d bytes, want the full %d", len(forwarded), wantLength)
	}
	if version := header.IPVersion(forwarded); version != header.IPv4Version {
		t.Fatalf("the packet forwarded to the port is IPv%d, want IPv4", version)
	}
	ipHdr := header.IPv4(forwarded)
	if int(ipHdr.TotalLength()) != len(forwarded) {
		t.Fatalf("the forwarded packet declares %d bytes but carries %d", ipHdr.TotalLength(), len(forwarded))
	}
	if !ipHdr.IsChecksumValid() {
		t.Fatal("the forwarded packet has an invalid IPv4 checksum")
	}
	if protocol := uint8(ipHdr.TransportProtocol()); protocol != uint8(header.UDPProtocolNumber) {
		t.Fatalf("the forwarded packet is protocol %d, want UDP", protocol)
	}
	if destination := ipHdr.DestinationAddr(); destination != netip.MustParseAddr(reassemblyOrderDestAddress) {
		t.Fatalf("the forwarded packet goes to %s, want the original destination %s",
			destination, reassemblyOrderDestAddress)
	}
	if source := ipHdr.SourceAddr(); source != netip.MustParseAddr("10.0.0.1") {
		t.Fatalf("the forwarded packet comes from %s, want the port address 10.0.0.1", source)
	}
	udpHdr := header.UDP(ipHdr.Payload())
	if length := int(udpHdr.Length()); length != header.UDPMinimumSize+len(payload) {
		t.Fatalf("the forwarded packet declares UDP length %d, want %d",
			length, header.UDPMinimumSize+len(payload))
	}
	if destinationPort := udpHdr.DestinationPort(); destinationPort != reassemblyOrderDestPort {
		t.Fatalf("the forwarded packet goes to port %d, want the original %d",
			destinationPort, reassemblyOrderDestPort)
	}
	pseudoSum := header.PseudoHeaderChecksum(
		header.UDPProtocolNumber,
		ipHdr.SourceAddressSlice(),
		ipHdr.DestinationAddressSlice(),
		udpHdr.Length(),
	)
	if got := checksum.Checksum(udpHdr[:udpHdr.Length()], pseudoSum); got != 0xffff {
		t.Fatalf("the forwarded packet has an invalid UDP checksum (folded sum %#x)", got)
	}
	if !bytes.Equal(udpHdr.Payload(), payload) {
		t.Fatalf("the forwarded packet carries %d payload bytes that do not match the original %d-byte payload",
			len(udpHdr.Payload()), len(payload))
	}

	// Once the flow is installed, a second datagram of the same flow takes the flow path: the Port
	// receives it and JudgeFlow is not called again.
	if err := device.WaitWritePackets([][]byte{packet}); err != nil {
		t.Fatalf("inject a second datagram for the installed flow: %v", err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for port.packetCount() < 2 {
		if time.Now().After(deadline) {
			t.Fatalf("the routed port received %d packets for two datagrams, want 2", port.packetCount())
		}
		time.Sleep(time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	if count := port.packetCount(); count != 2 {
		t.Fatalf("the routed port received %d packets for two datagrams, want 2", count)
	}
	if judged, _ := handler.snapshot(); len(judged) != 1 {
		t.Fatalf("JudgeFlow was called %d times after a second datagram of the installed flow, want 1",
			len(judged))
	}
}

// assertForwardedReply checks the frame the device received: the reply the engine wrote for the
// forwarded datagram. Its header must be the correctly reversed one and its payload the original
// payload, byte for byte.
func assertForwardedReply(t *testing.T, frame []byte, payload []byte) {
	t.Helper()
	if version := header.IPVersion(frame); version != header.IPv4Version {
		t.Fatalf("the forwarded reply is IPv%d, want IPv4", version)
	}
	ipHdr := header.IPv4(frame)
	if int(ipHdr.TotalLength()) != len(frame) {
		t.Fatalf("the forwarded reply declares %d bytes but carries %d", ipHdr.TotalLength(), len(frame))
	}
	if wantLength := header.IPv4MinimumSize + header.UDPMinimumSize + len(payload); len(frame) != wantLength {
		t.Fatalf("the forwarded reply is %d bytes, want the full %d", len(frame), wantLength)
	}
	if !ipHdr.IsChecksumValid() {
		t.Fatal("the forwarded reply has an invalid IPv4 checksum")
	}
	if protocol := uint8(ipHdr.TransportProtocol()); protocol != uint8(header.UDPProtocolNumber) {
		t.Fatalf("the forwarded reply is protocol %d, want UDP", protocol)
	}
	if source := ipHdr.SourceAddr(); source != netip.MustParseAddr(reassemblyOrderDestAddress) {
		t.Fatalf("the forwarded reply comes from %s, want the server address %s",
			source, reassemblyOrderDestAddress)
	}
	if destination := ipHdr.DestinationAddr(); destination != netip.MustParseAddr(reassemblyOrderSourceAddress) {
		t.Fatalf("the forwarded reply goes to %s, want the client address %s",
			destination, reassemblyOrderSourceAddress)
	}
	udpHdr := header.UDP(ipHdr.Payload())
	if length := int(udpHdr.Length()); length != header.UDPMinimumSize+len(payload) {
		t.Fatalf("the forwarded reply declares UDP length %d, want %d",
			length, header.UDPMinimumSize+len(payload))
	}
	if sourcePort := udpHdr.SourcePort(); sourcePort != reassemblyOrderDestPort {
		t.Fatalf("the forwarded reply comes from port %d, want %d", sourcePort, reassemblyOrderDestPort)
	}
	if destinationPort := udpHdr.DestinationPort(); destinationPort != reassemblyOrderSourcePort {
		t.Fatalf("the forwarded reply goes to port %d, want %d", destinationPort, reassemblyOrderSourcePort)
	}
	pseudoSum := header.PseudoHeaderChecksum(
		header.UDPProtocolNumber,
		ipHdr.SourceAddressSlice(),
		ipHdr.DestinationAddressSlice(),
		udpHdr.Length(),
	)
	if got := checksum.Checksum(udpHdr[:udpHdr.Length()], pseudoSum); got != 0xffff {
		t.Fatalf("the forwarded reply has an invalid UDP checksum (folded sum %#x)", got)
	}
	if !bytes.Equal(udpHdr.Payload(), payload) {
		t.Fatalf("the forwarded reply carries %d payload bytes that do not match the original %d-byte payload",
			len(udpHdr.Payload()), len(payload))
	}
}

// TestGoReassemblyDropsIncompleteForwardedDatagram is the control: the last fragment alone is not
// a datagram. Nothing may be forwarded, and the half-built entry must be reclaimed rather than
// leaking into the next datagram for the same key.
func TestGoReassemblyDropsIncompleteForwardedDatagram(t *testing.T) {
	device, recorder := newCapabilityDevice(t, MemoryTunCapabilities{})
	handler := new(reassemblyOrderHandler)
	stack := wakeupTestStack(t, device, handler)

	packet, payload := reassemblyOrderDatagram(t)
	fragments := fragmentReassemblyOrderDatagram(t, packet)

	// Only the last fragment. There is no first fragment to complete it, so no packet may leave.
	if err := device.WaitWritePackets([][]byte{fragments[len(fragments)-1]}); err != nil {
		t.Fatalf("inject the last fragment alone: %v", err)
	}
	// Give the engine time to consume the fragment and to prove it does not forward a partial
	// datagram once its read burst is over.
	time.Sleep(300 * time.Millisecond)
	if frames := recorder.snapshot(); len(frames) != 0 {
		t.Fatalf("the device received %d frames for a datagram missing its first fragment, want 0", len(frames))
	}
	if judged, received := handler.snapshot(); len(judged) != 0 || len(received) != 0 {
		t.Fatalf("the handler saw %d judgements and %d datagrams for an incomplete datagram, want 0 and 0",
			len(judged), len(received))
	}

	// The reassembly timeout is what reclaims a datagram that never completes. Its tick runs on the
	// engine goroutine, so the table is only read once the engine has positively parked AFTER that
	// tick: that park store is the synchronisation which orders the tick's writes before this read,
	// and the check below that no wheel deadline is armed is what keeps it quiescent. The positive
	// case above is the non-vacuity evidence for the lone tail fragment - it injects this same
	// fragment first, and the datagram only completes once the rest arrives, so an ignored tail
	// could not complete there.
	time.Sleep(goReassemblyTimeout + 200*time.Millisecond)
	waitReassemblyEngineParked(t, stack, device)
	engine := stack.engines[0]
	if deadline, scheduled := engine.wheel.nextDeadline(); scheduled {
		t.Fatalf("the engine armed a timer for %v after the reassembly timeout; the park is not quiescent", deadline)
	}
	active := 0
	for index := range engine.reassemblyEntries {
		if engine.reassemblyEntries[index].active {
			active++
		}
	}
	if active != 0 {
		t.Fatalf("%d reassembly entries are still active after the %v timeout, want 0", active, goReassemblyTimeout)
	}

	// Behavioural half of the same claim: the same key must still be completable. A leaked range
	// from the incomplete datagram would leave two ranges and no completion.
	if err := device.WaitWritePackets(fragments); err != nil {
		t.Fatalf("inject the complete datagram after the timeout: %v", err)
	}
	frames := recorder.waitFrames(t, 1)
	waitHandlerPayload(t, handler, 1, 1)
	if _, received := handler.snapshot(); !bytes.Equal(received[0], payload) {
		t.Fatalf("the handler received %d bytes after the timeout, want the original %d-byte payload",
			len(received[0]), len(payload))
	}
	assertForwardedReply(t, frames[0], payload)
}

// waitReassemblyEngineParked waits until the inbound queue is empty and the engine is parked. A
// parked engine with no wheel deadline armed is not running: that is the window in which the test
// may read the engine's reassembly table.
func waitReassemblyEngineParked(t *testing.T, stack *Go, device *MemoryTun) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		device.inboundAccess.Lock()
		empty := device.inbound.empty()
		device.inboundAccess.Unlock()
		if empty && stack.engines[0].engineState.Load() == goEngineParked {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the engine never parked with an empty inbound queue")
		}
		time.Sleep(time.Millisecond)
	}
}

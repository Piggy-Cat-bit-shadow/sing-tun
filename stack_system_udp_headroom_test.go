package tun

// The system stack's synthesized UDP replies are written back through a per-family packet writer
// that prepends the IP and UDP headers. The buffers it receives are owned by the caller and were
// allocated with the caller's own headroom; a downstream client that reserved nothing in front of
// its payload is legal. The pre-fix writer called ExtendHeader unconditionally and panicked on such
// a buffer, so a reply to one client could take down the whole stack.
//
// The writer must therefore copy into its own headroom when the incoming buffer has too little,
// and keep the buffer untouched (no extra allocation) when it has enough.

import (
	"io"
	"net/netip"
	"testing"

	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
)

type headroomRecordingTun struct {
	packets [][]byte
}

func (t *headroomRecordingTun) Read([]byte) (int, error) { return 0, io.EOF }

func (t *headroomRecordingTun) Write(packet []byte) (int, error) {
	t.packets = append(t.packets, append([]byte(nil), packet...))
	return len(packet), nil
}

func (t *headroomRecordingTun) Name() (string, error)                       { return "headroom-record", nil }
func (t *headroomRecordingTun) Start() error                                { return nil }
func (t *headroomRecordingTun) Close() error                                { return nil }
func (t *headroomRecordingTun) UpdateRouteOptions(tunOptions Options) error { return nil }

func TestSystemUDPWriterCopiesWhenTheBufferHasNoHeadroom(t *testing.T) {
	client := M.SocksaddrFrom(netip.MustParseAddr("10.7.0.2"), 40000)
	server := M.SocksaddrFrom(netip.MustParseAddr("93.184.216.34"), 443)
	device := &headroomRecordingTun{}
	system := &System{tun: device}
	_, _, writer, _ := system.preparePacketConnection(client, server, nil)
	ipv4Writer, isIPv4 := writer.(*systemUDPPacketWriter4)
	if !isIPv4 {
		t.Fatalf("expected the IPv4 reply writer, got %T", writer)
	}

	payload := []byte("dns-answer")
	// Zero front headroom: the writer has to provide the IP and UDP headers itself.
	buffer := buf.NewSize(len(payload))
	_, writeErr := buffer.Write(payload)
	if writeErr != nil {
		t.Fatal(writeErr)
	}
	if buffer.Start() != 0 {
		t.Fatalf("test buffer unexpectedly has %d bytes of headroom", buffer.Start())
	}
	if err := ipv4Writer.WritePacket(buffer, server); err != nil {
		t.Fatal("write reply: ", err)
	}
	if len(device.packets) != 1 {
		t.Fatalf("the writer emitted %d packets, want 1", len(device.packets))
	}
	packet := device.packets[0]
	ipHdr := header.IPv4(packet)
	if int(ipHdr.TotalLength()) != len(packet) {
		t.Fatalf("reply total length = %d, packet length = %d", ipHdr.TotalLength(), len(packet))
	}
	udpHdr := header.UDP(ipHdr.Payload())
	if udpHdr.SourcePort() != server.Port || udpHdr.DestinationPort() != client.Port {
		t.Fatalf("reply ports = %d -> %d, want %d -> %d",
			udpHdr.SourcePort(), udpHdr.DestinationPort(), server.Port, client.Port)
	}
	if string(udpHdr.Payload()) != string(payload) {
		t.Fatalf("reply payload = %q, want %q", udpHdr.Payload(), payload)
	}
	// The caller's zero-headroom buffer is released by the copy; the copy is released after the
	// write, so neither may remain live.
	if buffer.Start() != 0 || buffer.Len() != 0 {
		t.Fatalf("the incoming buffer was not released by the copy: start=%d len=%d", buffer.Start(), buffer.Len())
	}
}

func TestSystemUDPWriterReusesABufferWithEnoughHeadroom(t *testing.T) {
	client := M.SocksaddrFrom(netip.MustParseAddr("10.7.0.2"), 40001)
	server := M.SocksaddrFrom(netip.MustParseAddr("93.184.216.34"), 443)
	device := &headroomRecordingTun{}
	system := &System{tun: device}
	_, _, writer, _ := system.preparePacketConnection(client, server, nil)
	ipv4Writer := writer.(*systemUDPPacketWriter4)

	headroom := ipv4Writer.FrontHeadroom()
	buffer := buf.NewSize(headroom + len("answer"))
	buffer.Resize(headroom, 0)
	_, writeErr := buffer.Write([]byte("answer"))
	if writeErr != nil {
		t.Fatal(writeErr)
	}
	prepared := ipv4Writer.preparePacket(buffer, server)
	if prepared != buffer {
		t.Fatal("the writer copied a buffer that already had the requested headroom; the fast path must not allocate")
	}
	buffer.Release()
}

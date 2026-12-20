package tun

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type round24MultiHandler struct {
	accepted chan *GoConn
}

func (h *round24MultiHandler) JudgeFlow(uint8, netip.AddrPort, netip.AddrPort, []byte) FlowVerdict {
	return FlowVerdict{Action: ActionAccept}
}

func (h *round24MultiHandler) NewDNSPacket([]byte, M.Socksaddr, M.Socksaddr, N.PacketWriter) {}

func (h *round24MultiHandler) NewConnectionEx(_ context.Context, conn net.Conn, _, _ M.Socksaddr, _ N.CloseHandlerFunc) {
	goConn := conn.(*GoConn)
	go func() {
		if err := goConn.HandshakeSuccess(); err == nil {
			select {
			case h.accepted <- goConn:
			default:
			}
		}
	}()
}

func (h *round24MultiHandler) NewPacketConnectionEx(_ context.Context, conn N.PacketConn, _, _ M.Socksaddr, _ N.CloseHandlerFunc) {
	conn.Close()
}

// TestRound24MultiEngineDuplicateSYNIsRoutedToTheOwner sends a duplicate pure SYN to an engine
// that does not own the connection. Every non-SYN segment of an established flow is routed to
// the owner engine through directory.lookup; a pure SYN must not create a second connection for
// the same 4-tuple and replace the directory entry.
func TestRound24MultiEngineDuplicateSYNIsRoutedToTheOwner(t *testing.T) {
	outbound := make(chan []byte, 256)
	device := NewMemoryTun(MemoryTunOptions{MTU: 1500, Outbound: func(packets []*buf.Buffer) {
		for _, packet := range packets {
			select {
			case outbound <- append([]byte(nil), packet.Bytes()...):
			default:
			}
		}
		buf.ReleaseMulti(packets)
	}})
	handler := &round24MultiHandler{accepted: make(chan *GoConn, 4)}
	stack, err := NewGo(StackOptions{
		Context: context.Background(),
		Tun:     device,
		TunOptions: Options{
			Name:                      "round24-multi",
			MTU:                       1500,
			Inet4Address:              []netip.Prefix{netip.MustParsePrefix("172.19.0.1/30")},
			EXP_ExternalConfiguration: true,
			Logger:                    logger.NOP(),
		},
		Handler:     handler,
		Logger:      logger.NOP(),
		UDPTimeout:  time.Minute,
		ICMPTimeout: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	stack.queueFactory = func(current *Go) ([]goPlatformIO, error) {
		queues := make([]goPlatformIO, 2)
		for index := range queues {
			queues[index] = &goMemoryIO{
				stack:   current,
				tun:     device,
				handed:  make([]*buf.Buffer, 0, goReadBatch),
				blocked: make(map[*OutboundQueue]*goBlockedWriters),
			}
		}
		return queues, nil
	}
	if err := stack.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stack.Close() })

	client := netip.MustParseAddrPort("172.19.0.2:40000")
	server := netip.MustParseAddrPort("172.19.0.1:23456")
	syn := continuityTCPPacket(t, client, server, 1000, 0, header.TCPFlagSyn, 65535, nil)
	if accepted, err := device.WritePackets([][]byte{syn}); err != nil || accepted != 1 {
		t.Fatalf("write SYN: accepted=%d err=%v", accepted, err)
	}
	// Wait for the SYN-ACK; that proves one engine read the SYN and created the flow.
	select {
	case <-outbound:
	case <-time.After(3 * time.Second):
		t.Fatal("no SYN-ACK was emitted")
	}
	key := flowKey{protocol: uint8(header.TCPProtocolNumber), source: client, destination: server}
	ownerConn := stack.directory.lookup(key)
	if ownerConn == nil {
		t.Fatal("the SYN did not publish a flow")
	}
	owner := ownerConn.engine
	var other *goEngine
	for _, engine := range stack.engines {
		if engine != owner {
			other = engine
			break
		}
	}
	if other == nil {
		t.Fatal("expected two engines")
	}
	// Deliver the same pure SYN to the other engine, as a TUN multiqueue hash for this flow
	// would when its queue selection is not the engine that owns the connection.
	other.inject(syn, ForwardFrameMeta{})
	// The two memory queues share one engineWake token, so a wake meant for one engine can
	// be consumed by the other. Tickle the shared wake while waiting; the queue itself is not
	// what this probe is about.
	deadline := time.Now().Add(1500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if stack.directory.lookup(key) != ownerConn {
			t.Fatal("a duplicate SYN delivered to a non-owner engine replaced the flow in the directory: a second connection was created")
		}
		other.platformIO.wake()
		time.Sleep(time.Millisecond)
	}
	// The owner connection must still be the one the directory points at.
	if current := stack.directory.lookup(key); current != ownerConn {
		t.Fatalf("directory owner changed from %p to %p", ownerConn, current)
	}
}

package tun

import (
	"bytes"
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"
)

// The WireGuard peer router only installs the packet-based Route callback. PathMTU must select the
// same per-peer queue for a destination as a real write does, not fall back to the default queue's
// MTU. It must also pick up a peer switch immediately (no stale queue/MTU cache), and an actual
// write through goMemoryIO must use that queue's MTU.
func TestMemoryTunPacketRoutePathMTUAndWriteSelectSamePeer(t *testing.T) {
	recorderA := new(frameRecorder)
	recorderB := new(frameRecorder)
	recorderDefault := new(frameRecorder)
	peerA := netip.MustParseAddr("203.0.113.10")
	peerB := netip.MustParseAddr("203.0.113.20")
	swapped := &atomic.Bool{}
	var queueA, queueB *OutboundQueue
	// The Route callback selects per-peer queues, mirroring the production peer router (only Route
	// is set, no RouteByDestination).
	device := NewMemoryTun(MemoryTunOptions{
		MTU:      1500,
		Outbound: recorderDefault.record,
		Route: func(packet []byte) *OutboundQueue {
			var destination netip.Addr
			switch packet[0] >> 4 {
			case 4:
				destination = ipv4DestinationForTest(packet)
			case 6:
				destination = ipv6DestinationForTest(packet)
			default:
				return nil
			}
			if destination == peerA {
				if swapped.Load() {
					return queueB
				}
				return queueA
			}
			if destination == peerB {
				return queueB
			}
			return nil
		},
	})
	defer device.Close()
	queueA = device.NewOutboundQueue(recorderA.record)
	queueB = device.NewOutboundQueue(recorderB.record)
	queueA.SetMTU(600)
	queueB.SetMTU(900)
	device.attach()

	if got := device.PathMTU(peerA); got != 600 {
		t.Fatalf("PathMTU(peerA) = %d, want peer A queue's 600", got)
	}
	if got := device.PathMTU(peerB); got != 900 {
		t.Fatalf("PathMTU(peerB) = %d, want peer B queue's 900", got)
	}
	if got := device.PathMTU(netip.MustParseAddr("203.0.113.99")); got != 1500 {
		t.Fatalf("PathMTU(unknown) = %d, want the default queue's 1500", got)
	}
	packetA := buildOversizedUDP(t,
		netip.MustParseAddrPort("10.0.0.2:1000"),
		netip.AddrPortFrom(peerA, 443),
		800-28,
	)
	packetB := buildOversizedUDP(t,
		netip.MustParseAddrPort("10.0.0.2:1000"),
		netip.AddrPortFrom(peerB, 443),
		800-28,
	)
	if got := device.outboundQueue(packetA, netip.Addr{}); got != queueA {
		t.Fatalf("the write path selected %p for peer A, want queue %p", got, queueA)
	}
	if got := device.outboundQueueForDestination(peerA); got != queueA {
		t.Fatalf("the destination path query selected %p for peer A, want queue %p", got, queueA)
	}
	if got := device.outboundQueue(packetB, netip.Addr{}); got != queueB {
		t.Fatalf("the write path selected %p for peer B, want queue %p", got, queueB)
	}
	if got := device.outboundQueueForDestination(peerB); got != queueB {
		t.Fatalf("the destination path query selected %p for peer B, want queue %p", got, queueB)
	}

	io := &goMemoryIO{tun: device}
	if err := io.writeDatagram(packetA, ForwardFrameMeta{}); !errors.Is(err, errGoFrameDropped) {
		t.Fatalf("800-byte DF datagram to the 600-byte peer returned %v, want errGoFrameDropped", err)
	}
	if err := io.writeDatagram(packetB, ForwardFrameMeta{}); err != nil {
		t.Fatalf("800-byte DF datagram to the 900-byte peer: %v", err)
	}
	framesB := recorderB.waitFrames(t, 1)
	if len(framesB[0]) != len(packetB) || !bytes.Equal(framesB[0], packetB) {
		t.Fatalf("peer B received %d bytes, want the original %d-byte datagram", len(framesB[0]), len(packetB))
	}
	time.Sleep(30 * time.Millisecond)
	if len(recorderA.snapshot()) != 0 || len(recorderDefault.snapshot()) != 0 {
		t.Fatalf("a frame went to the wrong queue: A=%d default=%d", len(recorderA.snapshot()), len(recorderDefault.snapshot()))
	}

	// Switch the peer routing at runtime. The destination query and the write path must move
	// together, without keeping a cached old queue or old MTU.
	swapped.Store(true)
	if got := device.PathMTU(peerA); got != 900 {
		t.Fatalf("after peer switch PathMTU(peerA) = %d, want the new peer queue's 900", got)
	}
	if got := device.outboundQueue(packetA, netip.Addr{}); got != queueB {
		t.Fatalf("after peer switch the write path selected %p, want queue %p", got, queueB)
	}
	if err := io.writeDatagram(packetA, ForwardFrameMeta{}); err != nil {
		t.Fatalf("after peer switch the 800-byte datagram was rejected: %v", err)
	}
	recorderB.waitFrames(t, 2)
}

func ipv4DestinationForTest(packet []byte) netip.Addr {
	return netip.AddrFrom4([4]byte(packet[16:20]))
}

func ipv6DestinationForTest(packet []byte) netip.Addr {
	if len(packet) < 40 {
		return netip.Addr{}
	}
	return netip.AddrFrom16([16]byte(packet[24:40]))
}

// A RouteByDestination-only device keeps working exactly as before: the destination callback is
// the authoritative path query and two peers can have different MTUs.
func TestMemoryTunDestinationRoutePathMTU(t *testing.T) {
	peerA := netip.MustParseAddr("198.51.100.1")
	peerB := netip.MustParseAddr("198.51.100.2")
	var queueA, queueB *OutboundQueue
	device := NewMemoryTun(MemoryTunOptions{
		MTU: 1500,
		RouteByDestination: func(destination netip.Addr) *OutboundQueue {
			switch destination {
			case peerA:
				return queueA
			case peerB:
				return queueB
			}
			return nil
		},
	})
	defer device.Close()
	queueA = device.NewOutboundQueue(func([]*buf.Buffer) {})
	queueB = device.NewOutboundQueue(func([]*buf.Buffer) {})
	queueA.SetMTU(700)
	queueB.SetMTU(1000)
	if got := device.PathMTU(peerA); got != 700 {
		t.Fatalf("PathMTU(peerA) = %d, want 700", got)
	}
	if got := device.PathMTU(peerB); got != 1000 {
		t.Fatalf("PathMTU(peerB) = %d, want 1000", got)
	}
}

type dynamicPathMTUPort struct {
	mtu     atomic.Uint32
	access  sync.Mutex
	packets [][]byte
}

func (p *dynamicPathMTUPort) PortAddresses() (netip.Addr, netip.Addr) {
	return netip.MustParseAddr("172.19.0.1"), netip.MustParseAddr("fdfe:dcba:9876::1")
}
func (p *dynamicPathMTUPort) PortMTU() uint32           { return p.mtu.Load() }
func (p *dynamicPathMTUPort) PathMTU(netip.Addr) uint32 { return p.mtu.Load() }
func (p *dynamicPathMTUPort) AttachReturn(Return) error { return nil }
func (p *dynamicPathMTUPort) DetachReturn(Return) error { return nil }
func (p *dynamicPathMTUPort) WritePackets(packets [][]byte) error {
	p.access.Lock()
	for _, packet := range packets {
		p.packets = append(p.packets, bytes.Clone(packet))
	}
	p.access.Unlock()
	return nil
}
func (p *dynamicPathMTUPort) snapshot() [][]byte {
	p.access.Lock()
	defer p.access.Unlock()
	return append([][]byte(nil), p.packets...)
}

// Path MTU is refreshed for an installed flow when a packet would exceed its cached limit. The
// lower MTU takes effect without recreating the flow, and a later raise lets the same flow use the
// newly available room.
func TestForwardFlowRefreshesPathMTUForExistingFlow(t *testing.T) {
	port := &dynamicPathMTUPort{}
	port.mtu.Store(900)
	dispatcher := NewForwardDispatcher(&generationVerdictHandler{port: port}, nil, logger.NOP(), UDPNatOptions{}, 0)
	t.Cleanup(dispatcher.Close)
	resumed := make(chan struct{}, 8)
	var stage *ForwardStage
	stage = dispatcher.NewStage(nil, func() {
		stage.ResumeJudged(func([]byte, ForwardFrameMeta) {})
		resumed <- struct{}{}
	})
	client := netip.MustParseAddrPort("10.0.0.1:40000")
	server := netip.MustParseAddrPort("93.184.216.34:443")
	newPacket := func() []byte {
		return clearIPv4DontFragment(buildOversizedUDP(t, client, server, 1000-28))
	}
	packet := newPacket()
	if len(packet) != 1000 {
		t.Fatalf("precondition: packet length = %d, want 1000", len(packet))
	}
	if !stage.Dispatch(packet) {
		t.Fatal("dispatch refused the first packet")
	}
	select {
	case <-resumed:
	case <-time.After(2 * time.Second):
		t.Fatal("the first flow never resumed")
	}
	stage.Flush()
	first := port.snapshot()
	if len(first) != 2 {
		t.Fatalf("MTU 900 fragmented the 1000-byte datagram into %d frames, want 2", len(first))
	}
	for index, frame := range first {
		if len(frame) > 900 {
			t.Fatalf("frame %d is %d bytes, over the initial 900-byte path MTU", index, len(frame))
		}
	}
	port.mtu.Store(600)
	if !stage.Dispatch(newPacket()) {
		t.Fatal("dispatch refused the existing flow's packet after MTU drop")
	}
	stage.Flush()
	afterDrop := port.snapshot()
	if len(afterDrop) <= len(first) {
		t.Fatalf("after the path MTU drop the flow wrote %d total frames, want more than %d", len(afterDrop), len(first))
	}
	for index, frame := range afterDrop[len(first):] {
		if len(frame) > 600 {
			t.Fatalf("post-drop frame %d is %d bytes, over the lowered 600-byte path MTU", index, len(frame))
		}
	}
	port.mtu.Store(1200)
	if !stage.Dispatch(newPacket()) {
		t.Fatal("dispatch refused the existing flow's packet after MTU raise")
	}
	stage.Flush()
	afterRaise := port.snapshot()
	if len(afterRaise) != len(afterDrop)+1 {
		t.Fatalf("after the path MTU raise the flow wrote %d new frames, want the 1000-byte datagram whole", len(afterRaise)-len(afterDrop))
	}
	if last := afterRaise[len(afterRaise)-1]; len(last) != 1000 {
		t.Fatalf("after the path MTU raise the frame is %d bytes, want 1000", len(last))
	}
}

var _ Port = (*dynamicPathMTUPort)(nil)
var _ PortWithPathMTU = (*dynamicPathMTUPort)(nil)

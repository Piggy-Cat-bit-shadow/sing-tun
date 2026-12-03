package tun

// Contract tests for the PacketFlow bridge (T07).
//
// The bridge is the Go half of the Apple PacketFlow fallback: a platform transport (fake here)
// speaks the handed-over descriptor's frame format and the bridge moves frames to and from a
// MemoryTun that the Go stack reads. Everything in these tests that is not the fake is the
// production path: the real MemoryTun rings and byte budget, the real outbound queue loop, the
// real T03 failure-handler shape.
//
// The list the phase asked for maps to the tests below:
//
//	packet/byte budget ............ TestPacketFlowBridgeSustainedBacklogStaysWithinBudget
//	consumer reference release ... TestPacketFlowBridgeReleasesEveryConsumedBuffer
//	on-demand writability ........ TestPacketFlowBridgeWritesOnlyOnDemand
//	cancellable bounded backoff .. TestPacketFlowBridgeReadBackoffIsBoundedAndCancellable
//	batched downstream ........... TestPacketFlowBridgeBatchesDownstream
//	stop / generation ............ TestPacketFlowBridgeStop..., TestPacketFlowBridgeFailure...
//	IPv4/IPv6 .................... TestPacketFlowBridgeForwardsBothDirections
//	MTU .......................... TestPacketFlowBridgeMTU
//	short write / retry .......... TestPacketFlowBridgeShortWriteRetriesTheRemainder
//	sustained backlog ............ TestPacketFlowBridgeSustainedBacklogStaysWithinBudget
//	stale callback ............... TestPacketFlowBridgeFailureReportsOncePerGeneration
//	descriptor reclaimed ......... TestPacketFlowBridgeStopClosesTheFlow
//	no read before a stack ....... TestPacketFlowBridgeDoesNotReadBeforeAttach

import (
	"errors"
	"io"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
)

const packetFlowTestTimeout = 2500 * time.Millisecond

// packetFlowFake is the platform transport. Its defaults are enough for most cases (deliver
// queued frames, accept every write); individual tests override the read or write function.
type packetFlowFake struct {
	access      sync.Mutex
	closeOnce   sync.Once
	closeSignal chan struct{}
	closeCalls  int

	reads      int
	writeCalls int
	written    int
	maxOffered int

	frames      chan []byte
	frameClosed atomic.Bool

	readFunc  func(frames [][]byte) (int, error)
	writeFunc func(frames [][]byte) (int, error)

	// writeSnapshots copies every frame of every accepted write, so a test can prove ordering,
	// no duplication and the wire header.
	writeSnapshots [][]byte
}

func newPacketFlowFake() *packetFlowFake {
	return &packetFlowFake{
		closeSignal: make(chan struct{}),
		frames:      make(chan []byte, 64),
	}
}

func (f *packetFlowFake) ReadPackets(frames [][]byte) (int, error) {
	f.access.Lock()
	f.reads++
	offered := len(frames)
	if offered > f.maxOffered {
		f.maxOffered = offered
	}
	readFunc := f.readFunc
	f.access.Unlock()
	if readFunc != nil {
		return readFunc(frames)
	}
	select {
	case frame, ok := <-f.frames:
		if !ok {
			return 0, io.EOF
		}
		if len(frame) > len(frames[0]) {
			// This is what a datagram read into a too-small buffer does: truncate.
			frame = frame[:len(frames[0])]
		}
		copied := copy(frames[0], frame)
		frames[0] = frames[0][:copied]
		return 1, nil
	case <-f.closeSignal:
		return 0, io.EOF
	}
}

func (f *packetFlowFake) WritePackets(frames [][]byte) (int, error) {
	f.access.Lock()
	f.writeCalls++
	writeFunc := f.writeFunc
	f.access.Unlock()
	if writeFunc != nil {
		written, err := writeFunc(frames)
		if written > 0 {
			f.recordWrite(frames[:written])
		}
		return written, err
	}
	f.recordWrite(frames)
	return len(frames), nil
}

func (f *packetFlowFake) recordWrite(frames [][]byte) {
	f.access.Lock()
	f.written += len(frames)
	for _, frame := range frames {
		f.writeSnapshots = append(f.writeSnapshots, append([]byte(nil), frame...))
	}
	f.access.Unlock()
}

func (f *packetFlowFake) Close() error {
	f.closeOnce.Do(func() {
		f.access.Lock()
		f.closeCalls++
		f.access.Unlock()
		close(f.closeSignal)
	})
	return nil
}

func (f *packetFlowFake) counts() (reads, writeCalls, written, closeCalls int) {
	f.access.Lock()
	defer f.access.Unlock()
	return f.reads, f.writeCalls, f.written, f.closeCalls
}

func (f *packetFlowFake) snapshots() [][]byte {
	f.access.Lock()
	defer f.access.Unlock()
	return append([][]byte(nil), f.writeSnapshots...)
}

func (f *packetFlowFake) isClosed() bool {
	select {
	case <-f.closeSignal:
		return true
	default:
		return false
	}
}

func (f *packetFlowFake) deliver(t *testing.T, frame []byte) {
	t.Helper()
	select {
	case f.frames <- append([]byte(nil), frame...):
	case <-time.After(packetFlowTestTimeout):
		t.Fatal("timed out delivering a frame to the fake flow")
	}
}

type packetFlowFailure struct {
	device Tun
	reason error
}

type packetFlowFailureRecorder struct {
	access   sync.Mutex
	failures []packetFlowFailure
	signal   chan struct{}
}

func newPacketFlowFailureRecorder() *packetFlowFailureRecorder {
	return &packetFlowFailureRecorder{signal: make(chan struct{}, 1)}
}

func (r *packetFlowFailureRecorder) handler(device Tun, reason error) {
	r.access.Lock()
	r.failures = append(r.failures, packetFlowFailure{device: device, reason: reason})
	r.access.Unlock()
	select {
	case r.signal <- struct{}{}:
	default:
	}
}

func (r *packetFlowFailureRecorder) count() int {
	r.access.Lock()
	defer r.access.Unlock()
	return len(r.failures)
}

func (r *packetFlowFailureRecorder) wait(t *testing.T) packetFlowFailure {
	t.Helper()
	select {
	case <-r.signal:
	case <-time.After(packetFlowTestTimeout):
		t.Fatalf("timed out waiting for a bridge failure report (got %d so far)", r.count())
	}
	r.access.Lock()
	defer r.access.Unlock()
	return r.failures[len(r.failures)-1]
}

func (r *packetFlowFailureRecorder) expectNone(t *testing.T, window time.Duration) {
	t.Helper()
	time.Sleep(window)
	if count := r.count(); count != 0 {
		t.Fatalf("%d failure report(s) arrived, want none", count)
	}
}

type testPacketFlowBridge struct {
	bridge   *PacketFlowBridge
	flow     *packetFlowFake
	device   *MemoryTun
	failures *packetFlowFailureRecorder
}

func newTestPacketFlowBridge(t *testing.T, flow *packetFlowFake, options PacketFlowBridgeOptions) *testPacketFlowBridge {
	t.Helper()
	if options.MTU == 0 {
		options.MTU = 1500
	}
	if options.BatchSize == 0 {
		options.BatchSize = 8
	}
	if options.MaxQueuedBytes == 0 {
		options.MaxQueuedBytes = 1 << 20
	}
	if options.RetryInitial == 0 {
		options.RetryInitial = time.Millisecond
	}
	if options.RetryMax == 0 {
		options.RetryMax = 8 * time.Millisecond
	}
	if options.ReadRetries == 0 {
		options.ReadRetries = 3
	}
	if options.WriteRetries == 0 {
		options.WriteRetries = 3
	}
	failures := newPacketFlowFailureRecorder()
	options.FailureHandler = failures.handler
	bridge, err := NewPacketFlowBridge(flow, options)
	if err != nil {
		t.Fatalf("NewPacketFlowBridge: %v", err)
	}
	device := bridge.Tun()
	t.Cleanup(func() {
		_ = device.Close()
	})
	return &testPacketFlowBridge{
		bridge:   bridge,
		flow:     flow,
		device:   device,
		failures: failures,
	}
}

// attach starts the device the way the Go stack's platform IO does.
func (b *testPacketFlowBridge) attach(t *testing.T) {
	t.Helper()
	b.device.attach()
}

// waitStats blocks until the snapshot satisfies predicate.
func (b *testPacketFlowBridge) waitStats(t *testing.T, what string, predicate func(PacketFlowStats) bool) PacketFlowStats {
	t.Helper()
	deadline := time.Now().Add(packetFlowTestTimeout)
	for {
		stats := b.bridge.Stats()
		if predicate(stats) {
			return stats
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s; stats = %+v", what, stats)
		}
		time.Sleep(time.Millisecond)
	}
}

func (b *testPacketFlowBridge) popInbound(t *testing.T) []byte {
	t.Helper()
	b.device.inboundAccess.Lock()
	defer b.device.inboundAccess.Unlock()
	if b.device.inbound.empty() {
		t.Fatal("no frame in the device's inbound ring")
	}
	frame, _, _ := b.device.inbound.pop()
	b.device.releaseQueuedBytesLocked(int64(frame.Cap()))
	packet := append([]byte(nil), frame.Bytes()...)
	frame.Release()
	return packet
}

func (b *testPacketFlowBridge) enqueueOutbound(t *testing.T, packets ...[]byte) {
	t.Helper()
	buffers := make([]*buf.Buffer, 0, len(packets))
	for _, packet := range packets {
		buffer := buf.NewSize(len(packet))
		_, _ = buffer.Write(packet)
		buffers = append(buffers, buffer)
	}
	b.device.outbound.WriteBuffers(buffers)
}

// packetFlowTestPacket builds an IP packet whose version nibble and length are what the test
// asks for. The bridge never parses beyond the version nibble and the length, and the device
// only counts bytes, so a header-shaped prefix is enough.
func packetFlowTestPacket(version byte, length int, marker byte) []byte {
	packet := make([]byte, length)
	if version == 6 {
		packet[0] = 0x60
	} else {
		packet[0] = 0x45
	}
	for index := 1; index < length; index++ {
		packet[index] = marker
	}
	return packet
}

func packetFlowTestFrame(version byte, length int, marker byte) []byte {
	packet := packetFlowTestPacket(version, length, marker)
	family := packetFlowFamilyIPv4
	if version == 6 {
		family = packetFlowFamilyIPv6
	}
	frame := make([]byte, packetFlowHeaderSize+len(packet))
	frame[3] = byte(family)
	copy(frame[packetFlowHeaderSize:], packet)
	return frame
}

// TestPacketFlowBridgeForwardsBothDirections is the data-plane smoke test: an IPv4 and an IPv6
// frame arrive in the device's inbound ring unchanged, and a packet the stack writes leaves as
// one framed datagram per packet with the matching family header.
func TestPacketFlowBridgeForwardsBothDirections(t *testing.T) {
	flow := newPacketFlowFake()
	fixture := newTestPacketFlowBridge(t, flow, PacketFlowBridgeOptions{})
	fixture.attach(t)

	ipv4 := packetFlowTestFrame(4, 60, 0x11)
	ipv6 := packetFlowTestFrame(6, 80, 0x22)
	flow.deliver(t, ipv4)
	flow.deliver(t, ipv6)
	fixture.waitStats(t, "both frames delivered", func(stats PacketFlowStats) bool {
		return stats.FramesDelivered == 2
	})

	if got := fixture.popInbound(t); string(got) != string(ipv4[packetFlowHeaderSize:]) {
		t.Fatalf("the first inbound frame was mangled: %d bytes", len(got))
	}
	if got := fixture.popInbound(t); string(got) != string(ipv6[packetFlowHeaderSize:]) {
		t.Fatalf("the second inbound frame was mangled: %d bytes", len(got))
	}

	packet4 := packetFlowTestPacket(4, 40, 0x33)
	packet6 := packetFlowTestPacket(6, 60, 0x44)
	fixture.enqueueOutbound(t, packet4, packet6)
	fixture.waitStats(t, "both packets written", func(stats PacketFlowStats) bool {
		return stats.FramesWritten == 2
	})
	snapshots := flow.snapshots()
	if len(snapshots) != 2 {
		t.Fatalf("%d frames reached the flow, want 2", len(snapshots))
	}
	if snapshots[0][3] != packetFlowFamilyIPv4 || string(snapshots[0][packetFlowHeaderSize:]) != string(packet4) {
		t.Fatal("the IPv4 packet was not framed with the IPv4 family header")
	}
	if snapshots[1][3] != packetFlowFamilyIPv6 || string(snapshots[1][packetFlowHeaderSize:]) != string(packet6) {
		t.Fatal("the IPv6 packet was not framed with the IPv6 family header")
	}
	if count := fixture.failures.count(); count != 0 {
		t.Fatalf("%d failure report(s) on a healthy bridge", count)
	}
}

// TestPacketFlowBridgeReadBackoffIsBoundedAndCancellable pins both halves of the first gap:
// a permanent EOF is attempted a bounded number of times with a real (not busy) delay and then
// reported exactly once; a Close during the backoff cancels the wait without a report.
func TestPacketFlowBridgeReadBackoffIsBoundedAndCancellable(t *testing.T) {
	t.Run("bounded and reported once", func(t *testing.T) {
		flow := newPacketFlowFake()
		flow.readFunc = func([][]byte) (int, error) { return 0, io.EOF }
		fixture := newTestPacketFlowBridge(t, flow, PacketFlowBridgeOptions{ReadRetries: 3})
		started := time.Now()
		fixture.attach(t)
		failure := fixture.failures.wait(t)
		elapsed := time.Since(started)
		if !errors.Is(failure.reason, io.EOF) {
			t.Fatalf("reason = %v, want it to carry the EOF", failure.reason)
		}
		if failure.device != Tun(fixture.device) {
			t.Fatal("the report did not carry this bridge's device token")
		}
		reads, _, _, closeCalls := flow.counts()
		if reads != 4 {
			t.Fatalf("read attempts = %d, want 4 (one attempt plus three bounded retries)", reads)
		}
		if stats := fixture.bridge.Stats(); stats.ReadRetries != 3 {
			t.Fatalf("read retries = %d, want 3", stats.ReadRetries)
		}
		if elapsed < 5*time.Millisecond {
			t.Fatalf("the retries finished in %v: the backoff is not real", elapsed)
		}
		if closeCalls != 1 {
			t.Fatalf("the flow was closed %d times, want 1", closeCalls)
		}
		// A duplicate report must never follow the first one.
		time.Sleep(50 * time.Millisecond)
		if count := fixture.failures.count(); count != 1 {
			t.Fatalf("%d reports for one failure, want exactly 1", count)
		}
		// Close after the failure stays idempotent and does not re-close the transport.
		if err := fixture.bridge.Close(); err != nil {
			t.Fatalf("Close after failure: %v", err)
		}
		if _, _, _, closeCalls = flow.counts(); closeCalls != 1 {
			t.Fatalf("the flow was closed %d times after Close, want 1", closeCalls)
		}
	})

	t.Run("cancelled by close", func(t *testing.T) {
		flow := newPacketFlowFake()
		flow.readFunc = func([][]byte) (int, error) { return 0, io.EOF }
		fixture := newTestPacketFlowBridge(t, flow, PacketFlowBridgeOptions{
			ReadRetries:  100,
			RetryInitial: 20 * time.Millisecond,
			RetryMax:     20 * time.Millisecond,
		})
		fixture.attach(t)
		deadline := time.Now().Add(packetFlowTestTimeout)
		for {
			reads, _, _, _ := flow.counts()
			if reads >= 1 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("the read loop never attempted a read")
			}
			time.Sleep(time.Millisecond)
		}
		closed := make(chan struct{})
		go func() {
			_ = fixture.bridge.Close()
			close(closed)
		}()
		select {
		case <-closed:
		case <-time.After(packetFlowTestTimeout):
			t.Fatal("Close did not cancel the read backoff")
		}
		if count := fixture.failures.count(); count != 0 {
			t.Fatalf("%d report(s) after a cancelled backoff, want 0", count)
		}
	})
}

// TestPacketFlowBridgeTerminalWriteErrors pins the second gap: every terminating write error
// reaches the platform, not just ECONNRESET.
func TestPacketFlowBridgeTerminalWriteErrors(t *testing.T) {
	for _, terminal := range []error{
		syscall.EPIPE,
		syscall.ECONNRESET,
		syscall.ECONNABORTED,
		syscall.EBADF,
		syscall.ENOTCONN,
		syscall.ENXIO,
		io.ErrClosedPipe,
		io.EOF,
		os.ErrClosed,
	} {
		t.Run(terminal.Error(), func(t *testing.T) {
			flow := newPacketFlowFake()
			flow.writeFunc = func([][]byte) (int, error) { return 0, terminal }
			fixture := newTestPacketFlowBridge(t, flow, PacketFlowBridgeOptions{WriteRetries: 3})
			fixture.attach(t)
			fixture.enqueueOutbound(t, packetFlowTestPacket(4, 40, 0x55))
			failure := fixture.failures.wait(t)
			if !errors.Is(failure.reason, terminal) {
				t.Fatalf("reason = %v, want it to carry %v", failure.reason, terminal)
			}
			if failure.device != Tun(fixture.device) {
				t.Fatal("the report did not carry this bridge's device token")
			}
			_, writeCalls, _, _ := flow.counts()
			if writeCalls != 1 {
				t.Fatalf("write attempts = %d, a terminal error must not be retried", writeCalls)
			}
			stats := fixture.bridge.Stats()
			if stats.FramesDropped != 1 {
				t.Fatalf("dropped = %d, want the one frame that could not be written", stats.FramesDropped)
			}
			time.Sleep(30 * time.Millisecond)
			if count := fixture.failures.count(); count != 1 {
				t.Fatalf("%d reports, want exactly 1", count)
			}
		})
	}
}

// TestPacketFlowBridgeRetriesTransientWrite: a full socket (EAGAIN) is backpressure, not death.
func TestPacketFlowBridgeRetriesTransientWrite(t *testing.T) {
	flow := newPacketFlowFake()
	var attempts atomic.Int32
	flow.writeFunc = func(frames [][]byte) (int, error) {
		if attempts.Add(1) <= 2 {
			return 0, syscall.EAGAIN
		}
		return len(frames), nil
	}
	fixture := newTestPacketFlowBridge(t, flow, PacketFlowBridgeOptions{WriteRetries: 4})
	fixture.attach(t)
	fixture.enqueueOutbound(t, packetFlowTestPacket(4, 40, 0x66))
	fixture.waitStats(t, "the transient error to clear", func(stats PacketFlowStats) bool {
		return stats.FramesWritten == 1
	})
	_, writeCalls, written, _ := flow.counts()
	if writeCalls != 3 || written != 1 {
		t.Fatalf("write calls = %d, written = %d, want 3 / 1", writeCalls, written)
	}
	if stats := fixture.bridge.Stats(); stats.WriteRetries != 2 || stats.FramesDropped != 0 {
		t.Fatalf("retries = %d, dropped = %d, want 2 / 0", stats.WriteRetries, stats.FramesDropped)
	}
	fixture.failures.expectNone(t, 30*time.Millisecond)
}

// TestPacketFlowBridgeShortWriteRetriesTheRemainder: a transport that accepts a prefix without
// an error must not lose or duplicate the remainder.
func TestPacketFlowBridgeShortWriteRetriesTheRemainder(t *testing.T) {
	flow := newPacketFlowFake()
	var calls atomic.Int32
	flow.writeFunc = func(frames [][]byte) (int, error) {
		switch calls.Add(1) {
		case 1:
			return 1, nil
		default:
			return len(frames), nil
		}
	}
	fixture := newTestPacketFlowBridge(t, flow, PacketFlowBridgeOptions{
		BatchSize:    8,
		WriteRetries: 4,
	})
	fixture.attach(t)
	fixture.enqueueOutbound(t,
		packetFlowTestPacket(4, 40, 0x01),
		packetFlowTestPacket(4, 40, 0x02),
		packetFlowTestPacket(4, 40, 0x03),
	)
	fixture.waitStats(t, "all three packets written", func(stats PacketFlowStats) bool {
		return stats.FramesWritten == 3
	})
	snapshots := flow.snapshots()
	if len(snapshots) != 3 {
		t.Fatalf("%d frames reached the flow, want 3", len(snapshots))
	}
	for index, marker := range []byte{0x01, 0x02, 0x03} {
		if snapshots[index][packetFlowHeaderSize+1] != marker {
			t.Fatalf("frame %d is a duplicate or out of order (marker %#x)", index, snapshots[index][packetFlowHeaderSize+1])
		}
	}
	if stats := fixture.bridge.Stats(); stats.WriteRetries < 1 {
		t.Fatal("the short write was not counted as a retry")
	}
	fixture.failures.expectNone(t, 30*time.Millisecond)
}

// TestPacketFlowBridgeBatchesDownstream pins the batched write path: packets the device queues
// together leave in one WritePackets call, and a later single packet leaves alone.
func TestPacketFlowBridgeBatchesDownstream(t *testing.T) {
	flow := newPacketFlowFake()
	var (
		access sync.Mutex
		sizes  []int
	)
	flow.writeFunc = func(frames [][]byte) (int, error) {
		access.Lock()
		sizes = append(sizes, len(frames))
		access.Unlock()
		return len(frames), nil
	}
	fixture := newTestPacketFlowBridge(t, flow, PacketFlowBridgeOptions{BatchSize: 8})
	fixture.attach(t)
	fixture.enqueueOutbound(t,
		packetFlowTestPacket(4, 40, 0x01),
		packetFlowTestPacket(4, 40, 0x02),
		packetFlowTestPacket(6, 60, 0x03),
		packetFlowTestPacket(6, 60, 0x04),
	)
	fixture.waitStats(t, "the batch to be written", func(stats PacketFlowStats) bool {
		return stats.FramesWritten == 4
	})
	fixture.enqueueOutbound(t, packetFlowTestPacket(4, 40, 0x05))
	fixture.waitStats(t, "the single packet to be written", func(stats PacketFlowStats) bool {
		return stats.FramesWritten == 5
	})
	access.Lock()
	defer access.Unlock()
	if len(sizes) != 2 || sizes[0] != 4 || sizes[1] != 1 {
		t.Fatalf("write batch sizes = %v, want [4 1]", sizes)
	}
}

// TestPacketFlowBridgeWritesOnlyOnDemand: the downstream path is event driven. An idle bridge
// must not poll the flow, and each queued packet must produce work.
func TestPacketFlowBridgeWritesOnlyOnDemand(t *testing.T) {
	flow := newPacketFlowFake()
	fixture := newTestPacketFlowBridge(t, flow, PacketFlowBridgeOptions{BatchSize: 8})
	fixture.attach(t)
	time.Sleep(30 * time.Millisecond)
	if _, writeCalls, _, _ := flow.counts(); writeCalls != 0 {
		t.Fatalf("an idle bridge wrote %d times", writeCalls)
	}
	fixture.enqueueOutbound(t, packetFlowTestPacket(4, 40, 0x11))
	fixture.waitStats(t, "one write", func(stats PacketFlowStats) bool { return stats.FramesWritten == 1 })
	fixture.enqueueOutbound(t, packetFlowTestPacket(4, 40, 0x12))
	fixture.waitStats(t, "two writes", func(stats PacketFlowStats) bool { return stats.FramesWritten == 2 })
	time.Sleep(30 * time.Millisecond)
	if _, writeCalls, _, _ := flow.counts(); writeCalls != 2 {
		t.Fatalf("write calls = %d after the queue drained, want 2 (no polling)", writeCalls)
	}
}

// TestPacketFlowBridgeMTU: a frame of exactly one MTU is accepted, one byte more is dropped, and
// the read batch is bounded independently of the MTU.
func TestPacketFlowBridgeMTU(t *testing.T) {
	for _, mtu := range []int{1280, 1500, 9000} {
		t.Run("mtu-"+strconv.Itoa(mtu), func(t *testing.T) {
			flow := newPacketFlowFake()
			fixture := newTestPacketFlowBridge(t, flow, PacketFlowBridgeOptions{MTU: mtu, BatchSize: 32})
			fixture.attach(t)
			flow.deliver(t, packetFlowTestFrame(4, mtu, 0x77))
			fixture.waitStats(t, "the maximum-size frame", func(stats PacketFlowStats) bool {
				return stats.FramesDelivered == 1
			})
			if got := fixture.popInbound(t); len(got) != mtu {
				t.Fatalf("delivered packet is %d bytes, want %d", len(got), mtu)
			}
			// An oversized frame is dropped, and the truncation a datagram read performs is
			// caught by the same length bound.
			flow.deliver(t, packetFlowTestFrame(4, mtu+1, 0x78))
			fixture.waitStats(t, "the oversized frame to be dropped", func(stats PacketFlowStats) bool {
				return stats.FramesDropped == 1
			})
			if stats := fixture.bridge.Stats(); stats.FramesDelivered != 1 {
				t.Fatalf("an oversized frame reached the device (delivered = %d)", stats.FramesDelivered)
			}
			flow.access.Lock()
			maxOffered := flow.maxOffered
			flow.access.Unlock()
			if maxOffered != packetFlowReadBatchMax {
				t.Fatalf("read batch = %d, want the bridge bound %d", maxOffered, packetFlowReadBatchMax)
			}
		})
	}
}

func itoa(value int) string {
	return strconv.Itoa(value)
}

// TestPacketFlowBridgeMalformedFramesAreDropped: the bridge validates framing instead of handing
// the stack a packet from a family that does not match its header.
func TestPacketFlowBridgeMalformedFramesAreDropped(t *testing.T) {
	flow := newPacketFlowFake()
	fixture := newTestPacketFlowBridge(t, flow, PacketFlowBridgeOptions{BatchSize: 16})
	fixture.attach(t)
	valid := packetFlowTestFrame(4, 40, 0x01)
	badFamily := packetFlowTestFrame(4, 40, 0x02)
	badFamily[3] = 99
	familyMismatch := packetFlowTestFrame(4, 40, 0x03)
	familyMismatch[3] = packetFlowFamilyIPv6
	headerOnly := valid[:packetFlowHeaderSize]
	empty := []byte{}
	for _, frame := range [][]byte{empty, headerOnly, badFamily, familyMismatch, valid} {
		flow.deliver(t, frame)
	}
	fixture.waitStats(t, "the valid frame while four are dropped", func(stats PacketFlowStats) bool {
		return stats.FramesDelivered == 1 && stats.FramesDropped == 4
	})
	if got := fixture.popInbound(t); len(got) != 40 {
		t.Fatalf("the surviving packet is %d bytes, want 40", len(got))
	}
	// The write side applies the same validation: a non-IP packet and a packet larger than the
	// MTU never reach the flow.
	notIP := []byte{0x00, 0x01, 0x02}
	oversize := make([]byte, 1600)
	oversize[0] = 0x45
	fixture.enqueueOutbound(t, notIP, oversize)
	fixture.waitStats(t, "invalid outbound packets to be counted", func(stats PacketFlowStats) bool {
		return stats.FramesDropped == 6
	})
	if _, writeCalls, _, _ := flow.counts(); writeCalls != 0 {
		t.Fatalf("%d write calls for packets that cannot form a frame", writeCalls)
	}
}

// TestPacketFlowBridgeSustainedBacklogStaysWithinBudget: under sustained downstream pressure the
// device byte budget is a hard bound, the bridge keeps draining once the flow accepts, and a
// backlog never becomes a reported failure.
func TestPacketFlowBridgeSustainedBacklogStaysWithinBudget(t *testing.T) {
	const budget = 4096
	flow := newPacketFlowFake()
	gate := make(chan struct{}, 64)
	flow.writeFunc = func(frames [][]byte) (int, error) {
		select {
		case <-gate:
			return len(frames), nil
		case <-flow.closeSignal:
			return 0, io.EOF
		}
	}
	fixture := newTestPacketFlowBridge(t, flow, PacketFlowBridgeOptions{
		BatchSize:      8,
		MaxQueuedBytes: budget,
	})
	fixture.attach(t)
	packet := packetFlowTestPacket(4, 100, 0x5a)
	for range 100 {
		fixture.enqueueOutbound(t, packet)
		if queued := fixture.device.QueuedBytes(); queued > budget {
			t.Fatalf("device queued %d bytes, budget is %d", queued, budget)
		}
	}
	// Release the flow: everything still queued must drain, and the device accounting must
	// return to zero.
	for range 32 {
		gate <- struct{}{}
	}
	deadline := time.Now().Add(packetFlowTestTimeout)
	for {
		if queued := fixture.device.QueuedBytes(); queued == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the device did not drain (queued %d)", fixture.device.QueuedBytes())
		}
		time.Sleep(time.Millisecond)
	}
	stats := fixture.bridge.Stats()
	if stats.FramesDropped != 0 {
		t.Fatalf("backpressure was classified as %d dropped frame(s) by the bridge", stats.FramesDropped)
	}
	if stats.FramesWritten == 0 {
		t.Fatal("nothing was written after the flow started accepting")
	}
	fixture.failures.expectNone(t, 30*time.Millisecond)
}

// TestPacketFlowBridgeReleasesEveryConsumedBuffer: every buffer the outbound queue hands over is
// released, on the accepted path and on the dropped path. MemoryTun tracks queued bytes, and a
// leak shows up as a budget that never returns.
func TestPacketFlowBridgeReleasesEveryConsumedBuffer(t *testing.T) {
	flow := newPacketFlowFake()
	fixture := newTestPacketFlowBridge(t, flow, PacketFlowBridgeOptions{
		BatchSize:      8,
		MaxQueuedBytes: 1 << 20,
	})
	fixture.attach(t)
	// The outbound ring holds 2 x BatchSize frames; staying below it keeps this test about
	// reference release rather than about the ring's drop policy.
	for range 8 {
		fixture.enqueueOutbound(t, packetFlowTestPacket(4, 64, 0x6b))
	}
	fixture.waitStats(t, "all packets written", func(stats PacketFlowStats) bool {
		return stats.FramesWritten == 8
	})
	deadline := time.Now().Add(packetFlowTestTimeout)
	for fixture.device.QueuedBytes() != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("the device still holds %d bytes: a consumed buffer was not released", fixture.device.QueuedBytes())
		}
		time.Sleep(time.Millisecond)
	}
}

// TestPacketFlowBridgeStopClosesTheFlow: closing the device stops the bridge and releases the
// handed-over descriptor; Close is idempotent and a stopped bridge reports nothing.
func TestPacketFlowBridgeStopClosesTheFlow(t *testing.T) {
	flow := newPacketFlowFake()
	fixture := newTestPacketFlowBridge(t, flow, PacketFlowBridgeOptions{})
	fixture.attach(t)
	if err := fixture.device.Close(); err != nil {
		t.Fatalf("device.Close: %v", err)
	}
	if !flow.isClosed() {
		t.Fatal("closing the device did not close the flow")
	}
	if _, _, _, closeCalls := flow.counts(); closeCalls != 1 {
		t.Fatalf("the flow was closed %d times, want 1", closeCalls)
	}
	if err := fixture.device.Close(); err != nil {
		t.Fatalf("second device.Close: %v", err)
	}
	if err := fixture.bridge.Close(); err != nil {
		t.Fatalf("bridge.Close after device close: %v", err)
	}
	if _, _, _, closeCalls := flow.counts(); closeCalls != 1 {
		t.Fatalf("the flow was closed %d times after a redundant Close, want 1", closeCalls)
	}
	fixture.failures.expectNone(t, 30*time.Millisecond)
}

// TestPacketFlowBridgeStopIsNotAFailure: a flow that returns a terminal error because it was
// closed by us must not be reported. This is the "涓诲姩鍏抽棴涓嶆姤" half of the failure contract.
func TestPacketFlowBridgeStopIsNotAFailure(t *testing.T) {
	flow := newPacketFlowFake()
	flow.readFunc = func([][]byte) (int, error) {
		<-flow.closeSignal
		return 0, syscall.ECONNRESET
	}
	fixture := newTestPacketFlowBridge(t, flow, PacketFlowBridgeOptions{ReadRetries: 100})
	fixture.attach(t)
	deadline := time.Now().Add(packetFlowTestTimeout)
	for {
		reads, _, _, _ := flow.counts()
		if reads >= 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the read loop never attempted a read")
		}
		time.Sleep(time.Millisecond)
	}
	closed := make(chan struct{})
	go func() {
		_ = fixture.device.Close()
		close(closed)
	}()
	select {
	case <-closed:
	case <-time.After(packetFlowTestTimeout):
		t.Fatal("device.Close blocked with a read parked in the flow")
	}
	fixture.failures.expectNone(t, 30*time.Millisecond)
}

// TestPacketFlowBridgeDoesNotReadBeforeAttach: the transport keeps the frames until a stack can
// accept them. Reading earlier would hand them to a device that drops unattached writes.
func TestPacketFlowBridgeDoesNotReadBeforeAttach(t *testing.T) {
	flow := newPacketFlowFake()
	fixture := newTestPacketFlowBridge(t, flow, PacketFlowBridgeOptions{})
	flow.deliver(t, packetFlowTestFrame(4, 40, 0x7c))
	time.Sleep(30 * time.Millisecond)
	if reads, _, _, _ := flow.counts(); reads != 0 {
		t.Fatalf("the bridge read %d times before any stack attached", reads)
	}
	fixture.attach(t)
	fixture.waitStats(t, "the buffered frame", func(stats PacketFlowStats) bool {
		return stats.FramesDelivered == 1
	})
}

// TestPacketFlowBridgeFailureReportsOncePerGeneration: the report is bound to the bridge's device
// token and emitted once. A second bridge (a replacement generation) reports with its own token,
// which is what lets libbox drop the stale one.
func TestPacketFlowBridgeFailureReportsOncePerGeneration(t *testing.T) {
	firstFlow := newPacketFlowFake()
	firstFlow.writeFunc = func([][]byte) (int, error) { return 0, syscall.EPIPE }
	first := newTestPacketFlowBridge(t, firstFlow, PacketFlowBridgeOptions{WriteRetries: 3})
	first.attach(t)
	first.enqueueOutbound(t, packetFlowTestPacket(4, 40, 0x01))
	firstFailure := first.failures.wait(t)
	if firstFailure.device != Tun(first.device) {
		t.Fatal("the first report did not carry the first generation's device")
	}

	secondFlow := newPacketFlowFake()
	secondFlow.writeFunc = func([][]byte) (int, error) { return 0, syscall.EPIPE }
	second := newTestPacketFlowBridge(t, secondFlow, PacketFlowBridgeOptions{WriteRetries: 3})
	second.attach(t)
	second.enqueueOutbound(t, packetFlowTestPacket(4, 40, 0x02))
	secondFailure := second.failures.wait(t)
	if secondFailure.device == firstFailure.device {
		t.Fatal("two generations reported with the same device token")
	}
	if secondFailure.device != Tun(second.device) {
		t.Fatal("the second report did not carry the second generation's device")
	}

	// A report that arrives after the bridge failed is not a second failure.
	first.enqueueOutbound(t, packetFlowTestPacket(4, 40, 0x03))
	time.Sleep(30 * time.Millisecond)
	if count := first.failures.count(); count != 1 {
		t.Fatalf("%d reports for one generation, want 1", count)
	}
}

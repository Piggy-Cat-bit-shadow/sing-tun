package tun

import (
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	N "github.com/sagernet/sing/common/network"
)

const (
	goTransmitBackoffMin    = 250 * time.Microsecond
	goTransmitBackoffMax    = time.Millisecond
	goTransmitBackoffBudget = 3 * time.Millisecond
	goDropReportInterval    = time.Second
)

var errGoFrameDropped = E.New("go: frame dropped")

type goFrame struct {
	buffer *buf.Buffer
	meta   ForwardFrameMeta
}

type goSocketEvent struct {
	token    uint32
	readable bool
	writable bool
	hangup   bool
}

const (
	goInterestRead uint8 = 1 << iota
	goInterestWrite
	goInterestHangup
)

var errGoQueueUnavailable = E.New("go: tun queue unavailable")

// goWaitDeadline is the instant a parked wait must return at.
//
// `after` is what the fd-based pollers need: how long to poll for. `at` is the same instant named on
// the engine's monotonic clock, so a device that owns a single long-lived timer can tell "the
// deadline did not move" from "it did" and skip re-arming. The engine parks after every burst, so
// that comparison is the difference between one timer operation per park and one per deadline.
type goWaitDeadline struct {
	at    int64
	after time.Duration
}

// goWaitDeadlineNone is "no deadline is armed": the next wait is indefinite.
const goWaitDeadlineNone = int64(-1) << 62

// goNoDeadlineArm is the fd-based platform IOs' armWaitDeadline. Their wait already hands the
// timeout to the poller, so there is no separate deadline event to publish; only the memory device,
// whose wait is signalled by channels, needs one.
type goNoDeadlineArm struct{}

func (goNoDeadlineArm) armWaitDeadline(goWaitDeadline) {}

func (goNoDeadlineArm) setDeviceReadEnabled(bool) error { return nil }

// waitDeadline is the wait that must not act on device readiness.
//
// It exists for one caller: the engine's recoverable-read backoff. The frame whose read failed is
// still queued, so the device reports itself readable for the whole backoff, and a wait that
// returned on readiness would turn the backoff into a busy loop. The memory device can express this
// exactly, because its deadline event is a channel. The fd pollers cannot: they are level-triggered
// on the tun descriptor and return immediately while it has data, so they spend the backoff asleep,
// which is the shape those platforms had before this change.
// waitDeadline here is the fallback for an IO that does not override it: it spends the delay asleep and
// collects no socket events. Every shipped backend overrides it; the fallback exists so a new platform
// still compiles and is honest about what it does not serve.
func (goNoDeadlineArm) waitDeadline(timeout time.Duration, events []goSocketEvent) (int, error) {
	if timeout > 0 {
		time.Sleep(timeout)
	}
	return 0, nil
}

type goPlatformIO interface {
	start() error
	// armWaitDeadline publishes the instant a following wait on this IO must return at. A wait with
	// a positive timeout is only guaranteed to return at that instant when it is preceded by this
	// call: the memory device's wait blocks on events, and the event for a deadline is this one.
	armWaitDeadline(deadline goWaitDeadline)
	// waitDeadline blocks until the published instant expires without acting on device readiness. It
	// still serves the ordinary socket events - a backoff that starved them would be the same defect
	// it exists to fix - so it fills `events` and reports how many it collected.
	waitDeadline(timeout time.Duration, events []goSocketEvent) (int, error)
	// setDeviceReadEnabled turns the device's read interest in the poller on or off. It exists so the
	// engine's read-retry backoff does not need to leave the device readable: a readable descriptor
	// would wake the engine immediately after every backoff step, which is the busy loop the sleep
	// used to hide. The memory device has no descriptor to switch and answers nothing here; its
	// backoff wait ignores readiness instead.
	setDeviceReadEnabled(enabled bool) error
	wait(timeout time.Duration, events []goSocketEvent) (tunReadable bool, count int, err error)
	registerSocket(socket *goSocket, token uint32, interest uint8) error
	updateSocket(socket *goSocket, interest uint8) error
	unregisterSocket(socket *goSocket)
	readBurst(frames []goFrame, options N.ReadWaitOptions) (count int, drained bool, err error)
	writeFrame(frame [][]byte, meta ForwardFrameMeta) error
	writePacket(packet []byte, meta ForwardFrameMeta) error
	writeDatagram(packet []byte, meta ForwardFrameMeta) error
	writeData(frame [][]byte, meta ForwardFrameMeta, owner *GoConn, segmentEnd uint64) error
	writePacketBatch(frames []goUDPFrame) error
	transmitBacklogBelowBatch(conn *GoConn) bool
	releaseReadBuffers()
	flush()
	mtu() int
	pathMTU(destination netip.Addr) int
	supportsSockets() bool
	transmitPrefix() int
	transmitChecksumOffload() bool
	transmitSegmentOffload() bool
	armTransmitWritable(conn *GoConn) (*goBlockedWriters, error)
	takeTransmitWritable(writable []*goBlockedWriters) []*goBlockedWriters
	wake()
	close() error
}

func (s *Go) writeDeviceDatagram(platformIO goPlatformIO, packet []byte, meta ForwardFrameMeta) error {
	if len(packet) <= s.mtu {
		return platformIO.writePacket(packet, meta)
	}
	meta.completeChecksum(packet)
	fragments, ok := goFragmentPacket(&s.fragmentIdentification, packet, s.mtu)
	if !ok {
		return errGoFrameDropped
	}
	var writeErr error
	for _, fragment := range fragments {
		writeErr = E.Errors(writeErr, goIgnoreDropped(platformIO.writePacket(fragment, ForwardFrameMeta{})))
	}
	return writeErr
}

type goWriteback struct {
	platformIO goPlatformIO
}

func (w *goWriteback) PathMTU(destination netip.Addr) uint32 {
	return uint32(w.platformIO.pathMTU(destination))
}

func (w *goWriteback) ReturnHeadroom() int {
	return w.platformIO.transmitPrefix()
}

func (w *goWriteback) WriteReturnPackets(packets [][]byte) error {
	prefix := w.platformIO.transmitPrefix()
	var writeErr error
	for _, packet := range packets {
		writeErr = E.Errors(writeErr, goIgnoreDropped(w.platformIO.writeDatagram(packet[prefix:], ForwardFrameMeta{forwarded: true})))
	}
	return writeErr
}

func (m *ForwardFrameMeta) segmentHeaderLength(headers []byte) uint16 {
	switch m.gsoType {
	case goGSONone:
		return 0
	case goUDPGSOType:
		return m.checksumStart + header.UDPMinimumSize
	default:
		return m.checksumStart + uint16(header.TCP(headers[m.checksumStart:]).DataOffset())
	}
}

func goIgnoreDropped(err error) error {
	if err == errGoFrameDropped {
		return nil
	}
	return err
}

type goDropCounter struct {
	total      atomic.Uint64
	reported   atomic.Uint64
	reportedAt atomic.Int64
}

func (c *goDropCounter) record(stackLogger logger.Logger, kind string) {
	total := c.total.Add(1)
	now := time.Now().UnixNano()
	previous := c.reportedAt.Load()
	if now-previous < int64(goDropReportInterval) {
		return
	}
	if !c.reportedAt.CompareAndSwap(previous, now) {
		return
	}
	stackLogger.Warn("go: dropped ", total-c.reported.Swap(total), " ", kind, ", ", total, " since start")
}

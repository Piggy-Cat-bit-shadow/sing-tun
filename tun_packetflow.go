package tun

// The Go half of a PacketFlow bridge (T07).
//
// # What this is for
//
// On Apple platforms the normal TUN transport is the utun descriptor the platform hands over:
// the Go stack reads and writes that descriptor directly. A PacketFlow bridge is the fallback
// transport for the case where there is no descriptor to hand over: the platform keeps the
// device end of an AF_UNIX/SOCK_DGRAM socketpair, pumps NEPacketTunnelFlow packets through it,
// and hands the other end over as Options.FileDescriptor.
//
// This file owns the side of that bridge that lives in Go. It is deliberately platform-neutral
// and drivable through PacketFlow, so the contract below is testable on any host with a fake in
// place of the platform transport.
//
// # The three gaps this fixes against the reference implementation
//
//  1. fromApp (flow -> stack) reads io.EOF as a retryable hiccup with no delay, which turns "the
//     peer closed first" into a 100% CPU spin with no failure. Here every read failure goes
//     through a bounded, cancellable backoff and a bounded number of attempts, and then becomes
//     ONE terminal failure report.
//  2. toApp (stack -> flow) only recognised ECONNRESET as terminal, and silently released every
//     other write error. Here the write errors are classified: the terminal class (EOF, EPIPE,
//     ECONNRESET, EBADF, ENOTCONN, ...) reports immediately, the retryable class (EAGAIN,
//     ENOBUFS, EINTR, short write) retries with a bounded, cancellable backoff and drops the
//     remainder after the budget with a counter, and an unrecognised error is retried and then
//     reported rather than swallowed.
//  3. The failure callback had no generation. Here the report is bound to the device this bridge
//     was built for - the same tun.Tun token the T03 stack reports with and libbox's
//     tunnelGeneration claims against - and it is emitted at most once per bridge. A late report
//     from a replaced bridge carries the old device and is dropped by the generation check.
//
// # Ownership
//
// The bridge owns the PacketFlow and the MemoryTun it builds. Closing the device is what stops
// the bridge: MemoryTun.Close runs the OnClose hook, which closes the flow (and with it the
// handed-over descriptor) and waits for the bridge's goroutines. The engine's own attach starts
// the flow reader, so no frame is consumed before a stack can accept it.

import (
	"errors"
	"io"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
)

// PacketFlow is the platform half of a PacketFlow bridge.
//
// Frames are in the handed-over descriptor's wire format: a 4-byte big-endian address family
// (Darwin AF_INET / AF_INET6) followed by exactly one IP packet, one frame per call slot. The
// implementation must not retain the frame buffers after the call returns.
type PacketFlow interface {
	// ReadPackets fills frames with up to len(frames) complete frames and returns how many it
	// filled. It blocks until at least one frame is available. Each frames[i] slot is caller
	// owned, has room for one header plus one MTU plus one byte, and the implementation leaves
	// frames[i] sliced to the exact frame length. A clean peer shutdown returns io.EOF; Close
	// must unblock the call with an error.
	ReadPackets(frames [][]byte) (int, error)
	// WritePackets writes complete frames and returns how many it accepted. A nil error with
	// n < len(frames) is a short write and the bridge retries the remainder. Close must unblock
	// the call with an error.
	WritePackets(frames [][]byte) (int, error)
	// Close releases the transport, including the handed-over descriptor. It is idempotent and
	// safe to call concurrently with ReadPackets/WritePackets.
	Close() error
}

const (
	// packetFlowReadBatchMax bounds how many frames one read call may hand over, and with it
	// the bridge's read buffers (one MTU-sized buffer per slot).
	packetFlowReadBatchMax = 16
	// packetFlowDefaultRetryInitial and packetFlowDefaultRetryMax bound the cancellable
	// backoff: 1, 2, 4, ... capped at 64 ms.
	packetFlowDefaultRetryInitial = time.Millisecond
	packetFlowDefaultRetryMax     = 64 * time.Millisecond
	// packetFlowDefaultReadRetries is how many consecutive read hiccups (EOF included) the
	// bridge tolerates before it reports. With the default backoff that is about 191 ms, which
	// is bounded and short enough for the platform to end a dead tunnel.
	packetFlowDefaultReadRetries = 8
	// packetFlowDefaultWriteRetries is how many backoffs one downstream batch may spend before
	// its remainder is dropped with a counter. Backpressure must not end the tunnel.
	packetFlowDefaultWriteRetries = 8
)

// PacketFlowBridgeOptions configures a PacketFlow bridge. Zero values select the defaults.
type PacketFlowBridgeOptions struct {
	// MTU is the tunnel MTU. Frames larger than header + MTU are dropped as malformed.
	MTU int
	// BatchSize is the MemoryTun batch size (rings, drain batch). Zero selects the MemoryTun
	// default.
	BatchSize int
	// MaxQueuedBytes is the device-wide queue budget, in bytes. Zero selects the MemoryTun
	// default.
	MaxQueuedBytes int
	Logger         logger.Logger
	// FailureHandler receives at most one terminal bridge failure. The first argument is the
	// device this bridge built; it is the generation token the platform claims against. The
	// handler is called from its own goroutine and must not block.
	FailureHandler TunFailureHandler
	// ReadRetries and WriteRetries override the bounded retry budgets. Negative values select
	// zero retries; zero selects the default.
	ReadRetries  int
	WriteRetries int
	RetryInitial time.Duration
	RetryMax     time.Duration
}

// PacketFlowStats is a snapshot of the bridge's counters. They exist for the same reason the
// reference implementation keeps its bridge counters: "the tunnel shows connected and carries
// nothing" is indistinguishable from a working tunnel without them.
type PacketFlowStats struct {
	// FramesRead is how many frames the flow returned.
	FramesRead uint64
	// FramesDelivered is how many frames reached the device's inbound ring.
	FramesDelivered uint64
	// FramesDropped is malformed frames plus downstream frames dropped after the retry budget
	// or because the bridge had already failed.
	FramesDropped uint64
	// FramesWritten is how many frames the flow accepted.
	FramesWritten uint64
	// ReadRetries and WriteRetries count the bounded backoffs actually taken.
	ReadRetries  uint64
	WriteRetries uint64
}

// PacketFlowBridge connects a PacketFlow to a MemoryTun. The MemoryTun is the device the Go
// stack consumes; the bridge moves frames between it and the flow.
type PacketFlowBridge struct {
	flow           PacketFlow
	tun            *MemoryTun
	logger         logger.Logger
	failureHandler TunFailureHandler
	mtu            int
	readBatch      int
	readRetries    int
	writeRetries   int
	retryInitial   time.Duration
	retryMax       time.Duration

	startAccess sync.Mutex
	started     bool
	readStarted atomic.Bool
	stopped     atomic.Bool
	failed      atomic.Bool
	stopSignal  chan struct{}
	readDone    chan struct{}

	// writeAccess serialises the flow writes: PacketFlow does not promise concurrency, and the
	// device may drain several caller-owned queues.
	writeAccess  sync.Mutex
	writeFrames  [][]byte
	writeBuffers [][]byte

	activityAccess sync.Mutex
	activityCond   *sync.Cond
	activeWrites   int

	// readBuffers are the caller-owned slots handed to ReadPackets. They exist for the life of
	// the bridge: the flow never retains them past the call.
	readBuffers [][]byte

	framesRead      atomic.Uint64
	framesDelivered atomic.Uint64
	framesDropped   atomic.Uint64
	framesWritten   atomic.Uint64
	readRetryCount  atomic.Uint64
	writeRetryCount atomic.Uint64
}

// NewPacketFlowBridge builds the device and its bridge. The flow is owned by the bridge from
// here on: closing the device closes it.
func NewPacketFlowBridge(flow PacketFlow, options PacketFlowBridgeOptions) (*PacketFlowBridge, error) {
	if flow == nil {
		return nil, E.New("tun: packet flow bridge needs a flow")
	}
	if options.MTU <= 0 || options.MTU > memoryTunMaxPacketSize {
		return nil, E.New("tun: packet flow bridge mtu ", options.MTU, " is out of range")
	}
	bridge := &PacketFlowBridge{
		flow:           flow,
		logger:         options.Logger,
		failureHandler: options.FailureHandler,
		mtu:            options.MTU,
		readRetries:    options.ReadRetries,
		writeRetries:   options.WriteRetries,
		retryInitial:   options.RetryInitial,
		retryMax:       options.RetryMax,
		stopSignal:     make(chan struct{}),
		readDone:       make(chan struct{}),
	}
	if bridge.readRetries == 0 {
		bridge.readRetries = packetFlowDefaultReadRetries
	}
	if bridge.writeRetries == 0 {
		bridge.writeRetries = packetFlowDefaultWriteRetries
	}
	if bridge.retryInitial <= 0 {
		bridge.retryInitial = packetFlowDefaultRetryInitial
	}
	if bridge.retryMax < bridge.retryInitial {
		bridge.retryMax = max(packetFlowDefaultRetryMax, bridge.retryInitial)
	}
	batchSize := options.BatchSize
	if batchSize <= 0 {
		batchSize = memoryTunDefaultBatchSize
	}
	bridge.readBatch = min(batchSize, packetFlowReadBatchMax)
	bridge.readBuffers = make([][]byte, bridge.readBatch)
	for i := range bridge.readBuffers {
		bridge.readBuffers[i] = make([]byte, packetFlowHeaderSize+bridge.mtu+1)
	}
	bridge.activityCond = sync.NewCond(&bridge.activityAccess)
	bridge.tun = NewMemoryTun(MemoryTunOptions{
		MTU:            bridge.mtu,
		BatchSize:      batchSize,
		MaxQueuedBytes: options.MaxQueuedBytes,
		Outbound:       bridge.writeToApp,
		OnAttach:       bridge.startFromDevice,
		OnClose:        bridge.closeFromDevice,
	})
	return bridge, nil
}

// Tun returns the device to run the Go stack on.
func (b *PacketFlowBridge) Tun() *MemoryTun {
	return b.tun
}

// Stats returns a snapshot of the bridge counters.
func (b *PacketFlowBridge) Stats() PacketFlowStats {
	return PacketFlowStats{
		FramesRead:      b.framesRead.Load(),
		FramesDelivered: b.framesDelivered.Load(),
		FramesDropped:   b.framesDropped.Load(),
		FramesWritten:   b.framesWritten.Load(),
		ReadRetries:     b.readRetryCount.Load(),
		WriteRetries:    b.writeRetryCount.Load(),
	}
}

// Start begins moving frames from the flow into the device. It is idempotent; the device's
// attach hook calls it, and a caller that wants the reader running before a stack exists (tests,
// or a platform that starts the flow ahead of the stack) may call it directly.
func (b *PacketFlowBridge) Start() error {
	b.startAccess.Lock()
	defer b.startAccess.Unlock()
	if b.stopped.Load() {
		return os.ErrClosed
	}
	if b.started {
		return nil
	}
	b.started = true
	b.readStarted.Store(true)
	go b.readLoop()
	return nil
}

// Close stops the bridge and closes the flow. It is idempotent and safe to call from the
// device's close hook, from a test, or after a failure. After it returns the flow has been
// closed (the handed-over descriptor is released) and no bridge goroutine is running.
func (b *PacketFlowBridge) Close() error {
	if !b.stopped.Swap(true) {
		close(b.stopSignal)
		// Unblock a pending ReadPackets/WritePackets. The transport's Close is documented to be
		// safe concurrently with both.
		_ = b.flow.Close()
		// Unblock a read loop parked on the device's byte budget and stop the outbound queue
		// loop. This is a no-op when the device's owner closed it first, which is the normal
		// path: MemoryTun.Close runs the OnClose hook after its own teardown.
		_ = b.tun.Close()
	}
	b.waitStopped()
	return nil
}

// waitStopped waits for the reader and for any in-flight downstream write. It must not be
// called from either of those goroutines; the bridge never calls Close from them.
func (b *PacketFlowBridge) waitStopped() {
	if b.readStarted.Load() {
		<-b.readDone
	}
	b.activityAccess.Lock()
	for b.activeWrites > 0 {
		b.activityCond.Wait()
	}
	b.activityAccess.Unlock()
}

func (b *PacketFlowBridge) startFromDevice() {
	_ = b.Start()
}

func (b *PacketFlowBridge) closeFromDevice() {
	_ = b.Close()
}

// fail reports a terminal failure once and releases the flow so both loops stop. It does not
// close the device: the owner of the device decides how the tunnel ends (the platform cancels
// it after the report), and a bridge that closed the stack's device under it would make the
// failure indistinguishable from an orderly shutdown.
func (b *PacketFlowBridge) fail(err error) {
	if err == nil || b.stopped.Load() {
		return
	}
	if !b.failed.CompareAndSwap(false, true) {
		return
	}
	if b.logger != nil {
		b.logger.Warn("packet flow bridge: ", err)
	}
	// Release the transport before reporting: the read loop is usually the caller, and it must
	// not stay blocked in a read that can never return.
	_ = b.flow.Close()
	handler := b.failureHandler
	if handler == nil {
		return
	}
	reportErr := err
	device := Tun(b.tun)
	// The report runs on its own goroutine so a platform that synchronously stops the tunnel
	// from the callback cannot deadlock the bridge's I/O loop in Close's wait.
	go handler(device, reportErr)
}

// waitRetry sleeps for the bounded, cancellable backoff of the given attempt. It reports false
// when the bridge is stopping.
func (b *PacketFlowBridge) waitRetry(attempt int) bool {
	delay := b.retryInitial
	for i := 1; i < attempt; i++ {
		if delay >= b.retryMax {
			break
		}
		delay *= 2
	}
	if delay > b.retryMax {
		delay = b.retryMax
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-b.stopSignal:
		return false
	case <-timer.C:
		return true
	}
}

// readLoop is the fromApp direction: flow -> device.
func (b *PacketFlowBridge) readLoop() {
	defer close(b.readDone)
	failures := 0
	for {
		if b.stopped.Load() || b.failed.Load() {
			return
		}
		// Restore every slot to its full length: ReadPackets sets frames[i] to the exact frame
		// length, so a slot that is not reset shrinks by one frame and silently truncates the
		// next one.
		b.resetReadBuffers()
		count, err := b.flow.ReadPackets(b.readBuffers)
		if err != nil {
			if b.stopped.Load() || b.failed.Load() || errors.Is(err, os.ErrClosed) {
				return
			}
			if terminalReadError(err) {
				b.fail(E.Cause(err, "packet flow: read"))
				return
			}
			failures++
			if failures > b.readRetries {
				b.fail(E.Cause(err, "packet flow: read (", failures, " attempts)"))
				return
			}
			b.readRetryCount.Add(1)
			if !b.waitRetry(failures) {
				return
			}
			continue
		}
		if count <= 0 {
			// No frame and no error is not allowed by the contract, but a broken adapter must
			// not turn into a busy loop: it takes the same bounded backoff as an error.
			failures++
			if failures > b.readRetries {
				b.fail(E.New("packet flow: read made no progress"))
				return
			}
			b.readRetryCount.Add(1)
			if !b.waitRetry(failures) {
				return
			}
			continue
		}
		failures = 0
		if count > len(b.readBuffers) {
			count = len(b.readBuffers)
		}
		b.framesRead.Add(uint64(count))
		for i := 0; i < count; i++ {
			packet, valid := packetFlowDecodeFrame(b.readBuffers[i], b.mtu)
			if !valid {
				b.framesDropped.Add(1)
				continue
			}
			err = b.tun.WaitWritePackets([][]byte{packet})
			if err != nil {
				if b.stopped.Load() || b.failed.Load() || errors.Is(err, os.ErrClosed) {
					return
				}
				if errors.Is(err, errFrameExceedsByteBudget) {
					// One frame larger than the whole device budget: dropping it is the defined
					// result and cannot be fixed by retrying.
					b.framesDropped.Add(1)
					continue
				}
				b.fail(E.Cause(err, "packet flow: hand over"))
				return
			}
			b.framesDelivered.Add(1)
		}
	}
}

// resetReadBuffers restores the read slots to their full length. ReadPackets slices each slot
// down to the frame it returned, so the next call needs the length back.
func (b *PacketFlowBridge) resetReadBuffers() {
	for index := range b.readBuffers {
		b.readBuffers[index] = b.readBuffers[index][:cap(b.readBuffers[index])]
	}
}

// writeToApp is the toApp direction: stack -> flow. It runs on the device's outbound queue
// goroutine, so blocking here is the device's backpressure: the queue stops draining and the
// stack's writers get the queue's own bounded treatment.
func (b *PacketFlowBridge) writeToApp(packets []*buf.Buffer) {
	// The queue hands its buffers over: every path below must release them.
	defer buf.ReleaseMulti(packets)
	if len(packets) == 0 {
		return
	}
	if b.stopped.Load() || b.failed.Load() {
		b.framesDropped.Add(uint64(len(packets)))
		return
	}
	b.activityAccess.Lock()
	b.activeWrites++
	b.activityAccess.Unlock()
	defer b.finishWrite()
	b.writeAccess.Lock()
	defer b.writeAccess.Unlock()
	if b.stopped.Load() || b.failed.Load() {
		b.framesDropped.Add(uint64(len(packets)))
		return
	}
	frames := b.prepareFrames(packets)
	if len(frames) == 0 {
		return
	}
	b.writeFramesToFlow(frames)
}

func (b *PacketFlowBridge) finishWrite() {
	b.activityAccess.Lock()
	b.activeWrites--
	if b.activeWrites <= 0 {
		b.activeWrites = 0
		b.activityCond.Broadcast()
	}
	b.activityAccess.Unlock()
}

// prepareFrames encodes the device's packets into wire frames. Caller holds writeAccess.
func (b *PacketFlowBridge) prepareFrames(packets []*buf.Buffer) [][]byte {
	if cap(b.writeFrames) < len(packets) {
		b.writeFrames = make([][]byte, 0, len(packets))
	}
	b.writeFrames = b.writeFrames[:0]
	for _, packet := range packets {
		payload := packet.Bytes()
		if len(payload) > b.mtu {
			// The device fragments to MTU, so this is a programming error, not something a
			// retry can fix. Drop the frame, count it, keep the bridge alive.
			b.framesDropped.Add(1)
			continue
		}
		for len(b.writeBuffers) <= len(b.writeFrames) {
			b.writeBuffers = append(b.writeBuffers, make([]byte, packetFlowHeaderSize+b.mtu))
		}
		frame, encoded := packetFlowEncodeFrame(b.writeBuffers[len(b.writeFrames)], payload)
		if !encoded {
			b.framesDropped.Add(1)
			continue
		}
		b.writeFrames = append(b.writeFrames, frame)
	}
	return b.writeFrames
}

// writeFramesToFlow writes frames with the bounded retry and error classification. Caller holds
// writeAccess.
func (b *PacketFlowBridge) writeFramesToFlow(frames [][]byte) {
	pending := frames
	retries := 0
	for len(pending) > 0 {
		if b.stopped.Load() || b.failed.Load() {
			b.framesDropped.Add(uint64(len(pending)))
			return
		}
		written, err := b.flow.WritePackets(pending)
		if written < 0 {
			written = 0
		}
		if written > len(pending) {
			written = len(pending)
		}
		if written > 0 {
			b.framesWritten.Add(uint64(written))
			pending = pending[written:]
		}
		if len(pending) == 0 {
			return
		}
		if err == nil {
			// A short write without an error: the transport accepted a prefix and the rest must
			// be retried. Treat it exactly like a retryable refusal.
			b.writeRetryCount.Add(1)
		} else if terminalWriteError(err) {
			b.framesDropped.Add(uint64(len(pending)))
			b.fail(E.Cause(err, "packet flow: write"))
			return
		} else if retryableWriteError(err) {
			b.writeRetryCount.Add(1)
		} else {
			// An error we cannot classify is not a reason to silently blackhole the tunnel. It
			// is retried, and if it persists it is reported: a bounded, observable failure.
			b.writeRetryCount.Add(1)
		}
		retries++
		if retries > b.writeRetries {
			b.framesDropped.Add(uint64(len(pending)))
			if b.logger != nil {
				b.logger.Warn("packet flow bridge: dropping ", len(pending), " frame(s) after ", retries-1, " retries: ", err)
			}
			if err != nil && !retryableWriteError(err) {
				// Unknown error: report it instead of dropping forever.
				b.fail(E.Cause(err, "packet flow: write"))
			}
			return
		}
		if !b.waitRetry(retries) {
			b.framesDropped.Add(uint64(len(pending)))
			return
		}
	}
}

// terminalReadError reports errors that mean the flow is gone and no retry can help. EOF is
// deliberately not in this class: the reference implementation's io.EOF handling is what this
// bridge exists to fix, so EOF takes the bounded backoff path and becomes a reported failure
// with a reason instead of either a spin or an immediate kill.
func terminalReadError(err error) bool {
	return terminalTransportError(err)
}

// terminalWriteError reports errors that mean the flow is gone. Unlike the read side, a write
// EOF is terminal: the transport accepts no more frames, and there is no point in retrying the
// same batch while the read side also sees the peer exit.
func terminalWriteError(err error) bool {
	return errors.Is(err, io.EOF) || terminalTransportError(err)
}

func terminalTransportError(err error) bool {
	for _, terminal := range []error{
		io.ErrClosedPipe,
		io.ErrUnexpectedEOF,
		os.ErrClosed,
		syscall.EPIPE,
		syscall.ECONNRESET,
		syscall.ECONNABORTED,
		syscall.EBADF,
		syscall.ENOTCONN,
		syscall.ENXIO,
	} {
		if errors.Is(err, terminal) {
			return true
		}
	}
	return false
}

// retryableWriteError reports the errors that mean "not now": the transport is full, the call
// was interrupted, or the peer is applying backpressure. A datagram transport reports a full
// socket this way.
func retryableWriteError(err error) bool {
	for _, retryable := range []error{
		syscall.EAGAIN,
		syscall.EWOULDBLOCK,
		syscall.ENOBUFS,
		syscall.ENOMEM,
		syscall.EINTR,
		syscall.ETIMEDOUT,
	} {
		if errors.Is(err, retryable) {
			return true
		}
	}
	return false
}

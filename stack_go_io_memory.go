package tun

import (
	"math"
	"net/netip"
	"os"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	N "github.com/sagernet/sing/common/network"
)

// The device's deadline timer is observed through these seams. They exist because the property the
// parked-wait path owes is a COUNT, not a shape: the engine parks after every burst, so "how many
// timers does one wait create, reset or stop" is the thing that has to be measured rather than
// argued from the source. The production values are the stdlib calls, and the counter is nil unless
// a test installs one, so the seams cost one atomic load on a path that already takes a lock.
var (
	goWaitTimerCounter atomic.Pointer[goWaitTimerStats]

	goWaitTimerNew = func(duration time.Duration) *time.Timer {
		if stats := goWaitTimerCounter.Load(); stats != nil {
			stats.created.Add(1)
		}
		return time.NewTimer(duration)
	}
	goWaitTimerReset = func(timer *time.Timer, duration time.Duration) bool {
		if stats := goWaitTimerCounter.Load(); stats != nil {
			stats.reset.Add(1)
		}
		return timer.Reset(duration)
	}
	goWaitTimerStop = func(timer *time.Timer) bool {
		if stats := goWaitTimerCounter.Load(); stats != nil {
			stats.stopped.Add(1)
		}
		return timer.Stop()
	}
)

// goWaitTimerStats is what one test window saw. It is a pointer published through
// goWaitTimerCounter so a test can count without replacing a shared function value, which would
// race with the engine goroutine.
type goWaitTimerStats struct {
	created atomic.Int64
	reset   atomic.Int64
	stopped atomic.Int64
}

type goMemoryIO struct {
	stack         *Go
	tun           *MemoryTun
	timer         *time.Timer
	handed        []*buf.Buffer
	handedBuffers atomic.Int64
	handedBytes   atomic.Int64
	blocked       map[*OutboundQueue]*goBlockedWriters
	writableSpare []*OutboundQueue
	// base is the instant this device's deadline instants are measured from, so a deadline that did
	// not move compares equal across parks.
	base time.Time
	// armedUntil is the instant the timer is currently armed for, or goWaitDeadlineNone. It is
	// written only on the engine goroutine (armWaitDeadline, wait, and close after the engine has
	// exited), which is what makes a plain int64 enough.
	armedUntil int64
}

func (o *goMemoryIO) start() error {
	o.base = time.Now()
	o.armedUntil = goWaitDeadlineNone
	// The device owns exactly one deadline timer for its whole life, created here rather than by the
	// first wait that needs one. The engine parks after every burst; allocating a runtime timer on
	// that path, or re-arming one per park, puts the timer heap on the stack's hot path. What a park
	// does instead is publish an instant, and only when that instant moved.
	o.timer = goWaitTimerNew(time.Duration(math.MaxInt64))
	o.tun.attach()
	return nil
}

// waitDeadline blocks until the published instant expires and does not act on readiness. The
// inbound ring is readable for the whole read-retry backoff, so readiness cannot be allowed to
// return this wait early - but nothing may be consumed either: a token on engineWake can also be a
// control message or a close, and draining it would hold that wake back for the rest of the backoff.
// A pending token therefore returns the wait immediately and the caller re-decides, which is the
// same shape every other wake in the engine has.
func (o *goMemoryIO) waitDeadline(timeout time.Duration, events []goSocketEvent) (int, error) {
	if timeout <= 0 {
		return 0, nil
	}
	select {
	case <-o.tun.engineWake:
	case <-o.tun.closeSignal:
	case <-o.timer.C:
		o.armedUntil = goWaitDeadlineNone
	}
	// The memory device registers no sockets (supportsSockets is false), so there are no ordinary events
	// to hand back; the count is 0 by construction rather than by omission.
	return 0, nil
}

// setDeviceReadEnabled is a no-op here: the memory device's readiness is a shared ring, not a poll
// registration, so there is nothing to switch. The backoff is held off by waitDeadline, which does
// not act on readiness.
func (o *goMemoryIO) setDeviceReadEnabled(bool) error { return nil }

// nowNanos names an instant on the clock the device's deadlines are measured from.
func (o *goMemoryIO) nowNanos() int64 {
	return int64(time.Since(o.base))
}

// armWaitDeadline publishes the instant the following wait must return at. It is the whole of the
// park path's timer work: compare the instant, and re-arm only when it moved.
func (o *goMemoryIO) armWaitDeadline(deadline goWaitDeadline) {
	if deadline.after < 0 {
		// An indefinite wait owns no deadline. Leaving the previous one armed would wake the engine
		// at a time it is not waiting for.
		if o.armedUntil != goWaitDeadlineNone {
			o.armedUntil = goWaitDeadlineNone
			goWaitTimerStop(o.timer)
		}
		return
	}
	if deadline.at == o.armedUntil {
		// The deadline did not move, so the timer already armed for it is still the right one.
		return
	}
	o.armedUntil = deadline.at
	goWaitTimerReset(o.timer, deadline.after)
}

func (o *goMemoryIO) inboundReady() (bool, error) {
	if o.tun.closed.Load() {
		return false, os.ErrClosed
	}
	o.tun.inboundAccess.Lock()
	defer o.tun.inboundAccess.Unlock()
	return !o.tun.inbound.empty(), nil
}

func (o *goMemoryIO) wait(timeout time.Duration, events []goSocketEvent) (bool, int, error) {
	ready, err := o.inboundReady()
	if ready || err != nil || timeout == 0 {
		return ready, 0, err
	}
	if timeout < 0 {
		select {
		case <-o.tun.engineWake:
		case <-o.tun.closeSignal:
		}
	} else {
		if o.armedUntil == goWaitDeadlineNone {
			// The engine publishes the deadline before it waits; this branch is the safety net for a
			// caller that did not. Without it, a positive timeout would block until something else
			// woke the engine. It costs nothing on the parked path, where the deadline is always
			// already armed, and a park that did pay it would be caught by the count in
			// TestGoEngineParkDoesNotCreateOrStopTheDeviceTimer.
			o.armWaitDeadline(goWaitDeadline{
				at:    int64(time.Since(o.base)) + int64(timeout),
				after: timeout,
			})
		}
		select {
		case <-o.tun.engineWake:
		case <-o.tun.closeSignal:
		case <-o.timer.C:
			// The deadline was consumed, so nothing is armed any more. Go's timer channels do not
			// keep a value nobody received (the channel is unbuffered and Stop/Reset since 1.23
			// guarantee no stale receive), so the next park re-arms from a clean state.
			o.armedUntil = goWaitDeadlineNone
		}
	}
	ready, err = o.inboundReady()
	return ready, 0, err
}

func (o *goMemoryIO) registerSocket(socket *goSocket, token uint32, interest uint8) error {
	return nil
}

func (o *goMemoryIO) updateSocket(socket *goSocket, interest uint8) error {
	return nil
}

func (o *goMemoryIO) unregisterSocket(socket *goSocket) {
}

func (o *goMemoryIO) readBurst(frames []goFrame, options N.ReadWaitOptions) (int, bool, error) {
	o.releaseReadBuffers()
	if o.tun.closed.Load() {
		return 0, false, os.ErrClosed
	}
	o.tun.inboundHeadroom.Store(int32(options.FrontHeadroom))
	o.tun.inboundRearSpace.Store(int32(options.RearHeadroom))
	o.tun.inboundAccess.Lock()
	count := 0
	dropped := false
	for count < len(frames) && !o.tun.inbound.empty() {
		entry := o.tun.inbound.popEntry()
		buffer := entry.packet
		user := entry.user
		// The frame's bytes leave the device queue here, whether the buffer is handed to
		// the caller or copied out: the reservation made by writePackets is returned so the
		// device byte budget tracks what is still queued.
		o.tun.releaseQueuedBytesLocked(int64(buffer.Cap()))
		if header := o.tun.capabilities.DeviceHeader; header > 0 {
			// The device puts its own header in front of the IP packet, in this direction too. A frame
			// that is not longer than the header carries no packet at all: delivering it would hand the
			// engine a truncated frame to parse as an IP header.
			if buffer.Len() <= header {
				buffer.Release()
				dropped = true
				continue
			}
			buffer.Advance(header)
		}
		if options.NeedHeadroom() {
			buffer = options.Copy(buffer)
			options.PostReturn(buffer)
		}
		o.handed = append(o.handed, buffer)
		frames[count] = goFrame{buffer: buffer, meta: ForwardFrameMeta{user: user}}
		count++
	}
	remainEmpty := o.tun.inbound.empty()
	var handedBytes int64
	for _, buffer := range o.handed {
		handedBytes += int64(buffer.Cap())
	}
	o.handedBuffers.Store(int64(len(o.handed)))
	o.handedBytes.Store(handedBytes)
	if count > 0 || dropped {
		// Broadcast, not Signal: byte-budget waiters must also see the release.
		o.tun.inboundWritable.Broadcast()
	}
	o.tun.inboundAccess.Unlock()
	if count > 0 || dropped {
		// The frames just left the device queue, so the shared byte budget has room: a data
		// writer parked on it in an outbound queue may now proceed. (Called after the
		// inbound lock is released: the notification takes the queue lock, and the queue
		// path takes the inbound lock, so the order is always inbound -> queue.)
		o.tun.notifyOutboundByteWaiters()
	}
	return count, remainEmpty, nil
}

func (o *goMemoryIO) releaseReadBuffers() {
	buf.ReleaseMulti(o.handed)
	o.handed = o.handed[:0]
	o.handedBuffers.Store(0)
	o.handedBytes.Store(0)
}

// memoryReadBufferUsage reports the buffers popped from the device queue and still handed to
// the engine. It is logical allocation capacity; physical pages are not observable here.
func (o *goMemoryIO) memoryReadBufferUsage() goMemoryReadBufferUsage {
	return goMemoryReadBufferUsage{
		HandedReadBuffers: o.handedBuffers.Load(),
		HandedReadBytes:   o.handedBytes.Load(),
	}
}

type goOutboundClass uint8

const (
	goOutboundControl goOutboundClass = iota
	goOutboundDatagram
	goOutboundData
)

func (o *goMemoryIO) enqueue(segments [][]byte, meta ForwardFrameMeta, class goOutboundClass, owner *GoConn, segmentEnd uint64) error {
	if o.tun.closed.Load() || !o.tun.attached.Load() {
		return os.ErrClosed
	}
	length := 0
	for _, segment := range segments {
		length += len(segment)
	}
	packet := o.tun.newOutboundPacket(length)
	for _, segment := range segments {
		common.Must1(packet.Write(segment))
	}
	queue := o.tun.outboundQueue(packet.Bytes(), netip.Addr{})
	if owner != nil {
		// The connection's waiter record belongs to exactly one queue: migrate it before
		// the queue pointer moves, so the old queue cannot keep a live claim and the new
		// queue never decrements a count it does not own.
		if previous := owner.outboundQueue.Load(); previous != nil && previous != queue {
			previous.dropWait(owner)
		}
		owner.outboundQueue.Store(queue)
	}
	fragments, ok := o.segment(queue, packet.Bytes(), &meta)
	if !ok {
		packet.Release()
		return errGoFrameDropped
	}
	if fragments != nil {
		// The produced packets are complete IP packets: the segmentation and checksum facts
		// described the original aggregate, not the frames it was split into.
		return queue.enqueueFrame(packet, fragments, ForwardFrameMeta{}, class, owner, segmentEnd)
	}
	// The device header is written now, while the segmentation facts are still in hand: a
	// bytes-only callback has no other way to learn them.
	o.tun.encodeDeviceHeader(packet, meta)
	return queue.enqueueFrame(packet, nil, meta, class, owner, segmentEnd)
}

func (o *goMemoryIO) segment(queue *OutboundQueue, packet []byte, meta *ForwardFrameMeta) ([][]byte, bool) {
	mtu := queue.mtu()
	if meta.gsoType == goGSONone {
		if len(packet) <= mtu {
			return nil, true
		}
		meta.completeChecksum(packet)
		return o.tun.segmentForMTU(packet, mtu, !meta.forwarded)
	}
	size := mtu - int(meta.segmentHeaderLength(packet))
	if int(meta.gsoSize) > size {
		if meta.gsoType == goUDPGSOType || size <= 0 {
			return o.fragmentSegments(packet, *meta, mtu)
		}
		meta.gsoSize = uint16(size)
	}
	if o.tun.capabilities.SegmentOffload {
		return nil, true
	}
	return goSegmentPacket(packet, *meta)
}

func (o *goMemoryIO) fragmentSegments(packet []byte, meta ForwardFrameMeta, mtu int) ([][]byte, bool) {
	segments, ok := goSegmentPacket(packet, meta)
	if !ok {
		return nil, false
	}
	var fragments [][]byte
	for _, segment := range segments {
		if len(segment) <= mtu {
			fragments = append(fragments, segment)
			continue
		}
		parts, ok := goFragmentPacket(&o.tun.fragmentID, segment, mtu)
		if !ok {
			return nil, false
		}
		fragments = append(fragments, parts...)
	}
	return fragments, true
}

func goSegmentPacket(packet []byte, meta ForwardFrameMeta) ([][]byte, bool) {
	headerLength := int(meta.segmentHeaderLength(packet))
	count := max((len(packet)-headerLength+int(meta.gsoSize)-1)/int(meta.gsoSize), 1)
	if count > goGSOMaxSegments {
		return nil, false
	}
	options := GSOOptions{
		GSOType:    GSOUDPL4,
		HdrLen:     uint16(headerLength),
		CsumStart:  meta.checksumStart,
		CsumOffset: meta.checksumOffset,
		GSOSize:    meta.gsoSize,
		NeedsCsum:  meta.needsChecksum,
	}
	switch meta.gsoType {
	case goGSOTypeIPv4:
		options.GSOType = GSOTCPv4
	case goGSOTypeIPv6:
		options.GSOType = GSOTCPv6
	}
	segmentLength := headerLength + int(meta.gsoSize)
	storage := make([]byte, count*segmentLength)
	segments := make([][]byte, count)
	for index := range segments {
		segments[index] = storage[index*segmentLength : (index+1)*segmentLength]
	}
	sizes := make([]int, count)
	count, err := GSOSplit(packet, options, 0, segments, sizes, 0)
	if err != nil {
		return nil, false
	}
	for index := range count {
		segments[index] = segments[index][:sizes[index]]
	}
	return segments[:count], true
}

func (o *goMemoryIO) writeFrame(frame [][]byte, meta ForwardFrameMeta) error {
	return o.enqueue(frame, meta, goOutboundControl, nil, 0)
}

func (o *goMemoryIO) writePacket(packet []byte, meta ForwardFrameMeta) error {
	segments := [1][]byte{packet}
	return o.enqueue(segments[:], meta, goOutboundControl, nil, 0)
}

func (o *goMemoryIO) writeDatagram(packet []byte, meta ForwardFrameMeta) error {
	segments := [1][]byte{packet}
	return o.enqueue(segments[:], meta, goOutboundDatagram, nil, 0)
}

func (o *goMemoryIO) writeData(frame [][]byte, meta ForwardFrameMeta, owner *GoConn, segmentEnd uint64) error {
	return o.enqueue(frame, meta, goOutboundData, owner, segmentEnd)
}

func (o *goMemoryIO) writePacketBatch(frames []goUDPFrame) error {
	var writeErr error
	for index := range frames {
		frame := &frames[index]
		segments := [2][]byte{frame.header[:frame.length], frame.payload}
		writeErr = E.Errors(writeErr, o.enqueue(segments[:], ForwardFrameMeta{}, goOutboundDatagram, nil, 0))
	}
	return writeErr
}

func (o *goMemoryIO) transmitBacklogBelowBatch(conn *GoConn) bool {
	queue := conn.outboundQueue.Load()
	if queue == nil {
		queue = o.tun.outbound
	}
	return int(queue.dataQueued.Load()) < o.tun.batchSize
}

func (o *goMemoryIO) flush() {
}

func (o *goMemoryIO) mtu() int {
	return o.tun.MTU()
}

func (o *goMemoryIO) pathMTU(destination netip.Addr) int {
	return int(o.tun.PathMTU(destination))
}

func (o *goMemoryIO) supportsSockets() bool {
	return false
}

func (o *goMemoryIO) transmitPrefix() int {
	return o.tun.capabilities.DeviceHeader
}

func (o *goMemoryIO) transmitChecksumOffload() bool {
	return o.tun.capabilities.ChecksumOffload
}

func (o *goMemoryIO) transmitSegmentOffload() bool {
	return o.tun.capabilities.SegmentOffload
}

func (o *goMemoryIO) armTransmitWritable(conn *GoConn) (*goBlockedWriters, error) {
	queue := o.tun.outbound
	if conn != nil {
		routed := conn.outboundQueue.Load()
		if routed != nil {
			queue = routed
		}
	}
	queue.access.Lock()
	// The packet ring OR the device byte budget can be what blocks a data write; both arm
	// the writer, and both are retried when the queue drains or the budget is released.
	// A recorded need covers the case where a release consumed the interest between the
	// failed reservation and this arm: the writer is still blocked even though interest is
	// false.
	armed := !queue.closed.Load() && (queue.data.full() || queue.transmitInterest.Load() || queue.minWaitNeed() > 0)
	if armed {
		queue.transmitInterest.Store(true)
	}
	queue.access.Unlock()
	if !armed {
		return nil, nil
	}
	waiters := o.blocked[queue]
	if waiters == nil {
		waiters = new(goBlockedWriters)
		o.blocked[queue] = waiters
	}
	// Re-observe the budget AFTER publishing the interest and registering the group: a
	// release that happened inside that window queued the queue before this group existed,
	// so it must be re-queued now that the group can be delivered. The ring state and the
	// minimum need are read under the SAME queue lock the drain/pop path writes them under:
	// an unsynchronized data.full() here raced the pop that decrements count. The size
	// check keeps a partial release from spinning the writer.
	queue.access.Lock()
	need := queue.minWaitNeed()
	wake := !queue.closed.Load() && need > 0 && !queue.data.full() && o.tun.hasQueuedByteRoom(need)
	queue.access.Unlock()
	if wake {
		o.tun.queueWritable(queue)
	}
	return waiters, nil
}

func (o *goMemoryIO) takeTransmitWritable(writable []*goBlockedWriters) []*goBlockedWriters {
	queues := o.tun.takeWritable(o.writableSpare)
	for _, queue := range queues {
		waiters := o.blocked[queue]
		if waiters == nil {
			continue
		}
		if queue.closed.Load() {
			delete(o.blocked, queue)
		}
		writable = append(writable, waiters)
	}
	clear(queues)
	o.writableSpare = queues[:0]
	return writable
}

func (o *goMemoryIO) wake() {
	o.tun.engineWake.notify()
}

func (o *goMemoryIO) close() error {
	o.releaseReadBuffers()
	o.tun.attached.Store(false)
	o.tun.inboundAccess.Lock()
	// The detach empties the inbound ring: every frame still queued has to return its
	// device byte reservation, exactly like the normal read and the device Close do.
	// releaseAll alone popped the frames and released only the buffers, so the quota
	// outlived the stack: the next attach was refused and the device Close kept a residue.
	for !o.tun.inbound.empty() {
		frame, _, _ := o.tun.inbound.pop()
		o.tun.releaseQueuedBytesLocked(int64(frame.Cap()))
		frame.Release()
	}
	o.tun.inboundWritable.Broadcast()
	o.tun.inboundAccess.Unlock()
	// The drained frames return device bytes, so a data writer parked on the shared
	// budget in any outbound queue must be handed to the engine as well.
	o.tun.notifyOutboundByteWaiters()
	if o.timer != nil {
		o.armedUntil = goWaitDeadlineNone
		goWaitTimerStop(o.timer)
	}
	clear(o.blocked)
	return nil
}

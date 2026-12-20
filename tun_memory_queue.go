package tun

import (
	"sync"
	"sync/atomic"

	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
)

type OutboundQueue struct {
	tun        *MemoryTun
	handler    func(packets []*buf.Buffer)
	pathMTU    atomic.Uint32
	access     sync.Mutex
	control    goPacketRing
	datagram   goPacketRing
	data       goPacketRing
	dataTurn   bool
	dataQueued atomic.Int32
	// queuedBytes is what this queue holds of the device byte budget (see
	// MemoryTun.maxQueuedBytes). It is under access like the rings it describes.
	queuedBytes int64
	// waitAccess guards the intrusive list of connections whose data frames this queue's
	// device-byte budget refused (waitHead/waitTail plus each conn's pendingNeed and links).
	// The record lives on the CONNECTION, so there is one per waiting writer, it moves with
	// the connection, and a repeated refusal updates it instead of accumulating a ghost.
	waitAccess       sync.Mutex
	waitHead         *GoConn
	waitTail         *GoConn
	transmitInterest atomic.Bool
	writableQueued   bool
	closed           atomic.Bool
	readerWake       goSignal
	closeSignal      chan struct{}
	// loopDone is closed when the queue's loop goroutine returns (immediately for a queue
	// created on a closed device, which never starts one). It is the happens-before edge
	// for what the loop released while exiting.
	loopDone chan struct{}
}

func (t *MemoryTun) NewOutboundQueue(handler func(packets []*buf.Buffer)) *OutboundQueue {
	queue := &OutboundQueue{
		tun:         t,
		handler:     handler,
		control:     newGoPacketRing(2 * t.batchSize),
		datagram:    newGoPacketRing(2 * t.batchSize),
		data:        newGoPacketRing(2 * t.batchSize),
		readerWake:  make(goSignal, 1),
		closeSignal: make(chan struct{}),
		loopDone:    make(chan struct{}),
	}
	t.queuesAccess.Lock()
	if t.closed.Load() {
		// A queue created for a device that is already closed can never carry a frame:
		// enqueue refuses on the device bit. Return it in its closed state instead of
		// registering a worker that nothing can ever wake - the registry is device-wide
		// and the caller has no reason to keep (and close) a queue for a dead device.
		t.queuesAccess.Unlock()
		queue.closed.Store(true)
		close(queue.closeSignal)
		close(queue.loopDone)
		return queue
	}
	t.queues[queue] = struct{}{}
	t.queuesAccess.Unlock()
	go queue.loopHandle()
	return queue
}

// unregisterOutboundQueue removes a closed queue from the device registry: the byte
// budget is device-wide, so only the owner of a live queue may be woken for it.
func (t *MemoryTun) unregisterOutboundQueue(queue *OutboundQueue) {
	t.queuesAccess.Lock()
	delete(t.queues, queue)
	t.queuesAccess.Unlock()
}

func (q *OutboundQueue) SetMTU(mtu uint32) {
	q.pathMTU.Store(mtu)
}

func (q *OutboundQueue) mtu() int {
	deviceMTU := q.tun.MTU()
	if pathMTU := q.pathMTU.Load(); pathMTU != 0 {
		return min(deviceMTU, int(pathMTU))
	}
	return deviceMTU
}

func (t *MemoryTun) segmentForMTU(packet []byte, mtu int, local bool) ([][]byte, bool) {
	parsed, ok := parseForwardPacket(packet)
	if !ok {
		return nil, true
	}
	if parsed.ipVersion == 6 && !local && t.isLocalAddress != nil {
		local = t.isLocalAddress(parsed.source.Addr())
	}
	split := parsed.splitForMTU(uint32(mtu), local)
	switch split.kind {
	case splitTCP:
		return goSegmentPacket(packet, ForwardFrameMeta{
			gsoType:        goGSOType(parsed.ipVersion),
			gsoSize:        uint16(split.segmentSize),
			checksumStart:  uint16(len(packet) - len(parsed.transport)),
			checksumOffset: header.TCPChecksumOffset,
		})
	case splitIPv4:
		ip := header.IPv4(packet)
		if local && !parsed.fragment {
			ip.SetID(uint16(t.fragmentID.Add(1)))
		}
		return fragmentIPv4Packet(ip, uint32(mtu))
	case splitIPv6:
		return fragmentIPv6Packet(header.IPv6(packet), uint32(mtu), t.fragmentID.Add(1))
	case splitNone:
		return nil, true
	default:
		// splitTooBig: the packet must not be fragmented (IPv4 DF, or an IPv6 packet that is not
		// locally generated). Returning "nothing to do, send it whole" silently bypassed the path
		// MTU and put the original oversized frame on the wire.
		return nil, false
	}
}

func (q *OutboundQueue) WriteBuffers(buffers []*buf.Buffer) {
	mtu := q.mtu()
	pending := buffers[:0]
	flush := func() {
		if len(pending) == 0 {
			return
		}
		q.access.Lock()
		if q.closed.Load() || q.tun.closed.Load() {
			q.access.Unlock()
			buf.ReleaseMulti(pending)
			pending = pending[:0]
			return
		}
		wasEmpty := q.emptyLocked()
		for _, buffer := range pending {
			if buffer.IsEmpty() || q.datagram.full() || !q.reserveBytesLocked(buffer) {
				buffer.Release()
				continue
			}
			q.pushLocked(&q.datagram, buffer, nil, 0)
		}
		notify := wasEmpty && !q.emptyLocked()
		q.access.Unlock()
		pending = pending[:0]
		if notify {
			q.readerWake.notify()
		}
	}
	for _, buffer := range buffers {
		if buffer.IsEmpty() {
			buffer.Release()
			continue
		}
		// This is a public entry point: the caller is allowed to hand us a bare IP buffer with no
		// room for the device header (that is what every caller did before the header capability
		// existed). Normalise such a buffer here, once, into a frame with a zeroed device header
		// written behind the visible window. Buffers that already came through newOutboundPacket +
		// encodeDeviceHeader carry the reservation and are left untouched.
		if width := q.tun.capabilities.DeviceHeader; width > 0 && buffer.Start() < width {
			framed := q.tun.newOutboundPacket(buffer.Len())
			common.Must1(framed.Write(buffer.Bytes()))
			q.tun.encodeDeviceHeader(framed, ForwardFrameMeta{})
			buffer.Release()
			buffer = framed
		}
		if buffer.Len() > mtu {
			fragments, ok := q.tun.segmentForMTU(buffer.Bytes(), mtu, false)
			if !ok {
				buffer.Release()
				continue
			}
			if fragments != nil {
				flush()
				_ = q.enqueue(buffer, fragments, goOutboundDatagram, nil, 0)
				continue
			}
		}
		pending = append(pending, buffer)
	}
	flush()
}

func (q *OutboundQueue) Close() error {
	q.access.Lock()
	if q.closed.Swap(true) {
		q.access.Unlock()
		return nil
	}
	q.releaseRingLocked(&q.control)
	q.releaseRingLocked(&q.datagram)
	q.releaseRingLocked(&q.data)
	q.dataQueued.Store(0)
	q.queuedBytes = 0
	q.clearWaits()
	q.transmitInterest.Store(false)
	q.access.Unlock()
	q.tun.unregisterOutboundQueue(q)
	close(q.closeSignal)
	q.tun.queueWritable(q)
	return nil
}

func (q *OutboundQueue) loopHandle() {
	defer close(q.loopDone)
	packets := make([]*buf.Buffer, q.tun.batchSize)
	for {
		count := q.drain(packets)
		if count > 0 {
			if hook := outboundQueueDrainHook.Load(); hook != nil {
				(*hook)()
			}
			visible := q.exposeDeviceHeader(packets[:count])
			if len(visible) > 0 {
				// drain popped the batch and returned its byte reservation while holding
				// access. Close may have run between that unlock and here: it clears the
				// rings (now empty) and returns, and without this re-check the worker then
				// hands the already-dequeued batch to the handler AFTER Close returned.
				// Re-check under the same lock Close uses: a batch whose check loses to
				// Close is released by the loop and never dispatched.
				q.access.Lock()
				closed := q.closed.Load()
				q.access.Unlock()
				if closed {
					buf.ReleaseMulti(visible)
					clear(packets[:count])
					return
				}
				q.handler(visible)
			}
			clear(packets[:count])
			continue
		}
		select {
		case <-q.readerWake:
		case <-q.closeSignal:
			return
		}
	}
}

// outboundQueueDrainHook, when set, runs on a queue's loop goroutine after it has drained
// a batch and before it decides to dispatch it. Tests use it to place Close in the
// drain -> dispatch window deterministically.
var outboundQueueDrainHook atomic.Pointer[func()]

// exposeDeviceHeader moves the device header that was written at enqueue time into the frame's
// window, at the last moment before the hand-off.
//
// It cannot be part of the window when the packet is built: the queue holds a fragmented packet as
// slices of the IP bytes, and a fragment whose window already contained the header would be sent
// with it twice. The bytes are written at enqueue (MemoryTun.encodeDeviceHeader) and only exposed
// here, so the device sees [header][IP packet] without the stack copying the packet. Nothing is
// cleared here: the header already carries the frame's segmentation facts.
func (q *OutboundQueue) exposeDeviceHeader(buffers []*buf.Buffer) []*buf.Buffer {
	header := q.tun.capabilities.DeviceHeader
	if header == 0 {
		return buffers
	}
	kept := 0
	for _, buffer := range buffers {
		if buffer.Start() < header {
			// WriteBuffers normalises bare input, so a frame reaching here without a reservation is
			// an internal contract violation. Handing it to the device headerless would make the
			// device parse the IP header as its own; drop (and release) it instead.
			buffer.Release()
			continue
		}
		buffer.ExtendHeader(header)
		buffers[kept] = buffer
		kept++
	}
	clear(buffers[kept:])
	return buffers[:kept]
}

func (q *OutboundQueue) drain(buffers []*buf.Buffer) int {
	q.access.Lock()
	count := 0
	for count < len(buffers) {
		buffer, owner, segmentEnd := q.popLocked()
		if buffer == nil {
			break
		}
		if owner != nil {
			owner.frameDequeued(buffer.Len(), segmentEnd)
		}
		buffers[count] = buffer
		count++
	}
	// Only a drain that actually dequeued a packet has freed ring space or bytes, so only
	// then may it consume the interest. Clearing it on an empty drain (the loop's first
	// pass, a spurious wake) disarms a writer that is still blocked: no release happened,
	// and the later real release would find nothing to hand to the engine.
	needed := q.minWaitNeed()
	writable := count > 0 && q.transmitInterest.Load() && !q.data.full() &&
		(needed <= 0 || q.tun.hasQueuedByteRoom(needed))
	if writable {
		q.transmitInterest.Store(false)
	}
	q.access.Unlock()
	if writable {
		q.tun.queueWritable(q)
	}
	return count
}

func (q *OutboundQueue) emptyLocked() bool {
	return q.control.empty() && q.datagram.empty() && q.data.empty()
}

func (q *OutboundQueue) popLocked() (*buf.Buffer, *GoConn, uint64) {
	if !q.control.empty() {
		packet, owner, segmentEnd := q.control.pop()
		q.releaseBytesLocked(int64(packet.Cap()))
		return packet, owner, segmentEnd
	}
	if !q.datagram.empty() && (q.data.empty() || !q.dataTurn) {
		q.dataTurn = true
		packet, owner, segmentEnd := q.datagram.pop()
		q.releaseBytesLocked(int64(packet.Cap()))
		return packet, owner, segmentEnd
	}
	if !q.data.empty() {
		q.dataTurn = false
		q.dataQueued.Add(-1)
		packet, owner, segmentEnd := q.data.pop()
		q.releaseBytesLocked(int64(packet.Cap()))
		return packet, owner, segmentEnd
	}
	return nil, nil, 0
}

// enqueue queues one frame with no segmentation facts, for the callers that have none to give.
func (q *OutboundQueue) enqueue(packet *buf.Buffer, fragments [][]byte, class goOutboundClass, owner *GoConn, segmentEnd uint64) error {
	return q.enqueueFrame(packet, fragments, ForwardFrameMeta{}, class, owner, segmentEnd)
}

// enqueueFrame queues one frame and carries the segmentation facts to the fragments it builds, so a
// device that declares a header receives the same header on every fragment of an offloaded packet.
func (q *OutboundQueue) enqueueFrame(packet *buf.Buffer, fragments [][]byte, meta ForwardFrameMeta, class goOutboundClass, owner *GoConn, segmentEnd uint64) error {
	q.access.Lock()
	ring := &q.control
	switch class {
	case goOutboundDatagram:
		ring = &q.datagram
	case goOutboundData:
		ring = &q.data
	}

	var err error
	switch {
	case q.closed.Load() || q.tun.closed.Load():
		// The device is gone: a caller-owned queue stops admitting NEW datagrams, while
		// what it already holds stays its own to release (see OutboundQueue.Close).
		err = errGoFrameDropped
	case ring.full() && class == goOutboundData:
		err = errGoTransmitBlocked
	case ring.capacity-ring.count < max(len(fragments), 1):
		err = errGoFrameDropped
	}
	if err == nil && fragments == nil && !q.reserveBytesLocked(packet) {
		if class == goOutboundData {
			// A TCP segment blocked only by the device byte budget is backpressure, not a
			// drop. The window this closes: a release between the failed reservation and
			// the publish below cannot see our interest, so its notification is lost.
			// Publishing the interest and then RETRYING the reservation makes that release
			// either observed by the retry (the frame queues now) or by the notifier (the
			// interest is already visible).
			if byteBlockedHook != nil {
				byteBlockedHook()
			}
			q.noteWait(owner, int64(packet.Cap()))
			q.transmitInterest.Store(true)
			if q.reserveBytesLocked(packet) {
				// The retry fits: queue the frame instead of parking the writer.
				q.dropWait(owner)
				err = nil
			} else {
				err = errGoTransmitBlocked
			}
		} else {
			err = errGoFrameDropped
		}
	}
	if err == nil && fragments != nil {
		// Reserve the whole frame group before allocating any of it: a partial group
		// would hand the caller a "dropped" error while some fragments were queued.
		var fragmentsBytes int64
		for _, fragment := range fragments {
			fragmentsBytes += int64(q.tun.capabilities.DeviceHeader + q.tun.headroom + len(fragment) + q.tun.rearSpace)
		}
		if !q.reserveBytesExactLocked(fragmentsBytes) {
			if class == goOutboundData {
				if byteBlockedHook != nil {
					byteBlockedHook()
				}
				q.noteWait(owner, fragmentsBytes)
				q.transmitInterest.Store(true)
				if q.reserveBytesExactLocked(fragmentsBytes) {
					q.dropWait(owner)
					err = nil
				} else {
					err = errGoTransmitBlocked
				}
			} else {
				err = errGoFrameDropped
			}
		}
	}
	if err != nil {

		q.access.Unlock()
		packet.Release()
		return err
	}
	// A successful data admission clears this connection's recorded need: a stale entry
	// would keep the queue's minimum waiting for room nobody requires any more.
	if class == goOutboundData {
		q.dropWait(owner)
	}
	wasEmpty := q.emptyLocked()
	if fragments == nil {
		q.pushLocked(ring, packet, owner, segmentEnd)
	} else {
		for _, fragment := range fragments {
			fragmentPacket := q.tun.newOutboundPacket(len(fragment))
			common.Must1(fragmentPacket.Write(fragment))
			q.tun.encodeDeviceHeader(fragmentPacket, meta)
			q.pushLocked(ring, fragmentPacket, owner, segmentEnd)
		}
		packet.Release()
	}
	q.access.Unlock()
	if wasEmpty {
		q.readerWake.notify()
	}
	return nil
}

// reserveBytesLocked reserves the packet's capacity against the device byte budget.
// Caller holds q.access.
func (q *OutboundQueue) reserveBytesLocked(packet *buf.Buffer) bool {
	return q.reserveBytesExactLocked(int64(packet.Cap()))
}

// reserveBytesExactLocked reserves n bytes against the device byte budget and this
// queue's share. Caller holds q.access.
func (q *OutboundQueue) reserveBytesExactLocked(n int64) bool {
	if n <= 0 {
		return true
	}
	if !q.tun.reserveQueuedBytes(n) {
		return false
	}
	q.queuedBytes += n
	return true
}

// releaseBytesLocked returns a packet's capacity to the device byte budget and this
// queue's share. Caller holds q.access.
func (q *OutboundQueue) releaseBytesLocked(n int64) {
	if n <= 0 {
		return
	}
	q.queuedBytes -= n
	if q.queuedBytes < 0 {
		q.queuedBytes = 0
	}
	q.tun.releaseQueuedBytes(n)
}

// QueuedBytes reports the bytes this queue currently holds.
func (q *OutboundQueue) QueuedBytes() int {
	q.access.Lock()
	defer q.access.Unlock()
	return int(q.queuedBytes)
}

// noteWait records that conn's data frame of need bytes was refused by the device
// budget, and links the conn into this queue's waiter list. One record per connection:
// a repeated refusal updates the size in place, so a writer cannot accumulate ghosts.
// The caller must have dropped the conn from any previous queue (goMemoryIO.enqueue does
// that before it repoints the connection).
func (q *OutboundQueue) noteWait(conn *GoConn, need int64) {
	if conn == nil || need <= 0 {
		return
	}
	q.waitAccess.Lock()
	if conn.waitQueue == q {
		conn.pendingNeed = need
		q.waitAccess.Unlock()
		return
	}
	if conn.waitQueue != nil {
		// A record on another queue means the migration hook missed this conn; leave it
		// alone rather than corrupting that queue's list (the drop happens in enqueue).
		q.waitAccess.Unlock()
		return
	}
	conn.pendingNeed = need
	conn.waitQueue = q
	conn.waitPrev = q.waitTail
	conn.waitNext = nil
	if q.waitTail == nil {
		q.waitHead = conn
	} else {
		q.waitTail.waitNext = conn
	}
	q.waitTail = conn
	q.waitAccess.Unlock()
}

// dropWait removes conn's record from THIS queue (successful retry, cancellation, queue
// close or migration). It is a no-op when the conn is not owned by this queue, so a
// caller can never delete another queue's live waiter.
func (q *OutboundQueue) dropWait(conn *GoConn) {
	if conn == nil {
		return
	}
	q.waitAccess.Lock()
	if conn.waitQueue != q {
		q.waitAccess.Unlock()
		return
	}
	if conn.waitPrev == nil {
		q.waitHead = conn.waitNext
	} else {
		conn.waitPrev.waitNext = conn.waitNext
	}
	if conn.waitNext == nil {
		q.waitTail = conn.waitPrev
	} else {
		conn.waitNext.waitPrev = conn.waitPrev
	}
	conn.pendingNeed = 0
	conn.waitQueue = nil
	conn.waitPrev = nil
	conn.waitNext = nil
	q.waitAccess.Unlock()
}

// minWaitNeed reports the smallest frame size among the connections currently waiting on
// this queue's device budget (0 = none). It walks the live waiter list, so the answer is
// exact and cannot be masked by a cap or a ghost entry.
func (q *OutboundQueue) minWaitNeed() int64 {
	q.waitAccess.Lock()
	defer q.waitAccess.Unlock()
	var minimum int64
	for conn := q.waitHead; conn != nil; conn = conn.waitNext {
		if conn.pendingNeed <= 0 {
			continue
		}
		if minimum == 0 || conn.pendingNeed < minimum {
			minimum = conn.pendingNeed
		}
	}
	return minimum
}

// clearWaits drops every waiter record (the queue is closing; the conns are cancelled by
// their own close paths and must not keep claiming this queue's budget).
func (q *OutboundQueue) clearWaits() {
	q.waitAccess.Lock()
	// Read the link BEFORE clearing it: the loop's next-step read would otherwise see nil
	// after the first node and leave every other connection owning this closed queue.
	for conn := q.waitHead; conn != nil; {
		next := conn.waitNext
		conn.pendingNeed = 0
		conn.waitQueue = nil
		conn.waitPrev = nil
		conn.waitNext = nil
		conn = next
	}
	q.waitHead = nil
	q.waitTail = nil
	q.waitAccess.Unlock()
}

func (q *OutboundQueue) pushLocked(ring *goPacketRing, packet *buf.Buffer, owner *GoConn, segmentEnd uint64) {
	if owner != nil {
		owner.frameEnqueued(packet.Len())
	}
	if ring == &q.data {
		q.dataQueued.Add(1)
	}
	ring.push(packet, owner, segmentEnd)
}

// outboundQueueMaxNeeds bounds the per-queue need multiset (see noteNeedLocked).
const outboundQueueMaxNeeds = 64

// byteBlockedHook is the test seam for the reservation-failure -> interest-publish window:
// it runs after a byte-budget refusal and before the interest is published, so a test can
// make another queue release the budget exactly inside the window.
var byteBlockedHook func()

const goPacketRingInitialSize = 16

type goPacketRing struct {
	entries  []goPacketEntry
	capacity int
	head     int
	count    int
}

type goPacketEntry struct {
	packet     *buf.Buffer
	owner      *GoConn
	segmentEnd uint64
	user       string
}

func newGoPacketRing(capacity int) goPacketRing {
	return goPacketRing{capacity: capacity}
}

func (r *goPacketRing) empty() bool {
	return r.count == 0
}

func (r *goPacketRing) full() bool {
	return r.count == r.capacity
}

func (r *goPacketRing) push(packet *buf.Buffer, owner *GoConn, segmentEnd uint64) {
	r.pushEntry(goPacketEntry{packet: packet, owner: owner, segmentEnd: segmentEnd})
}

func (r *goPacketRing) pushWithUser(packet *buf.Buffer, owner *GoConn, segmentEnd uint64, user string) {
	r.pushEntry(goPacketEntry{packet: packet, owner: owner, segmentEnd: segmentEnd, user: user})
}

func (r *goPacketRing) pushEntry(entry goPacketEntry) {
	if r.count == len(r.entries) {
		entries := make([]goPacketEntry, min(max(2*len(r.entries), goPacketRingInitialSize), r.capacity))
		copied := copy(entries, r.entries[r.head:])
		copy(entries[copied:], r.entries[:r.head])
		r.entries = entries
		r.head = 0
	}
	r.entries[(r.head+r.count)%len(r.entries)] = entry
	r.count++
}

func (r *goPacketRing) popEntry() goPacketEntry {
	entry := r.entries[r.head]
	r.entries[r.head] = goPacketEntry{}
	r.head = (r.head + 1) % len(r.entries)
	r.count--
	return entry
}

func (r *goPacketRing) pop() (*buf.Buffer, *GoConn, uint64) {
	entry := r.popEntry()
	return entry.packet, entry.owner, entry.segmentEnd
}

// releaseRingLocked drops a ring's packets and returns their byte reservation, so a
// closed queue leaves no charge on the device budget. Caller holds q.access.
func (q *OutboundQueue) releaseRingLocked(ring *goPacketRing) {
	for !ring.empty() {
		packet, owner, segmentEnd := ring.pop()
		if owner != nil {
			owner.frameDequeued(packet.Len(), segmentEnd)
		}
		q.releaseBytesLocked(int64(packet.Cap()))
		packet.Release()
	}
}

func (r *goPacketRing) releaseAll() {
	for !r.empty() {
		packet, owner, segmentEnd := r.pop()
		if owner != nil {
			owner.frameDequeued(packet.Len(), segmentEnd)
		}
		packet.Release()
	}
}

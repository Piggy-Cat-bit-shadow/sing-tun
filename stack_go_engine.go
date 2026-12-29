package tun

import (
	"errors"
	"hash/maphash"
	"math"
	"net"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	tcpip "github.com/sagernet/sing-tun/gtcpip"
	"github.com/sagernet/sing-tun/gtcpip/checksum"
	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	N "github.com/sagernet/sing/common/network"
)

const (
	goWaitIndefinite    = time.Duration(-1)
	goShutdownBudget    = 250 * time.Millisecond
	goEngineLoadWindow  = 100 * time.Millisecond
	goEngineBusyPercent = 70
)

// goDyingReapFirst and goDyingReapMax schedule the reaper retry that runs while a connection is
// stuck in teardown. Teardown can be held up by a user I/O lock, by the transmitter goroutine
// exiting, by a splice upload, or by unread data, and the engine only runs reapDying when its loop
// wakes. Blockers that clear on a user goroutine (a parked writer returning, a reader draining the
// last bytes) post no message, so without a retry the last wake can be the detach itself and the
// connection stays on dyingList until an unrelated packet arrives. The retry is scheduled on the
// engine wheel, so the engine parks on an exact deadline and wakes only while teardown is pending.
// It starts at 50 ms to repair the ordinary "blocked writer at RST" case promptly and backs off to
// 1 s so a connection that is legitimately waiting (an application that never reads) costs at most
// one wake per second instead of spinning. The delay is reset when the list drains, so an idle
// engine with nothing dying behaves exactly as before: no wheel node, no wakeup, no CPU.
const (
	goDyingReapFirst = 50 * time.Millisecond
	goDyingReapMax   = time.Second
)

// goDyingReapWake, when non-nil, is called once per dying reaper wheel wake. It
// exists so a test can count how often a blocked teardown wakes the engine.
var goDyingReapWake func()

// goReadBufferReleaseHook, when set, is called once per read-buffer release. The release is the one
// deadline the parked path owns for its own housekeeping: after a burst the engine holds read buffers
// and parks until the release instant, so a test observes "the park returned at its deadline" by
// observing the release. It is an atomic pointer, not a plain func value, because the engine
// goroutine reads it while a test sets it.
var goReadBufferReleaseHook atomic.Pointer[func()]

// goReadWindowSettlement is what one settled window applied: how many frames it carried and the pool size the
// next window starts with.
type goReadWindowSettlement struct {
	// engine is the engine that settled: a process can run several, and a test that asserts on one must be able to
	// tell its settlements apart from the others'.
	engine *goEngine
	frames int
	target int
}

var goReadWindowSettleHook atomic.Pointer[func(goReadWindowSettlement)]

// goReadWindowSettleHook, when set, is called once per settled read window with the number of frames that window
// carried. A test uses it to confirm the settlement it asserts on actually happened, with the demand it expected,
// instead of inferring both from a size that changed at some unknown moment.

const (
	goMessageStackClose uint8 = iota
	goMessageStackReset
	goMessageConnDial
	goMessageConnEngage
	goMessageConnClose
	goMessageConnReadShut
	goMessageConnRetransmit
	goMessageConnWindow
	goMessageConnTransmit
	goMessageConnBlocked
	goMessageConnDropped
	goMessageConnPacing
	goMessageConnThrottle
	goMessageConnSplice
	goMessageConnSpliceReset
	goMessageConnKeepalive
	goMessageConnTransmitted
	goMessagePacketSplice
	goMessagePacketClose
	goMessageUDPOpen
	goMessageUDPClose
	goMessageListenOpen
	goMessageListenClose
	goMessageInject
	goMessageJudged
	goMessageMemoryControl
)

const goInjectQueueLimit = 512

type goInjectedFrame struct {
	next   *goInjectedFrame
	buffer *buf.Buffer
	meta   ForwardFrameMeta
}

type goInjectStack struct {
	head atomic.Pointer[goInjectedFrame]
}

func (s *goInjectStack) push(frame *goInjectedFrame) {
	for {
		head := s.head.Load()
		frame.next = head
		if s.head.CompareAndSwap(head, frame) {
			return
		}
	}
}

func (s *goInjectStack) popAll() *goInjectedFrame {
	head := s.head.Swap(nil)
	var ordered *goInjectedFrame
	for head != nil {
		next := head.next
		head.next = ordered
		ordered = head
		head = next
	}
	return ordered
}

type goMessage struct {
	next     *goMessage
	conn     *GoConn
	packet   *GoPacketConn
	socket   *GoUDPConn
	listener *GoListener
	queued   atomic.Bool
	kind     uint8
}

type goControlStack struct {
	head atomic.Pointer[goMessage]
}

func (s *goControlStack) push(message *goMessage) {
	for {
		head := s.head.Load()
		message.next = head
		if s.head.CompareAndSwap(head, message) {
			return
		}
	}
}

const (
	goEngineRunning uint32 = iota
	goEngineParked
	goEngineExited
)

type goEngine struct {
	stack                *Go
	platformIO           goPlatformIO
	dispatcher           *ForwardDispatcher
	dispatchStage        *ForwardStage
	wheel                goWheel
	controlStack         goControlStack
	injectStack          goInjectStack
	injectCount          atomic.Int32
	injectMessage        goMessage
	judgedMessage        goMessage
	memoryMessage        goMessage
	droppedInjectFrames  goDropCounter
	droppedHairpinFrames goDropCounter
	engineState          atomic.Uint32
	exitReapPending      atomic.Bool
	exitReapAccess       sync.Mutex
	coarseTime           atomic.Int64
	epoch                time.Time
	frames               []goFrame
	closeMessage         goMessage
	resetMessage         goMessage
	delayedAckTickNode   goWheelNode
	reassemblyTickNode   goWheelNode
	dispatchTickNode     goWheelNode
	reapTickNode         goWheelNode
	reapRetryDelay       time.Duration
	readRetryNode        goWheelNode
	readRetryDue         bool
	readRetryScheduled   bool
	readPaused           bool
	reassemblyEntries    []goReassemblyEntry
	udpUserData          goUDPUserData
	udpNat               *UDPNat
	exitSignal           chan struct{}
	wokeHandlerThisBurst bool
	tunPending           bool
	transmitWritable     []*goBlockedWriters
	readBuffersHeld      bool
	idleSince            int64
	// readReleaseNode is the buffer-release timer. It exists because the idle path could not reclaim under
	// traffic: waitDeadline is only consulted on the BLOCKING wait, so a device that is readable at every probe
	// never reached the release instant at all, and any frame reset the quiet clock even when that frame was
	// unrelated multicast the stack then dropped.
	readReleaseNode goWheelNode
	// lastReadBufferUse is when the read pool was last actually USED - the only clock that says whether holding
	// it is still earning anything.
	lastReadBufferUse int64
	// readWindowStart and readWindowFrames measure the demand of the current window, and readBatchLimit is how
	// many slots the next read may take. Together they size the pool to what the traffic asks for instead of to
	// the batch capacity that one earlier burst happened to touch.
	readWindowStart  int64
	readWindowFrames int
	// readWindowNextFrames counts frames that arrived after the window ended but before the loop settled it; they
	// belong to the next window.
	readWindowNextFrames    int
	readWindowNextStart     int64
	readWindowSettlePending bool
	readBatchLimit          int
	memoryReadBatchLimit    atomic.Int32
	parkedNanos             int64
	loadWindowStart         int64
	ackCoalescing           bool
	inlineTransmitBudget    int
	socketEvents            []goSocketEvent
	spliceSlots             []goSpliceSlot
	spliceFree              []uint32
	spliceDirtyList         *GoConn
	spliceSegments          [][]byte
	spliceIovecs            []goIOVector
	packetSlots             goReadSlots
	packetReceiveBatch      int
	packetMessages          [goPacketBatchSize]goPacketMessage
	packetFrames            [goPacketBatchSize]goUDPFrame
	packetFrameCount        int
	packetUploads           [goPacketBatchSize]goPacketUpload
	packetUploadCount       int
	packetDirtyList         *goSplicePacket
	packetIO                goPacketBatchIO
	packetFlows             map[flowKey]*GoPacketConn
	packetReadOptions       atomic.Pointer[N.ReadWaitOptions]
	udpSockets              map[netip.AddrPort]*GoUDPConn
	tcpListeners            map[netip.AddrPort]*GoListener

	flows        map[flowKey]*GoConn
	flowCapacity int
	// flowsHighWater is the largest len(flows) seen since the last rebuild. With one queue the
	// engine aliases the directory's map, whose high-water the directory tracks; with several
	// queues each engine owns a private map and needs its own mark, or its bucket array is never
	// reclaimed even though the directory's is.
	flowsHighWater  int
	slabPool        *goSlabPool
	descriptorPool  goDescriptorPool
	sequenceSeed    maphash.Seed
	ackList         *GoConn
	releasing       goBlockedWriters
	dyingList       *GoConn
	reclaimPending  bool
	resetBurst      int
	controlIdent    uint32
	controlScratch  [goHeaderScratchSize]byte
	controlSegments [][]byte
	sackScratch     [goMaxSackBlocks]goSackBlock
	sackRaw         [goMaxSackBlocks]goRawSackBlock
	rateSample      goRateSample
	ackSample       goAckSample

	gsoSlots    goReadSlots
	gsoSegments [goGSOMaxSegments][]byte
	gsoSizes    [goGSOMaxSegments]int
	gsoFrame    goFrame
}

func newGoEngine(stack *Go, platformIO goPlatformIO, engineCount int) *goEngine {
	engine := &goEngine{
		stack:              stack,
		platformIO:         platformIO,
		dispatcher:         stack.dispatcher,
		epoch:              time.Now(),
		frames:             make([]goFrame, goReadBatch),
		reassemblyEntries:  make([]goReassemblyEntry, goReassemblyEntries),
		exitSignal:         make(chan struct{}),
		flows:              stack.directory.flows,
		flowCapacity:       max(goFlowCapacity/engineCount, 1024),
		slabPool:           newGoSlabPool(stack.memoryPressure, max(goSlabPoolLowWater/engineCount, 8)),
		sequenceSeed:       maphash.MakeSeed(),
		controlSegments:    make([][]byte, 0, 8),
		socketEvents:       make([]goSocketEvent, goSocketEventBatch),
		spliceSegments:     make([][]byte, 0, 8),
		spliceIovecs:       make([]goIOVector, 0, 8),
		packetFlows:        make(map[flowKey]*GoPacketConn, goReadBatch),
		packetReceiveBatch: goReceiveBatchMin,
		udpSockets:         stack.directory.udpSockets,
		tcpListeners:       stack.directory.listeners,
	}
	if engineCount > 1 {
		engine.flows = make(map[flowKey]*GoConn)
		engine.udpSockets = make(map[netip.AddrPort]*GoUDPConn)
		engine.tcpListeners = make(map[netip.AddrPort]*GoListener)
	}
	if stack.dispatcher != nil {
		engine.dispatchStage = stack.dispatcher.NewStage(&goWriteback{platformIO: platformIO}, func() { engine.postMessage(&engine.judgedMessage) })
	}
	engine.closeMessage.kind = goMessageStackClose
	engine.resetMessage.kind = goMessageStackReset
	engine.injectMessage.kind = goMessageInject
	engine.judgedMessage.kind = goMessageJudged
	engine.memoryMessage.kind = goMessageMemoryControl
	engine.packetReadOptions.Store(new(N.ReadWaitOptions))
	engine.delayedAckTickNode.expire = func(now int64) { engine.drainAckList(now, false) }
	engine.reassemblyTickNode.expire = engine.expireReassemblyTick
	engine.dispatchTickNode.expire = func(int64) { engine.dispatchStage.Flush() }
	// The read retry is a wheel node, not a sleep: the engine goroutine runs every timer and every
	// socket event this stack has, so spending the backoff inside it stops all of them.
	engine.readRetryNode.expire = func(int64) {
		engine.readRetryScheduled = false
		engine.readRetryDue = true
	}
	engine.readReleaseNode.expire = engine.expireReadRelease
	engine.setReadBatchLimit(goReadBatch)
	engine.reapTickNode.expire = func(int64) {
		if goDyingReapWake != nil {
			goDyingReapWake()
		}
		engine.reapDying()
		engine.scheduleDyingReap()
	}
	engine.refreshCoarseTime()
	engine.wheel.currentTick = engine.coarseTime.Load() / goWheelTick
	return engine
}

func (e *goEngine) run() {
	defer close(e.exitSignal)
	defer e.exit()
	e.loadWindowStart = e.coarseTime.Load()
	var readRetry ReadRetry
	for {
		parkStart := int64(time.Since(e.epoch))
		tunReadable, eventCount, err := e.park()
		e.parkedNanos += e.coarseTime.Load() - parkStart
		e.updateLoad(e.coarseTime.Load())
		e.drainControlQueue()
		if e.stack.closed.Load() {
			return
		}
		e.transmitWritable = e.platformIO.takeTransmitWritable(e.transmitWritable)
		for _, waiters := range e.transmitWritable {
			e.releaseBlockedWriters(waiters)
		}
		clear(e.transmitWritable)
		e.transmitWritable = e.transmitWritable[:0]
		if err != nil {
			waitErr := E.Cause(err, "go: engine wait")
			if !errors.Is(err, os.ErrClosed) {
				e.stack.logger.Error(waitErr)
			}
			// The wait is how every frame and every timer arrives, so a failed wait ends the
			// engine and leaves a stack that is still published. Report it before returning; an
			// orderly Close has already set stack.closed and is filtered out of the report.
			e.stack.reportTunFailure(waitErr)
			return
		}
		e.resetBurst = 0
		e.inlineTransmitBudget = goEngineInlineBurst
		e.platformIO.flush()
		retryAttempt := e.readRetryDue
		if retryAttempt {
			e.readRetryDue = false
			if e.readPaused {
				if resumeErr := e.platformIO.setDeviceReadEnabled(true); resumeErr != nil {
					resumeErr = E.Cause(resumeErr, "go: resume device read")
					e.stack.logger.Error(resumeErr)
					// The engine is about to exit for a device failure, so the failure sink must
					// observe it like any fatal read or wait. Returning silently here left the
					// stack published while nothing could read the device again.
					e.stack.reportTunFailure(resumeErr)
					return
				}
				e.readPaused = false
			}
		}
		// While a retry is scheduled the read is not attempted, however readable the device looks:
		// the frame that failed is still queued, and re-reading it before the backoff expires is
		// exactly what the sleep this replaced used to prevent.
		if retryAttempt || (!e.readRetryScheduled && (tunReadable || e.tunPending)) {
			err = e.processBurst()
			if err != nil {
				if e.stack.closed.Load() {
					return
				}
				// A retryable read error is decided BEFORE the closed/canceled gate: the platform
				// layer can surface EAGAIN (and ENOMEM/ENOBUFS) through the same closed-connection
				// shape, and treating that as the end of the engine turns a transient queue-full
				// into a dead tunnel (HK-R6-02). A genuinely closed device still returns below,
				// because IsRecoverableReadError is false for it.
				if IsRecoverableReadError(err) {
					e.stack.logger.Debug(E.Cause(err, "go: engine read"))
					// Take the device out of the poll set for the backoff. Without this the descriptor
					// stays readable and every poll returns immediately, which turns the backoff into a
					// busy loop - the shape the removed sleep used to hide.
					if pauseErr := e.platformIO.setDeviceReadEnabled(false); pauseErr != nil {
						pauseErr = E.Cause(pauseErr, "go: pause device read")
						e.stack.logger.Error(pauseErr)
						// Same unexpected exit as a fatal read: the engine returns and the device
						// remains published, so report before leaving instead of silently dying.
						e.stack.reportTunFailure(pauseErr)
						return
					}
					e.readPaused = true
					e.scheduleReadRetry(readRetry.NextDelay())
				} else if E.IsClosedOrCanceled(err) {
					return
				} else {
					readErr := E.Cause(err, "go: engine read")
					e.stack.logger.Error(readErr)
					// This is the device dying under a live stack, not a retryable read: report
					// the reason once and let the owner decide whether to end the tunnel.
					e.stack.reportTunFailure(readErr)
					return
				}
			} else {
				readRetry.Reset()
			}
		}
		e.dispatchSocketEvents(eventCount)
		e.flushSpliceDirty()
		e.wheel.advance(e.coarseTime.Load())
		e.drainAckList(e.coarseTime.Load(), true)
		if e.dispatchStage != nil {
			e.dispatchStage.Flush()
			remaining, pending := e.dispatchStage.sweepDue()
			if pending && e.dispatchTickNode.slot == nil {
				e.wheel.schedule(&e.dispatchTickNode, e.coarseTime.Load()+int64(remaining))
			}
		}
		e.flushPacketUploads()
		e.flushPacketFrames()
		e.platformIO.flush()
		e.reapDying()
		e.scheduleDyingReap()
		if e.reclaimPending {
			e.reclaimPending = false
			e.reclaim()
		}
		e.settleReadWindowIfDue()
		if e.wokeHandlerThisBurst {
			e.wokeHandlerThisBurst = false
			runtime.Gosched()
		}
	}
}

func (e *goEngine) exit() {
	e.disarmDyingReap()
	e.shutdown()
	e.releaseReadBuffers()
	e.packetSlots.release()
	e.gsoSlots.release()
	e.engineState.Store(goEngineExited)
	if control := e.stack.memoryControl; control != nil {
		// No engine is left to claim a trim that was accepted before this exit. Publish its
		// terminal not-executed receipt so an owner waiter cannot stay blocked on a receipt
		// that will never come. An orderly Close already withdrew pending as stack-closed.
		reason := TUNMemoryTrimReasonEngineExited
		if e.stack.closed.Load() {
			reason = TUNMemoryTrimReasonStackClosed
		}
		control.failPending(reason)
	}
	e.releaseControlQueue()
	e.releaseInjected()
	e.slabPool.close()
	if e.dyingList != nil {
		e.exitReapPending.Store(true)
		e.reapAfterExit()
	}
}

func (e *goEngine) reapAfterExit() {
	if !e.exitReapPending.Load() {
		return
	}
	e.exitReapAccess.Lock()
	defer e.exitReapAccess.Unlock()
	e.refreshCoarseTime()
	e.reapDying()
	e.exitReapPending.Store(e.dyingList != nil)
}

func (e *goEngine) updateLoad(now int64) {
	elapsed := now - e.loadWindowStart
	if elapsed < int64(goEngineLoadWindow) {
		return
	}
	busy := elapsed - e.parkedNanos
	e.ackCoalescing = busy*100 >= elapsed*goEngineBusyPercent && len(e.flows) >= 2
	e.parkedNanos = 0
	e.loadWindowStart = now
	e.shrinkFlowTable()
}

// shrinkFlowTable hands the directory's flow map back to the runtime once it has drained to a
// quarter of the peak it reached. It runs on the engine goroutine (from updateLoad, so at most
// once per load window), which is the only goroutine that mutates the map when there is one
// queue - and with one queue every engine aliases directory.flows, so the alias is repointed
// under the same lock the map's other readers use.
func (e *goEngine) shrinkFlowTable() {
	stack := e.stack
	directory := &stack.directory
	directory.access.RLock()
	due := directory.flowsDueLocked()
	privateDue := len(stack.engines) > 1 && e.flowsDueLocked()
	directory.access.RUnlock()
	if !due && !privateDue {
		return
	}
	directory.access.Lock()
	defer directory.access.Unlock()
	if due {
		rebuilt := directory.rebuildFlowsLocked()
		if rebuilt != nil {
			if len(stack.engines) == 1 {
				stack.engines[0].flows = rebuilt
			}
			stack.flowMapRebuilds.Add(1)
		}
	}
	if privateDue {
		rebuilt := make(map[flowKey]*GoConn, len(e.flows))
		for key, conn := range e.flows {
			rebuilt[key] = conn
		}
		e.flows = rebuilt
		e.flowsHighWater = len(rebuilt)
		stack.flowMapRebuilds.Add(1)
	}
}

// flowsDueLocked reports whether this engine's private map drained to a quarter of its own peak.
// The caller must hold the directory lock, which is the lock every writer of a private map takes
// when it inserts into it (insertLocked).
func (e *goEngine) flowsDueLocked() bool {
	if e.flowsHighWater < flowTableRebuildFloor {
		return false
	}
	return len(e.flows)*flowTableRebuildRatio <= e.flowsHighWater
}

func (e *goEngine) park() (bool, int, error) {
	clear(e.packetFlows)
	deadline, scheduled := e.wheel.nextDeadline()
	e.engineState.Store(goEngineParked)
	if e.controlStack.head.Load() != nil {
		e.engineState.Store(goEngineRunning)
		e.refreshCoarseTime()
		return false, 0, nil
	}
	timeout := goWaitIndefinite
	if scheduled {
		timeout = max(time.Duration(deadline-e.coarseTime.Load()), 0)
	}
	if e.tunPending || e.readRetryDue {
		timeout = 0
	}
	if e.readWindowSettlePending {
		// A settlement is already due. Blocking here waits for I/O that may never come, and the loop would never reach
		// the boundary that settles the window - the demand would stay recorded but unapplied.
		timeout = 0
	}
	if e.readRetryScheduled {
		// A recoverable read error is backing off, and the inbound ring still holds the frame whose
		// read failed - so the device reports itself readable for the whole backoff. Readiness must
		// not shortcut the delay, or the retry rate becomes the loop rate. The wheel already holds
		// the retry instant, so `timeout` is the backoff that is left, and waitDeadline is the one
		// wait that does not act on readiness.
		if timeout == goWaitIndefinite || timeout <= 0 {
			timeout = time.Millisecond
		}
		waitFor := e.waitDeadline(timeout)
		e.platformIO.armWaitDeadline(waitFor)
		eventCount, err := e.platformIO.waitDeadline(waitFor.after, e.socketEvents)
		e.engineState.Store(goEngineRunning)
		e.refreshCoarseTime()
		return false, eventCount, err
	}
	tunReadable, eventCount, err := e.platformIO.wait(0, e.socketEvents)
	e.transmitWritable = e.platformIO.takeTransmitWritable(e.transmitWritable)
	if timeout != 0 && !tunReadable && eventCount == 0 && len(e.transmitWritable) == 0 && err == nil && e.controlStack.head.Load() == nil {
		waitFor := e.waitDeadline(timeout)
		if !e.readWindowSettlePending {
			e.platformIO.armWaitDeadline(waitFor)
			tunReadable, eventCount, err = e.platformIO.wait(waitFor.after, e.socketEvents)
		}
		// When waitDeadline marked a settlement due during this call, the blocking wait is skipped but the normal tail
		// still runs: returning early left the engine published as parked with a stale clock.
	}
	if tunReadable || eventCount > 0 {
		e.readBuffersHeld = true
		e.idleSince = -1
		// Readiness alone can hold the pool without a usable frame ever being read (a chatty host, a device that
		// keeps reporting data the stack drops). The release timer has to cover that case, or the pool waits for a
		// traffic-free window that never comes.
		if e.readReleaseNode.slot == nil {
			if e.readWindowStart == 0 {
				e.readWindowStart = e.coarseTime.Load()
			}
			e.wheel.schedule(&e.readReleaseNode, e.readWindowStart+int64(goReadBufferIdle))
		}
	}
	e.engineState.Store(goEngineRunning)
	e.refreshCoarseTime()
	return tunReadable, eventCount, err
}

// scheduleReadRetry puts the next read attempt on the engine wheel instead of spending the backoff
// inside the engine goroutine.
//
// The delay is the same one ReadRetry.Wait used to sleep, so the retry rate does not change. What
// changes is who owns the wait: this goroutine runs every timer and every socket event the stack
// has, so a sleep here stops the wheel, delays Close until the sleep ends and makes a transient
// ENOBUFS look like a stalled tunnel. Rescheduling keeps the engine parked and lets everything else
// run; park() returns without waiting while a retry is due, so the attempt happens on the next
// iteration.
func (e *goEngine) scheduleReadRetry(delay time.Duration) {
	e.readRetryDue = false
	e.readRetryScheduled = true
	e.wheel.schedule(&e.readRetryNode, e.refreshCoarseTime()+int64(delay))
}

// waitDeadline names the instant the second wait must return at, and how far away it is.
//
// The duration is exactly what the previous idleTimeout returned: the wheel's deadline, shortened to
// the read-buffer release instant while the engine still holds read buffers (releasing them promptly
// is what keeps an idle stack's slab usage down). The instant is returned as well so the device can
// tell a deadline that did not move from one that did; without it, the only thing a park can do with
// a positive timeout is re-arm the timer.
func (e *goEngine) waitDeadline(timeout time.Duration) goWaitDeadline {
	now := e.coarseTime.Load()
	deadline := goWaitDeadline{at: now + int64(timeout), after: timeout}
	if !e.readBuffersHeld {
		return deadline
	}
	if e.idleSince < 0 {
		e.idleSince = now
	}
	releaseAt := e.idleSince + int64(goReadBufferIdle)
	if now >= releaseAt || e.slabPool.pressureLevel() != MemoryPressureNone {
		// Idle reclaim and the window settlement are the same act: releasing here would cancel the release node and
		// leave the demand the window already recorded unsettled. Set the flag and let the loop boundary settle it,
		// which also keeps the free out of the read path.
		e.readWindowSettlePending = true
		return deadline
	}
	if timeout == goWaitIndefinite || time.Duration(releaseAt-now) < timeout {
		return goWaitDeadline{at: releaseAt, after: time.Duration(releaseAt - now)}
	}
	return deadline
}

// The read pool sizes itself to the traffic of the last window, not to what the device happens to report.
//
// # Why a window and not a quiet period
//
// The previous reclaim waited for the DEVICE to go quiet. On a host that emits MLD, IGMP or NetBIOS chatter there is
// no quiet interval, so the release never happened and a burst's worth of read slots stayed resident for the life of
// the tunnel - on every platform, not only Windows. A window asks a different question: how many frames did this
// stack actually read in the last goReadBufferIdle, and how many slots does that need?
//
// # Why settlement cannot happen inside the read path
//
// Releasing the pool frees the very slots the frames of the current burst live in, so a settlement that ran while
// processBurst still owned those frames would free them under its loop. The engine therefore settles at its own loop
// boundary: a frame that arrives after the window ended sets a pending flag and is counted into the NEXT window, and
// the loop settles the window that closed before it starts the next burst. That keeps the accounting right - one
// window is settled with its own frames - and keeps the free out of the read path.
//
// # Why the size only changes at a boundary
//
// Growing or shrinking mid-window is what makes a pool thrash: one burst followed by a trickle would allocate and free
// on every read. At a boundary the pool moves to the next power of two that covers the window's demand (floored and
// capped), at most one resize per window.
func (e *goEngine) noteReadBufferUse(count int) {
	e.refreshCoarseTime()
	now := e.coarseTime.Load()
	if e.readWindowStart == 0 {
		e.readWindowStart = now
	}
	if now-e.readWindowStart >= int64(goReadBufferIdle) {
		// This frame belongs to the next window: settle the closed one at the loop boundary and start counting here.
		e.readWindowSettlePending = true
		e.readWindowNextFrames += count
		e.readWindowNextStart = now
	} else {
		e.readWindowFrames += count
	}
	e.readBuffersHeld = true
	if e.readReleaseNode.slot == nil {
		e.wheel.schedule(&e.readReleaseNode, e.readWindowStart+int64(goReadBufferIdle))
	}
}

// goReadPoolTarget is the smallest power of two that covers a window's demand, within the pool's bounds.
func goReadPoolTarget(frames int) int {
	target := goReadBatchFloor
	for target < goReadBatch && target < frames {
		target *= 2
	}
	return min(target, goReadBatch)
}

// expireReadRelease ends the window if the timer fired at its boundary; otherwise it re-arms.
func (e *goEngine) expireReadRelease(now int64) {
	if !e.readBuffersHeld {
		return
	}
	if now-e.readWindowStart < int64(goReadBufferIdle) {
		e.wheel.schedule(&e.readReleaseNode, e.readWindowStart+int64(goReadBufferIdle))
		return
	}
	e.readWindowSettlePending = true
}

// settleReadWindowIfDue ends the window that has elapsed and sizes the next pool to its demand. It runs at the
// engine's loop boundary, where no read-path frame is in flight.
func (e *goEngine) settleReadWindowIfDue() {
	if !e.readWindowSettlePending {
		return
	}
	e.refreshCoarseTime()
	e.readWindowSettlePending = false
	frames := e.readWindowFrames
	demand := frames
	e.readWindowFrames = e.readWindowNextFrames
	e.readWindowStart = e.readWindowNextStart
	// The next window's start is consumed, not remembered: leaving it set let a LATER timer-only settlement reuse a
	// start that had already expired, and the timer re-armed on a deadline in the past.
	e.readWindowNextFrames = 0
	e.readWindowNextStart = 0
	if e.readWindowStart == 0 {
		e.readWindowStart = e.coarseTime.Load()
	}
	if e.slabPool.pressureLevel() != MemoryPressureNone {
		// Pressure is a reason to give the slots back regardless of what the window asked for. The old code asked
		// this question only on the blocking wait, which a readable device never reaches.
		frames = 0
	}
	// The pool is only rebuilt when the demand it must serve has changed. A steady load that keeps asking for the same
	// capacity must not be torn down and re-created once per window: that is churn, and it is the over-reclaim this
	// whole change has to avoid as much as the retention it fixes.
	target := goReadPoolTarget(frames)
	if control := e.stack.memoryControl; control != nil {
		_, ceiling, freeze := control.currentGate()
		target = min(target, ceiling)
		if freeze && target > e.readBatchLimit {
			target = e.readBatchLimit
		}
	}
	switch {
	case frames == 0 || target < e.readBatchLimit:
		// Giving slots back: either nothing arrived, or the traffic needs less than the pool holds.
		e.releaseReadBuffers()
		e.setReadBatchLimit(target)
	case target > e.readBatchLimit:
		// Growing: the read path's configure() sizes the slots, so raising the limit is enough and the pool that is
		// already warm is not thrown away to build a bigger one.
		e.setReadBatchLimit(target)
	}
	// The timer follows the TRAFFIC, not the (possibly pressure-zeroed) demand: a window that carried frames means
	// the device is still in use and the next window has to be measured too, whatever the last release did.
	if demand > 0 {
		e.wheel.schedule(&e.readReleaseNode, e.readWindowStart+int64(goReadBufferIdle))
	}
	if hook := goReadWindowSettleHook.Load(); hook != nil {
		// After the apply, not before: a test that receives this must be able to read the size and the pool counters
		// the settlement produced, not the ones it is about to replace.
		(*hook)(goReadWindowSettlement{engine: e, frames: demand, target: e.readBatchLimit})
	}
}

// resetReadWindowDemand ends the current read window without settling it. It is used by an
// explicit trim after releaseReadBuffers has already returned the pool: the window's frames (and
// a pending settlement for them) were demand for the capacity the trim just released, so
// re-applying them would raise the limit and let the next read burst rematerialise the slots
// without any new traffic. The first frame read afterwards opens a fresh window and grows the
// pool only from post-trim evidence. A ceiling/freeze gate still applies to that new window.
func (e *goEngine) resetReadWindowDemand() {
	e.readWindowStart = 0
	e.readWindowFrames = 0
	e.readWindowNextStart = 0
	e.readWindowNextFrames = 0
	e.readWindowSettlePending = false
	e.idleSince = -1
}

func (e *goEngine) setReadBatchLimit(limit int) {
	e.readBatchLimit = limit
	e.memoryReadBatchLimit.Store(int32(limit))
}

func (e *goEngine) releaseReadBuffers() {
	e.readBuffersHeld = false
	e.wheel.cancel(&e.readReleaseNode)
	e.flushPacketUploads()
	e.flushPacketFrames()
	clear(e.frames)
	e.udpUserData.packet = nil
	clear(e.spliceSegments[:cap(e.spliceSegments)])
	clear(e.spliceIovecs[:cap(e.spliceIovecs)])
	clear(e.controlSegments[:cap(e.controlSegments)])
	e.packetSlots.sleep()
	e.gsoSlots.sleep()
	clear(e.gsoSegments[:])
	e.gsoFrame = goFrame{}
	clear(e.packetMessages[:])
	clear(e.packetFrames[:])
	clear(e.packetUploads[:])
	e.packetIO.reset()
	e.platformIO.releaseReadBuffers()
	e.slabPool.purge()
	if hook := goReadBufferReleaseHook.Load(); hook != nil {
		(*hook)()
	}
}

func (e *goEngine) postMessage(message *goMessage) {
	if !message.queued.CompareAndSwap(false, true) {
		return
	}
	e.controlStack.push(message)
	switch e.engineState.Load() {
	case goEngineParked:
		e.platformIO.wake()
	case goEngineExited:
		e.releaseControlQueue()
	}
}

func (e *goEngine) releaseControlQueue() {
	message := e.controlStack.head.Swap(nil)
	for message != nil {
		next := message.next
		message.next = nil
		message.queued.Store(false)
		e.releasePending(message)
		message = next
	}
}

func (e *goEngine) drainControlQueue() {
	message := e.controlStack.head.Swap(nil)
	if message != nil {
		e.readBuffersHeld = true
		e.idleSince = -1
	}
	for message != nil {
		next := message.next
		message.next = nil
		message.queued.Store(false)
		e.handleMessage(message)
		message = next
	}
}

func (e *goEngine) handleMessage(message *goMessage) {
	switch message.kind {
	case goMessageStackReset:
		e.reclaimPending = true
	case goMessageConnDial:
		e.handleDial(message.conn)
	case goMessageConnEngage:
		e.handleEngage(message.conn)
	case goMessageConnClose:
		e.handleCloseRequest(message.conn)
	case goMessageConnReadShut:
		e.handleReadShut(message.conn)
	case goMessageConnRetransmit:
		e.handleRetransmitArm(message.conn)
	case goMessageConnWindow:
		e.handleWindowUpdate(message.conn)
	case goMessageConnTransmit:
		e.handleTransmitRequest(message.conn)
	case goMessageConnBlocked:
		e.handleTransmitBlocked(message.conn)
	case goMessageConnDropped:
		e.handleDroppedFrames(message.conn)
	case goMessageConnPacing:
		e.handlePacingRequest(message.conn)
	case goMessageConnThrottle:
		if !message.conn.dead {
			message.conn.wakeTransmitter()
		}
	case goMessageConnSplice:
		e.handleSpliceEngage(message.conn)
	case goMessageConnSpliceReset:
		if splice := message.conn.splice; splice != nil && splice.downloadClosed && !splice.uploadClosed {
			e.abortConn(message.conn, errGoReset)
		}
	case goMessageConnKeepalive:
		e.handleKeepaliveUpdate(message.conn)
	case goMessageConnTransmitted:
		e.handleTransmitted(message.conn)
	case goMessagePacketSplice:
		e.handlePacketSpliceEngage(message.packet)
	case goMessagePacketClose:
		e.handlePacketSpliceClose(message.packet)
	case goMessageUDPOpen:
		e.handleUDPOpen(message.socket)
	case goMessageUDPClose:
		e.handleUDPClose(message.socket)
	case goMessageListenOpen:
		e.handleListenOpen(message.listener)
	case goMessageListenClose:
		e.handleListenClose(message.listener)
	case goMessageInject:
		e.processInjected()
	case goMessageJudged:
		// The judgement ran on its own goroutine. Applying it here keeps all stage access on the
		// engine goroutine.
		e.dispatchStage.ResumeJudged(e.processResumed)
	case goMessageMemoryControl:
		e.handleMemoryControlMessage()
	}
}

func (e *goEngine) inject(packet []byte, meta ForwardFrameMeta) {
	if e.injectCount.Add(1) > goInjectQueueLimit {
		e.injectCount.Add(-1)
		e.droppedInjectFrames.record(e.stack.logger, "frames handed over between queues")
		return
	}
	options := e.packetReadOptions.Load()
	frame := &goInjectedFrame{buffer: options.NewBufferSize(len(packet)), meta: meta}
	common.Must1(frame.buffer.Write(packet))
	options.PostReturn(frame.buffer)
	e.injectStack.push(frame)
	e.postMessage(&e.injectMessage)
}

func (e *goEngine) processInjected() {
	for frame := e.injectStack.popAll(); frame != nil; {
		next := frame.next
		e.injectCount.Add(-1)
		e.processSingleFrame(e.packetReadOptions.Load().Copy(frame.buffer), frame.meta)
		frame = next
	}
}

// processResumed re-enters the normal packet path for a packet whose flow judgement just finished.
// It must be a real read-path buffer: processParsed may hand it to a GoConn, which retains it, so a
// borrowed slice would not be safe.
func (e *goEngine) processResumed(packet []byte, meta ForwardFrameMeta) {
	options := e.packetReadOptions.Load()
	buffer := options.NewBufferSize(len(packet))
	common.Must1(buffer.Write(packet))
	options.PostReturn(buffer)
	e.processSingleFrame(buffer, meta)
}

func (e *goEngine) processSingleFrame(buffer *buf.Buffer, meta ForwardFrameMeta) {
	e.processFrame(&goFrame{buffer: buffer, meta: meta})
	e.flushPacketUploads()
	e.platformIO.flush()
	buffer.Release()
}

func (e *goEngine) releaseInjected() {
	for frame := e.injectStack.popAll(); frame != nil; {
		next := frame.next
		e.injectCount.Add(-1)
		frame.buffer.Release()
		frame = next
	}
}

func (e *goEngine) handleEngage(conn *GoConn) {
	if conn.dead || conn.phase != goPhaseJudged {
		return
	}
	conn.access.Lock()
	conn.phase = goPhaseEngaged
	conn.access.Unlock()
	err := goIgnoreDropped(conn.engine.platformIO.writePacket(conn.handshakeImage[:conn.handshakeLength], ForwardFrameMeta{}))
	if err != nil {
		e.sendReset(conn)
		e.detachConn(conn, E.Cause(err, "go: send SYN-ACK"), goDeathAbortLinger)
		return
	}
	now := e.coarseTime.Load()
	conn.handshakeAttempts = 0
	conn.handshakeStamp = now
	conn.handshakeDeadline = now + int64(goSynAckRetransmit)
	e.rearmTimer(conn)
}

func (e *goEngine) shutdown() {
	e.closeAllPacketSplices()
	e.closeAllUDPSockets()
	e.closeAllListeners()
	for index := range e.reassemblyEntries {
		e.reassemblyEntries[index].discard()
	}
	e.releaseReadBuffers()
	unreset := e.closeAllFlows()
	for conn := e.dyingList; conn != nil; conn = conn.dyingNext {
		e.spliceDetach(conn, net.ErrClosed)
		conn.access.Lock()
		conn.drainable = false
		conn.access.Unlock()
	}
	deadline := e.coarseTime.Load() + int64(goShutdownBudget)
	for len(unreset) > 0 {
		e.releaseReadBuffers()
		remaining := deadline - e.refreshCoarseTime()
		if remaining <= 0 {
			break
		}
		waiters, err := e.platformIO.armTransmitWritable(nil)
		if err != nil || waiters == nil {
			time.Sleep(time.Millisecond)
		} else {
			e.platformIO.armWaitDeadline(goWaitDeadline{
				at:    e.coarseTime.Load() + int64(min(time.Duration(remaining), 10*time.Millisecond)),
				after: min(time.Duration(remaining), 10*time.Millisecond),
			})
			e.platformIO.wait(min(time.Duration(remaining), 10*time.Millisecond), nil)
			e.transmitWritable = e.platformIO.takeTransmitWritable(e.transmitWritable)
			if len(e.transmitWritable) == 0 {
				time.Sleep(time.Millisecond)
			}
			clear(e.transmitWritable)
			e.transmitWritable = e.transmitWritable[:0]
		}
		kept := unreset[:0]
		for _, conn := range unreset {
			if !e.sendReset(conn) {
				kept = append(kept, conn)
			}
		}
		unreset = kept
	}
	for {
		e.reapDying()
		if e.dyingList == nil || e.refreshCoarseTime() >= deadline {
			return
		}
		time.Sleep(time.Millisecond)
	}
}

func (e *goEngine) processBurst() error {
	remaining := min(e.readBatchLimit, len(e.frames))
	budget := goEngineBurstBytes
	e.tunPending = false
	for remaining > 0 && budget > 0 {
		count, drained, err := e.platformIO.readBurst(e.frames[:remaining], *e.packetReadOptions.Load())
		if err != nil {
			return err
		}
		if count > 0 {
			e.noteReadBufferUse(count)
		}
		for index := range count {
			budget -= e.frames[index].buffer.Len()
			e.processFrame(&e.frames[index])
		}
		e.flushPacketUploads()
		clear(e.frames[:count])
		if drained || count == 0 {
			return nil
		}
		remaining -= count
	}
	e.tunPending = true
	return nil
}

func (e *goEngine) processFrame(frame *goFrame) {
	if frame.meta.gsoType == goUDPGSOType {
		e.processUDPSegments(frame)
		return
	}
	parsed, ok := parseForwardPacket(frame.buffer.Bytes())
	if !ok {
		return
	}
	if e.stack.validateChecksum && parsed.ipVersion == 4 && !header.IPv4(parsed.network).IsChecksumValid() {
		return
	}
	parsed.user = frame.meta.user
	if e.dropNonUnicast(&parsed) {
		return
	}
	if parsed.fragment {
		if parsed.ipVersion == 4 {
			e.reassembleIPv4(frame.buffer.Bytes(), &parsed)
		} else {
			e.reassembleIPv6(frame.buffer.Bytes(), &parsed)
		}
		return
	}
	e.processParsed(frame.buffer, frame.meta, &parsed)
}

func (e *goEngine) lookupTCP(key flowKey) *GoConn {
	conn := e.flows[key]
	if conn == nil && key.user != "" {
		key.user = ""
		if socket := e.flows[key]; socket != nil && socket.socket {
			return socket
		}
	}
	return conn
}

func (e *goEngine) processParsed(buffer *buf.Buffer, meta ForwardFrameMeta, parsed *forwardPacket) {
	if parsed.protocol == uint8(header.UDPProtocolNumber) {
		udp := header.UDP(parsed.transport)
		if !udp.IsValid(len(udp)) {
			return
		}
		parsed.transport = udp[:udp.Length()]
	}
	if e.stack.validateChecksum && !goValidateTransportChecksum(parsed) {
		return
	}
	packet := buffer.Bytes()
	if e.handleLoopbackHairpin(packet, meta, parsed) {
		return
	}
	if e.dispatchStage != nil && e.dispatchStage.ReturnParsed(packet, meta, parsed) {
		return
	}
	if parsed.protocol == uint8(header.UDPProtocolNumber) && parsed.hasFlow {
		if socket := e.udpSockets[parsed.destination]; socket != nil {
			e.inputUDPSocket(socket, parsed)
			return
		}
		if len(e.stack.engines) > 1 {
			if owner := e.stack.directory.lookupUDPSocket(parsed.destination); owner != nil && owner.engine != e {
				owner.engine.inject(packet, meta)
				return
			}
		}
		writer := e.packetFlows[parsed.flowKey()]
		if writer != nil && writer.splice != nil {
			conn := writer.conn.Load()
			if conn != nil && !conn.isClosed() && conn.service.state.Load() == udpNatStateStarted {
				e.packetSpliceInput(writer, buffer, parsed)
				return
			}
		}
	}
	if parsed.hasFlow && parsed.isPureTCPSyn() && len(e.stack.engines) > 1 {
		// A pure SYN whose flow already has an owner engine belongs to that engine. Every
		// other segment of a flow is routed to the owner through the directory; a SYN that
		// created a second connection here would replace the directory entry of the live one
		// (and a later ACK for the old sequence space would reset the new connection and
		// remove the entry). Only a SYN without an owner is accepted on this engine.
		if owner := e.stack.directory.lookup(parsed.flowKey()); owner != nil && owner.engine != e {
			owner.engine.inject(packet, meta)
			return
		}
	}
	establishedTCP := parsed.protocol == uint8(header.TCPProtocolNumber) && parsed.hasFlow && !parsed.isPureTCPSyn()
	if establishedTCP {
		conn := e.lookupTCP(parsed.flowKey())
		if conn != nil {
			e.inputTCP(conn, parsed)
			return
		}
	} else if parsed.hasFlow && parsed.isPureTCPSyn() && e.lookupListener(parsed.destination) != nil {
		e.demuxL4(buffer, meta, parsed)
		return
	}
	if e.dispatchStage != nil && e.dispatchStage.DispatchParsed(packet, meta, parsed) {
		return
	}
	if establishedTCP && len(e.stack.engines) > 1 {
		owner := e.stack.directory.lookup(parsed.flowKey())
		if owner != nil && owner.engine != e {
			owner.engine.inject(packet, meta)
			return
		}
	}
	e.demuxL4(buffer, meta, parsed)
}

func goValidateTransportChecksum(parsed *forwardPacket) bool {
	transport := parsed.transport
	switch parsed.protocol {
	case uint8(header.TCPProtocolNumber):
		if len(transport) < header.TCPMinimumSize {
			return false
		}
	case uint8(header.UDPProtocolNumber):
		udpHeader := header.UDP(transport)
		if !udpHeader.IsValid(len(transport)) {
			return false
		}
		if udpHeader.Checksum() == 0 {
			return parsed.ipVersion == 4
		}
		transport = transport[:udpHeader.Length()]
	case uint8(header.ICMPv4ProtocolNumber):
		return len(transport) >= header.ICMPv4MinimumSize && checksum.Checksum(transport, 0) == 0xffff
	case uint8(header.ICMPv6ProtocolNumber):
		if len(transport) < header.ICMPv6MinimumSize {
			return false
		}
	default:
		return true
	}
	sourceAddress, destinationAddress := parsed.addressSlices()
	partial := header.PseudoHeaderChecksum(tcpip.TransportProtocolNumber(parsed.protocol), sourceAddress, destinationAddress, uint16(len(transport)))
	return checksum.Checksum(transport, partial) == 0xffff
}

func (e *goEngine) demuxL4(buffer *buf.Buffer, meta ForwardFrameMeta, parsed *forwardPacket) {
	switch parsed.protocol {
	case uint8(header.TCPProtocolNumber):
		e.demuxTCP(buffer.Bytes(), parsed)
	case uint8(header.UDPProtocolNumber):
		e.demuxUDP(buffer, meta, parsed)
	case uint8(header.ICMPv4ProtocolNumber), uint8(header.ICMPv6ProtocolNumber):
		if parsed.isICMPError() {
			e.inputICMPError(parsed)
			return
		}
		// An echo request the dispatcher could not hand to a port has nowhere to go. Answering it
		// here would make the tunnel endpoint reply on behalf of a host it never reached; the
		// sender would treat an unreachable destination as alive. Only a verdict that assigns the
		// packet to the local stack (or no dispatcher at all) may be answered.
		if parsed.verdict.Port == nil &&
			(parsed.verdict.Action == ActionFlow || parsed.verdict.Action == ActionBypass) {
			return
		}
		e.answerEcho(buffer.Bytes(), parsed)
	}
}

func (e *goEngine) dropNonUnicast(parsed *forwardPacket) bool {
	destination := parsed.destination.Addr()
	if parsed.ipVersion == 4 && destination == e.stack.broadcastAddr {
		return true
	}
	if e.stack.forwardMulticast && parsed.protocol == uint8(header.UDPProtocolNumber) && destination.IsMulticast() {
		return false
	}
	if e.stack.forwardLoopback && destination.IsLoopback() {
		return false
	}
	return !destination.IsGlobalUnicast()
}

// swapLoopbackAddresses exchanges the packet's source and destination addresses in place.
//
// It is the whole of the reflection: a packet the device addressed to a loopback address is
// handed back to the platform with the two ends exchanged, so the local stack sees it as
// traffic FROM that address. The transport header is left untouched - the platform path that
// writes it back owns checksum handling, and rewriting a port or a checksum here would make the
// reflected packet a different conversation than the original.
func swapLoopbackAddresses(network []byte, ipVersion uint8) {
	if ipVersion == 4 {
		if len(network) < header.IPv4MinimumSize {
			return
		}
		ipHdr := header.IPv4(network)
		source := ipHdr.SourceAddress()
		ipHdr.SetSourceAddress(ipHdr.DestinationAddress())
		ipHdr.SetDestinationAddress(source)
		return
	}
	if len(network) < header.IPv6MinimumSize {
		return
	}
	ipHdr := header.IPv6(network)
	source := ipHdr.SourceAddress()
	ipHdr.SetSourceAddress(ipHdr.DestinationAddress())
	ipHdr.SetDestinationAddress(source)
}

// isLoopbackProtocol reports whether this transport is reflected by the hairpin.
//
// TCP was the first case because the sideloaded-build loopback connection is a TCP one. UDP and
// ICMP are included because the address is a general "this device answers for it" declaration,
// not a TCP-only one: a QUIC or a ping to the same address must not take a different path than a
// connect. Anything else (SCTP, GRE, ...) is left to the normal dispatch.
func isLoopbackProtocol(protocol uint8) bool {
	switch protocol {
	case uint8(header.TCPProtocolNumber),
		uint8(header.UDPProtocolNumber),
		uint8(header.ICMPv4ProtocolNumber),
		uint8(header.ICMPv6ProtocolNumber):
		return true
	default:
		return false
	}
}

func (e *goEngine) handleLoopbackHairpin(packet []byte, meta ForwardFrameMeta, parsed *forwardPacket) bool {
	if !isLoopbackProtocol(parsed.protocol) {
		return false
	}
	if !isLoopbackDestination(parsed.destination.Addr(), e.stack.inet4LoopbackAddress, e.stack.inet6LoopbackAddress) {
		return false
	}
	swapLoopbackAddresses(parsed.network, parsed.ipVersion)
	frame := [1][]byte{packet}
	err := e.platformIO.writeData(frame[:], meta, nil, 0)
	if err == errGoTransmitBlocked {
		e.droppedHairpinFrames.record(e.stack.logger, "loopback frames")
	} else if err != nil {
		e.stack.logger.Trace(E.Cause(err, "go: hairpin write"))
	}
	return true
}

func (e *goEngine) refreshCoarseTime() int64 {
	now := int64(time.Since(e.epoch))
	e.coarseTime.Store(now)
	return now
}

const (
	goReassemblyTimeout   = 3 * time.Second
	goReassemblyHeadroom  = 64
	goReassemblyCapacity  = goReassemblyHeadroom + 65535
	goReassemblyMaxRanges = 8
)

type goReassemblyRange struct {
	start int
	end   int
}

type goReassemblyEntry struct {
	user         string
	active       bool
	headerSeen   bool
	ipVersion    uint8
	protocol     uint8
	source       netip.Addr
	destination  netip.Addr
	ident        uint32
	deadline     int64
	headerLength int
	totalLength  int
	buffer       *buf.Buffer
	headroom     int
	ranges       [goReassemblyMaxRanges]goReassemblyRange
	rangeCount   int
}

func (r *goReassemblyEntry) discard() {
	r.active = false
	r.buffer.Release()
	r.buffer = nil
}

func (e *goEngine) reassembleIPv4(packet []byte, parsed *forwardPacket) {
	ipHdr := header.IPv4(parsed.network)
	headerLength := int(ipHdr.HeaderLength())
	if headerLength < header.IPv4MinimumSize || headerLength > len(packet) || headerLength > goReassemblyHeadroom {
		return
	}
	entry := e.reassemblyEntry(4, uint8(ipHdr.TransportProtocol()), parsed.source.Addr(), parsed.destination.Addr(), uint32(ipHdr.ID()), parsed.user)
	offset := int(ipHdr.FragmentOffset())
	if offset == 0 {
		copy(entry.buffer.Range(entry.headroom-headerLength, entry.headroom), packet[:headerLength])
		entry.headerLength = headerLength
		entry.headerSeen = true
	}
	e.reassemblyAdd(entry, offset, ipHdr.Payload(), ipHdr.More())
}

func (e *goEngine) reassembleIPv6(packet []byte, parsed *forwardPacket) {
	ipHdr := header.IPv6(parsed.network)
	if ipHdr.NextHeader() != header.IPv6FragmentHeader {
		return
	}
	fragHdr := header.IPv6Fragment(ipHdr.Payload())
	if !fragHdr.IsValid() {
		return
	}
	entry := e.reassemblyEntry(6, fragHdr.NextHeader(), parsed.source.Addr(), parsed.destination.Addr(), fragHdr.ID(), parsed.user)
	if !entry.headerSeen {
		copy(entry.buffer.Range(entry.headroom-header.IPv6MinimumSize, entry.headroom), packet[:header.IPv6MinimumSize])
		entry.headerLength = header.IPv6MinimumSize
		entry.headerSeen = true
	}
	e.reassemblyAdd(entry, int(fragHdr.FragmentOffset())*8, fragHdr.Payload(), fragHdr.More())
}

func (e *goEngine) reassemblyEntry(ipVersion uint8, protocol uint8, source netip.Addr, destination netip.Addr, ident uint32, user string) *goReassemblyEntry {
	now := e.coarseTime.Load()
	var free *goReassemblyEntry
	var oldest *goReassemblyEntry
	for index := range e.reassemblyEntries {
		entry := &e.reassemblyEntries[index]
		if entry.active && entry.deadline <= now {
			entry.discard()
		}
		if !entry.active {
			if free == nil {
				free = entry
			}
			continue
		}
		if entry.ipVersion == ipVersion && entry.protocol == protocol && entry.ident == ident &&
			entry.source == source && entry.destination == destination && entry.user == user {
			return entry
		}
		if oldest == nil || entry.deadline < oldest.deadline {
			oldest = entry
		}
	}
	entry := free
	if entry == nil {
		entry = oldest
	}
	options := e.packetReadOptions.Load()
	bufferSize := options.FrontHeadroom + goReassemblyCapacity + options.RearHeadroom
	if entry.buffer == nil || entry.buffer.RawCap() < bufferSize {
		entry.buffer.Release()
		entry.buffer = buf.NewSize(bufferSize)
	} else {
		entry.buffer.Reset()
	}
	entry.headroom = options.FrontHeadroom + goReassemblyHeadroom
	entry.active = true
	entry.headerSeen = false
	entry.ipVersion = ipVersion
	entry.protocol = protocol
	entry.source = source
	entry.destination = destination
	entry.ident = ident
	entry.user = user
	entry.deadline = now + int64(goReassemblyTimeout)
	entry.headerLength = 0
	entry.totalLength = -1
	entry.rangeCount = 0
	if e.reassemblyTickNode.slot == nil {
		e.wheel.schedule(&e.reassemblyTickNode, entry.deadline)
	}
	return entry
}

func (e *goEngine) reassemblyAdd(entry *goReassemblyEntry, offset int, fragment []byte, more bool) {
	if len(fragment) == 0 {
		return
	}
	end := offset + len(fragment)
	if end > 65535 {
		entry.discard()
		return
	}
	if !more {
		if entry.totalLength >= 0 && entry.totalLength != end {
			entry.discard()
			return
		}
		entry.totalLength = end
	}
	if entry.totalLength >= 0 && end > entry.totalLength {
		entry.discard()
		return
	}
	if reassemblyOverlaps(entry, offset, end) {
		// RFC 8200 section 4.5 requires an IPv6 datagram whose fragments overlap to be
		// discarded in its entirety. For IPv4 the same last-writer-wins ambiguity lets a
		// later fragment silently rewrite bytes that were already accepted from an earlier
		// fragment, so drop that assembly too. Merging the ranges after copying the bytes,
		// as this did before, both violated the IPv6 rule and let an overlapping fragment
		// decide the datagram while different stacks disagree on which copy wins.
		entry.discard()
		return
	}
	copy(entry.buffer.Range(entry.headroom+offset, entry.headroom+end), fragment)
	if !reassemblyMergeRanges(entry, offset, end) {
		entry.discard()
		return
	}
	if entry.headerSeen && entry.totalLength >= 0 && entry.rangeCount == 1 &&
		entry.ranges[0].start == 0 && entry.ranges[0].end == entry.totalLength {
		e.completeReassembly(entry)
	}
}

// reassemblyOverlaps reports whether [start, end) intersects any byte range the entry already
// holds. Ranges are sorted, disjoint and non-adjacent, and there are at most goReassemblyMaxRanges
// of them.
func reassemblyOverlaps(entry *goReassemblyEntry, start int, end int) bool {
	for index := 0; index < entry.rangeCount; index++ {
		found := entry.ranges[index]
		if found.start < end && start < found.end {
			return true
		}
	}
	return false
}

func reassemblyMergeRanges(entry *goReassemblyEntry, start int, end int) bool {
	count := entry.rangeCount
	index := 0
	for index < count && entry.ranges[index].end < start {
		index++
	}
	if index == count || entry.ranges[index].start > end {
		if count == goReassemblyMaxRanges {
			return false
		}
		copy(entry.ranges[index+1:count+1], entry.ranges[index:count])
		entry.ranges[index] = goReassemblyRange{start: start, end: end}
		entry.rangeCount = count + 1
		return true
	}
	mergedStart := min(start, entry.ranges[index].start)
	mergedEnd := end
	mergeEnd := index
	for mergeEnd < count && entry.ranges[mergeEnd].start <= end {
		mergedEnd = max(mergedEnd, entry.ranges[mergeEnd].end)
		mergeEnd++
	}
	entry.ranges[index] = goReassemblyRange{start: mergedStart, end: mergedEnd}
	copy(entry.ranges[index+1:], entry.ranges[mergeEnd:count])
	entry.rangeCount = count - (mergeEnd - index) + 1
	return true
}

func (e *goEngine) completeReassembly(entry *goReassemblyEntry) {
	entry.active = false
	buffer := entry.buffer
	entry.buffer = nil
	defer buffer.Release()
	if entry.ipVersion == 4 && entry.headerLength+entry.totalLength > 65535 {
		return
	}
	buffer.Resize(entry.headroom-entry.headerLength, entry.headerLength+entry.totalLength)
	packet := buffer.Bytes()
	if entry.ipVersion == 4 {
		ipHdr := header.IPv4(packet)
		ipHdr.SetTotalLength(uint16(len(packet)))
		ipHdr.SetFlagsFragmentOffset(ipHdr.Flags()&^header.IPv4FlagMoreFragments, 0)
		ipHdr.SetChecksum(0)
		ipHdr.SetChecksum(^ipHdr.CalculateChecksum())
	} else {
		ipHdr := header.IPv6(packet)
		ipHdr.SetNextHeader(entry.protocol)
		ipHdr.SetPayloadLength(uint16(entry.totalLength))
	}
	parsed, ok := parseForwardPacket(packet)
	if !ok || parsed.fragment {
		return
	}
	parsed.user = entry.user
	e.processParsed(buffer, ForwardFrameMeta{user: entry.user}, &parsed)
	e.flushPacketUploads()
	e.platformIO.flush()
}

func (e *goEngine) expireReassemblyTick(now int64) {
	next := int64(math.MaxInt64)
	for index := range e.reassemblyEntries {
		entry := &e.reassemblyEntries[index]
		if !entry.active {
			continue
		}
		if entry.deadline <= now {
			entry.discard()
		} else {
			next = min(next, entry.deadline)
		}
	}
	if next != math.MaxInt64 {
		e.wheel.schedule(&e.reassemblyTickNode, next)
	}
}

func (e *goEngine) answerEcho(packet []byte, parsed *forwardPacket) {
	switch parsed.protocol {
	case uint8(header.ICMPv4ProtocolNumber):
		if len(parsed.transport) < header.ICMPv4MinimumSize {
			return
		}
		if !rewriteEchoReplyIPv4(header.IPv4(parsed.network), header.ICMPv4(parsed.transport)) {
			return
		}
	case uint8(header.ICMPv6ProtocolNumber):
		if len(parsed.transport) < header.ICMPv6MinimumSize {
			return
		}
		if !rewriteEchoReplyIPv6(header.IPv6(parsed.network), header.ICMPv6(parsed.transport)) {
			return
		}
	default:
		return
	}
	err := e.platformIO.writeDatagram(packet, ForwardFrameMeta{})
	if err != nil {
		e.stack.logger.Trace(E.Cause(err, "go: write echo reply"))
	}
}

// isLoopbackDestination reports whether the packet is addressed to one of the addresses the
// device answers for locally.
//
// The comparison unmaps and strips the zone first, because the same address has several legal
// spellings and the configuration keeps one of them: a packet can carry ::ffff:10.7.0.1 while the
// configuration lists 10.7.0.1, and a link-local IPv6 packet can carry a zone the configuration
// never has. Comparing the raw form would make the feature depend on which spelling happened to
// be used, which is exactly the class of bug the core's own merge normalisation exists to avoid.
//
// The family split matters: an IPv4 destination is only matched against the IPv4 list, so an
// address configured for one family can never claim a packet from the other.
func isLoopbackDestination(destination netip.Addr, inet4, inet6 []netip.Addr) bool {
	destination = destination.Unmap().WithZone("")
	if destination.Is4() {
		return slices.Contains(inet4, destination)
	}
	return slices.Contains(inet6, destination)
}

package tun

import (
	"errors"
	"sync"
)

var (
	// ErrTUNMemoryDirectiveStale means the directive did not carry a new version, or reused a
	// trim action id. Versions are ordered locally for one Go stack; this is not a security token.
	ErrTUNMemoryDirectiveStale = errors.New("tun: memory directive is stale")
	// ErrTUNMemoryControlUnsupported means this Go stack is not the single-running-engine shape
	// the first control slice can safely inspect/trim. Other stacks keep their original behaviour.
	ErrTUNMemoryControlUnsupported = errors.New("tun: memory control requires one running Go engine")
)

const (
	TUNMemoryTrimReasonTrimmed           = "trimmed"
	TUNMemoryTrimReasonNoIdleCapacity    = "no-idle-capacity"
	TUNMemoryTrimReasonPermissionRevoked = "permission-revoked"
	TUNMemoryTrimReasonStackClosed       = "stack-closed"
	TUNMemoryTrimReasonEngineExited      = "engine-exited"
	TUNMemoryTrimReasonUnsupportedStack  = "unsupported-stack-shape"
)

// TUNMemoryDirective is an optional, add-only control input for a single Go stack. It is the
// versioned permission token and the policy in one value: publishing a newer Version supersedes
// every older gate (including an unclaimed TrimActionID). It does not import or replace
// resourceguard/MemoryDirector thresholds; callers decide policy and translate it here.
//
// ReadBatchCeiling bounds the demand-sized read pool at settlement. Zero selects the profile
// maximum (goReadBatch); every other value is clamped to [goReadBatchFloor, goReadBatch].
// FreezeReadGrowth rejects read-pool growth above its current limit. Neither field touches live
// connections, packet payloads already read, or OS page-return policy.
//
// TrimActionID, when non-zero, asks for one idle-capacity trim at the next engine safe point.
// It must increase across accepted directives. Its receipt is read with TUNMemoryTrimResult.
type TUNMemoryDirective struct {
	Version          uint64
	ReadBatchCeiling int
	FreezeReadGrowth bool
	TrimActionID     uint64
}

// TUNMemorySnapshot is an observational, logical-capacity view of one Go stack. Byte fields are
// allocated capacity/stride estimates, not resident set size. In particular SlabMappedBytes is
// virtual mapping (0 for the heap slab store) and PagesReturnedKnown is deliberately absent:
// this package cannot turn madvise/GC into a verified physical-page receipt.
type TUNMemorySnapshot struct {
	Running           bool
	DirectiveVersion  uint64
	ReadBatchCeiling  int
	FreezeReadGrowth  bool
	ReadBatchLimit    int
	ReadSlotsLive     int64
	ReadSlotBytes     int64
	HandedReadBuffers int64
	HandedReadBytes   int64
	SlabsLive         int64
	SlabsCached       int64
	SlabsReusable     int64
	SlabLogicalBytes  int64
	SlabMappedBytes   int64
	Flows             int
	FlowMapHighWater  int
	FlowMapRebuilds   uint64
}

// TUNMemoryTrimReceipt is the terminal result of one TrimActionID. Executed describes whether the
// engine claimed and ran the request; success is not inferred from a permission publish or a
// callback. ReleasedLogicalBytes is the difference between observed logical capacities
// (read-slot/handed bytes plus cached slabs); it is not RSS. The flow map has no portable bucket
// byte count, so only its rebuild and high-water changes are reported.
type TUNMemoryTrimReceipt struct {
	ActionID                 uint64
	DirectiveVersion         uint64
	Executed                 bool
	Reason                   string
	ReadBatchLimitBefore     int
	ReadBatchLimitAfter      int
	ReadSlotsLiveBefore      int64
	ReadSlotsLiveAfter       int64
	ReadSlotBytesBefore      int64
	ReadSlotBytesAfter       int64
	HandedReadBuffersBefore  int64
	HandedReadBuffersAfter   int64
	HandedReadBytesBefore    int64
	HandedReadBytesAfter     int64
	SlabsCachedBefore        int64
	SlabsCachedAfter         int64
	SlabsReleased            int64
	SlabLogicalBytesReleased int64
	FlowsBefore              int
	FlowsAfter               int
	FlowMapHighWaterBefore   int
	FlowMapHighWaterAfter    int
	FlowMapRebuilt           bool
	ReadSlotsReleased        int64
	HandedBuffersReleased    int64
	ReleasedLogicalBytes     int64
	PagesReturnedKnown       bool
	PagesReturnedBytes       int64
}

type goMemoryControlState struct {
	version         uint64
	ceiling         int
	freeze          bool
	lastActionID    uint64
	pendingActionID uint64
	pendingVersion  uint64
	activeActionID  uint64
	activeVersion   uint64
	results         map[uint64]TUNMemoryTrimReceipt
	resultOrder     []uint64
}

// goMemoryReceiptHistory bounds the terminal receipts retained for lookup. The owner of a TUN
// waits on exactly the action it just published, and an abandoned wait keeps that action
// exclusive until its receipt is observed, so a small trailing window is sufficient: without a
// bound every trim would leave one more receipt in the long-lived control state forever.
const goMemoryReceiptHistory = 64

type goMemoryControl struct {
	mu    sync.Mutex
	state goMemoryControlState
}

func newGoMemoryControl() *goMemoryControl {
	return &goMemoryControl{state: goMemoryControlState{
		ceiling: goReadBatch,
		results: make(map[uint64]TUNMemoryTrimReceipt),
	}}
}

func normalizeTUNReadBatchCeiling(ceiling int) int {
	if ceiling <= 0 {
		return goReadBatch
	}
	if ceiling < goReadBatchFloor {
		return goReadBatchFloor
	}
	if ceiling > goReadBatch {
		return goReadBatch
	}
	return ceiling
}

func (c *goMemoryControl) recordLocked(receipt TUNMemoryTrimReceipt) {
	if _, exists := c.state.results[receipt.ActionID]; exists {
		return
	}
	c.state.results[receipt.ActionID] = receipt
	c.state.resultOrder = append(c.state.resultOrder, receipt.ActionID)
	for len(c.state.resultOrder) > goMemoryReceiptHistory {
		delete(c.state.results, c.state.resultOrder[0])
		c.state.resultOrder = c.state.resultOrder[1:]
	}
}

func (c *goMemoryControl) apply(directive TUNMemoryDirective) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if directive.Version == 0 || directive.Version <= c.state.version {
		return ErrTUNMemoryDirectiveStale
	}
	if directive.TrimActionID != 0 && directive.TrimActionID <= c.state.lastActionID {
		return ErrTUNMemoryDirectiveStale
	}
	// A pending request has not begun side effects and is invalidated by this newer version.
	if c.state.pendingActionID != 0 {
		c.recordLocked(TUNMemoryTrimReceipt{
			ActionID:         c.state.pendingActionID,
			DirectiveVersion: c.state.pendingVersion,
			Executed:         false,
			Reason:           TUNMemoryTrimReasonPermissionRevoked,
		})
		c.state.pendingActionID = 0
		c.state.pendingVersion = 0
	}
	c.state.version = directive.Version
	c.state.ceiling = normalizeTUNReadBatchCeiling(directive.ReadBatchCeiling)
	c.state.freeze = directive.FreezeReadGrowth
	if directive.TrimActionID != 0 {
		c.state.lastActionID = directive.TrimActionID
		c.state.pendingActionID = directive.TrimActionID
		c.state.pendingVersion = directive.Version
	}
	return nil
}

// resetGate withdraws a directive that was published before Start on a stack whose queue count
// turns out to be unsupported by this single-engine control. The version history stays (so the
// caller's monotonic sequence is unchanged), but the ceiling/freeze must not remain applied to
// every engine after the supported surface refuses all later publications.
func (c *goMemoryControl) resetGate() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.state.ceiling = goReadBatch
	c.state.freeze = false
}

func (c *goMemoryControl) currentGate() (version uint64, ceiling int, freeze bool) {
	c.mu.Lock()
	version, ceiling, freeze = c.state.version, c.state.ceiling, c.state.freeze
	c.mu.Unlock()
	return
}

func (c *goMemoryControl) claimTrim() (actionID, version uint64, ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.state.pendingActionID == 0 {
		return 0, 0, false
	}
	actionID = c.state.pendingActionID
	version = c.state.pendingVersion
	c.state.pendingActionID = 0
	c.state.pendingVersion = 0
	c.state.activeActionID = actionID
	c.state.activeVersion = version
	return actionID, version, true
}

func (c *goMemoryControl) finishTrim(receipt TUNMemoryTrimReceipt) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.state.activeActionID == receipt.ActionID {
		c.state.activeActionID = 0
		c.state.activeVersion = 0
	}
	c.recordLocked(receipt)
}

func (c *goMemoryControl) failPending(reason string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.state.pendingActionID != 0 {
		c.recordLocked(TUNMemoryTrimReceipt{
			ActionID:         c.state.pendingActionID,
			DirectiveVersion: c.state.pendingVersion,
			Executed:         false,
			Reason:           reason,
		})
		c.state.pendingActionID = 0
		c.state.pendingVersion = 0
	}
}

func (c *goMemoryControl) receipt(actionID uint64) (TUNMemoryTrimReceipt, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	receipt, ok := c.state.results[actionID]
	return receipt, ok
}

// memoryReadBufferUsage is the optional report a platform IO may provide for buffers it owns
// outside the engine's goReadSlots. All values are logical capacities, not RSS.
type goMemoryReadBufferUsage struct {
	SlotsLive         int64
	SlotBytes         int64
	HandedReadBuffers int64
	HandedReadBytes   int64
}

type goMemoryReadBufferReporter interface {
	memoryReadBufferUsage() goMemoryReadBufferUsage
}

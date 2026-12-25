package tun

// TUNMemoryControl is the optional control contract implemented by *Go. Callers may type-assert
// their Stack (or *Go) to this interface; Stack itself is unchanged for existing embedders.
type TUNMemoryControl interface {
	ApplyTUNMemoryDirective(TUNMemoryDirective) error
	TUNMemorySnapshot() TUNMemorySnapshot
	TUNMemoryTrimResult(actionID uint64) (TUNMemoryTrimReceipt, bool)
}

var _ TUNMemoryControl = (*Go)(nil)

// ApplyTUNMemoryDirective publishes a newer gate and, optionally, one trim action. It does not
// mutate engine-owned slices or call an owner; it only updates the small control state and wakes
// the single supported engine. A stale Version/TrimActionID is rejected without changing policy.
func (s *Go) ApplyTUNMemoryDirective(directive TUNMemoryDirective) error {
	s.access.Lock()
	if s.closed.Load() || s.memoryControl == nil ||
		(s.started && (len(s.engines) != 1 || s.engines[0].engineState.Load() == goEngineExited)) {
		s.access.Unlock()
		return ErrTUNMemoryControlUnsupported
	}
	err := s.memoryControl.apply(directive)
	var engine *goEngine
	if err == nil && len(s.engines) == 1 {
		engine = s.engines[0]
	}
	if err == nil && engine != nil && engine.engineState.Load() == goEngineExited {
		// The only engine exited between the running check above and this publication (exit()
		// does not take s.access). It will never drain the control message, so terminate the
		// just-accepted action here instead of leaving its receipt absent forever. If the exit
		// publishes itself after this check, its own exit()-time failPending covers it.
		s.memoryControl.failPending(TUNMemoryTrimReasonEngineExited)
	}
	s.access.Unlock()
	if err != nil {
		return err
	}
	if engine != nil && engine.engineState.Load() != goEngineExited {
		engine.postMemoryControl()
	}
	return nil
}

// TUNMemorySnapshot reports logical capacity counters. The first slice supports the single Go
// engine used by the Darwin direct transport and the MemoryTun fallback. It never reads a plain
// engine field while the engine owns it: read-limit is published atomically, slot/handed gauges
// are atomics, slab state is read under its own lock, and flow counts under the directory lock.
func (s *Go) TUNMemorySnapshot() TUNMemorySnapshot {
	var snapshot TUNMemorySnapshot
	if s.memoryControl == nil {
		return snapshot
	}
	snapshot.DirectiveVersion, snapshot.ReadBatchCeiling, snapshot.FreezeReadGrowth = s.memoryControl.currentGate()
	s.access.Lock()
	running := s.started && !s.closed.Load() && len(s.engines) == 1
	var engine *goEngine
	if len(s.engines) == 1 {
		engine = s.engines[0]
	}
	s.access.Unlock()
	snapshot.FlowMapRebuilds = s.flowMapRebuilds.Load()
	if engine == nil {
		return snapshot
	}
	snapshot.Running = running && engine.engineState.Load() != goEngineExited
	snapshot.ReadBatchLimit = int(engine.memoryReadBatchLimit.Load())
	read := engine.memoryReadBufferUsage()
	snapshot.ReadSlotsLive = read.SlotsLive
	snapshot.ReadSlotBytes = read.SlotBytes
	snapshot.HandedReadBuffers = read.HandedReadBuffers
	snapshot.HandedReadBytes = read.HandedReadBytes
	slabs := engine.slabPool.usage()
	snapshot.SlabsLive = slabs.LiveSlabs
	snapshot.SlabsCached = slabs.CachedSlabs
	snapshot.SlabsReusable = slabs.ReusableSlabs
	snapshot.SlabLogicalBytes = (slabs.LiveSlabs + slabs.CachedSlabs) * goSlabSize
	snapshot.SlabMappedBytes = slabs.MappedBytes
	directory := &s.directory
	directory.access.RLock()
	snapshot.Flows = len(directory.flows)
	snapshot.FlowMapHighWater = directory.flowsHighWater
	directory.access.RUnlock()
	return snapshot
}

// TUNMemoryTrimResult returns the terminal result for an action id, if the engine already
// produced one. Missing means pending, never accepted, or (for a long-finished action) older than
// the retained receipt history of goMemoryReceiptHistory entries; callers must not infer success
// from absence. Repeated reads of a retained receipt return the same immutable receipt.
func (s *Go) TUNMemoryTrimResult(actionID uint64) (TUNMemoryTrimReceipt, bool) {
	if s.memoryControl == nil || actionID == 0 {
		return TUNMemoryTrimReceipt{}, false
	}
	return s.memoryControl.receipt(actionID)
}

func (e *goEngine) postMemoryControl() {
	e.postMessage(&e.memoryMessage)
	// postMessage only wakes a parked engine. At Start the engine state is still the zero
	// "running" value before its first park, so publish a device wake as well rather than lose
	// the request until unrelated traffic arrives.
	e.platformIO.wake()
}

type engineMemoryUsage struct {
	read             goMemoryReadBufferUsage
	slabs            goSlabPoolUsage
	flows            int
	flowMapHighWater int
}

func (e *goEngine) memoryCapacityUsage() engineMemoryUsage {
	var usage engineMemoryUsage
	usage.read = e.memoryReadBufferUsage()
	usage.slabs = e.slabPool.usage()
	directory := &e.stack.directory
	directory.access.RLock()
	usage.flows = len(directory.flows)
	usage.flowMapHighWater = directory.flowsHighWater
	directory.access.RUnlock()
	return usage
}

func (e *goEngine) memoryReadBufferUsage() goMemoryReadBufferUsage {
	packet := e.packetSlots.usage()
	gso := e.gsoSlots.usage()
	usage := goMemoryReadBufferUsage{
		SlotsLive: packet.LiveSlots + gso.LiveSlots,
		SlotBytes: packet.LiveBytes + gso.LiveBytes,
	}
	if reporter, ok := e.platformIO.(goMemoryReadBufferReporter); ok {
		platform := reporter.memoryReadBufferUsage()
		usage.SlotsLive += platform.SlotsLive
		usage.SlotBytes += platform.SlotBytes
		usage.HandedReadBuffers += platform.HandedReadBuffers
		usage.HandedReadBytes += platform.HandedReadBytes
	}
	return usage
}

// shrinkMemoryFlowMap rebuilds the engine's map when its high-water says it once held more
// entries than it does now. It never closes or removes a live flow. The high-water is reset so the
// same released bucket capacity is not counted again by later receipts.
func (e *goEngine) shrinkMemoryFlowMap() (rebuilt bool, highBefore, highAfter, flows int) {
	directory := &e.stack.directory
	directory.access.Lock()
	defer directory.access.Unlock()
	flows = len(e.flows)
	highBefore = e.flowsHighWater
	if directory.flowsHighWater > highBefore {
		highBefore = directory.flowsHighWater
	}
	if highBefore <= flows {
		return false, highBefore, highBefore, flows
	}
	rebuiltFlows := make(map[flowKey]*GoConn, flows)
	for key, conn := range e.flows {
		rebuiltFlows[key] = conn
	}
	e.flows = rebuiltFlows
	e.flowsHighWater = flows
	if len(e.stack.engines) <= 1 {
		directory.flows = rebuiltFlows
		directory.flowsHighWater = flows
	}
	e.stack.flowMapRebuilds.Add(1)
	return true, highBefore, flows, flows
}

func (e *goEngine) handleMemoryControlMessage() {
	control := e.stack.memoryControl
	if control == nil || e.stack.closed.Load() {
		return
	}
	actionID, version, ok := control.claimTrim()
	if !ok {
		return
	}
	if e.stack.closed.Load() {
		control.finishTrim(TUNMemoryTrimReceipt{
			ActionID: actionID, DirectiveVersion: version, Executed: false,
			Reason: TUNMemoryTrimReasonStackClosed,
		})
		return
	}
	before := e.memoryCapacityUsage()
	limitBefore := e.readBatchLimit
	e.releaseReadBuffers()
	e.setReadBatchLimit(goReadBatchFloor)
	// A trim returns the pool to the floor; the frames that sized the pool before it are not
	// demand after it. Sealing the read window here stops the next settlement from restoring the
	// pre-trim limit (and the next burst from re-materialising slots) with no new traffic. The
	// first frame read after the trim opens a fresh window and is the only demand allowed to
	// grow the pool again.
	e.resetReadWindowDemand()
	flowRebuilt, highBefore, highAfter, flowsAfter := e.shrinkMemoryFlowMap()
	after := e.memoryCapacityUsage()

	readSlotsReleased := max(int64(0), before.read.SlotsLive-after.read.SlotsLive)
	handedReleased := max(int64(0), before.read.HandedReadBuffers-after.read.HandedReadBuffers)
	slabsReleased := max(int64(0), before.slabs.CachedSlabs-after.slabs.CachedSlabs)
	releasedBytes := max(int64(0), before.read.SlotBytes-after.read.SlotBytes) +
		max(int64(0), before.read.HandedReadBytes-after.read.HandedReadBytes) +
		slabsReleased*goSlabSize
	reason := TUNMemoryTrimReasonNoIdleCapacity
	if releasedBytes > 0 || readSlotsReleased > 0 || handedReleased > 0 || slabsReleased > 0 ||
		limitBefore > goReadBatchFloor || flowRebuilt {
		reason = TUNMemoryTrimReasonTrimmed
	}
	control.finishTrim(TUNMemoryTrimReceipt{
		ActionID:                 actionID,
		DirectiveVersion:         version,
		Executed:                 true,
		Reason:                   reason,
		ReadBatchLimitBefore:     limitBefore,
		ReadBatchLimitAfter:      goReadBatchFloor,
		ReadSlotsLiveBefore:      before.read.SlotsLive,
		ReadSlotsLiveAfter:       after.read.SlotsLive,
		ReadSlotBytesBefore:      before.read.SlotBytes,
		ReadSlotBytesAfter:       after.read.SlotBytes,
		HandedReadBuffersBefore:  before.read.HandedReadBuffers,
		HandedReadBuffersAfter:   after.read.HandedReadBuffers,
		HandedReadBytesBefore:    before.read.HandedReadBytes,
		HandedReadBytesAfter:     after.read.HandedReadBytes,
		SlabsCachedBefore:        before.slabs.CachedSlabs,
		SlabsCachedAfter:         after.slabs.CachedSlabs,
		SlabsReleased:            slabsReleased,
		SlabLogicalBytesReleased: slabsReleased * goSlabSize,
		FlowsBefore:              before.flows,
		FlowsAfter:               flowsAfter,
		FlowMapHighWaterBefore:   highBefore,
		FlowMapHighWaterAfter:    highAfter,
		FlowMapRebuilt:           flowRebuilt,
		ReadSlotsReleased:        readSlotsReleased,
		HandedBuffersReleased:    handedReleased,
		ReleasedLogicalBytes:     releasedBytes,
		PagesReturnedKnown:       false,
		PagesReturnedBytes:       0,
	})
}

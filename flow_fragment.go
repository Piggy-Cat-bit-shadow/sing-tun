package tun

import (
	"net/netip"
	"sync"
	"time"

	"github.com/sagernet/sing-tun/gtcpip/header"
)

const (
	fragmentTimeout       = 30 * time.Second
	fragmentSweepInterval = time.Second
	fragmentTableCapacity = 4096
)

type fragmentKey struct {
	user        string
	source      netip.Addr
	destination netip.Addr
	protocol    uint8
	id          uint32
}

type fragmentEntry struct {
	flow     *forwardFlow
	rule     *rewriteRule
	deadline int64
	// intervals is the sorted, disjoint, non-adjacent set of byte ranges received so far.
	// Counting only the total bytes received was wrong: a duplicate fragment made the count reach
	// the declared total while a middle range had never arrived, which deleted the mapping before
	// the datagram was actually complete.
	intervals []fragmentInterval
	total     int
}

type fragmentInterval struct {
	start int
	end   int
}

func (e *fragmentEntry) addInterval(start, end int) {
	if end <= start {
		return
	}
	merged := make([]fragmentInterval, 0, len(e.intervals)+1)
	inserted := false
	for _, interval := range e.intervals {
		if interval.end < start {
			merged = append(merged, interval)
			continue
		}
		if interval.start > end {
			if !inserted {
				merged = append(merged, fragmentInterval{start: start, end: end})
				inserted = true
			}
			merged = append(merged, interval)
			continue
		}
		start = min(start, interval.start)
		end = max(end, interval.end)
	}
	if !inserted {
		merged = append(merged, fragmentInterval{start: start, end: end})
	}
	e.intervals = merged
}

// contiguousFromZero reports how many leading bytes are covered. Intervals are merged, so the
// first interval is the only one that can start at zero and extend the continuous prefix.
func (e *fragmentEntry) contiguousFromZero() int {
	if len(e.intervals) == 0 || e.intervals[0].start != 0 {
		return 0
	}
	return e.intervals[0].end
}

type fragmentTable struct {
	access    sync.Mutex
	entries   map[fragmentKey]*fragmentEntry
	lastSweep int64
	peak      int
}

// considerShrinkLocked hands back the bucket array of a fragment map that grew for a burst and
// has since drained. Go maps keep their peak buckets after deletes, so without this a completed
// fragment burst would pin its high-water allocation for the lifetime of the port.
func (t *fragmentTable) considerShrinkLocked() {
	if t.peak <= mapShrinkThreshold || len(t.entries) > t.peak/mapShrinkRatio {
		return
	}
	rebuilt := make(map[fragmentKey]*fragmentEntry, len(t.entries))
	for key, entry := range t.entries {
		rebuilt[key] = entry
	}
	t.entries = rebuilt
	t.peak = len(rebuilt)
}

func (t *fragmentTable) sweepLocked(now int64) {
	t.lastSweep = now
	for key, entry := range t.entries {
		if entry.deadline < now {
			delete(t.entries, key)
		}
	}
	t.considerShrinkLocked()
}

// sweep removes expired reassembly state even when the table has not reached its capacity again.
// Previously expiry below 4096 entries was only checked for the exact key being looked up, so a
// burst smaller than the capacity could pin every entry until more fragment traffic reached it.
func (t *fragmentTable) sweep(now int64) {
	t.access.Lock()
	t.sweepLocked(now)
	t.access.Unlock()
}

func (t *fragmentTable) insert(key fragmentKey, flow *forwardFlow, rule *rewriteRule, received int, now int64) {
	t.access.Lock()
	defer t.access.Unlock()
	if now-t.lastSweep >= int64(fragmentSweepInterval) {
		t.sweepLocked(now)
	}
	if len(t.entries) >= fragmentTableCapacity {
		return
	}
	entry := &fragmentEntry{flow: flow, rule: rule, deadline: now + int64(fragmentTimeout), total: -1}
	entry.addInterval(0, received)
	t.entries[key] = entry
	if len(t.entries) > t.peak {
		t.peak = len(t.entries)
	}
}

func (t *fragmentTable) remove(key fragmentKey) {
	t.access.Lock()
	delete(t.entries, key)
	t.considerShrinkLocked()
	t.access.Unlock()
}

func (t *fragmentTable) lookup(key fragmentKey, info fragmentInfo, now int64) *fragmentEntry {
	t.access.Lock()
	defer t.access.Unlock()
	entry := t.entries[key]
	if entry == nil {
		return nil
	}
	if entry.deadline < now {
		delete(t.entries, key)
		t.considerShrinkLocked()
		return nil
	}
	entry.addInterval(info.offset, info.offset+len(info.payload))
	if !info.more {
		total := info.offset + len(info.payload)
		if entry.total >= 0 && entry.total != total {
			// Two terminating fragments disagree about where the datagram ends. Do not keep
			// extending or completing a mapping whose length is ambiguous.
			delete(t.entries, key)
			t.considerShrinkLocked()
			return nil
		}
		entry.total = total
	}
	if entry.total >= 0 && entry.contiguousFromZero() >= entry.total {
		delete(t.entries, key)
		t.considerShrinkLocked()
	}
	return entry
}

type fragmentInfo struct {
	protocol uint8
	id       uint32
	offset   int
	more     bool
	payload  []byte
}

func parseFragment(parsed *forwardPacket) (fragmentInfo, bool) {
	if parsed.ipVersion == 4 {
		ipHdr := header.IPv4(parsed.network)
		return fragmentInfo{
			protocol: parsed.protocol,
			id:       uint32(ipHdr.ID()),
			offset:   int(ipHdr.FragmentOffset()),
			more:     ipHdr.More(),
			payload:  ipHdr.Payload(),
		}, true
	}
	fragmentHeader := header.IPv6Fragment(header.IPv6(parsed.network).Payload())
	if !fragmentHeader.IsValid() {
		return fragmentInfo{}, false
	}
	return fragmentInfo{
		protocol: fragmentHeader.NextHeader(),
		id:       fragmentHeader.ID(),
		offset:   int(fragmentHeader.FragmentOffset()) * 8,
		more:     fragmentHeader.More(),
		payload:  fragmentHeader.Payload(),
	}, true
}

func (r *portReturn) classifyFragment(parsed *forwardPacket, size int, now int64) (returnDecision, ForwardWriteback) {
	info, ok := parseFragment(parsed)
	if !ok {
		return returnPass, nil
	}
	key := fragmentKey{
		user:        parsed.user,
		source:      parsed.source.Addr(),
		destination: parsed.destination.Addr(),
		protocol:    info.protocol,
		id:          info.id,
	}
	if info.offset == 0 {
		parsed.protocol = info.protocol
		parsed.parseTransportFragment(info.payload)
		var (
			flow *forwardFlow
			rule *rewriteRule
		)
		if parsed.hasFlow {
			flow, rule = r.matchReverse(parsed)
		}
		if flow == nil {
			r.fragments.remove(key)
			return returnPass, nil
		}
		if info.more {
			r.fragments.insert(key, flow, rule, len(info.payload), now)
		}
		if flow.closed.Load() {
			return returnDrop, nil
		}
		if flow.tracker != nil {
			flow.tracker.CountReverse(size)
		}
		flow.observeReverse(parsed, now)
		applyRewrite(parsed, rule)
		return returnWrite, flow.owner.writeback
	}
	entry := r.fragments.lookup(key, info, now)
	if entry == nil {
		return returnPass, nil
	}
	if entry.flow.closed.Load() {
		return returnDrop, nil
	}
	if entry.flow.tracker != nil {
		entry.flow.tracker.CountReverse(size)
	}
	entry.flow.lastReverse.Store(now)
	applyRewriteAddresses(parsed, entry.rule)
	return returnWrite, entry.flow.owner.writeback
}

// Flow-table eviction (T04).

package ping

import "time"

// flowEntry is one candidate for eviction: what the scan saw and when the flow was last active.
type flowEntry struct {
	key        flowKey
	closed     bool
	lastActive time.Time
}

// pickEvictionCandidate chooses at most one flow to drop from a scan of the table.
//
// Closed flows are dropped first because they cost nothing to remove and free a slot without
// touching live work. Otherwise the oldest flow in the sample goes: an ICMP error for a destination
// that has been quiet longest is the least likely to be the one the peer is waiting for, and the
// caller's next packet for it simply opens a new flow.
//
// The sample is what keeps this bounded: scanning the whole table on every new flow would make a
// peer that churns destinations pay O(n) per flow.
func pickEvictionCandidate(entries []flowEntry) (flowKey, bool) {
	var (
		chosen    flowKey
		found     bool
		oldest    time.Time
		hasOldest bool
	)
	for index, entry := range entries {
		if index >= flowEvictionSample && found {
			break
		}
		if entry.closed {
			return entry.key, true
		}
		if !hasOldest || entry.lastActive.Before(oldest) {
			chosen = entry.key
			oldest = entry.lastActive
			hasOldest = true
			found = true
		}
	}
	return chosen, found
}

// evictFlowLocked drops one flow from the table. The caller holds flowAccess.
func (p *Port) evictFlowLocked() {
	entries := make([]flowEntry, 0, flowEvictionSample)
	for key, flow := range p.flows {
		entries = append(entries, flowEntry{
			key:        key,
			closed:     flow.IsClosed(),
			lastActive: flow.lastActive.Load(),
		})
		if len(entries) >= flowEvictionSample {
			break
		}
	}
	key, found := pickEvictionCandidate(entries)
	if !found {
		return
	}
	if flow, loaded := p.flows[key]; loaded {
		flow.Close()
		delete(p.flows, key)
	}
}

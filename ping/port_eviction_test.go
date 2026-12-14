package ping

import (
	"net/netip"
	"testing"
	"time"
)

func key(identifier uint16) flowKey {
	return flowKey{
		source:      netip.MustParseAddr("192.0.2.1"),
		destination: netip.MustParseAddr("198.51.100.7"),
		identifier:  identifier,
	}
}

// TestEvictionPrefersClosedEntries: a closed flow costs nothing to drop, so a full table must free
// it before it touches one that is still carrying packets.
func TestEvictionPrefersClosedEntries(t *testing.T) {
	now := time.Now()
	entries := []flowEntry{
		{key: key(1), lastActive: now.Add(-time.Minute)},
		{key: key(2), closed: true, lastActive: now},
		{key: key(3), lastActive: now.Add(-time.Hour)},
	}
	chosen, found := pickEvictionCandidate(entries)
	if !found {
		t.Fatal("a full scan must produce a candidate")
	}
	if chosen != key(2) {
		t.Fatalf("expected the closed entry, got identifier %d", chosen.identifier)
	}
}

// TestEvictionPicksTheOldestFlow: with no closed entry, the longest-quiet flow goes, and its next
// packet simply opens a new one.
func TestEvictionPicksTheOldestFlow(t *testing.T) {
	now := time.Now()
	entries := []flowEntry{
		{key: key(10), lastActive: now},
		{key: key(11), lastActive: now.Add(-time.Hour)},
		{key: key(12), lastActive: now.Add(-time.Minute)},
	}
	chosen, found := pickEvictionCandidate(entries)
	if !found {
		t.Fatal("a full scan must produce a candidate")
	}
	if chosen != key(11) {
		t.Fatalf("expected the oldest entry, got identifier %d", chosen.identifier)
	}
}

// TestEvictionIsBoundedByTheSample: the decision looks at a bounded number of entries, so a peer
// that churns destinations cannot make every new flow pay for a full scan.
func TestEvictionIsBoundedByTheSample(t *testing.T) {
	now := time.Now()
	entries := make([]flowEntry, 0, flowEvictionSample*2)
	for index := 0; index < flowEvictionSample; index++ {
		entries = append(entries, flowEntry{key: key(uint16(index)), lastActive: now})
	}
	// Every entry in the sample is newer than this one, which sits outside it.
	entries = append(entries, flowEntry{key: key(999), lastActive: now.Add(-time.Hour)})
	chosen, found := pickEvictionCandidate(entries)
	if !found {
		t.Fatal("a full scan must produce a candidate")
	}
	if chosen == key(999) {
		t.Fatal("the decision must not reach past the sample; a churning peer would make every flow O(n)")
	}
}

// TestEvictionHandlesAnEmptyTable: nothing to evict is not an error, it is the state every Port
// starts in.
func TestEvictionHandlesAnEmptyTable(t *testing.T) {
	if _, found := pickEvictionCandidate(nil); found {
		t.Fatal("an empty table has no candidate")
	}
}

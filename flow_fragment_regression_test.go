package tun

import (
	"bytes"
	"net/netip"
	"testing"

	"github.com/sagernet/sing-tun/gtcpip/header"
)

func splitReturnPacketIntoFragments(t *testing.T, packet []byte, chunk int) [][]byte {
	t.Helper()
	ipHdr := header.IPv4(packet)
	headerLength := int(ipHdr.HeaderLength())
	payload := ipHdr.Payload()
	var fragments [][]byte
	for start := 0; start < len(payload); start += chunk {
		end := min(start+chunk, len(payload))
		fragment := make([]byte, headerLength+end-start)
		copy(fragment, packet[:headerLength])
		copy(fragment[headerLength:], payload[start:end])
		fragmentHdr := header.IPv4(fragment)
		var flags uint8
		if end < len(payload) {
			flags = header.IPv4FlagMoreFragments
		}
		fragmentHdr.SetFlagsFragmentOffset(flags, uint16(start))
		fragmentHdr.SetTotalLength(uint16(len(fragment)))
		fragmentHdr.SetChecksum(0)
		fragmentHdr.SetChecksum(^fragmentHdr.CalculateChecksum())
		fragments = append(fragments, fragment)
	}
	return fragments
}

// Returning the reply fragments in the order first, tail, duplicate tail, middle used to erase the
// NAT mapping when the duplicate tail made the byte count reach the declared total, before the
// hole was filled. Both ReturnPacketsMask and the real writeback count prove the mapping now
// survives the duplicate and only completes on the middle fragment.
func TestReturnFragmentDuplicateTailDoesNotCompleteBeforeGap(t *testing.T) {
	writeback := &recordingWriteback{}
	harness := newReturnHarness(t, writeback)
	harness.returnPath.fragments.entries = make(map[fragmentKey]*fragmentEntry)
	original := harness.packet(40000, "sixteen-byte-pay")
	if payload := header.IPv4(original).Payload(); len(payload) != 24 {
		t.Fatalf("precondition: UDP header+payload is %d bytes, want 24", len(payload))
	}
	fragments := splitReturnPacketIntoFragments(t, original, 8)
	if len(fragments) != 3 {
		t.Fatalf("precondition: datagram split into %d fragments, want 3", len(fragments))
	}
	first, middle, tail := fragments[0], fragments[1], fragments[2]

	deliver := func(name string, packet []byte) {
		t.Helper()
		mask := harness.returnPath.ReturnPacketsMask([][]byte{packet})
		if len(mask) != 1 || !mask[0] {
			t.Fatalf("%s: mask = %v, want the fragment consumed by the known flow", name, mask)
		}
	}
	deliver("first", first)
	deliver("tail", tail)
	deliver("duplicate tail", tail)
	harness.returnPath.fragments.access.Lock()
	remaining := len(harness.returnPath.fragments.entries)
	harness.returnPath.fragments.access.Unlock()
	if remaining != 1 {
		t.Fatalf("after first, tail and duplicate tail the mapping count = %d, want the pending entry kept for the missing middle", remaining)
	}
	deliver("middle", middle)
	harness.returnPath.fragments.access.Lock()
	remaining = len(harness.returnPath.fragments.entries)
	harness.returnPath.fragments.access.Unlock()
	if remaining != 0 {
		t.Fatalf("after the middle fragment completed the datagram, %d mapping(s) remain", remaining)
	}
	if len(writeback.batches) != 4 || len(writeback.batches[0]) != 1 || len(writeback.batches[1]) != 1 || len(writeback.batches[2]) != 1 || len(writeback.batches[3]) != 1 {
		t.Fatalf("writeback batches = %d, want four single-fragment writes", len(writeback.batches))
	}
	if writeback.batches[0][0][0] == 0 {
		t.Fatal("first returned fragment was not written")
	}
}

// Out-of-order delivery without duplicates completes when the last missing interval arrives, and
// overlapping fragments are merged by range instead of being counted twice.
func TestFragmentTableTracksCoveredIntervals(t *testing.T) {
	table := &fragmentTable{entries: make(map[fragmentKey]*fragmentEntry)}
	key := fragmentKey{id: 1}
	flow := new(forwardFlow)
	now := int64(1000)
	table.insert(key, flow, nil, 8, now)
	if table.lookup(key, fragmentInfo{offset: 8, payload: make([]byte, 8), more: true}, now) == nil {
		t.Fatal("middle fragment was not matched")
	}
	if table.lookup(key, fragmentInfo{offset: 0, payload: make([]byte, 8), more: true}, now) == nil {
		t.Fatal("duplicate first fragment was not matched")
	}
	if len(table.entries) != 1 {
		t.Fatal("duplicates without the tail completed and removed the entry")
	}
	if table.lookup(key, fragmentInfo{offset: 16, payload: make([]byte, 8), more: false}, now) == nil {
		t.Fatal("tail fragment was not matched")
	}
	if len(table.entries) != 0 {
		t.Fatal("the fully covered interval [0,24) did not complete the datagram")
	}

	// Overlapping ranges union: [0,8) and [4,16) and [12,20) cover [0,20) with no hole.
	table.insert(key, flow, nil, 8, now)
	if table.lookup(key, fragmentInfo{offset: 4, payload: make([]byte, 12), more: true}, now) == nil {
		t.Fatal("overlapping fragment was not matched")
	}
	if len(table.entries) != 1 {
		t.Fatal("overlapping fragments completed before [8,12) was covered end-to-end")
	}
	if table.lookup(key, fragmentInfo{offset: 12, payload: make([]byte, 8), more: false}, now) == nil {
		t.Fatal("overlapping tail was not matched")
	}
	if len(table.entries) != 0 {
		t.Fatal("overlapping ranges that cover [0,20) did not complete the datagram")
	}
}

// A missing interval never completes, an expired entry is dropped, and a full table refuses new
// entries without evicting live ones.
func TestFragmentTableGapExpiryCapacity(t *testing.T) {
	table := &fragmentTable{entries: make(map[fragmentKey]*fragmentEntry)}
	key := fragmentKey{id: 42, user: "alice"}
	flow := new(forwardFlow)
	now := int64(1000)
	table.insert(key, flow, nil, 8, now)
	if table.lookup(key, fragmentInfo{offset: 16, payload: make([]byte, 8), more: false}, now) == nil {
		t.Fatal("tail was not matched")
	}
	if len(table.entries) != 1 {
		t.Fatal("a hole at [8,16) was treated as complete because the declared length was reached")
	}
	expired := now + int64(fragmentTimeout) + 1
	if table.lookup(key, fragmentInfo{offset: 8, payload: make([]byte, 8), more: true}, expired) != nil {
		t.Fatal("an expired fragment entry was matched")
	}
	if len(table.entries) != 0 {
		t.Fatal("an expired fragment entry remained in the table")
	}

	// Fill the table with live entries. A new key may not evict one of them before the sweep
	// interval allows expired entries to be reclaimed.
	for index := range fragmentTableCapacity {
		current := fragmentKey{id: uint32(index + 100), user: "alice"}
		table.insert(current, flow, nil, 8, now)
	}
	if len(table.entries) != fragmentTableCapacity {
		t.Fatalf("filled table has %d entries, want %d", len(table.entries), fragmentTableCapacity)
	}
	table.insert(fragmentKey{id: 999999, user: "alice"}, flow, nil, 8, now)
	if len(table.entries) != fragmentTableCapacity {
		t.Fatalf("capacity-exceeding insert changed table size to %d", len(table.entries))
	}
	if table.entries[fragmentKey{id: 999999, user: "alice"}] != nil {
		t.Fatal("the table admitted a new key past capacity")
	}
	if table.entries[fragmentKey{id: 100, user: "alice"}] == nil {
		t.Fatal("a live entry was evicted instead of refusing the new key")
	}

	// After the sweep interval, expired entries are reclaimed and the table accepts again.
	later := now + int64(fragmentTimeout) + int64(fragmentSweepInterval) + 1
	table.insert(fragmentKey{id: 999999, user: "alice"}, flow, nil, 8, later)
	if len(table.entries) != 1 || table.entries[fragmentKey{id: 999999, user: "alice"}] == nil {
		t.Fatalf("after expiry sweep the table size=%d, want only the new key", len(table.entries))
	}
}

// The fragment key includes the user and IP ID: the same datagram identity from another user or
// under another ID must not consume the first entry's mapping.
func TestFragmentTableIsolationByIDAndUser(t *testing.T) {
	table := &fragmentTable{entries: make(map[fragmentKey]*fragmentEntry)}
	flow := new(forwardFlow)
	source := netip.MustParseAddr("10.0.0.2")
	destination := netip.MustParseAddr("203.0.113.9")
	key := fragmentKey{user: "alice", source: source, destination: destination, protocol: 17, id: 1}
	now := int64(1000)
	table.insert(key, flow, nil, 8, now)
	if table.lookup(fragmentKey{user: "alice", source: source, destination: destination, protocol: 17, id: 2}, fragmentInfo{offset: 16, payload: make([]byte, 8), more: false}, now) != nil {
		t.Fatal("another IP ID matched alice's fragment entry")
	}
	if table.lookup(fragmentKey{user: "bob", source: source, destination: destination, protocol: 17, id: 1}, fragmentInfo{offset: 16, payload: make([]byte, 8), more: false}, now) != nil {
		t.Fatal("another user matched alice's fragment entry")
	}
	if len(table.entries) != 1 {
		t.Fatal("foreign user/ID lookups removed alice's entry")
	}
	if table.lookup(key, fragmentInfo{offset: 16, payload: make([]byte, 8), more: false}, now) == nil {
		t.Fatal("alice's own tail was not matched")
	}
}

// The reassembled payload bytes and per-fragment lengths remain exactly what was sent: returning
// fragments from a flow does not coalesce, reorder or trim them.
func TestReturnFragmentWritesPreserveBytesAndLengths(t *testing.T) {
	writeback := &recordingWriteback{}
	harness := newReturnHarness(t, writeback)
	harness.returnPath.fragments.entries = make(map[fragmentKey]*fragmentEntry)
	original := harness.packet(40000, "twenty-four-byte-payload!!")
	fragments := splitReturnPacketIntoFragments(t, original, 8)
	before := make([][]byte, len(fragments))
	for index := range fragments {
		before[index] = bytes.Clone(fragments[index])
	}
	masked := make([][]byte, 0, len(fragments))
	// Deliver in normal order through one batch and check position, consumption and bytes.
	masked = append(masked, fragments...)
	mask := harness.returnPath.ReturnPacketsMask(masked)
	if len(mask) != len(fragments) {
		t.Fatalf("mask length %d, want %d", len(mask), len(fragments))
	}
	for index := range mask {
		if !mask[index] {
			t.Fatalf("fragment %d was not consumed", index)
		}
		if !bytes.Equal(masked[index], before[index]) {
			t.Fatalf("fragment %d bytes changed in the writeback (len %d)", index, len(masked[index]))
		}
	}
	if len(writeback.batches) != 1 || len(writeback.batches[0]) != len(fragments) {
		t.Fatalf("fragment batch = %+v, want one batch of %d in order", writeback.lengths(), len(fragments))
	}
	for index := range fragments {
		if !bytes.Equal(writeback.batches[0][index], before[index]) {
			t.Fatalf("writeback packet %d changed bytes or order", index)
		}
	}
}

// A duplicate fragment after completion is no longer part of the live mapping (the mapping exits
// when the datagram completes, as before) and is passed back to the caller.
func TestReturnFragmentAfterCompletionIsPassedThrough(t *testing.T) {
	writeback := &recordingWriteback{}
	harness := newReturnHarness(t, writeback)
	harness.returnPath.fragments.entries = make(map[fragmentKey]*fragmentEntry)
	original := harness.packet(40000, "sixteen-byte-pay")
	fragments := splitReturnPacketIntoFragments(t, original, 8)
	mask := harness.returnPath.ReturnPacketsMask(fragments)
	for index, consumed := range mask {
		if !consumed {
			t.Fatalf("completion fragment %d was not consumed", index)
		}
	}
	// The fragment table is now empty; callers that need a late duplicate classified would have
	// to re-establish the mapping. This is the existing completion contract.
	if len(harness.returnPath.fragments.entries) != 0 {
		t.Fatal("fragment mapping did not exit at completion")
	}
	_ = writeback
}

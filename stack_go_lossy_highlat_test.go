package tun

import "testing"

func insertTestRanges(t *testing.T, ranges ...goRange) *goRangeSet {
	t.Helper()
	set := new(goRangeSet)
	for _, r := range ranges {
		if !set.insert(r.start, r.end, r.fin, 1<<20) {
			t.Fatalf("insert(%+v) rejected", r)
		}
	}
	return set
}

func takeTestRange(t *testing.T, set *goRangeSet, offset uint64, want goRange, wantOK bool) {
	t.Helper()
	got, ok := set.take(offset)
	if ok != wantOK || ok && got != want {
		t.Fatalf("take(%d) = (%+v, %v), want (%+v, %v)", offset, got, ok, want, wantOK)
	}
}

func TestGoRangeSetSearchAndTakeBoundaries(t *testing.T) {
	set := insertTestRanges(t,
		goRange{start: 100, end: 200},
		goRange{start: 300, end: 400},
		goRange{start: 500, end: 500, fin: true},
	)
	for _, tc := range []struct {
		end  uint64
		want int
	}{
		{0, 0}, {100, 0}, {200, 0}, {201, 1}, {399, 1}, {400, 1},
		{401, 2}, {500, 2}, {501, 3},
	} {
		if got := set.search(tc.end); got != tc.want {
			t.Fatalf("search(%d) = %d, want %d", tc.end, got, tc.want)
		}
	}
	if got := new(goRangeSet).search(1); got != 0 {
		t.Fatalf("empty search = %d, want 0", got)
	}

	// take only removes the front range and only when the consumed offset has reached its start.
	takeTestRange(t, set, 99, goRange{}, false)
	takeTestRange(t, set, 100, goRange{start: 100, end: 200}, true)
	if set.bytes != 100 {
		t.Fatalf("bytes after first take = %d, want 100", set.bytes)
	}
	takeTestRange(t, set, 100, goRange{}, false)
	takeTestRange(t, set, 350, goRange{start: 300, end: 400}, true)
	if set.bytes != 0 {
		t.Fatalf("bytes after second take = %d, want 0", set.bytes)
	}
	takeTestRange(t, set, 500, goRange{start: 500, end: 500, fin: true}, true)
	takeTestRange(t, set, 500, goRange{}, false)
}

func TestGoRangeSetSACKBlocksOrdering(t *testing.T) {
	// Insert order leaves recent = [900, 700, 500]; 900 is a zero-length FIN-only range.
	set := insertTestRanges(t,
		goRange{start: 100, end: 200},
		goRange{start: 300, end: 400},
		goRange{start: 500, end: 600},
		goRange{start: 700, end: 800},
		goRange{start: 900, end: 900, fin: true},
	)
	var out [goMaxSackBlocks]goSackBlock
	if got := set.blocks(&out, 0); got != 3 {
		t.Fatalf("blocks count = %d, want 3", got)
	}
	want := []goSackBlock{{start: 700, end: 800}, {start: 500, end: 600}, {start: 100, end: 200}}
	for index, block := range want {
		if out[index] != block {
			t.Fatalf("recent block %d = %+v, want %+v", index, out[index], block)
		}
	}

	// With a DSACK block in out[0], the OOO range containing that duplicate must be reported
	// immediately after it, before the most-recently-touched ranges.
	out = [goMaxSackBlocks]goSackBlock{{start: 150, end: 180}}
	if got := set.blocks(&out, 1); got != 3 {
		t.Fatalf("DSACK blocks count = %d, want 3", got)
	}
	want = []goSackBlock{{start: 150, end: 180}, {start: 100, end: 200}, {start: 700, end: 800}}
	for index, block := range want {
		if out[index] != block {
			t.Fatalf("DSACK block %d = %+v, want %+v", index, out[index], block)
		}
	}
}

func TestGoRangeSetSACKBlocksSkipsStaleRecentAfterTake(t *testing.T) {
	set := insertTestRanges(t,
		goRange{start: 100, end: 200},
		goRange{start: 300, end: 400},
		goRange{start: 500, end: 600},
	)
	takeTestRange(t, set, 100, goRange{start: 100, end: 200}, true)
	takeTestRange(t, set, 350, goRange{start: 300, end: 400}, true)
	var out [goMaxSackBlocks]goSackBlock
	if got := set.blocks(&out, 0); got != 1 {
		t.Fatalf("blocks count = %d, want 1 (stale recent must not emit a range)", got)
	}
	if want := (goSackBlock{start: 500, end: 600}); out[0] != want {
		t.Fatalf("block = %+v, want %+v", out[0], want)
	}
}

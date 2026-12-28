package wintun

import (
	"testing"
	"unsafe"
)

func newTestSendRing(capacity, head, tail, driverHead uint32) *sendRing {
	header := &ringHeader{}
	header.head.Store(driverHead)
	return &sendRing{
		header:   header,
		capacity: capacity,
		head:     head,
		tail:     tail,
	}
}

func TestSendRingHasSpaceRingArithmetic(t *testing.T) {
	tests := []struct {
		name       string
		capacity   uint32
		head       uint32
		tail       uint32
		driverHead uint32
		size       uint32
		want       bool
		wantHead   uint32
	}{
		{
			name: "empty ring accepts exactly half capacity", capacity: 16, size: 8,
			want: true, wantHead: 0,
		},
		{
			name: "empty ring rejects one byte over half capacity", capacity: 16, size: 9,
			want: false, wantHead: 0,
		},
		{
			name: "existing use counts against half capacity", capacity: 16, head: 4, tail: 8, driverHead: 4, size: 4,
			want: true, wantHead: 4,
		},
		{
			name: "existing use plus size cannot exceed half capacity", capacity: 16, head: 4, tail: 8, driverHead: 4, size: 5,
			want: false, wantHead: 4,
		},
		{
			name: "driver head at tail releases entire used ring", capacity: 16, head: 0, tail: 8, driverHead: 8, size: 8,
			want: true, wantHead: 8,
		},
		{
			name: "driver head advancement restores space", capacity: 16, head: 4, tail: 12, driverHead: 8, size: 4,
			want: true, wantHead: 8,
		},
		{
			name: "driver head at tail releases full queue", capacity: 16, head: 4, tail: 12, driverHead: 12, size: 8,
			want: true, wantHead: 12,
		},
		{
			name: "stale lower driver head cannot reclaim space", capacity: 16, head: 8, tail: 14, driverHead: 6, size: 3,
			want: false, wantHead: 8,
		},
		{
			name: "driver head beyond capacity is accepted without accounting", capacity: 16, head: 8, tail: 14, driverHead: 16, size: 3,
			want: true, wantHead: 8,
		},
		{
			name: "logical counters wrap accepts half capacity", capacity: 16, head: 0xfffffffc, tail: 0x00000002, driverHead: 12, size: 2,
			want: true, wantHead: 0xfffffffc,
		},
		{
			name: "logical counters wrap rejects above half capacity", capacity: 16, head: 0xfffffffc, tail: 0x00000002, driverHead: 12, size: 3,
			want: false, wantHead: 0xfffffffc,
		},
		{
			name: "released bytes wrap both logical counters", capacity: 16, head: 0xfffffff8, tail: 0x00000004, driverHead: 4, size: 4,
			want: true, wantHead: 0x00000004,
		},
		{
			name: "minimum ring capacity accepts half capacity", capacity: RingCapacityMin, size: RingCapacityMin / 2,
			want: true, wantHead: 0,
		},
		{
			name: "minimum ring capacity rejects one byte over half", capacity: RingCapacityMin, size: RingCapacityMin/2 + 1,
			want: false, wantHead: 0,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ring := newTestSendRing(test.capacity, test.head, test.tail, test.driverHead)
			if got := ring.hasSpace(test.size); got != test.want {
				t.Fatalf("hasSpace(%d) = %v, want %v (head=%#x tail=%#x driverHead=%#x)", test.size, got, test.want, test.head, test.tail, test.driverHead)
			}
			if ring.head != test.wantHead {
				t.Fatalf("head = %#x, want %#x", ring.head, test.wantHead)
			}
		})
	}
}

func TestWintunRingHeaderLayout(t *testing.T) {
	if ringAlignment != 4 || packetHeaderSize != 4 {
		t.Fatalf("ring ABI constants = alignment %d, packet header %d; want 4 and 4", ringAlignment, packetHeaderSize)
	}
	if got := unsafe.Sizeof(ringHeader{}); got != 12 {
		t.Fatalf("sizeof(ringHeader) = %d, want 12", got)
	}
	if got := unsafe.Alignof(ringHeader{}); got != 4 {
		t.Fatalf("alignof(ringHeader) = %d, want 4", got)
	}
	if got := unsafe.Offsetof(ringHeader{}.head); got != 0 {
		t.Fatalf("offsetof(ringHeader.head) = %d, want 0", got)
	}
	if got := unsafe.Offsetof(ringHeader{}.tail); got != 4 {
		t.Fatalf("offsetof(ringHeader.tail) = %d, want 4", got)
	}
	if got := unsafe.Offsetof(ringHeader{}.alertable); got != 8 {
		t.Fatalf("offsetof(ringHeader.alertable) = %d, want 8", got)
	}
	if got, want := packetHeaderSize+uintptr(unsafe.Sizeof(ringHeader{})), uintptr(16); got != want {
		t.Fatalf("ring packet header plus header size = %d, want %d", got, want)
	}
}

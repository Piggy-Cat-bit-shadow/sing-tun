//go:build darwin

package tun

import (
	"testing"
	"unsafe"

	rawfile "github.com/sagernet/sing-tun/internal/rawfile_darwin"
)

// The batch machinery of NativeTun is allocated on first use, because the DEFAULT Darwin stack
// is the Go stack, and stack_go_io_darwin.go drives the tun through its own kqueue + recvmsg_x
// loop over rawFileDescriptor() without ever calling BatchRead or BatchWrite. Only the system
// stack (stack_system.go) and the mixed stack (stack_mixed.go) use them.
//
// These tests are built for darwin only, so they are compiled into the Apple build and run by
// the Apple test job; they cannot run on the Windows host this change was prepared on. Their job
// is to fail the day someone reintroduces the eager allocation, or changes a struct layout that
// the size arithmetic in the review note depends on.

// TestNativeTunDefersTheBatchMachinery is the property assertion.
func TestNativeTunDefersTheBatchMachinery(t *testing.T) {
	const mtu = 4064 // the NE default in protocol/tun/inbound.go
	tun := &NativeTun{batchSize: (512*1024)/mtu + 1, options: Options{MTU: mtu}}

	if tun.iovecs != nil || tun.iovecsOutput != nil || tun.msgHdrs != nil || tun.msgHdrsOutput != nil {
		t.Fatal("a NativeTun that was never used for batch I/O already holds the batch machinery")
	}

	tun.ensureBatch()

	if len(tun.iovecs) != tun.batchSize || len(tun.iovecsOutput) != tun.batchSize {
		t.Fatalf("iovec slices are %d/%d, want %d", len(tun.iovecs), len(tun.iovecsOutput), tun.batchSize)
	}
	if len(tun.msgHdrs) != tun.batchSize || len(tun.msgHdrsOutput) != tun.batchSize {
		t.Fatalf("msgHdr slices are %d/%d, want %d", len(tun.msgHdrs), len(tun.msgHdrsOutput), tun.batchSize)
	}
	for index := range tun.batchSize {
		if len(tun.iovecs[index].iovecs) != 2 || len(tun.iovecsOutput[index].iovecs) != 2 {
			t.Fatalf("slot %d does not carry two iovecs", index)
		}
		if tun.iovecs[index].mtu != mtu || tun.iovecsOutput[index].mtu != mtu {
			t.Fatalf("slot %d carries mtu %d/%d, want %d", index, tun.iovecs[index].mtu, tun.iovecsOutput[index].mtu, mtu)
		}
	}

	// Idempotent: a second call must not reallocate (the slices keep their identity).
	iovecs := tun.iovecs
	msgHdrs := tun.msgHdrs
	tun.ensureBatch()
	if &tun.iovecs[0] != &iovecs[0] || &tun.msgHdrs[0] != &msgHdrs[0] {
		t.Fatal("ensureBatch reallocated the batch machinery on the second call")
	}
}

// TestBatchMachineryCostMatchesTheReviewNote pins the size arithmetic. The deferral is only
// worth a dependency pin while the number in the review note is the number the ABI produces, so
// the note's figure is asserted here rather than trusted.
func TestBatchMachineryCostMatchesTheReviewNote(t *testing.T) {
	const mtu = 4064
	batchSize := (512*1024)/mtu + 1
	if batchSize != 130 {
		t.Fatalf("batch size at MTU %d is %d, the review note says 130", mtu, batchSize)
	}

	// iovecBuffer as it is COMPILED: mtu int, buffer *buf.Buffer, iovecs []unix.Iovec.
	var slot iovecBuffer
	slotOverhead := unsafe.Sizeof(slot) + 2*rawfile.SizeofIovec
	msgHdr := rawfile.SizeofMsgHdrX

	total := uintptr(batchSize) * (slotOverhead*2 + msgHdr*2)
	const reviewNote = 130 * ((40+32)*2 + 56*2)
	if total != reviewNote {
		t.Fatalf("batch machinery is %d B, the review note's arithmetic gives %d B", total, reviewNote)
	}
	if total < 32<<10 || total > 33<<10 {
		t.Fatalf("batch machinery is %d B, expected 32-33 KiB at MTU %d", total, mtu)
	}
	t.Logf("batch machinery deferred by this change: %d B (%d slots, iovecBuffer %d B + 2 iovecs, %d B per MsgHdrX)",
		total, batchSize, unsafe.Sizeof(slot), msgHdr)
}

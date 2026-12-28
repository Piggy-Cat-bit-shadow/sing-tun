package tun

import (
	"testing"

	"golang.org/x/sys/unix"
)

// ENOMEM from a TUN write means the kernel could not allocate the skb: the frame is lost,
// but the flow must not be reset for it. It takes the same drop classification as the
// existing queue-pressure errors in every Go-stack write path.
func TestGoWriteErrnoClassificationTreatsENOMEMAsDropped(t *testing.T) {
	for _, errno := range []unix.Errno{unix.EAGAIN, unix.ENOBUFS, unix.ENOMEM} {
		if !goFrameWriteDropped(errno) {
			t.Errorf("writeFrame/writePacketBatch classification does not drop %v", errno)
		}
	}
	for _, errno := range []unix.Errno{unix.ENOBUFS, unix.ENOMEM} {
		if !goDataWriteDropped(errno) {
			t.Errorf("writeData classification does not drop %v", errno)
		}
	}
	// writeData keeps EAGAIN in its own backoff branch; classifying it as a dropped data
	// frame here would bypass the backpressure budget.
	if goDataWriteDropped(unix.EAGAIN) {
		t.Error("writeData must keep EAGAIN on its own retry/backoff branch")
	}
	for _, errno := range []unix.Errno{unix.EPERM, unix.EINVAL, unix.EIO, unix.EBADF, unix.ENOENT} {
		if goFrameWriteDropped(errno) || goDataWriteDropped(errno) {
			t.Errorf("unrelated write error %v was classified as a dropped frame", errno)
		}
	}
}

func TestGoSocketDroppedTreatsENOMEMAsDropped(t *testing.T) {
	for _, errno := range []unix.Errno{unix.EMSGSIZE, unix.EAFNOSUPPORT, unix.ENOBUFS, unix.ENOMEM} {
		if !goSocketDropped(errno) {
			t.Errorf("socket send classification does not drop %v", errno)
		}
	}
	for _, errno := range []unix.Errno{unix.EAGAIN, unix.EPERM, unix.EINVAL, unix.EIO, unix.EBADF} {
		if goSocketDropped(errno) {
			t.Errorf("unrelated socket error %v was classified as a dropped datagram", errno)
		}
	}
	// A socket write that did not send anything is still retried, not dropped.
	if goSocketWouldBlock(unix.ENOMEM) {
		t.Error("ENOMEM must not become a would-block retry condition")
	}
}

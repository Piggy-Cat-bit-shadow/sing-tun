//go:build darwin

package tun

// The Darwin half of the external-descriptor contract (T07 / C1). It needs a real descriptor: an
// AF_UNIX/SOCK_DGRAM socketpair is exactly the transport a PacketFlow bridge hands over, and the
// utun control options are refused on it, which is what makes the degradation observable.
//
// The generic policy is covered on every host by tun_handed_over_test.go; these tests prove that
// the real device constructor and the real engine start path are wired to it.

import (
	"errors"
	"strings"
	"testing"

	"github.com/sagernet/sing/common/logger"

	"golang.org/x/sys/unix"
)

func newHandedOverSocketpair(t *testing.T) (fd int, peer int) {
	t.Helper()
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatalf("socketpair: %v", err)
	}
	// The device owns and closes pair[0]; only the peer is the test's to close.
	t.Cleanup(func() { _ = unix.Close(pair[1]) })
	return pair[0], pair[1]
}

// TestHandedOverSocketpairDegradesAndEngineStartDoesNotReAsk is the C1 acceptance case: the
// descriptor refuses UTUN_OPT_MAX_PENDING_PACKETS, New degrades instead of failing, and the
// engine's start path - the next layer, which used to re-apply the option - starts successfully
// without asking a second time.
func TestHandedOverSocketpairDegradesAndEngineStartDoesNotReAsk(t *testing.T) {
	fd, _ := newHandedOverSocketpair(t)

	// The test is only meaningful if the descriptor really refuses the batch-sizing option.
	if err := configure(fd, true, 1500); err == nil {
		t.Fatal("the socketpair accepted UTUN_OPT_MAX_PENDING_PACKETS; the degradation path would not be exercised")
	}

	device, err := New(Options{
		FileDescriptor:            fd,
		MTU:                       1500,
		EXP_ExternalConfiguration: true,
		EXP_MultiPendingPackets:   true,
		Logger:                    logger.NOP(),
	})
	if err != nil {
		t.Fatalf("New failed on a descriptor that only refuses batch sizing: %v", err)
	}
	nativeTun, isNative := device.(*NativeTun)
	if !isNative {
		t.Fatalf("New returned %T, want *NativeTun", device)
	}
	t.Cleanup(func() { _ = nativeTun.Close() })

	if nativeTun.handedOver.pendingPacketsEnabled() {
		t.Fatal("the device recorded batch sizing as granted although the descriptor refused it")
	}

	// The plain retry ran: the descriptor is non-blocking even though the full configuration
	// failed.
	flags, err := unix.FcntlInt(uintptr(nativeTun.rawFileDescriptor()), unix.F_GETFL, 0)
	if err != nil {
		t.Fatalf("F_GETFL: %v", err)
	}
	if flags&unix.O_NONBLOCK == 0 {
		t.Fatal("the descriptor was not left non-blocking; the plain fallback did not run")
	}

	// The engine's start path: on a degraded device enableMaxPendingPackets must be a no-op. If
	// it re-asked, this descriptor would return the same error New degraded around.
	if err := nativeTun.enableMaxPendingPackets(); err != nil {
		t.Fatalf("the engine start path re-requested the refused option: %v", err)
	}

	// A real engine start on the same descriptor must succeed end to end.
	stack := &Go{tun: nativeTun, mtu: 1500}
	queues, err := newGoPlatformQueues(stack)
	if err != nil {
		t.Fatalf("newGoPlatformQueues: %v", err)
	}
	darwinIO, isDarwinIO := queues[0].(*goDarwinIO)
	if !isDarwinIO {
		t.Fatalf("queue is %T, want *goDarwinIO", queues[0])
	}
	if err := darwinIO.start(); err != nil {
		t.Fatalf("goDarwinIO.start failed on a degraded descriptor: %v", err)
	}
	_ = unix.Close(darwinIO.kqueueFd)
}

// TestHandedOverUnusableDescriptorKeepsFirstError: the fallback must not turn an unusable
// descriptor into a successful startup, and it must report the first failure.
func TestHandedOverUnusableDescriptorKeepsFirstError(t *testing.T) {
	_, err := New(Options{
		FileDescriptor:            -1,
		MTU:                       1500,
		EXP_ExternalConfiguration: true,
		EXP_MultiPendingPackets:   true,
		Logger:                    logger.NOP(),
	})
	if err == nil {
		t.Fatal("New accepted an unusable descriptor")
	}
	if !errors.Is(err, unix.EBADF) {
		t.Fatalf("error = %v, want the first failure to carry EBADF", err)
	}
	if !strings.Contains(err.Error(), "SetNonblock") {
		t.Fatalf("error = %v, want the first failure (SetNonblock), not the fallback's", err)
	}
}

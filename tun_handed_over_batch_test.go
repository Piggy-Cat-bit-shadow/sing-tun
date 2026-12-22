package tun

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
)

type handedOverBufferFake struct {
	receive      int
	receiveCalls []int
	pendingCalls []int
	setReceive   func(size int) error
	setPending   func(call, pending int) error
}

func (f *handedOverBufferFake) ops() handedOverBufferOps {
	return handedOverBufferOps{
		getReceiveBuffer: func() (int, error) { return f.receive, nil },
		setReceiveBuffer: func(size int) error {
			f.receiveCalls = append(f.receiveCalls, size)
			var err error
			if f.setReceive != nil {
				err = f.setReceive(size)
			}
			if err == nil {
				f.receive = size
			}
			return err
		},
		setMaxPending: func(pending int) error {
			f.pendingCalls = append(f.pendingCalls, pending)
			if f.setPending != nil {
				return f.setPending(len(f.pendingCalls), pending)
			}
			return nil
		},
	}
}

// TestConfigureHandedOverBufferProbesPendingBeforeBuffer is the R1 regression: on the fallback
// AF_UNIX socketpair the utun-only pending option fails. The failed probe must not have touched
// SO_RCVBUF first, so the later plain configure really leaves the original receive buffer.
func TestConfigureHandedOverBufferProbesPendingBeforeBuffer(t *testing.T) {
	sentinel := errors.New("utun option unsupported")
	fake := &handedOverBufferFake{
		receive: 1 << 20,
		setPending: func(_, _ int) error {
			return sentinel
		},
	}
	err := configureHandedOverBuffer(fake.ops(), 4064, 8<<20, 1<<20, 512<<10, 64)
	require.ErrorIs(t, err, sentinel)
	require.Empty(t, fake.receiveCalls, "failed pending probe must precede and avoid any SO_RCVBUF change")
	require.Equal(t, []int{64}, fake.pendingCalls)
	require.Equal(t, 1<<20, fake.receive)
}

// TestConfigureHandedOverBufferSuccessRecomputesFromConfirmedBuffer: a real utun accepts the
// early probe, a smaller-than-target raise is clamped by the kernel (our fake keeps 4 MiB), and
// the final pending value is recomputed from the confirmed buffer as before.
func TestConfigureHandedOverBufferSuccessRecomputesFromConfirmedBuffer(t *testing.T) {
	fake := &handedOverBufferFake{
		receive: 1 << 20,
		setReceive: func(size int) error {
			if size == 8<<20 {
				return errors.New("kernel refuses this requested size")
			}
			return nil
		},
	}
	const mtu = 65535
	require.NoError(t, configureHandedOverBuffer(fake.ops(), mtu, 8<<20, 1<<20, 512<<10, 64))
	require.Equal(t, []int{8 << 20, 4 << 20}, fake.receiveCalls)
	wantInitial := handedOverPendingPackets(1<<20, mtu, 64)
	wantFinal := handedOverPendingPackets(4<<20, mtu, 64)
	require.NotEqual(t, wantInitial, wantFinal)
	require.Equal(t, []int{wantInitial, wantFinal}, fake.pendingCalls)
	require.Equal(t, 4<<20, fake.receive)
}

// TestConfigureHandedOverBufferRestoresOnLatePendingFailure: only if the final pending write
// fails after a raise do we write back the value actually read before the probe.
func TestConfigureHandedOverBufferRestoresOnLatePendingFailure(t *testing.T) {
	sentinel := errors.New("late pending failure")
	fake := &handedOverBufferFake{
		receive: 1 << 20,
		setPending: func(call, _ int) error {
			if call == 2 {
				return sentinel
			}
			return nil
		},
	}
	err := configureHandedOverBuffer(fake.ops(), 4064, 8<<20, 1<<20, 512<<10, 64)
	require.ErrorIs(t, err, sentinel)
	require.Equal(t, []int{8 << 20, 1 << 20}, fake.receiveCalls)
	require.Equal(t, 1<<20, fake.receive)
	require.Len(t, fake.pendingCalls, 2)
}

// TestConfigureHandedOverBufferAllRaiseFail: if every SO_RCVBUF attempt is refused there is no
// state change to undo and the accepted pending value derived from default/current stays valid.
func TestConfigureHandedOverBufferAllRaiseFail(t *testing.T) {
	fake := &handedOverBufferFake{
		receive: 512 << 10,
		setReceive: func(int) error {
			return errors.New("refused")
		},
	}
	require.NoError(t, configureHandedOverBuffer(fake.ops(), 4064, 8<<20, 1<<20, 512<<10, 64))
	require.Equal(t, []int{8 << 20, 4 << 20, 2 << 20, 1 << 20}, fake.receiveCalls)
	require.Equal(t, []int{handedOverPendingPackets(512<<10, 4064, 64)}, fake.pendingCalls)
	require.Equal(t, 512<<10, fake.receive)
}

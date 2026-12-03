package tun

// The system stack accepts every tunnelled TCP connection on one listener. Go's zero
// net.ListenConfig enables keepalive with a 15-second idle, so the default turns every proxied
// connection into a probe every 15 seconds. The stack is a proxy, not the server: the application
// owns liveness policy, and the accepted socket's fallback keepalive must be the kernel's
// two-hour idle, not Go's 15 seconds.
//
// The wire-level half of the proof lives in stack_system_keepalive_linux_test.go (it reads the
// kernel's own timer through ss); this file pins the production values so a change to the
// constants fails here even on platforms without ss.

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestSystemListenConfigUsesTheLongIdleKeepAlive(t *testing.T) {
	config := systemListenConfig()
	require.True(t, config.KeepAliveConfig.Enable, "keepalive must stay enabled")
	require.Equal(t, 2*time.Hour, config.KeepAliveConfig.Idle,
		"the accepted socket must idle for two hours, not Go's default fifteen seconds")
	require.Equal(t, 75*time.Second, config.KeepAliveConfig.Interval,
		"the probe interval must be the standard 75 seconds")
	require.Equal(t, 9, config.KeepAliveConfig.Count,
		"the probe count must be the standard nine probes")
}

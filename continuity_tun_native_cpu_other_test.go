//go:build !windows

package tun

import (
	"testing"
	"time"
)

// nativeProcessCPUSeconds is unavailable on this platform; the runtime/metrics value is the only
// CPU measurement the cost tests report there.
func nativeProcessCPUSeconds(t *testing.T) (time.Duration, bool) {
	t.Helper()
	return 0, false
}

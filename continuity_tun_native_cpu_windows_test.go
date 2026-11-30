//go:build windows

package tun

import (
	"syscall"
	"testing"
	"time"
)

// nativeProcessCPUSeconds returns the process CPU time from the Windows process accounting, which
// is an independent measurement from runtime/metrics. Its resolution is the scheduler clock
// (typically 15.6 ms), so a value of zero means "below the resolution of this counter", not
// "provably no CPU"; the test logs both numbers so a reader can see which one is authoritative.
func nativeProcessCPUSeconds(t *testing.T) (time.Duration, bool) {
	t.Helper()
	handle, err := syscall.GetCurrentProcess()
	if err != nil {
		return 0, false
	}
	var creation, exit, kernel, user syscall.Filetime
	if err := syscall.GetProcessTimes(handle, &creation, &exit, &kernel, &user); err != nil {
		return 0, false
	}
	ticks := func(ft syscall.Filetime) uint64 {
		return uint64(ft.HighDateTime)<<32 | uint64(ft.LowDateTime)
	}
	return time.Duration(ticks(kernel)+ticks(user)) * 100 * time.Nanosecond, true
}

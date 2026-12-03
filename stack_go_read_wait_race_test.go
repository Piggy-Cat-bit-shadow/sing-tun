//go:build race

package tun

// readWaitRaceEnabled reports whether the race detector is compiling the tests: under -race every
// frame and every allocation record is inflated, so the per-reader byte budgets are not enforced.
const readWaitRaceEnabled = true

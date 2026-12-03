//go:build !race

package tun

// readWaitRaceEnabled reports whether the race detector is compiling the tests.
const readWaitRaceEnabled = false

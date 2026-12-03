package tun

import (
	"sync/atomic"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
)

// The Darwin Go stack's transmit gate, and why its probe has to be measured on the clock.
//
// A real utun in netif mode accepts frames until the kernel's utun input chain is full, then
// refuses them with ENOSPC and leaks the mbuf of every refused frame (see the gate limit and
// high-water constants in stack_go_io_darwin.go). The chain drains only when the host side syncs
// the receive ring, which no descriptor event announces: the utun socket stays writable while
// the chain is full, so EVFILT_WRITE reports buffering, not drain. The gate therefore estimates
// the chain depth from the interface packet counter (sysctl NET_RT_IFLIST2) and samples it on a
// timer; when the timer reports no progress for long enough it submits a small probe, whose
// successful input notifies the channel and triggers the drain it was waiting for.
//
// That makes the sampling cadence part of the correctness argument, not just a performance knob:
//
//   - Blocked-start publication. A gate that starts blocking publishes the instant once per
//     episode, and both the fast-sampling window and the no-progress clock start there. Without
//     it the fast window would be measured from the previous episode and could be skipped
//     entirely.
//   - Progress reset. Any sample that observes interface progress restarts the no-progress
//     clock, and a probe consumes the window, so one episode cannot fire two probes at the same
//     instant.
//   - Exit consistency. After shutdown a gate can neither publish nor probe, and it cannot make
//     the engine's wait shorter than the open-gate cadence.
//
// Upstream counted empty samples (goDarwinGateProbeAfter of them) instead of measuring time. At
// the upstream cadence of one 1 ms sample per count that is the same 16 ms budget, but only while
// the cadence is fixed: the samples are throttled, not scheduled, so a busy loop can skip them
// (the budget stretches) and a faster cadence divides it. The window below measures the clock, so
// the budget survives both, which is what makes any cadence change safe to evaluate.

const (
	// goDarwinGatePoll is the cadence of a gate that is sampling fast. It is also the retry
	// cadence of a non-netif utun gate, which has no interface counter to sample: such a gate
	// retries the write instead.
	goDarwinGatePoll = 100 * time.Microsecond
	// goDarwinGateSample is the cadence of a sampling gate. The engine's wait is clamped to the
	// time remaining until the next sample is due, so a blocked gate cannot be starved by a long
	// sleep.
	goDarwinGateSample = time.Millisecond
	// goDarwinGateProbeAfter is the number of upstream sample intervals a blocked gate waited
	// without progress before it probed. The default probe budget below keeps the same 16 ms and
	// measures it on the clock.
	goDarwinGateProbeAfter = 16
)

// GoDarwinGatePolicy is the sampling and probe cadence of the Darwin Go stack's transmit gate.
// It only affects utun devices that run in netif mode through the Go stack's own kqueue loop;
// other platforms, and the MemoryTun bridge, do not take this path.
type GoDarwinGatePolicy struct {
	// Sample is how often a loaded gate may read the interface packet counter.
	Sample time.Duration
	// FastPoll is the sampling cadence while a block is younger than FastWindow.
	FastPoll time.Duration
	// FastWindow enables fast sampling for the first FastWindow of every block episode. It is
	// disabled by default: it multiplies both the counter syscalls and the wakeups by
	// Sample/FastPoll for the head of every episode, and no Apple measurement exists that shows
	// the earlier drain detection is worth it. Enable it only with device evidence.
	FastWindow time.Duration
	// ProbeAfter is how long a blocked gate may go without interface progress before it
	// submits a probe that triggers a drain. The probe is evaluated when a sample is taken, so
	// it fires on the first sample at or after the budget: it can never fire early, and how late
	// it is depends on the cadence, not on how many samples were missed.
	ProbeAfter time.Duration
}

// DefaultGoDarwinGatePolicy returns the conservative policy: the upstream 1 ms sample cadence,
// the upstream 16 ms no-progress budget (now measured on the clock), and no fast window.
func DefaultGoDarwinGatePolicy() GoDarwinGatePolicy {
	return GoDarwinGatePolicy{
		Sample:     goDarwinGateSample,
		FastPoll:   goDarwinGatePoll,
		FastWindow: 0,
		ProbeAfter: goDarwinGateProbeAfter * goDarwinGateSample,
	}
}

var goDarwinGatePolicy atomic.Pointer[GoDarwinGatePolicy]

// GoDarwinGateCurrentPolicy returns the policy new decisions are made with.
func GoDarwinGateCurrentPolicy() GoDarwinGatePolicy {
	if current := goDarwinGatePolicy.Load(); current != nil {
		return *current
	}
	return DefaultGoDarwinGatePolicy()
}

// SetGoDarwinGatePolicy replaces the policy for every gate, including gates that are blocked
// right now. A zero field takes the default; negative fields, and a fast poll that is not
// shorter than the sample interval, are rejected rather than silently ignored.
func SetGoDarwinGatePolicy(policy GoDarwinGatePolicy) error {
	normalized, err := policy.normalized()
	if err != nil {
		return err
	}
	goDarwinGatePolicy.Store(&normalized)
	return nil
}

func (p GoDarwinGatePolicy) normalized() (GoDarwinGatePolicy, error) {
	switch {
	case p.Sample < 0:
		return p, E.New("go: gate sample interval ", p.Sample, " is negative")
	case p.FastPoll < 0:
		return p, E.New("go: gate fast poll interval ", p.FastPoll, " is negative")
	case p.FastWindow < 0:
		return p, E.New("go: gate fast window ", p.FastWindow, " is negative")
	case p.ProbeAfter < 0:
		return p, E.New("go: gate probe interval ", p.ProbeAfter, " is negative")
	}
	defaults := DefaultGoDarwinGatePolicy()
	if p.Sample == 0 {
		p.Sample = defaults.Sample
	}
	if p.FastPoll == 0 {
		p.FastPoll = defaults.FastPoll
	}
	if p.ProbeAfter == 0 {
		p.ProbeAfter = defaults.ProbeAfter
	}
	if p.FastWindow > 0 && p.FastPoll >= p.Sample {
		return p, E.New("go: gate fast poll ", p.FastPoll, " is not shorter than the sample interval ", p.Sample)
	}
	return p, nil
}

// pollInterval is the sampling cadence for a gate that has been blocked for blockedFor, or
// Sample when the gate is open.
func (p GoDarwinGatePolicy) pollInterval(blocked bool, blockedFor time.Duration) time.Duration {
	if blocked && p.FastWindow > 0 && blockedFor < p.FastWindow {
		return p.FastPoll
	}
	return p.Sample
}

// probeDue reports whether a gate that has gone sinceProgress without interface progress has to
// probe. It is a pure function of the clock, so it cannot be divided by a faster sample cadence.
func (p GoDarwinGatePolicy) probeDue(sinceProgress time.Duration) bool {
	return sinceProgress >= p.ProbeAfter
}

// goGateSampleOutcome is what one progress sample observed. The three cases are kept apart
// because a gate that cannot read the counter must still probe on the same budget: the counter is
// the only drain signal, so waiting on an unreadable counter would wedge every writer behind the
// gate, while a probe is bounded and is the same escape hatch that no progress gets.
type goGateSampleOutcome uint8

const (
	goGateSampleNoProgress  goGateSampleOutcome = iota // counter read, unchanged
	goGateSampleProgress                               // counter read, advanced
	goGateSampleUnavailable                            // counter read failed
)

// goGateWindow is the gate's clock state. Every field is atomic because the engine's wait reads
// the cadence without taking the transmit lock, while the sample path writes the state under it.
// The compound decisions (observe) are only made from the sample path, which is serialised by
// that lock.
type goGateWindow struct {
	blocked      atomic.Bool
	blockedSince atomic.Int64 // nanoseconds since the gate's epoch; published at the block start
	lastProgress atomic.Int64 // nanoseconds since the gate's epoch
	lastSample   atomic.Int64 // nanoseconds since the gate's epoch
	closed       atomic.Bool
}

// block publishes the start of a block episode. It returns true only for the call that observed
// the transition, which is the caller's signal to wake the engine: a gate that is already blocked
// is the same episode, so its start and its no-progress clock must not move.
func (w *goGateWindow) block(now time.Duration) bool {
	if w.closed.Load() {
		return false
	}
	if !w.blocked.CompareAndSwap(false, true) {
		return false
	}
	w.blockedSince.Store(int64(now))
	w.lastProgress.Store(int64(now))
	return true
}

func (w *goGateWindow) release() {
	w.blocked.Store(false)
}

func (w *goGateWindow) isBlocked() bool {
	return w.blocked.Load()
}

// pollInterval is the gate's current sampling cadence.
func (w *goGateWindow) pollInterval(now time.Duration) time.Duration {
	policy := GoDarwinGateCurrentPolicy()
	if w.closed.Load() {
		return policy.Sample
	}
	return policy.pollInterval(w.blocked.Load(), now-time.Duration(w.blockedSince.Load()))
}

// waitDeadline is the longest the engine may block before the next sample is due. A closed gate
// returns the open-gate cadence regardless of how overdue the sample is, so closing cannot leave
// the engine spinning on a zero timeout.
func (w *goGateWindow) waitDeadline(now time.Duration) time.Duration {
	if w.closed.Load() {
		return GoDarwinGateCurrentPolicy().Sample
	}
	return max(w.pollInterval(now)-(now-time.Duration(w.lastSample.Load())), 0)
}

// sampleDue reports whether the sampling cadence has elapsed.
func (w *goGateWindow) sampleDue(now time.Duration) bool {
	return now-time.Duration(w.lastSample.Load()) >= w.pollInterval(now)
}

// noteSample publishes that a sample was taken. It must happen before the counter is read, so a
// slow or failing read is not retried immediately.
func (w *goGateWindow) noteSample(now time.Duration) {
	w.lastSample.Store(int64(now))
}

// observe records one sample outcome and reports whether this observation has to probe. A probe
// consumes the no-progress window, so a second, equally overdue observation in the same episode
// does not probe again.
func (w *goGateWindow) observe(now time.Duration, outcome goGateSampleOutcome) bool {
	if w.closed.Load() {
		return false
	}
	if outcome == goGateSampleProgress {
		w.lastProgress.Store(int64(now))
	}
	if !w.blocked.Load() {
		return false
	}
	if !GoDarwinGateCurrentPolicy().probeDue(now - time.Duration(w.lastProgress.Load())) {
		return false
	}
	w.lastProgress.Store(int64(now))
	return true
}

// shutdown stops every decision the gate could still make.
func (w *goGateWindow) shutdown() {
	w.closed.Store(true)
}

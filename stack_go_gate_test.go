package tun

import (
	"testing"
	"time"
)

// The Darwin transmit gate cannot run on this host: it needs a real utun, a netif-enabled control
// socket and the interface counter sysctl. Its clock, however, is a plain time.Duration since the
// gate's epoch, so the whole policy can be driven here with an injected clock and assertions that
// would fail on the upstream counted-sample implementation:
//
//   - short block: the fast window belongs to the head of the episode and does not probe;
//   - long congestion: the probe budget is wall clock, so the probe instants are exact;
//   - consecutive probes: no drift, and one probe per window;
//   - recovery: progress restarts the budget;
//   - statistics read failure: unreadable is not progress and not a reset;
//   - idle: an open gate never probes and never samples faster than the cadence;
//   - close: no publish, no probe, and no fast deadline after shutdown.

func setGatePolicy(t *testing.T, policy GoDarwinGatePolicy) {
	t.Helper()
	previous := GoDarwinGateCurrentPolicy()
	if err := SetGoDarwinGatePolicy(policy); err != nil {
		t.Fatalf("install gate policy: %v", err)
	}
	t.Cleanup(func() {
		if err := SetGoDarwinGatePolicy(previous); err != nil {
			t.Errorf("restore gate policy: %v", err)
		}
	})
}

// gateProbeRun drives one gate the way the engine loop does: it wakes at the gate's own deadline,
// samples as soon as the cadence allows, and records the instant of every sample and probe.
type gateProbeRun struct {
	window    goGateWindow
	now       time.Duration
	samplesAt []time.Duration
	probes    []time.Duration
}

func (r *gateProbeRun) runUntil(end time.Duration, outcome func(now time.Duration) goGateSampleOutcome) {
	for {
		next := r.now + r.window.waitDeadline(r.now)
		if next > end {
			r.now = end
			return
		}
		r.now = next
		if !r.window.sampleDue(r.now) {
			continue
		}
		r.window.noteSample(r.now)
		r.samplesAt = append(r.samplesAt, r.now)
		sample := goGateSampleNoProgress
		if outcome != nil {
			sample = outcome(r.now)
		}
		if r.window.observe(r.now, sample) {
			r.probes = append(r.probes, r.now)
		}
	}
}

func (r *gateProbeRun) requireProbes(t *testing.T, want ...time.Duration) {
	t.Helper()
	if len(r.probes) != len(want) {
		t.Fatalf("probed at %v, want %v", r.probes, want)
	}
	for index := range want {
		if r.probes[index] != want[index] {
			t.Fatalf("probe %d at %s, want %s (all probes %v)", index, r.probes[index], want[index], r.probes)
		}
	}
}

func TestAShortBlockSamplesFastOnlyAtTheHeadOfTheEpisode(t *testing.T) {
	setGatePolicy(t, GoDarwinGatePolicy{FastWindow: 4 * time.Millisecond})
	var window goGateWindow
	if !window.block(0) {
		t.Fatal("the gate did not publish a fresh block start")
	}
	if got := window.pollInterval(0); got != goDarwinGatePoll {
		t.Fatalf("a gate blocked just now samples every %s, want the fast %s", got, goDarwinGatePoll)
	}
	if got := window.pollInterval(3999 * time.Microsecond); got != goDarwinGatePoll {
		t.Fatalf("a gate blocked for 3.999 ms samples every %s, want the fast %s", got, goDarwinGatePoll)
	}
	if got := window.pollInterval(4 * time.Millisecond); got != goDarwinGateSample {
		t.Fatalf("a gate blocked for 4 ms samples every %s, want the sustained %s", got, goDarwinGateSample)
	}

	// The engine's block deadline is derived from the sample cadence, not fixed: it must be the
	// time left to the next sample, and zero once the sample is due.
	window.noteSample(0)
	if got := window.waitDeadline(0); got != goDarwinGatePoll {
		t.Fatalf("the engine may block for %s right after a fast sample, want %s", got, goDarwinGatePoll)
	}
	if got := window.waitDeadline(90 * time.Microsecond); got != 10*time.Microsecond {
		t.Fatalf("the engine may block for %s with 10 us left of the cadence, want 10us", got)
	}
	if got := window.waitDeadline(goDarwinGatePoll); got != 0 {
		t.Fatalf("the engine may block for %s with the sample due, want 0", got)
	}
	window.noteSample(4 * time.Millisecond)
	if got := window.waitDeadline(4 * time.Millisecond); got != goDarwinGateSample {
		t.Fatalf("the engine may block for %s after the fast window, want %s", got, goDarwinGateSample)
	}

	run := &gateProbeRun{}
	if !run.window.block(0) {
		t.Fatal("the gate did not publish a fresh block start")
	}
	run.runUntil(15*time.Millisecond, nil)
	run.requireProbes(t)
	run.window.release()
	if got := run.window.pollInterval(15 * time.Millisecond); got != goDarwinGateSample {
		t.Fatalf("a released gate samples every %s, want the sustained %s", got, goDarwinGateSample)
	}

	// A new episode publishes its own start: the fast window belongs to that episode, not to the
	// previous one.
	if !run.window.block(run.now) {
		t.Fatal("a new episode did not publish a block start")
	}
	if got := run.window.pollInterval(run.now); got != goDarwinGatePoll {
		t.Fatalf("the new episode samples every %s, want the fast %s", got, goDarwinGatePoll)
	}
	run.runUntil(30*time.Millisecond, nil)
	run.requireProbes(t)
	run.runUntil(35*time.Millisecond, nil)
	// The samples sit on the cadence grid, not on the episode start: the fast window leaves the
	// first sustained sample 0.9 ms off the millisecond grid, so the probe lands in the first
	// sample at or after the 16 ms budget rather than exactly on it.
	if len(run.probes) != 1 || run.probes[0] < 31*time.Millisecond || run.probes[0] > 32*time.Millisecond {
		t.Fatalf("probed at %v, want one probe between 31 ms and 32 ms after the episode start", run.probes)
	}
}

func TestALongCongestionProbesOnTheClock(t *testing.T) {
	setGatePolicy(t, GoDarwinGatePolicy{})
	run := &gateProbeRun{}
	run.window.block(0)
	run.runUntil(100*time.Millisecond, nil)
	run.requireProbes(t,
		16*time.Millisecond,
		32*time.Millisecond,
		48*time.Millisecond,
		64*time.Millisecond,
		80*time.Millisecond,
		96*time.Millisecond,
	)
	for index := 1; index < len(run.probes); index++ {
		if gap := run.probes[index] - run.probes[index-1]; gap != 16*time.Millisecond {
			t.Fatalf("probes %s apart at %d, want the 16 ms budget", gap, index)
		}
	}

	// The budget is a duration, so a loop that was busy and missed samples delays the probe but
	// can never make it early: the next sample after the budget is the first one that may probe.
	starved := &gateProbeRun{}
	starved.window.block(0)
	starved.runUntil(20*time.Millisecond, nil)
	starved.requireProbes(t, 16*time.Millisecond)
	starved.now = 50 * time.Millisecond // the engine was inside one 30 ms burst
	starved.runUntil(60*time.Millisecond, nil)
	starved.requireProbes(t, 16*time.Millisecond, 50*time.Millisecond)
	if gap := starved.probes[1] - starved.probes[0]; gap < 16*time.Millisecond {
		t.Fatalf("the starved probe fired %s after the previous one, before the 16 ms budget", gap)
	}
	if last := starved.samplesAt[len(starved.samplesAt)-1]; last != 60*time.Millisecond {
		t.Fatalf("the last sample is at %s, want 60 ms", last)
	}
}

func TestConsecutiveProbesDoNotDriftAndOneWindowFiresOneProbe(t *testing.T) {
	setGatePolicy(t, GoDarwinGatePolicy{})
	run := &gateProbeRun{}
	run.window.block(0)
	run.runUntil(1000*time.Millisecond, nil)
	if len(run.probes) != 62 {
		t.Fatalf("%d probes in 1 s, want 62 (16 ms .. 992 ms)", len(run.probes))
	}
	for index, probe := range run.probes {
		want := time.Duration(index+1) * 16 * time.Millisecond
		if probe != want {
			t.Fatalf("probe %d at %s, want %s: the window drifted", index, probe, want)
		}
	}

	// One observation consumes the window; a second, equally overdue observation in the same
	// episode must not probe again.
	var window goGateWindow
	window.block(0)
	if !window.observe(16*time.Millisecond, goGateSampleNoProgress) {
		t.Fatal("the window did not probe once the budget elapsed")
	}
	if window.observe(16*time.Millisecond, goGateSampleNoProgress) {
		t.Fatal("a second observation at the same instant probed again")
	}
	if window.observe(31*time.Millisecond, goGateSampleNoProgress) {
		t.Fatal("probed before the next 16 ms budget elapsed")
	}
	if !window.observe(32*time.Millisecond, goGateSampleNoProgress) {
		t.Fatal("the next budget did not probe")
	}
}

func TestProgressRestartsTheProbeBudget(t *testing.T) {
	setGatePolicy(t, GoDarwinGatePolicy{})
	run := &gateProbeRun{}
	run.window.block(0)
	run.runUntil(40*time.Millisecond, func(now time.Duration) goGateSampleOutcome {
		if now >= 40*time.Millisecond {
			return goGateSampleProgress
		}
		return goGateSampleNoProgress
	})
	run.requireProbes(t, 16*time.Millisecond, 32*time.Millisecond)
	run.runUntil(60*time.Millisecond, nil)
	run.requireProbes(t, 16*time.Millisecond, 32*time.Millisecond, 56*time.Millisecond)

	// Progress that keeps arriving before the budget never probes: a gate whose chain drains
	// steadily is a gate that is not congested.
	steady := &gateProbeRun{}
	steady.window.block(0)
	steady.runUntil(100*time.Millisecond, func(now time.Duration) goGateSampleOutcome {
		if now%(10*time.Millisecond) == 0 {
			return goGateSampleProgress
		}
		return goGateSampleNoProgress
	})
	steady.requireProbes(t)
}

func TestUnreadableStatisticsKeepTheProbeBudget(t *testing.T) {
	setGatePolicy(t, GoDarwinGatePolicy{})
	run := &gateProbeRun{}
	run.window.block(0)
	run.runUntil(100*time.Millisecond, func(time.Duration) goGateSampleOutcome {
		return goGateSampleUnavailable
	})
	// Failing to read the counter is not progress: the budget keeps running, and the probe is
	// the escape hatch. A failure is also not a reset: a reset would delay every probe by one
	// sample and the instants below would drift.
	run.requireProbes(t,
		16*time.Millisecond,
		32*time.Millisecond,
		48*time.Millisecond,
		64*time.Millisecond,
		80*time.Millisecond,
		96*time.Millisecond,
	)

	// The counter becomes readable again and reports progress once: the budget restarts from that
	// sample at 101 ms, so the next probe is at 117 ms, not at 112 ms.
	run.runUntil(130*time.Millisecond, func(now time.Duration) goGateSampleOutcome {
		if now == 101*time.Millisecond {
			return goGateSampleProgress
		}
		return goGateSampleUnavailable
	})
	run.requireProbes(t,
		16*time.Millisecond,
		32*time.Millisecond,
		48*time.Millisecond,
		64*time.Millisecond,
		80*time.Millisecond,
		96*time.Millisecond,
		117*time.Millisecond,
	)
}

func TestAnIdleGateNeverProbesAndNeverSamplesFasterThanItsCadence(t *testing.T) {
	setGatePolicy(t, GoDarwinGatePolicy{})
	run := &gateProbeRun{}
	run.runUntil(10*time.Second, nil)
	run.requireProbes(t)
	if got := run.window.pollInterval(5 * time.Second); got != goDarwinGateSample {
		t.Fatalf("an open gate samples every %s, want %s", got, goDarwinGateSample)
	}
	if len(run.samplesAt) != 10000 {
		t.Fatalf("%d samples in 10 s at a 1 ms cadence, want 10000", len(run.samplesAt))
	}

	// A block that is released before the budget elapses also probes nothing.
	run.window.block(10 * time.Second)
	run.window.release()
	run.runUntil(11*time.Second, nil)
	run.requireProbes(t)
}

func TestAClosedGateCannotPublishProbeOrShortenAWait(t *testing.T) {
	setGatePolicy(t, GoDarwinGatePolicy{FastWindow: 4 * time.Millisecond})
	run := &gateProbeRun{}
	run.window.block(0)
	run.runUntil(2*time.Millisecond, nil)
	if got := run.window.pollInterval(2 * time.Millisecond); got != goDarwinGatePoll {
		t.Fatalf("the fast window is not active before the close: sampling every %s", got)
	}

	run.window.shutdown()
	run.window.shutdown() // idempotent
	if run.window.block(3 * time.Millisecond) {
		t.Fatal("a closed gate published a block start")
	}
	for _, now := range []time.Duration{2 * time.Millisecond, 3 * time.Millisecond, time.Second, time.Hour} {
		if got := run.window.pollInterval(now); got != goDarwinGateSample {
			t.Fatalf("a closed gate samples every %s at %s, want the open-gate %s", got, now, goDarwinGateSample)
		}
		// The engine must never be left spinning on a zero deadline after shutdown, however
		// overdue the last sample is.
		if got := run.window.waitDeadline(now); got != goDarwinGateSample {
			t.Fatalf("a closed gate may block for %s at %s, want %s", got, now, goDarwinGateSample)
		}
	}
	run.window.noteSample(2 * time.Millisecond)
	if run.window.observe(100*time.Second, goGateSampleNoProgress) {
		t.Fatal("a closed gate probed")
	}
	run.runUntil(time.Second, nil)
	run.requireProbes(t)
}

func TestTheGatePublishesOneBlockedStartPerEpisode(t *testing.T) {
	setGatePolicy(t, GoDarwinGatePolicy{FastWindow: 4 * time.Millisecond})
	var window goGateWindow
	if !window.block(0) {
		t.Fatal("the first block did not publish a start")
	}
	if window.block(time.Millisecond) {
		t.Fatal("a repeated block published a second start inside one episode")
	}
	// The start stayed at 0: the fast window is over at 4 ms even though block() was called at 1 ms.
	if got := window.pollInterval(4 * time.Millisecond); got != goDarwinGateSample {
		t.Fatalf("the published start moved to 1 ms: still sampling every %s at 4 ms", got)
	}
	if window.observe(15*time.Millisecond, goGateSampleNoProgress) {
		t.Fatal("probed before the budget measured from the published start")
	}
	if !window.observe(16*time.Millisecond, goGateSampleNoProgress) {
		t.Fatal("no probe after the budget measured from the published start")
	}
	window.release()
	if !window.block(100 * time.Millisecond) {
		t.Fatal("a new episode did not publish a start")
	}
	if window.observe(115*time.Millisecond, goGateSampleNoProgress) {
		t.Fatal("the new episode inherited the old episode's probe window")
	}
	if !window.observe(116*time.Millisecond, goGateSampleNoProgress) {
		t.Fatal("the new episode has no probe budget of its own")
	}
}

func TestTheDefaultGatePolicyIsTheUpstreamCadence(t *testing.T) {
	setGatePolicy(t, GoDarwinGatePolicy{})
	policy := GoDarwinGateCurrentPolicy()
	if policy != DefaultGoDarwinGatePolicy() {
		t.Fatalf("the live policy is %+v, want the default %+v", policy, DefaultGoDarwinGatePolicy())
	}
	if policy.FastWindow != 0 {
		t.Fatalf("the default enables the fast window (%s); it is opt-in until an Apple device measures it", policy.FastWindow)
	}
	if policy.Sample != time.Millisecond || policy.FastPoll != 100*time.Microsecond {
		t.Fatalf("the default cadence is %s/%s, want the upstream 1 ms/100 us", policy.Sample, policy.FastPoll)
	}
	if want := time.Duration(goDarwinGateProbeAfter) * time.Millisecond; policy.ProbeAfter != want {
		t.Fatalf("the default probe budget is %s, want upstream's %d samples at 1 ms = %s", policy.ProbeAfter, goDarwinGateProbeAfter, want)
	}

	// The budget is the same 16 ms upstream counted, now measured on the clock.
	var window goGateWindow
	window.block(0)
	if window.observe(15*time.Millisecond, goGateSampleNoProgress) {
		t.Fatal("the default budget probed before 16 ms")
	}
	if !window.observe(16*time.Millisecond, goGateSampleNoProgress) {
		t.Fatal("the default budget did not probe at 16 ms")
	}
}

func TestGatePolicyRejectsInvalidTuning(t *testing.T) {
	previous := GoDarwinGateCurrentPolicy()
	t.Cleanup(func() {
		if err := SetGoDarwinGatePolicy(previous); err != nil {
			t.Errorf("restore gate policy: %v", err)
		}
	})
	invalid := []GoDarwinGatePolicy{
		{Sample: -time.Millisecond},
		{FastPoll: -time.Microsecond},
		{FastWindow: -time.Millisecond},
		{ProbeAfter: -time.Millisecond},
		{FastWindow: 4 * time.Millisecond, FastPoll: 2 * time.Millisecond},
		{FastWindow: 4 * time.Millisecond, FastPoll: time.Millisecond},
	}
	for index, policy := range invalid {
		if err := SetGoDarwinGatePolicy(policy); err == nil {
			t.Errorf("policy %d (%+v) was accepted", index, policy)
		}
	}
	if GoDarwinGateCurrentPolicy() != previous {
		t.Fatal("a rejected policy changed the live policy")
	}

	// A zero field takes the default rather than disabling the mechanism.
	if err := SetGoDarwinGatePolicy(GoDarwinGatePolicy{FastWindow: 4 * time.Millisecond}); err != nil {
		t.Fatalf("a valid fast window was rejected: %v", err)
	}
	current := GoDarwinGateCurrentPolicy()
	defaults := DefaultGoDarwinGatePolicy()
	if current.Sample != defaults.Sample || current.FastPoll != defaults.FastPoll || current.ProbeAfter != defaults.ProbeAfter {
		t.Fatalf("zero fields were not defaulted: %+v", current)
	}
	if current.FastWindow != 4*time.Millisecond {
		t.Fatalf("the fast window was not applied: %+v", current)
	}
}

// TestTheCountedProbeRuleWouldProbeTenTimesEarlyWithFastSampling is the reason the fast window and
// the clock-based budget have to be adopted together. Upstream counted 16 consecutive no-progress
// samples, which is only a 16 ms budget while the sample cadence is fixed at 1 ms. The fast window
// divides that cadence by ten, so a patch that copies the four Hako numbers as independent values
// would shorten the probe budget to 1.6 ms and probe a full-bandwidth utun chain ten times more
// often. The window below keeps the numbers as a policy but makes the budget a duration.
func TestTheCountedProbeRuleWouldProbeTenTimesEarlyWithFastSampling(t *testing.T) {
	countedAtFastCadence := time.Duration(goDarwinGateProbeAfter) * goDarwinGatePoll
	if want := 1600 * time.Microsecond; countedAtFastCadence != want {
		t.Fatalf("%d counted samples at the fast cadence is %s, want %s", goDarwinGateProbeAfter, countedAtFastCadence, want)
	}
	// The same arithmetic driven as a gate rather than as a product: the upstream rule probes on
	// the sixteenth consecutive no-progress sample, so at the fast cadence it probes at 1.6 ms.
	countedProbe, counted := time.Duration(-1), 0
	for now := time.Duration(0); countedProbe < 0; {
		now += goDarwinGatePoll
		counted++
		if counted >= goDarwinGateProbeAfter {
			countedProbe = now
		}
	}
	if countedProbe != 1600*time.Microsecond {
		t.Fatalf("the counted rule probes after %s of fast samples, want 1.6 ms", countedProbe)
	}

	fast, err := (GoDarwinGatePolicy{FastWindow: 4 * time.Millisecond}).normalized()
	if err != nil {
		t.Fatal(err)
	}
	if fast.probeDue(countedAtFastCadence) {
		t.Fatal("the clock-based budget would probe at the counted instant")
	}
	if !fast.probeDue(fast.ProbeAfter) {
		t.Fatal("the clock-based budget does not probe at its own budget")
	}
	if fast.probeDue(fast.ProbeAfter - time.Microsecond) {
		t.Fatal("the clock-based budget probes one microsecond early")
	}

	// And the shipped window really does sample every 100 us during the fast window, so the
	// numbers above are not hypothetical.
	setGatePolicy(t, GoDarwinGatePolicy{FastWindow: 4 * time.Millisecond})
	run := &gateProbeRun{}
	run.window.block(0)
	run.runUntil(20*time.Millisecond, nil)
	if len(run.samplesAt) < 41 {
		t.Fatalf("only %d samples in 20 ms; the fast window did not sample", len(run.samplesAt))
	}
	// 39 samples at 100 us cover the four-millisecond window; the first sample after it is at
	// 4.9 ms because the interval widened while 100 us had already elapsed on the last fast timer.
	if got := run.samplesAt[38]; got != 3900*time.Microsecond {
		t.Fatalf("sample 38 at %s, want 3.9 ms: the fast window did not run every 100 us", got)
	}
	if got := run.samplesAt[39]; got != 4900*time.Microsecond {
		t.Fatalf("sample 39 at %s, want 4.9 ms: sampling did not return to the 1 ms cadence", got)
	}
	// The fast samples are offset from the millisecond grid, so the probe lands on the first
	// sample at or after 16 ms. It must never land near the 1.6 ms the counted rule would give.
	if len(run.probes) != 1 || run.probes[0] < 16*time.Millisecond || run.probes[0] > 17*time.Millisecond {
		t.Fatalf("probed at %v; the budget is 16 ms and the counted rule would have probed at 1.6 ms", run.probes)
	}
}

package tun

// The recoverable-read-error retry, as the engine runs it (T02).
//
// # The rule these tests pin
//
// A recoverable read error (EAGAIN/EINTR/ENOMEM/ENOBUFS) must not be spent inside the engine
// goroutine. That goroutine is the one every timer and every socket event of the stack runs on, so a
// backoff slept there stops the wheel, delays Close until the sleep ends, and makes a transient
// queue-full look like a stalled tunnel - the exact reading HK-R6-02 is about.
//
// The invariant is "the engine parks during the backoff", which is observable without a clock: a
// sleeping engine reports goEngineRunning for the whole delay, and an engine that scheduled the
// retry reports goEngineParked. The same case then measures what the user sees: Close during a
// long backoff returns promptly.

import (
	"bytes"
	"net/netip"
	"syscall"
	"testing"
	"time"
)

// sampleEngineStates polls the engine state for a window and returns how many samples saw it parked.
func sampleEngineStates(engine *goEngine, window time.Duration) (parked int, total int) {
	deadline := time.Now().Add(window)
	for time.Now().Before(deadline) {
		total++
		if engine.engineState.Load() == goEngineParked {
			parked++
		}
		time.Sleep(200 * time.Microsecond)
	}
	return parked, total
}

// TestGoEngineReadRetryParksInsteadOfSleeping is the T02 property: while a recoverable read error is
// backing off, the engine waits on its wheel, so it is parked rather than running.
func TestGoEngineReadRetryParksInsteadOfSleeping(t *testing.T) {
	if testing.Short() {
		t.Skip("samples a retry backoff")
	}
	// EINTR on every read: the backoff saturates at one second, so the window below sits inside a
	// long delay rather than between two short ones.
	fixture := newGoFailureFixture(t, goFailureFixtureOptions{readAlways: syscall.EINTR})
	fixture.start(t)
	engine := fixture.stack.engines[0]
	waitGoEngineParked(t, engine)

	// One frame is enough to make the engine try to read; the read fails and the backoff starts.
	fixture.writePacket(t)

	// Let the backoff grow past the first few delays, so the window is not spent between them.
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}

	parked, total := sampleEngineStates(engine, 300*time.Millisecond)
	if parked*4 < total*3 {
		t.Fatalf("the engine was parked in %d of %d samples during a recoverable-read backoff; a retry "+
			"spent inside the engine goroutine reports running for the whole delay", parked, total)
	}
	fixture.requireNoReport(t, "after a recoverable read error")
	if err := fixture.stack.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	fixture.requireNoReport(t, "after Close")
}

// TestGoEngineCloseDuringReadRetryDoesNotWaitForTheBackoff pins what the user sees: Close is a
// control message the parked engine handles on its next iteration. If the backoff is slept in place,
// Close cannot return until the sleep ends.
func TestGoEngineCloseDuringReadRetryDoesNotWaitForTheBackoff(t *testing.T) {
	if testing.Short() {
		t.Skip("waits for a saturated backoff")
	}
	fixture := newGoFailureFixture(t, goFailureFixtureOptions{readAlways: syscall.EINTR})
	fixture.start(t)
	engine := fixture.stack.engines[0]
	waitGoEngineParked(t, engine)
	fixture.writePacket(t)

	// Ten failures push the backoff to its one-second cap: 5, 10, 20, 40, 80, 160, 320, 640 ms and
	// then two capped delays. Waiting past the sum of the rising part puts Close inside a capped
	// delay, where a sleep in place costs ~1 s and a parked engine costs a control message.
	time.Sleep(1500 * time.Millisecond)

	start := time.Now()
	if err := fixture.stack.Close(); err != nil {
		t.Fatalf("Close during a read-retry backoff: %v", err)
	}
	elapsed := time.Since(start)
	if elapsed > 300*time.Millisecond {
		t.Fatalf("Close during a read-retry backoff took %v; the backoff is being slept inside the "+
			"engine goroutine, so shutdown waits for it", elapsed)
	}
}

// TestGoEngineReadRetryStillDelivers is the semantic control: the retry keeps meaning what it meant.
// One EINTR is injected, and the frame that was pending when the read failed must still arrive.
func TestGoEngineReadRetryStillDelivers(t *testing.T) {
	fixture := newGoFailureFixture(t, goFailureFixtureOptions{readErrs: []error{syscall.EINTR}})
	fixture.start(t)
	local := netip.MustParseAddrPort("198.18.0.2:12345")
	remote := netip.MustParseAddrPort("203.0.113.1:443")
	socket, err := fixture.stack.ListenUDP(local)
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	payload := []byte("a retried read still delivers")
	if _, err = fixture.device.WritePackets([][]byte{goFailureUDPPacket(remote, local, payload, 7)}); err != nil {
		t.Fatalf("inject the frame: %v", err)
	}
	socket.SetReadDeadline(time.Now().Add(5 * time.Second))
	buffer, source, err := socket.WaitReadPacket()
	if err != nil {
		t.Fatalf("the retried read did not deliver the frame: %v", err)
	}
	defer buffer.Release()
	if !bytes.Equal(buffer.Bytes(), payload) || source.AddrPort() != remote {
		t.Fatalf("the frame delivered after a retry changed: %q from %v", buffer.Bytes(), source)
	}
	if engine := fixture.stack.engines[0]; engine.engineState.Load() == goEngineExited {
		t.Fatal("the engine exited on a recoverable read error")
	}
	fixture.requireNoReport(t, "after a recovered read")
	if err = fixture.stack.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

// TestReadRetryNextDelayMatchesTheOldSleep pins the rate: the delay sequence is the one the removed
// sleep used, so the change moved where the wait happens, not how often the read is retried.
func TestReadRetryNextDelayMatchesTheOldSleep(t *testing.T) {
	var retry ReadRetry
	want := []time.Duration{
		5 * time.Millisecond,
		10 * time.Millisecond,
		20 * time.Millisecond,
		40 * time.Millisecond,
		80 * time.Millisecond,
		160 * time.Millisecond,
		320 * time.Millisecond,
		640 * time.Millisecond,
		time.Second,
		time.Second,
	}
	for index, expected := range want {
		if got := retry.NextDelay(); got != expected {
			t.Fatalf("NextDelay #%d = %v, want %v", index, got, expected)
		}
	}
	retry.Reset()
	if got := retry.NextDelay(); got != 5*time.Millisecond {
		t.Fatalf("NextDelay after Reset = %v, want the first delay", got)
	}
}

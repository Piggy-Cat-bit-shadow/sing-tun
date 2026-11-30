package tun

// The C2 exit counterexample for the dying reaper.
//
// # What the audit observed
//
// A flow whose teardown is blocked by user I/O keeps the dying list non-empty. reapDying runs,
// cannot finish the flow, and scheduleDyingReap files the wheel node at the current backoff. If the
// stack then closes, the engine goroutine exits without advancing the wheel again: the retired
// wheel still held the reaper node and the backoff still read 100 ms. The flow itself is
// legitimately handed to the post-exit reap path (a user goroutine unlocks the blocked read and
// calls reapAfterExit), so the RESOURCE contract was fine; the SCHEDULE was not, and it kept a
// reference to a timer that can never fire.
//
// The test parks a real flow in exactly that state, closes the stack, and then completes the
// post-exit reclaim. Both the released flow and the empty schedule are asserted.

import (
	"testing"
	"time"
)

func TestGoReaperExitDisarmsTheWheelAndBackoff(t *testing.T) {
	woke := make(chan struct{}, 1)
	goDyingReapWake = func() {
		select {
		case woke <- struct{}{}:
		default:
		}
	}
	defer func() { goDyingReapWake = nil }()

	peer := newReaperPeer(t)
	engine := peer.stack.engines[0]
	conn := peer.establishOn(t, 44042)
	killWithReset(t, peer, conn, 44042)
	blocked := true
	defer func() {
		if blocked {
			conn.readAccess.Unlock()
		}
	}()
	select {
	case <-woke:
	case <-time.After(3 * time.Second):
		t.Fatal("the reaper never woke")
	}
	deadline := time.Now().Add(3 * time.Second)
	for engine.engineState.Load() != goEngineParked {
		if time.Now().After(deadline) {
			t.Fatal("the engine did not return to park with a blocked teardown")
		}
		time.Sleep(time.Millisecond)
	}
	if engine.reapTickNode.slot == nil {
		t.Fatal("the reaper was not armed while the dying list was blocked")
	}
	if engine.reapRetryDelay == 0 {
		t.Fatal("the reaper backoff was not set while the dying list was blocked")
	}

	if err := peer.stack.Close(); err != nil {
		t.Fatal(err)
	}
	if !engine.exitReapPending.Load() {
		t.Fatal("expected the post-exit reclaim to remain pending for the blocked flow")
	}

	conn.readAccess.Unlock()
	blocked = false
	engine.reapAfterExit()
	if engine.dyingList != nil || !goConnReleased(conn) {
		t.Fatal("the post-exit reap did not release the last flow")
	}

	if engine.reapTickNode.slot != nil {
		t.Fatalf("the retired wheel still holds the reaper node (backoff %v)", engine.reapRetryDelay)
	}
	if engine.reapRetryDelay != 0 {
		t.Fatalf("the retired engine kept a reaper backoff of %v, want 0", engine.reapRetryDelay)
	}
}

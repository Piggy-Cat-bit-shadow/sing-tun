package tun

import (
	"syscall"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
)

func IsRecoverableReadError(err error) bool {
	return E.IsMulti(err, syscall.EAGAIN, syscall.EINTR, syscall.ENOMEM, syscall.ENOBUFS)
}

type ReadRetry struct {
	delay time.Duration
}

const (
	readRetryFirst = 5 * time.Millisecond
	readRetryMax   = time.Second
)

// NextDelay advances the backoff and returns how long the caller must wait before it retries the
// read. It returns the delay instead of sleeping it, because the callers are not all the same shape:
// a read loop that owns nothing but its own file can spend the delay in a sleep, and the Go engine -
// which is the goroutine every timer and every socket event of the stack runs on - must schedule it
// instead, or the sleep stops all of them.
func (r *ReadRetry) NextDelay() time.Duration {
	if r.delay == 0 {
		r.delay = readRetryFirst
	} else {
		r.delay = min(2*r.delay, readRetryMax)
	}
	return r.delay
}

// Wait is NextDelay plus the sleep, for the callers whose loop has nothing else to run.
func (r *ReadRetry) Wait() {
	time.Sleep(r.NextDelay())
}

func (r *ReadRetry) Reset() {
	r.delay = 0
}

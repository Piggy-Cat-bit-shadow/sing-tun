package tun

import (
	"bytes"
	"errors"
	"io"
	"math"
	"sync"
	"testing"
	"time"

	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/pipe"
)

// goConnTerminalErrorProbe implements errors.As so the test can pause receiveResult after both
// read loops have observed an empty receive buffer but before they act on the terminal result.
// Returning false preserves the normal errors.As search; the stored error is still returned by
// receiveResult when it applies.
type goConnTerminalErrorProbe struct {
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (e *goConnTerminalErrorProbe) Error() string {
	return "terminal GoConn read error"
}

func (e *goConnTerminalErrorProbe) As(any) bool {
	e.once.Do(func() {
		close(e.entered)
		<-e.release
	})
	return false
}

func (e *goConnTerminalErrorProbe) Is(target error) bool {
	return target == goConnDrainTerminalError
}

type goConnDrainCase struct {
	name        string
	dead        bool
	drainable   bool
	finReceived bool
	wantFinal   error
}

var (
	goConnDrainTerminalError = errors.New("terminal GoConn read error")
	goConnDrainEOF           = io.EOF
)

// newGoConnDrainFixture creates only the state the locked read loops touch. The engine is a bare
// message sink: once the tail is consumed, advanceConsumed posts its existing window update.
func newGoConnDrainFixture(t *testing.T, testCase goConnDrainCase) (*GoConn, *goConnTerminalErrorProbe) {
	t.Helper()
	pool := newGoSlabPool(nil, 8)
	t.Cleanup(pool.close)
	conn := &GoConn{engine: &goEngine{}}
	conn.receiveChain = goSlabChain{maxSlots: 8, pool: pool, holder: &conn.slabHolder}
	conn.readDeadline = pipe.MakeDeadline()
	conn.readWaitOptions = N.ReadWaitOptions{MTU: 1500}
	conn.windowUpdateAt.Store(math.MaxUint64)
	conn.dead = testCase.dead
	conn.drainable = testCase.drainable
	conn.finReceived = testCase.finReceived
	probe := &goConnTerminalErrorProbe{entered: make(chan struct{}), release: make(chan struct{})}
	conn.err = probe
	t.Cleanup(conn.receiveChain.releaseAll)
	return conn, probe
}

func deliverGoConnDrainTail(conn *GoConn, payload []byte) {
	conn.receiveChain.reserve(0, len(payload))
	conn.receiveChain.writeAt(0, payload)
	conn.receiveAvailable.Store(uint64(len(payload)))
}

var goConnDrainCases = []goConnDrainCase{
	{name: "terminal-error", dead: false, drainable: false, finReceived: false, wantFinal: goConnDrainTerminalError},
	{name: "drainable-eof", dead: true, drainable: true, finReceived: true, wantFinal: goConnDrainEOF},
}

type goConnReadLockedResult struct {
	data []byte
	err  error
}

func TestGoConnReadLockedDrainsTailBeforeTerminalResult(t *testing.T) {
	for _, testCase := range goConnDrainCases {
		t.Run(testCase.name, func(t *testing.T) {
			conn, probe := newGoConnDrainFixture(t, testCase)
			payload := []byte("tail-bytes-survive-terminal-result")
			result := make(chan goConnReadLockedResult, 1)
			go func() {
				buffer := make([]byte, len(payload)+8)
				n, err := conn.readLocked(buffer)
				result <- goConnReadLockedResult{data: buffer[:n], err: err}
			}()
			select {
			case <-probe.entered:
			case <-time.After(5 * time.Second):
				t.Fatal("readLocked did not reach receiveResult")
			}
			// readLocked has snapshotted available == consumed and is now inside
			// receiveResult. The tail arrives before the terminal result is returned.
			deliverGoConnDrainTail(conn, payload)
			close(probe.release)
			var got goConnReadLockedResult
			select {
			case got = <-result:
			case <-time.After(5 * time.Second):
				t.Fatal("readLocked did not return")
			}
			if got.err != nil || !bytes.Equal(got.data, payload) {
				t.Fatalf("first readLocked: data=%q err=%v, want %q and nil", got.data, got.err, payload)
			}
			// The terminal result was delayed, not dropped: once the buffered tail is
			// consumed the very next read reports the same result.
			n, err := conn.readLocked(make([]byte, len(payload)+8))
			if n != 0 || !errors.Is(err, testCase.wantFinal) {
				t.Fatalf("second readLocked: n=%d err=%v, want 0 and %v", n, err, testCase.wantFinal)
			}
		})
	}
}

func TestGoConnWaitReadBufferLockedDrainsTailBeforeTerminalResult(t *testing.T) {
	for _, testCase := range goConnDrainCases {
		t.Run(testCase.name, func(t *testing.T) {
			conn, probe := newGoConnDrainFixture(t, testCase)
			payload := []byte("waited-buffer-tail-survives-terminal-result")
			type waitResult struct {
				data []byte
				err  error
			}
			result := make(chan waitResult, 1)
			go func() {
				buffer, err := conn.waitReadBufferLocked()
				if buffer == nil {
					result <- waitResult{err: err}
					return
				}
				data := append([]byte(nil), buffer.Bytes()...)
				buffer.Release()
				result <- waitResult{data: data, err: err}
			}()
			select {
			case <-probe.entered:
			case <-time.After(5 * time.Second):
				t.Fatal("waitReadBufferLocked did not reach receiveResult")
			}
			deliverGoConnDrainTail(conn, payload)
			close(probe.release)
			var got waitResult
			select {
			case got = <-result:
			case <-time.After(5 * time.Second):
				t.Fatal("waitReadBufferLocked did not return")
			}
			if got.err != nil || !bytes.Equal(got.data, payload) {
				t.Fatalf("first waitReadBufferLocked: data=%q err=%v, want %q and nil", got.data, got.err, payload)
			}
			buffer, err := conn.waitReadBufferLocked()
			if buffer != nil || !errors.Is(err, testCase.wantFinal) {
				if buffer != nil {
					buffer.Release()
				}
				t.Fatalf("second waitReadBufferLocked: buffer=%v err=%v, want nil and %v", buffer, err, testCase.wantFinal)
			}
		})
	}
}

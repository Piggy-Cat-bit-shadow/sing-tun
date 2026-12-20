package tun

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing/common/logger"
)

// darwinLoopTestSocket is a blocking fake routing socket. Reads drain queued datagrams from the
// same socket; once empty they wait for another message or Close, like the nonblocking AF_ROUTE
// descriptor wrapped by os.File.
type darwinLoopTestSocket struct {
	id       int
	access   sync.Mutex
	queue    [][]byte
	readErr  error
	closed   bool
	closedCh chan struct{}
	notify   chan struct{}
	closeOne sync.Once
	reads    atomic.Int64
}

func newDarwinLoopTestSocket(id int) *darwinLoopTestSocket {
	return &darwinLoopTestSocket{
		id:       id,
		closedCh: make(chan struct{}),
		notify:   make(chan struct{}, 1),
	}
}

func newDarwinLoopTestErrorSocket(id int, err error) *darwinLoopTestSocket {
	socket := newDarwinLoopTestSocket(id)
	socket.readErr = err
	return socket
}

func (s *darwinLoopTestSocket) push(message string) {
	s.access.Lock()
	s.queue = append(s.queue, []byte(message))
	s.access.Unlock()
	select {
	case s.notify <- struct{}{}:
	default:
	}
}

func (s *darwinLoopTestSocket) Read(buffer []byte) (int, error) {
	s.reads.Add(1)
	for {
		s.access.Lock()
		if len(s.queue) > 0 {
			message := s.queue[0]
			s.queue = s.queue[1:]
			s.access.Unlock()
			return copy(buffer, message), nil
		}
		if s.readErr != nil {
			s.access.Unlock()
			return 0, s.readErr
		}
		if s.closed {
			s.access.Unlock()
			return 0, os.ErrClosed
		}
		notify := s.notify
		closedCh := s.closedCh
		s.access.Unlock()
		select {
		case <-notify:
		case <-closedCh:
			return 0, os.ErrClosed
		}
	}
}

func (s *darwinLoopTestSocket) Close() error {
	s.access.Lock()
	s.closed = true
	s.access.Unlock()
	s.closeOne.Do(func() { close(s.closedCh) })
	return nil
}

func (s *darwinLoopTestSocket) isClosed() bool {
	s.access.Lock()
	defer s.access.Unlock()
	return s.closed
}

type darwinLoopTestOpenResult struct {
	socket *darwinLoopTestSocket
	err    error
}

type darwinLoopTestOpener struct {
	calls   atomic.Int64
	results []darwinLoopTestOpenResult
}

func (o *darwinLoopTestOpener) open() (darwinRouteSocket, error) {
	index := int(o.calls.Add(1) - 1)
	if index >= len(o.results) {
		return nil, errors.New("unexpected extra socket open")
	}
	result := o.results[index]
	if result.err != nil {
		return nil, result.err
	}
	return result.socket, nil
}

type darwinLoopTestLogger struct {
	logger.Logger
	access sync.Mutex
	errors []string
}

func newDarwinLoopTestLogger() *darwinLoopTestLogger {
	return &darwinLoopTestLogger{Logger: logger.NOP()}
}

func (l *darwinLoopTestLogger) Error(args ...any) {
	l.access.Lock()
	l.errors = append(l.errors, strings.TrimSpace(fmt.Sprintln(args...)))
	l.access.Unlock()
}

func (l *darwinLoopTestLogger) messages() string {
	l.access.Lock()
	defer l.access.Unlock()
	return strings.Join(l.errors, "\n")
}

func newDarwinLoopTestLoop(opener *darwinLoopTestOpener, updates chan struct{}, log logger.Logger) *darwinRouteLoop {
	loop := newDarwinRouteLoop(opener.open, func(message []byte) bool {
		return len(message) > 0
	}, func() {
		select {
		case updates <- struct{}{}:
		default:
		}
	}, log)
	loop.recoveryDelay = 2 * time.Millisecond
	return loop
}

func waitDarwinLoopUpdate(t *testing.T, updates <-chan struct{}) {
	t.Helper()
	select {
	case <-updates:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for a network update callback")
	}
}

func closeDarwinLoopTest(t *testing.T, loop *darwinRouteLoop) {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- loop.Close() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Close: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Close did not join the monitor loop")
	}
}

// A single opened socket must serve consecutive reads. Reopening after every datagram was the
// loss window: the old implementation left this test with two opens and a reset receive queue.
func TestDarwinRouteLoopDrainsOnePersistentSocket(t *testing.T) {
	socket := newDarwinLoopTestSocket(1)
	opener := &darwinLoopTestOpener{results: []darwinLoopTestOpenResult{{socket: socket}}}
	updates := make(chan struct{}, 8)
	loop := newDarwinLoopTestLoop(opener, updates, logger.NOP())
	if err := loop.Start(); err != nil {
		t.Fatal(err)
	}
	defer closeDarwinLoopTest(t, loop)

	socket.push("first")
	socket.push("second")
	waitDarwinLoopUpdate(t, updates)
	waitDarwinLoopUpdate(t, updates)
	if got := opener.calls.Load(); got != 1 {
		t.Fatalf("reads of two queued messages opened %d sockets, want 1", got)
	}
	if got := socket.reads.Load(); got < 2 {
		t.Fatalf("one socket served %d reads, want at least 2", got)
	}
	socket.push("third")
	waitDarwinLoopUpdate(t, updates)
	if got := opener.calls.Load(); got != 1 {
		t.Fatalf("a later message reopened the socket: %d opens", got)
	}
}

func TestDarwinRouteLoopStartIsIdempotentAndCloseJoins(t *testing.T) {
	socket := newDarwinLoopTestSocket(1)
	opener := &darwinLoopTestOpener{results: []darwinLoopTestOpenResult{{socket: socket}}}
	updates := make(chan struct{}, 8)
	loop := newDarwinLoopTestLoop(opener, updates, logger.NOP())

	var waitGroup sync.WaitGroup
	errs := make(chan error, 8)
	for range 8 {
		waitGroup.Add(1)
		go func() {
			defer waitGroup.Done()
			errs <- loop.Start()
		}()
	}
	waitGroup.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent Start: %v", err)
		}
	}
	if err := loop.Start(); err != nil {
		t.Fatalf("repeated Start: %v", err)
	}
	if got := opener.calls.Load(); got != 1 {
		t.Fatalf("repeated Start opened %d sockets, want 1", got)
	}
	socket.push("message")
	waitDarwinLoopUpdate(t, updates)

	closeDarwinLoopTest(t, loop)
	if !socket.isClosed() {
		t.Fatal("Close left the route socket open")
	}
	if err := loop.Start(); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("Start after Close returned %v, want os.ErrClosed", err)
	}
	if got := opener.calls.Load(); got != 1 {
		t.Fatalf("Start after Close opened another socket: %d opens", got)
	}
	if err := loop.Close(); err != nil {
		t.Fatalf("repeated Close: %v", err)
	}
}

func TestDarwinRouteLoopStartReturnsSetupErrorAndCanRetry(t *testing.T) {
	setupErr := errors.New("injected socket setup failure")
	socket := newDarwinLoopTestSocket(1)
	opener := &darwinLoopTestOpener{results: []darwinLoopTestOpenResult{
		{err: setupErr},
		{socket: socket},
	}}
	updates := make(chan struct{}, 8)
	loop := newDarwinLoopTestLoop(opener, updates, logger.NOP())
	if err := loop.Start(); !errors.Is(err, setupErr) {
		t.Fatalf("Start returned %v, want the socket setup error", err)
	}
	if err := loop.Start(); err != nil {
		t.Fatalf("retry after setup failure: %v", err)
	}
	socket.push("message")
	waitDarwinLoopUpdate(t, updates)
	closeDarwinLoopTest(t, loop)
	if got := opener.calls.Load(); got != 2 {
		t.Fatalf("open calls = %d, want 2", got)
	}
}

func TestDarwinRouteLoopRecoversReadErrorLogsAndNotifies(t *testing.T) {
	readErr := errors.New("injected route socket read failure")
	first := newDarwinLoopTestErrorSocket(1, readErr)
	second := newDarwinLoopTestSocket(2)
	openErr := errors.New("injected route socket reopen failure")
	opener := &darwinLoopTestOpener{results: []darwinLoopTestOpenResult{
		{socket: first},
		{err: openErr},
		{socket: second},
	}}
	updates := make(chan struct{}, 8)
	log := newDarwinLoopTestLogger()
	loop := newDarwinLoopTestLoop(opener, updates, log)
	if err := loop.Start(); err != nil {
		t.Fatal(err)
	}
	defer closeDarwinLoopTest(t, loop)

	// The recovery callback is delivered only after a replacement was opened and installed.
	waitDarwinLoopUpdate(t, updates)
	if got := opener.calls.Load(); got != 3 {
		t.Fatalf("open calls after recovery = %d, want 3", got)
	}
	if !first.isClosed() {
		t.Fatal("failed route socket was not closed before recovery")
	}
	logged := log.messages()
	if !strings.Contains(logged, readErr.Error()) || !strings.Contains(logged, openErr.Error()) {
		t.Fatalf("read/reopen errors were not logged: %q", logged)
	}
	second.push("after recovery")
	waitDarwinLoopUpdate(t, updates)
	if got := opener.calls.Load(); got != 3 {
		t.Fatalf("post-recovery read reopened the socket: %d opens", got)
	}
}

func TestDarwinRouteLoopCloseCancelsRecoveryWait(t *testing.T) {
	first := newDarwinLoopTestErrorSocket(1, errors.New("injected read failure"))
	opener := &darwinLoopTestOpener{results: []darwinLoopTestOpenResult{{socket: first}}}
	updates := make(chan struct{}, 8)
	log := newDarwinLoopTestLogger()
	loop := newDarwinLoopTestLoop(opener, updates, log)
	loop.recoveryDelay = time.Hour
	if err := loop.Start(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for !strings.Contains(log.messages(), "injected read failure") {
		if time.Now().After(deadline) {
			t.Fatal("monitor did not report the read failure")
		}
		time.Sleep(time.Millisecond)
	}
	closeDarwinLoopTest(t, loop)
	if !first.isClosed() {
		t.Fatal("Close during recovery left the failed socket open")
	}
}

func TestDarwinRouteLoopCloseDuringRecoveryOpenDoesNotLeakSocket(t *testing.T) {
	first := newDarwinLoopTestErrorSocket(1, errors.New("injected read failure"))
	replacement := newDarwinLoopTestSocket(2)
	opened := make(chan struct{})
	release := make(chan struct{})
	var calls atomic.Int64
	open := func() (darwinRouteSocket, error) {
		index := calls.Add(1)
		if index == 1 {
			return first, nil
		}
		if index == 2 {
			close(opened)
			<-release
			return replacement, nil
		}
		return nil, errors.New("unexpected open")
	}
	updates := make(chan struct{}, 8)
	loop := newDarwinRouteLoop(open, func([]byte) bool { return true }, func() {
		select {
		case updates <- struct{}{}:
		default:
		}
	}, logger.NOP())
	loop.recoveryDelay = time.Millisecond
	if err := loop.Start(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-opened:
	case <-time.After(3 * time.Second):
		t.Fatal("recovery never reached the socket open call")
	}
	closeDone := make(chan error, 1)
	go func() { closeDone <- loop.Close() }()
	select {
	case <-closeDone:
		t.Fatal("Close returned before the in-flight recovery open finished")
	case <-time.After(20 * time.Millisecond):
	}
	close(release)
	select {
	case err := <-closeDone:
		if err != nil {
			t.Fatalf("Close: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Close did not return after recovery open finished")
	}
	if !replacement.isClosed() {
		t.Fatal("a socket opened after Close was installed instead of being closed")
	}
}

func TestNextDarwinRecoveryDelay(t *testing.T) {
	if got := nextDarwinRecoveryDelay(0); got != time.Millisecond {
		t.Fatalf("zero delay became %v", got)
	}
	if got := nextDarwinRecoveryDelay(time.Second); got != 2*time.Second {
		t.Fatalf("one second became %v", got)
	}
	if got := nextDarwinRecoveryDelay(20 * time.Second); got != 30*time.Second {
		t.Fatalf("twenty seconds became %v", got)
	}
	if got := nextDarwinRecoveryDelay(30 * time.Second); got != 30*time.Second {
		t.Fatalf("thirty seconds became %v", got)
	}
}

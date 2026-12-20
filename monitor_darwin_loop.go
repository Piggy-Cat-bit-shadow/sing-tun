package tun

import (
	"io"
	"os"
	"sync"
	"time"

	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
)

// darwinRouteSocket is the small part of an AF_ROUTE socket the monitor loop needs. Keeping the
// loop behind this seam makes its lifecycle (one long-lived socket, read recovery, idempotent
// Start, joined Close) testable on hosts that cannot create an AF_ROUTE socket.
type darwinRouteSocket interface {
	Read([]byte) (int, error)
	Close() error
}

type darwinRouteLoop struct {
	access  sync.Mutex
	socket  darwinRouteSocket
	done    chan struct{}
	started bool
	closed  bool
	wg      sync.WaitGroup

	open     func() (darwinRouteSocket, error)
	classify func([]byte) bool
	emit     func()
	logger   logger.Logger

	// recoveryDelay is a test seam; production uses a one-second initial delay with exponential
	// backoff capped at thirty seconds.
	recoveryDelay time.Duration
}

func newDarwinRouteLoop(
	open func() (darwinRouteSocket, error),
	classify func([]byte) bool,
	emit func(),
	log logger.Logger,
) *darwinRouteLoop {
	if log == nil {
		log = logger.NOP()
	}
	return &darwinRouteLoop{
		done:          make(chan struct{}),
		open:          open,
		classify:      classify,
		emit:          emit,
		logger:        log,
		recoveryDelay: time.Second,
	}
}

// Start opens the subscription before returning, so a setup failure reaches the caller instead of
// silently ending a goroutine. A repeated Start reuses the running loop and never adds a second
// reader; Start after Close reports os.ErrClosed.
func (l *darwinRouteLoop) Start() error {
	l.access.Lock()
	defer l.access.Unlock()
	if l.closed {
		return os.ErrClosed
	}
	if l.started {
		return nil
	}
	socket, err := l.open()
	if err != nil {
		return E.Cause(err, "open route update socket")
	}
	l.socket = socket
	l.started = true
	l.wg.Add(1)
	go l.run()
	return nil
}

func (l *darwinRouteLoop) run() {
	defer l.wg.Done()
	backoff := l.recoveryDelay
	for {
		socket := l.currentSocket()
		if socket == nil {
			return
		}
		err := l.readLoop(socket)
		if l.isClosed() {
			return
		}
		if err == nil {
			// readLoop only returns nil when Close was requested; the check above already
			// caught that, but keep the loop's exit independent of timing.
			return
		}
		l.logger.Error("read route update socket: ", err)
		l.discardSocket(socket)

		recovered := false
		for !recovered {
			if !l.wait(backoff) {
				return
			}
			replacement, openErr := l.open()
			if openErr != nil {
				l.logger.Error("reopen route update socket: ", openErr)
				backoff = nextDarwinRecoveryDelay(backoff)
				continue
			}
			if !l.installSocket(replacement) {
				// Close won the race between opening the replacement and installing it.
				_ = replacement.Close()
				return
			}
			recovered = true
		}
		backoff = l.recoveryDelay

		// The subscription was dead for a while. One callback after recovery makes the upper
		// layer re-read interfaces and routes that changed while events could not be delivered.
		select {
		case <-l.done:
			return
		default:
			l.emit()
		}
	}
}

// readLoop drains the same socket until Close or a read error. Reopening a routing socket after
// every datagram discarded whatever the kernel had already queued for it and opened a window in
// which interface and address changes were not observed at all.
func (l *darwinRouteLoop) readLoop(socket darwinRouteSocket) error {
	buffer := buf.NewPacket()
	defer buffer.Release()
	for {
		select {
		case <-l.done:
			return nil
		default:
		}
		buffer.Reset()
		n, err := socket.Read(buffer.FreeBytes())
		if err != nil {
			select {
			case <-l.done:
				return nil
			default:
				return err
			}
		}
		if n == 0 {
			return io.ErrNoProgress
		}
		buffer.Truncate(n)
		if l.classify(buffer.Bytes()) {
			select {
			case <-l.done:
				return nil
			default:
				l.emit()
			}
		}
	}
}

func nextDarwinRecoveryDelay(delay time.Duration) time.Duration {
	const maximum = 30 * time.Second
	if delay <= 0 {
		return time.Millisecond
	}
	if delay >= maximum/2 {
		return maximum
	}
	return delay * 2
}

func (l *darwinRouteLoop) currentSocket() darwinRouteSocket {
	l.access.Lock()
	defer l.access.Unlock()
	return l.socket
}

func (l *darwinRouteLoop) discardSocket(socket darwinRouteSocket) {
	l.access.Lock()
	if l.socket == socket {
		l.socket = nil
	}
	l.access.Unlock()
	_ = socket.Close()
}

func (l *darwinRouteLoop) installSocket(socket darwinRouteSocket) bool {
	l.access.Lock()
	defer l.access.Unlock()
	if l.closed {
		return false
	}
	l.socket = socket
	return true
}

func (l *darwinRouteLoop) isClosed() bool {
	l.access.Lock()
	defer l.access.Unlock()
	return l.closed
}

func (l *darwinRouteLoop) wait(delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-l.done:
		return false
	case <-timer.C:
		return true
	}
}

// Close cancels the loop, closes the socket to interrupt a pending Read, and waits for the loop
// (including any in-flight recovery open) to finish. It is safe to call repeatedly and before
// Start.
func (l *darwinRouteLoop) Close() error {
	l.access.Lock()
	if !l.closed {
		l.closed = true
		close(l.done)
	}
	socket := l.socket
	l.socket = nil
	l.access.Unlock()
	var closeErr error
	if socket != nil {
		closeErr = socket.Close()
	}
	l.wg.Wait()
	return closeErr
}

package tun

// The unexpected-engine-exit contract of the Go stack (T03).
//
// # The rule these tests pin
//
// A Go stack whose engine returns because the device failed must become observable exactly
// once: the failure reason and the device it happened on are delivered to the handler
// installed in the construction context (TunFailureHandler), and that is the only signal.
// Everything else the engine can do is silence:
//
//   - an orderly Close returns the engine through the control message and the closed bit,
//     never through the handler;
//   - a recoverable read error (EAGAIN/EINTR/ENOMEM/ENOBUFS) keeps the engine alive on the
//     existing retry path and never reaches the handler;
//   - a report that would decide after Close has set the closed bit is dropped.
//
// The device in the report is the generation token: one stack is one generation, its token is
// the Tun it was built with, and a replacement stack over a new device has a different token.
// See the TunFailureHandler comment in stack_go.go for the full allocation/invalidation rule.
//
// # How the tests inject a failure without a device
//
// The fixture builds a real stack over a MemoryTun (the construction the Start/Close tests
// use: no TUN device, no privileges) and wraps its platform queue, so readBurst and wait can
// be made to return a selected error. The rest of the queue - buffers, wakeups, outbound
// delivery - is the production memory path, so the traffic assertions exercise the real data
// path rather than a stub.

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"
	N "github.com/sagernet/sing/common/network"
)

var (
	errInjectedTunRead = errors.New("injected tun read failure")
	errInjectedTunWait = errors.New("injected tun wait failure")
)

// goFailureGate stops a fatal read inside readBurst until the test releases it. It exists so a
// test can put Close and the failure return in a known order instead of racing them.
type goFailureGate struct {
	reached chan struct{}
	both    chan struct{}
	release chan struct{}
	arrived atomic.Int32
	once    sync.Once
}

func newGoFailureGate() *goFailureGate {
	return &goFailureGate{reached: make(chan struct{}), both: make(chan struct{}), release: make(chan struct{})}
}

// goFailureInjector is shared by every queue of one fixture: the failure is a property of the
// device, not of one engine, which is exactly the case the one-per-stack rule has to converge.
type goFailureInjector struct {
	access     sync.Mutex
	readErrs   []error
	readAlways error
	readGate   *goFailureGate
	waitErr    error
}

func (i *goFailureInjector) nextReadError() (error, *goFailureGate) {
	i.access.Lock()
	defer i.access.Unlock()
	if i.readAlways != nil {
		return i.readAlways, i.readGate
	}
	if len(i.readErrs) == 0 {
		return nil, nil
	}
	err := i.readErrs[0]
	i.readErrs = i.readErrs[1:]
	return err, i.readGate
}

func (i *goFailureInjector) failureWaitError() error {
	i.access.Lock()
	defer i.access.Unlock()
	return i.waitErr
}

// goFailureIO is the memory queue with its two failure-producing operations replaced. Every
// other method is the production memory implementation.
type goFailureIO struct {
	*goMemoryIO
	inject *goFailureInjector
}

func (o *goFailureIO) readBurst(frames []goFrame, options N.ReadWaitOptions) (int, bool, error) {
	readErr, gate := o.inject.nextReadError()
	if readErr == nil {
		return o.goMemoryIO.readBurst(frames, options)
	}
	if gate != nil {
		gate.once.Do(func() { close(gate.reached) })
		if gate.arrived.Add(1) == 2 {
			close(gate.both)
		}
		<-gate.release
	}
	return 0, false, readErr
}

func (o *goFailureIO) wait(timeout time.Duration, events []goSocketEvent) (bool, int, error) {
	if waitErr := o.inject.failureWaitError(); waitErr != nil {
		return false, 0, waitErr
	}
	return o.goMemoryIO.wait(timeout, events)
}

type goFailureReport struct {
	device Tun
	reason error
}

type goFailureFixtureOptions struct {
	engines  int
	readErrs []error
	// readAlways makes every read fail, which is what a multi-engine test needs: both
	// engines have to observe the device failing for the convergence assertion to mean
	// anything.
	readAlways error
	readGate   *goFailureGate
	waitErr    error
	// noHandler builds the stack without installing a failure handler.
	noHandler bool
	// outbound, when non-nil, receives the packets the stack writes to the device.
	outbound func(packets []*buf.Buffer)
}

type goFailureFixture struct {
	stack   *Go
	device  *MemoryTun
	inject  *goFailureInjector
	reports chan goFailureReport
}

func newGoFailureFixture(t *testing.T, options goFailureFixtureOptions) *goFailureFixture {
	t.Helper()
	device := NewMemoryTun(MemoryTunOptions{MTU: 1500, Outbound: options.outbound})
	t.Cleanup(func() { device.Close() })
	fixture := &goFailureFixture{
		device:  device,
		inject:  &goFailureInjector{readErrs: options.readErrs, readAlways: options.readAlways, readGate: options.readGate, waitErr: options.waitErr},
		reports: make(chan goFailureReport, 16),
	}
	ctx := context.Background()
	if !options.noHandler {
		ctx = WithTunFailureHandler(ctx, func(device Tun, reason error) {
			fixture.reports <- goFailureReport{device: device, reason: reason}
		})
	}
	stack, err := NewGo(StackOptions{
		Context:    ctx,
		Tun:        device,
		TunOptions: Options{MTU: 1500},
		Logger:     logger.NOP(),
	})
	if err != nil {
		t.Fatal(err)
	}
	fixture.stack = stack
	engineCount := max(options.engines, 1)
	// Build the same queues NewGo would, then replace the two operations under test. The
	// queue count decides the engine count, so a multi-engine fixture has to build the slice
	// itself instead of wrapping the single memory queue.
	stack.queueFactory = func(current *Go) ([]goPlatformIO, error) {
		queues := make([]goPlatformIO, engineCount)
		for index := range queues {
			queues[index] = &goFailureIO{
				goMemoryIO: &goMemoryIO{
					stack:   current,
					tun:     device,
					handed:  make([]*buf.Buffer, 0, goReadBatch),
					blocked: make(map[*OutboundQueue]*goBlockedWriters),
				},
				inject: fixture.inject,
			}
		}
		return queues, nil
	}
	return fixture
}

func (f *goFailureFixture) start(t *testing.T) {
	t.Helper()
	if err := f.stack.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.stack.Close() })
}

// writePacket queues one IPv4 UDP packet on the device side, which is what makes the engine
// call readBurst: without a readable queue there is no read to fail.
func (f *goFailureFixture) writePacket(t *testing.T) {
	t.Helper()
	packet := goFailureUDPPacket(netip.MustParseAddrPort("198.18.0.2:12345"), netip.MustParseAddrPort("203.0.113.1:443"), []byte{1}, 1)
	if _, err := f.device.WritePackets([][]byte{packet}); err != nil {
		t.Fatal(err)
	}
}

func (f *goFailureFixture) expectReport(t *testing.T) goFailureReport {
	t.Helper()
	select {
	case report := <-f.reports:
		return report
	case <-time.After(3 * time.Second):
		t.Fatal("the stack did not report the engine failure")
		return goFailureReport{}
	}
}

// requireNoReport asserts the handler has not run. It is only called at a point where every
// engine that could report has either exited or been stopped, so an empty channel is a
// statement about the contract, not a sample.
func (f *goFailureFixture) requireNoReport(t *testing.T, when string) {
	t.Helper()
	select {
	case report := <-f.reports:
		t.Fatalf("%s: unexpected tun failure report: %v", when, report.reason)
	default:
	}
}

func (f *goFailureFixture) requireReason(t *testing.T, report goFailureReport, contains string) {
	t.Helper()
	if report.reason == nil {
		t.Fatal("the report carried no reason")
	}
	if !bytes.Contains([]byte(report.reason.Error()), []byte(contains)) {
		t.Fatalf("report reason %q does not contain %q", report.reason.Error(), contains)
	}
	if report.device != f.device {
		t.Fatal("the report did not carry the device this stack was built with")
	}
}

func waitGoEngineExit(t *testing.T, engine *goEngine) {
	t.Helper()
	select {
	case <-engine.exitSignal:
	case <-time.After(3 * time.Second):
		t.Fatal("the engine did not exit")
	}
}

func waitGoEngineParked(t *testing.T, engine *goEngine) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for engine.engineState.Load() != goEngineParked {
		if time.Now().After(deadline) {
			t.Fatal("the engine did not park")
		}
		time.Sleep(time.Millisecond)
	}
}

func goFailureUDPPacket(source, destination netip.AddrPort, payload []byte, ident uint16) []byte {
	packet := make([]byte, header.IPv4MinimumSize+header.UDPMinimumSize+len(payload))
	goEncodeUDPPacket(packet, 4, source, destination, payload, ident)
	return packet
}

// TestGoStackReportsFatalReadError is the red-to-green case for the read half: a device read
// the engine cannot recover from reaches the handler once, with the cause and the device, and
// nothing else follows it.
func TestGoStackReportsFatalReadError(t *testing.T) {
	fixture := newGoFailureFixture(t, goFailureFixtureOptions{readErrs: []error{errInjectedTunRead}})
	fixture.start(t)
	fixture.writePacket(t)

	report := fixture.expectReport(t)
	fixture.requireReason(t, report, errInjectedTunRead.Error())
	fixture.requireReason(t, report, "go: engine read")
	waitGoEngineExit(t, fixture.stack.engines[0])
	fixture.requireNoReport(t, "after the failing engine exited")

	if err := fixture.stack.Close(); err != nil {
		t.Fatalf("Close after a reported failure: %v", err)
	}
	fixture.requireNoReport(t, "after Close")
	if fixture.device.attached.Load() {
		t.Fatal("the queue is still attached after Close returned")
	}
}

// TestGoStackReportsFailedEventWait is the red-to-green case for the wait half: the wait is how
// every frame and timer arrives, so its failure must report even though no packet was involved.
func TestGoStackReportsFailedEventWait(t *testing.T) {
	fixture := newGoFailureFixture(t, goFailureFixtureOptions{waitErr: errInjectedTunWait})
	fixture.start(t)

	report := fixture.expectReport(t)
	fixture.requireReason(t, report, errInjectedTunWait.Error())
	fixture.requireReason(t, report, "go: engine wait")
	waitGoEngineExit(t, fixture.stack.engines[0])
	fixture.requireNoReport(t, "after the failing engine exited")
	if err := fixture.stack.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	fixture.requireNoReport(t, "after Close")
}

// TestGoStackOrderlyCloseDoesNotReport is the active-close control: the same healthy stack that
// reports a device failure above must stay silent when it is stopped on purpose.
func TestGoStackOrderlyCloseDoesNotReport(t *testing.T) {
	fixture := newGoFailureFixture(t, goFailureFixtureOptions{})
	fixture.start(t)
	waitGoEngineParked(t, fixture.stack.engines[0])
	if err := fixture.stack.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	// Close waits for every engine to exit, so nothing can still be deciding to report.
	fixture.requireNoReport(t, "orderly close")
}

// TestGoStackFailureRacingCloseIsNotReported orders the race instead of hoping for it: the
// engine is parked inside a fatal read, Close sets the closed bit, and only then is the read
// allowed to return. The engine must take the shutdown branch, not the failure branch.
func TestGoStackFailureRacingCloseIsNotReported(t *testing.T) {
	gate := newGoFailureGate()
	fixture := newGoFailureFixture(t, goFailureFixtureOptions{
		readErrs: []error{errInjectedTunRead},
		readGate: gate,
	})
	fixture.start(t)
	fixture.writePacket(t)
	select {
	case <-gate.reached:
	case <-time.After(3 * time.Second):
		t.Fatal("the engine never reached the injected read")
	}

	closeDone := make(chan error, 1)
	go func() { closeDone <- fixture.stack.Close() }()
	deadline := time.Now().Add(3 * time.Second)
	for !fixture.stack.closed.Load() {
		if time.Now().After(deadline) {
			t.Fatal("Close did not set the closed bit")
		}
		time.Sleep(time.Millisecond)
	}
	close(gate.release)
	if err := <-closeDone; err != nil {
		t.Fatalf("Close: %v", err)
	}
	waitGoEngineExit(t, fixture.stack.engines[0])
	fixture.requireNoReport(t, "failure racing close")
}

// TestGoStackConcurrentEngineFailuresReportOnce gives a two-engine stack the same dead device.
// Both engines reach the report, and exactly one notification is allowed: the once is per
// stack, not per engine.
func TestGoStackConcurrentEngineFailuresReportOnce(t *testing.T) {
	gate := newGoFailureGate()
	fixture := newGoFailureFixture(t, goFailureFixtureOptions{
		engines:    2,
		readAlways: errInjectedTunRead,
		readGate:   gate,
	})
	fixture.start(t)
	fixture.writePacket(t)

	// MemoryTun has one engineWake token for its single shared queue, so one queued packet wakes
	// at most one of the two engines this fixture forces over it. Wake the other one explicitly
	// and hold both in the gate until both have reached the failed read: without this barrier the
	// second engine usually stays parked in wait (the device reported nothing to it) and the
	// 3-second exit assertion measured scheduler timing rather than the one-report contract.
	select {
	case <-gate.reached:
	case <-time.After(3 * time.Second):
		t.Fatal("no engine reached the injected read")
	}
	fixture.device.engineWake.notify()
	select {
	case <-gate.both:
	case <-time.After(3 * time.Second):
		t.Fatal("both engines did not reach the injected read")
	}
	close(gate.release)

	report := fixture.expectReport(t)
	fixture.requireReason(t, report, errInjectedTunRead.Error())
	for index, engine := range fixture.stack.engines {
		select {
		case <-engine.exitSignal:
		case <-time.After(3 * time.Second):
			t.Fatalf("engine %d did not exit", index)
		}
	}
	fixture.requireNoReport(t, "after both engines exited")
	if err := fixture.stack.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	fixture.requireNoReport(t, "after Close")
}

// TestGoStackRecoverableReadErrorKeepsEngineAlive is the unchanged-behaviour control: the
// recoverable set keeps its retry (ReadRetry), the engine stays up, and traffic still flows.
//
// EINTR is the retryable errno that actually reaches the retry branch: EAGAIN is also in
// IsRecoverableReadError, but the pre-existing IsClosedOrCanceled gate in goEngine.run treats
// it as a shutdown/timeout first and returns silently. That ordering predates this change and
// is left alone; the test pins the branch the report sits next to, not that ordering.
func TestGoStackRecoverableReadErrorKeepsEngineAlive(t *testing.T) {
	fixture := newGoFailureFixture(t, goFailureFixtureOptions{readErrs: []error{syscall.EINTR}})
	fixture.start(t)
	local := netip.MustParseAddrPort("198.18.0.2:12345")
	remote := netip.MustParseAddrPort("203.0.113.1:443")
	socket, err := fixture.stack.ListenUDP(local)
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	payload := []byte("recoverable read error keeps the stack alive")
	packet := goFailureUDPPacket(remote, local, payload, 2)
	if _, err = fixture.device.WritePackets([][]byte{packet}); err != nil {
		t.Fatal(err)
	}
	socket.SetReadDeadline(time.Now().Add(3 * time.Second))
	buffer, source, err := socket.WaitReadPacket()
	if err != nil {
		t.Fatalf("the retried read did not deliver the packet: %v", err)
	}
	if !bytes.Equal(buffer.Bytes(), payload) || source.AddrPort() != remote {
		buffer.Release()
		t.Fatal("the packet delivered after a recoverable read error changed")
	}
	buffer.Release()
	if fixture.stack.engines[0].engineState.Load() == goEngineExited {
		t.Fatal("the engine exited on a recoverable read error")
	}
	fixture.requireNoReport(t, "after a recoverable read error")
	if err = fixture.stack.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	fixture.requireNoReport(t, "after Close")
}

// TestGoStackRestartsAndTransfersAfterFailure proves the recovery half of the contract: after
// the failed generation reports and is stopped, a replacement stack over a new device is a new
// generation, and it transfers traffic in both directions.
func TestGoStackRestartsAndTransfersAfterFailure(t *testing.T) {
	failed := newGoFailureFixture(t, goFailureFixtureOptions{readErrs: []error{errInjectedTunRead}})
	failed.start(t)
	failed.writePacket(t)
	failed.expectReport(t)
	waitGoEngineExit(t, failed.stack.engines[0])
	if err := failed.stack.Close(); err != nil {
		t.Fatalf("Close of the failed generation: %v", err)
	}

	outbound := make(chan []byte, 8)
	replacement := newGoFailureFixture(t, goFailureFixtureOptions{
		outbound: func(packets []*buf.Buffer) {
			for _, packet := range packets {
				outbound <- bytes.Clone(packet.Bytes())
			}
		},
	})
	if replacement.device == failed.device {
		t.Fatal("the replacement stack reused the failed generation's device")
	}
	replacement.start(t)
	local := netip.MustParseAddrPort("198.18.0.2:12345")
	remote := netip.MustParseAddrPort("203.0.113.1:443")
	socket, err := replacement.stack.ListenUDP(local)
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()

	// Inbound: a packet from the device reaches the local socket.
	payload := []byte("restart inbound")
	if _, err = replacement.device.WritePackets([][]byte{goFailureUDPPacket(remote, local, payload, 3)}); err != nil {
		t.Fatal(err)
	}
	socket.SetReadDeadline(time.Now().Add(3 * time.Second))
	buffer, source, err := socket.WaitReadPacket()
	if err != nil {
		t.Fatalf("the replacement stack did not receive: %v", err)
	}
	if !bytes.Equal(buffer.Bytes(), payload) || source.AddrPort() != remote {
		buffer.Release()
		t.Fatal("the replacement stack received a changed packet")
	}
	buffer.Release()

	// Outbound: a reply from the socket reaches the device.
	reply := []byte("restart outbound")
	if _, err = socket.WriteToUDPAddrPort(reply, remote); err != nil {
		t.Fatal(err)
	}
	select {
	case packet := <-outbound:
		if !bytes.Contains(packet, reply) {
			t.Fatalf("the replacement stack wrote %x, want it to carry %q", packet, reply)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the replacement stack did not send")
	}
	replacement.requireNoReport(t, "healthy replacement stack")
	if err = replacement.stack.Close(); err != nil {
		t.Fatalf("Close of the replacement generation: %v", err)
	}
	replacement.requireNoReport(t, "replacement Close")
}

// TestGoStackWithoutFailureHandlerExitsSilently keeps the historical behaviour for every
// caller that does not opt in: the engine exits, Close still works, nothing panics.
func TestGoStackWithoutFailureHandlerExitsSilently(t *testing.T) {
	fixture := newGoFailureFixture(t, goFailureFixtureOptions{readErrs: []error{errInjectedTunRead}, noHandler: true})
	fixture.start(t)
	fixture.writePacket(t)
	waitGoEngineExit(t, fixture.stack.engines[0])
	if err := fixture.stack.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	fixture.requireNoReport(t, "no handler installed")
}

// readControlFailureIO lets a test fail the poll registration that brackets a recoverable read
// error: pausing the device read before the backoff, or resuming it when the retry is due.
type readControlFailureIO struct {
	goPlatformIO
	failPause  bool
	failResume bool
}

func (o *readControlFailureIO) setDeviceReadEnabled(enabled bool) error {
	if enabled && o.failResume {
		return errInjectedTunRead
	}
	if !enabled && o.failPause {
		return errInjectedTunRead
	}
	return o.goPlatformIO.setDeviceReadEnabled(enabled)
}

func expectReadControlFailure(t *testing.T, failPause bool) {
	t.Helper()
	fixture := newGoFailureFixture(t, goFailureFixtureOptions{readErrs: []error{syscall.EINTR}})
	factory := fixture.stack.queueFactory
	fixture.stack.queueFactory = func(current *Go) ([]goPlatformIO, error) {
		queues, err := factory(current)
		if err != nil {
			return nil, err
		}
		queues[0] = &readControlFailureIO{goPlatformIO: queues[0], failPause: failPause, failResume: !failPause}
		return queues, nil
	}
	fixture.start(t)
	fixture.writePacket(t)

	report := fixture.expectReport(t)
	if failPause {
		fixture.requireReason(t, report, "go: pause device read")
	} else {
		fixture.requireReason(t, report, "go: resume device read")
	}
	fixture.requireReason(t, report, errInjectedTunRead.Error())
	waitGoEngineExit(t, fixture.stack.engines[0])
	fixture.requireNoReport(t, "after a failed read-control registration")
	if err := fixture.stack.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	fixture.requireNoReport(t, "after Close")
}

// A recoverable read error takes the engine through a pause of device read interest and, when the
// backoff expires, a resume. Both registrations can fail against a real poller; either failure
// ends the engine, so both must reach the TunFailureHandler sink exactly like a fatal read.
func TestGoStackReportsFailedReadPause(t *testing.T) {
	expectReadControlFailure(t, true)
}

func TestGoStackReportsFailedReadResume(t *testing.T) {
	expectReadControlFailure(t, false)
}

// TestTunFailureHandlerContext pins the construction-time capture: the handler is read from the
// context NewGo is given, and a nil context is not a handler.
func TestTunFailureHandlerContext(t *testing.T) {
	if _, loaded := TunFailureHandlerFromContext(nil); loaded {
		t.Fatal("a nil context reported a handler")
	}
	if _, loaded := TunFailureHandlerFromContext(context.Background()); loaded {
		t.Fatal("a context without a handler reported one")
	}
	called := false
	handler := func(Tun, error) { called = true }
	ctx := WithTunFailureHandler(context.Background(), handler)
	found, loaded := TunFailureHandlerFromContext(ctx)
	if !loaded || found == nil {
		t.Fatal("the installed handler was not found")
	}
	found(nil, errors.New("reason"))
	if !called {
		t.Fatal("the installed handler did not run")
	}
}

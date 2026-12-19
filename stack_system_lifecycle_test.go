package tun

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing/common/logger"

	"github.com/stretchr/testify/require"
)

// newSystemLifecycleFixture builds a System over a fake listener seam. Every Start bind records
// its listener in made, so a test can check both that a refused Start created nothing and that
// the Close of a started generation reached every listener it published.
func newSystemLifecycleFixture(t *testing.T, dualStack bool) (*System, *[]*fakeListener) {
	t.Helper()
	ctx, cancelContext := context.WithCancel(context.Background())
	t.Cleanup(cancelContext)
	tunOptions := Options{
		Name:         "lifecycle",
		MTU:          1500,
		Inet4Address: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/30")},
	}
	if dualStack {
		tunOptions.Inet6Address = []netip.Prefix{netip.MustParsePrefix("2001:db8::/126")}
	}
	stackValue, err := NewSystem(StackOptions{
		Context:    ctx,
		Tun:        &headroomRecordingTun{},
		TunOptions: tunOptions,
		UDPTimeout: time.Minute,
		Handler:    &recordingHandler{},
		Logger:     logger.NOP(),
	})
	require.NoError(t, err)
	system := stackValue.(*System)
	var made []*fakeListener
	system.listenListener = func(network, address string) (net.Listener, error) {
		listener := newFakeListener()
		made = append(made, listener)
		t.Cleanup(func() { _ = listener.Close() })
		return listener, nil
	}
	return system, &made
}

func TestSystemLifecycleDuplicateStartIsIdempotent(t *testing.T) {
	system, made := newSystemLifecycleFixture(t, false)

	require.NoError(t, system.Start())
	require.Len(t, *made, 1)
	firstListener := (*made)[0]
	firstUDPNat := system.udpNat
	firstDispatcher := system.dispatcher
	require.NotNil(t, firstUDPNat)
	require.NotNil(t, firstDispatcher)
	require.Equal(t, uint32(udpNatStateStarted), firstUDPNat.state.Load())

	// A duplicate Start must not replace the published generation. The old code returned nil
	// here after starting a second listener and UDP NAT, losing the first pair forever.
	require.NoError(t, system.Start())
	require.Len(t, *made, 1, "duplicate Start created another listener")
	require.Same(t, firstListener, system.tcpListener)
	require.Same(t, firstUDPNat, system.udpNat)
	require.Same(t, firstDispatcher, system.dispatcher)
	require.Zero(t, firstListener.closeCalls.Load())
	require.Equal(t, uint32(udpNatStateStarted), firstUDPNat.state.Load())

	require.NoError(t, system.Close())
	require.GreaterOrEqual(t, firstListener.closeCalls.Load(), int64(1), "Close missed the first generation's listener")
	require.Equal(t, uint32(udpNatStateClosed), firstUDPNat.state.Load(), "Close missed the first generation's UDP NAT")
	require.True(t, firstDispatcher.closed.Load(), "Close missed the first generation's dispatcher")
	require.False(t, system.started)
	require.True(t, system.closed)

	// Close is idempotent and a closed stack never comes back to life.
	require.NoError(t, system.Close())
	require.ErrorIs(t, system.Start(), os.ErrClosed)
	require.Len(t, *made, 1, "Start after Close created another listener")
	require.Equal(t, uint32(udpNatStateClosed), firstUDPNat.state.Load())
}

func TestSystemLifecycleCloseBeforeStartAndWhileClosingRefuseStart(t *testing.T) {
	system, made := newSystemLifecycleFixture(t, false)
	require.NoError(t, system.Close())
	require.NoError(t, system.Close())
	require.True(t, system.closed)
	require.True(t, system.closing.Load())
	require.ErrorIs(t, system.Start(), os.ErrClosed)
	require.Empty(t, *made, "Start after Close reached the bind seam")

	// The admission check is the closing bit, not merely finished Close: a Start that races the
	// close critical section must be refused before it builds anything.
	closingSystem, closingMade := newSystemLifecycleFixture(t, false)
	closingSystem.closing.Store(true)
	require.ErrorIs(t, closingSystem.Start(), os.ErrClosed)
	require.Empty(t, *closingMade, "Start while closing reached the bind seam")
	require.NoError(t, closingSystem.Close())
	require.ErrorIs(t, closingSystem.Start(), os.ErrClosed)
	require.Empty(t, *closingMade)
}

func TestSystemLifecycleStartFailureAfterBindsReleasesAndStaysRetryable(t *testing.T) {
	system, _ := newSystemLifecycleFixture(t, true)
	var made []*fakeListener
	var failIPv6 atomic.Bool
	failIPv6.Store(true)
	system.listenListener = func(network, address string) (net.Listener, error) {
		if network == "tcp6" && failIPv6.Load() {
			return nil, errors.New("injected IPv6 bind failure")
		}
		listener := newFakeListener()
		made = append(made, listener)
		t.Cleanup(func() { _ = listener.Close() })
		return listener, nil
	}

	err := system.Start()
	require.ErrorContains(t, err, "injected IPv6 bind failure")
	require.Len(t, made, 1, "only the IPv4 listener should have been bound before the IPv6 failure")
	require.GreaterOrEqual(t, made[0].closeCalls.Load(), int64(1), "the IPv4 listener bound before the failure leaked")
	require.Nil(t, system.tcpListener)
	require.Nil(t, system.tcpListener6)
	require.Nil(t, system.udpNat)
	require.Nil(t, system.dispatcher)
	require.Nil(t, system.tcpNat4)
	require.Nil(t, system.tcpNat6)
	require.Nil(t, system.listenConfig, "a failed Start published a listen configuration")
	require.Zero(t, system.tcpPort)
	require.Zero(t, system.tcpPort6)
	require.False(t, system.started)
	require.False(t, system.closed)
	require.False(t, system.closing.Load())

	// A failure before publication leaves the stack retryable, exactly as before this change.
	failIPv6.Store(false)
	require.NoError(t, system.Start())
	require.Len(t, made, 3, "retry must bind both families again after the failed attempt released IPv4")
	require.NotNil(t, system.tcpListener)
	require.NotNil(t, system.tcpListener6)
	require.NotNil(t, system.udpNat)
	require.NotNil(t, system.dispatcher)
	require.NoError(t, system.Close())
	for index, listener := range made {
		require.GreaterOrEqual(t, listener.closeCalls.Load(), int64(1), "listener %d leaked after Close", index)
	}
}

func TestSystemLifecycleUDPNatStartFailureReleasesListenersAndRetries(t *testing.T) {
	system, made := newSystemLifecycleFixture(t, false)
	var (
		nats      []*UDPNat
		failFirst atomic.Bool
	)
	failFirst.Store(true)
	system.startUDPNat = func(udpNat *UDPNat) error {
		if err := udpNat.Start(); err != nil {
			return err
		}
		nats = append(nats, udpNat)
		if failFirst.Swap(false) {
			return errors.New("injected UDP NAT start failure")
		}
		return nil
	}

	err := system.Start()
	require.ErrorContains(t, err, "injected UDP NAT start failure")
	require.Len(t, *made, 1)
	require.GreaterOrEqual(t, (*made)[0].closeCalls.Load(), int64(1), "the listener bound before the UDP NAT failure leaked")
	require.Len(t, nats, 1)
	require.Equal(t, uint32(udpNatStateClosed), nats[0].state.Load(), "the UDP NAT started before the failure was not closed")
	require.Nil(t, system.udpNat)
	require.Nil(t, system.dispatcher)
	require.Nil(t, system.tcpListener)
	require.Zero(t, system.tcpPort)
	require.False(t, system.started)
	require.False(t, system.closed)

	require.NoError(t, system.Start())
	require.Len(t, *made, 2)
	require.Len(t, nats, 2)
	require.Equal(t, uint32(udpNatStateStarted), nats[1].state.Load())
	require.Same(t, nats[1], system.udpNat)
	require.NoError(t, system.Close())
	require.Equal(t, uint32(udpNatStateClosed), nats[1].state.Load())
	require.GreaterOrEqual(t, (*made)[1].closeCalls.Load(), int64(1))
}

func TestSystemLifecycleStartCloseConcurrentlyNeverResurrects(t *testing.T) {
	for iteration := range 50 {
		system, made := newSystemLifecycleFixture(t, false)
		var (
			access sync.Mutex
			nats   []*UDPNat
		)
		system.startUDPNat = func(udpNat *UDPNat) error {
			access.Lock()
			nats = append(nats, udpNat)
			access.Unlock()
			return udpNat.Start()
		}
		release := make(chan struct{})
		var waitGroup sync.WaitGroup
		var startErr, closeErr error
		waitGroup.Add(2)
		go func() {
			defer waitGroup.Done()
			<-release
			startErr = system.Start()
		}()
		go func() {
			defer waitGroup.Done()
			<-release
			closeErr = system.Close()
		}()
		close(release)
		waitGroup.Wait()

		require.NoError(t, closeErr, "iteration %d: Close", iteration)
		if startErr != nil {
			require.ErrorIs(t, startErr, os.ErrClosed, "iteration %d: Start", iteration)
		}
		require.False(t, system.started, "iteration %d: a started generation survived Close", iteration)
		require.True(t, system.closing.Load())
		require.True(t, system.closed)
		for index, listener := range *made {
			require.GreaterOrEqual(t, listener.closeCalls.Load(), int64(1), "iteration %d: listener %d leaked", iteration, index)
		}
		access.Lock()
		createdNats := append([]*UDPNat(nil), nats...)
		access.Unlock()
		for index, nat := range createdNats {
			require.Equal(t, uint32(udpNatStateClosed), nat.state.Load(), "iteration %d: UDP NAT %d leaked", iteration, index)
		}
		listenerCount := len(*made)
		require.ErrorIs(t, system.Start(), os.ErrClosed, "iteration %d: Start after Close", iteration)
		require.Len(t, *made, listenerCount, "iteration %d: Start after Close created a listener", iteration)
		require.NoError(t, system.Close())
	}
}

func TestSystemLifecycleListenRetryHonorsCancellation(t *testing.T) {
	ctx, cancelContext := context.WithCancel(context.Background())
	cancelContext()
	started := time.Now()
	require.ErrorIs(t, waitSystemListenRetry(ctx), context.Canceled)
	require.Less(t, time.Since(started), 250*time.Millisecond,
		"the bind retry slept through a cancelled context instead of releasing its timer")
}

func TestSystemLifecycleTCPNatCloseStopsSweepIndependentOfContext(t *testing.T) {
	// Deliberately keep the caller's context alive: Close itself must stop the sweep goroutine
	// and its ticker, not rely on the owner eventually cancelling the context.
	ctx := context.Background()
	nat := NewNat(ctx, time.Hour)
	require.NoError(t, nat.Close())
	select {
	case <-nat.done:
	default:
		t.Fatal("TCPNat.Close returned before the sweep goroutine stopped")
	}
	require.NoError(t, nat.Close())
}

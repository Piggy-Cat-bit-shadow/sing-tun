//go:build with_gvisor

package tun

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/gvisor/pkg/tcpip/link/channel"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
	"github.com/sagernet/sing/common/logger"

	"github.com/stretchr/testify/require"
)

// gvisorLifecycleTun is a GVisorTun whose endpoint is a real channel endpoint. It needs no TUN
// device and no privileges, so the gVisor/Mixed lifecycle tests run on any with_gvisor host.
type gvisorLifecycleTun struct {
	endpointCalls atomic.Int64
	endpointErr   atomic.Pointer[error]
}

func (t *gvisorLifecycleTun) Read([]byte) (int, error)         { return 0, io.EOF }
func (t *gvisorLifecycleTun) Write(packet []byte) (int, error) { return len(packet), nil }
func (t *gvisorLifecycleTun) Name() (string, error)            { return "gvisor-lifecycle", nil }
func (t *gvisorLifecycleTun) Start() error                     { return nil }
func (t *gvisorLifecycleTun) Close() error                     { return nil }
func (t *gvisorLifecycleTun) UpdateOptions(Options) error {
	return nil
}
func (t *gvisorLifecycleTun) WritePacket(pkt *stack.PacketBuffer) (int, error) {
	return pkt.Size(), nil
}
func (t *gvisorLifecycleTun) NewEndpoint() (stack.LinkEndpoint, stack.NICOptions, error) {
	t.endpointCalls.Add(1)
	if errPtr := t.endpointErr.Load(); errPtr != nil {
		return nil, stack.NICOptions{}, *errPtr
	}
	return channel.New(32, 1500, ""), stack.NICOptions{}, nil
}

func (t *gvisorLifecycleTun) setEndpointError(err error) {
	if err == nil {
		t.endpointErr.Store(nil)
		return
	}
	t.endpointErr.Store(&err)
}

func gvisorLifecycleOptions() Options {
	return Options{
		Name:         "gvisor-lifecycle",
		MTU:          1500,
		Inet4Address: []netip.Prefix{netip.MustParsePrefix("172.19.0.1/30")},
		Inet6Address: []netip.Prefix{netip.MustParsePrefix("fdfe:dcba:9876::1/126")},
	}
}

func newGVisorLifecycleFixture(t *testing.T) (*GVisor, *gvisorLifecycleTun) {
	t.Helper()
	ctx, cancelContext := context.WithCancel(context.Background())
	t.Cleanup(cancelContext)
	tunDevice := &gvisorLifecycleTun{}
	stackValue, err := NewGVisor(StackOptions{
		Context:    ctx,
		Tun:        tunDevice,
		TunOptions: gvisorLifecycleOptions(),
		UDPTimeout: time.Minute,
		Handler:    &recordingHandler{},
		Logger:     logger.NOP(),
	})
	require.NoError(t, err)
	return stackValue.(*GVisor), tunDevice
}

func newMixedLifecycleFixture(t *testing.T) (*Mixed, *gvisorLifecycleTun, *[]*fakeListener) {
	t.Helper()
	ctx, cancelContext := context.WithCancel(context.Background())
	t.Cleanup(cancelContext)
	tunDevice := &gvisorLifecycleTun{}
	mixedOptions := gvisorLifecycleOptions()
	// One family keeps the listener accounting exact; the System tests cover both families.
	mixedOptions.Inet6Address = nil
	stackValue, err := NewMixed(StackOptions{
		Context:    ctx,
		Tun:        tunDevice,
		TunOptions: mixedOptions,
		UDPTimeout: time.Minute,
		Handler:    &recordingHandler{},
		Logger:     logger.NOP(),
	})
	require.NoError(t, err)
	mixed := stackValue.(*Mixed)
	var made []*fakeListener
	mixed.listenListener = func(network, address string) (net.Listener, error) {
		listener := newFakeListener()
		made = append(made, listener)
		t.Cleanup(func() { _ = listener.Close() })
		return listener, nil
	}
	return mixed, tunDevice, &made
}

func TestGVisorLifecycleDuplicateStartIsIdempotentAndCloseReleases(t *testing.T) {
	gvisor, tunDevice := newGVisorLifecycleFixture(t)
	require.NoError(t, gvisor.Start())
	require.Equal(t, int64(1), tunDevice.endpointCalls.Load())
	firstStack := gvisor.stack
	firstEndpoint := gvisor.endpoint
	firstDispatcher := gvisor.dispatcher
	firstUDPForwarder := gvisor.udpForwarder
	firstICMPForwarder := gvisor.icmpForwarder
	require.NotNil(t, firstStack)
	require.NotNil(t, firstEndpoint)
	require.NotNil(t, firstDispatcher)
	require.NotNil(t, firstUDPForwarder)
	require.NotNil(t, firstICMPForwarder)
	require.Equal(t, uint32(udpNatStateStarted), firstUDPForwarder.udpNat.state.Load())

	require.NoError(t, gvisor.Start())
	require.Equal(t, int64(1), tunDevice.endpointCalls.Load(), "duplicate Start built another endpoint")
	require.Same(t, firstStack, gvisor.stack)
	require.Same(t, firstEndpoint, gvisor.endpoint)
	require.Same(t, firstDispatcher, gvisor.dispatcher)
	require.Same(t, firstUDPForwarder, gvisor.udpForwarder)
	require.Same(t, firstICMPForwarder, gvisor.icmpForwarder)

	require.NoError(t, gvisor.Close())
	require.Equal(t, uint32(udpNatStateClosed), firstUDPForwarder.udpNat.state.Load(), "Close missed the UDP forwarder's NAT")
	require.True(t, firstDispatcher.closed.Load(), "Close missed the dispatcher")
	require.Nil(t, gvisor.stack)
	require.Nil(t, gvisor.endpoint)
	require.Nil(t, gvisor.dispatcher)
	require.Nil(t, gvisor.udpForwarder)
	require.Nil(t, gvisor.icmpForwarder)
	require.False(t, gvisor.started)
	require.True(t, gvisor.closed)

	require.NoError(t, gvisor.Close())
	endpointCalls := tunDevice.endpointCalls.Load()
	require.ErrorIs(t, gvisor.Start(), os.ErrClosed)
	require.Equal(t, endpointCalls, tunDevice.endpointCalls.Load(), "Start after Close built an endpoint")
}

func TestGVisorLifecycleCloseBeforeStartAndEndpointFailure(t *testing.T) {
	closed, _ := newGVisorLifecycleFixture(t)
	require.NoError(t, closed.Close())
	require.ErrorIs(t, closed.Start(), os.ErrClosed)

	gvisor, tunDevice := newGVisorLifecycleFixture(t)
	tunDevice.setEndpointError(errors.New("injected endpoint failure"))
	err := gvisor.Start()
	require.ErrorContains(t, err, "injected endpoint failure")
	require.Equal(t, int64(1), tunDevice.endpointCalls.Load())
	require.Nil(t, gvisor.stack)
	require.Nil(t, gvisor.dispatcher)
	require.False(t, gvisor.started)
	require.False(t, gvisor.closed, "a failure before publication must leave the stack retryable")

	tunDevice.setEndpointError(nil)
	require.NoError(t, gvisor.Start())
	require.Equal(t, int64(2), tunDevice.endpointCalls.Load())
	require.NotNil(t, gvisor.stack)
	require.NoError(t, gvisor.Close())
}

func TestGVisorLifecycleSecondHalfFailuresReleaseEverythingAndRetry(t *testing.T) {
	t.Run("stack", func(t *testing.T) {
		gvisor, tunDevice := newGVisorLifecycleFixture(t)
		var capturedDispatcher *ForwardDispatcher
		var fail atomic.Bool
		fail.Store(true)
		gvisor.newStack = func(endpoint stack.LinkEndpoint, options stack.NICOptions) (*stack.Stack, error) {
			filtered, isFiltered := endpoint.(*LinkEndpointFilter)
			require.True(t, isFiltered)
			capturedDispatcher = filtered.Dispatcher
			if fail.Load() {
				return nil, errors.New("injected gVisor stack failure")
			}
			return newGVisorStack(endpoint, options, false, true)
		}

		err := gvisor.Start()
		require.ErrorContains(t, err, "injected gVisor stack failure")
		require.NotNil(t, capturedDispatcher)
		require.True(t, capturedDispatcher.closed.Load(), "failed Start did not close the dispatcher it created")
		require.Nil(t, gvisor.stack)
		require.Nil(t, gvisor.endpoint)
		require.Nil(t, gvisor.dispatcher)
		require.False(t, gvisor.started)
		require.False(t, gvisor.closed)

		fail.Store(false)
		require.NoError(t, gvisor.Start())
		require.Equal(t, int64(2), tunDevice.endpointCalls.Load())
		require.NotNil(t, gvisor.stack)
		require.NoError(t, gvisor.Close())
	})

	t.Run("udp forwarder", func(t *testing.T) {
		gvisor, _ := newGVisorLifecycleFixture(t)
		var (
			capturedDispatcher *ForwardDispatcher
			capturedForwarder  *UDPForwarder
			fail               atomic.Bool
		)
		fail.Store(true)
		gvisor.newStack = func(endpoint stack.LinkEndpoint, options stack.NICOptions) (*stack.Stack, error) {
			capturedDispatcher = endpoint.(*LinkEndpointFilter).Dispatcher
			return newGVisorStack(endpoint, options, false, true)
		}
		gvisor.startUDPForwarder = func(forwarder *UDPForwarder) error {
			capturedForwarder = forwarder
			if err := forwarder.Start(); err != nil {
				return err
			}
			if fail.Swap(false) {
				return errors.New("injected UDP forwarder start failure")
			}
			return nil
		}

		err := gvisor.Start()
		require.ErrorContains(t, err, "injected UDP forwarder start failure")
		require.NotNil(t, capturedForwarder)
		require.Equal(t, uint32(udpNatStateClosed), capturedForwarder.udpNat.state.Load(),
			"failed Start leaked the UDP forwarder's started NAT")
		require.NotNil(t, capturedDispatcher)
		require.True(t, capturedDispatcher.closed.Load(), "failed Start did not close the dispatcher")
		require.Nil(t, gvisor.stack)
		require.Nil(t, gvisor.endpoint)
		require.Nil(t, gvisor.dispatcher)
		require.Nil(t, gvisor.udpForwarder)
		require.Nil(t, gvisor.icmpForwarder)
		require.False(t, gvisor.started)
		require.False(t, gvisor.closed)

		require.NoError(t, gvisor.Start())
		require.NotNil(t, gvisor.stack)
		require.NotNil(t, gvisor.udpForwarder)
		secondForwarder := gvisor.udpForwarder
		require.NoError(t, gvisor.Close())
		require.Equal(t, uint32(udpNatStateClosed), secondForwarder.udpNat.state.Load())
	})
}

func TestMixedLifecycleDuplicateStartAndCloseReleasesBothHalves(t *testing.T) {
	mixed, _, made := newMixedLifecycleFixture(t)
	var gvisorStackCalls atomic.Int64
	mixed.newGVisorStack = func(endpoint stack.LinkEndpoint) (*stack.Stack, error) {
		gvisorStackCalls.Add(1)
		return NewGVisorStack(endpoint)
	}
	require.NoError(t, mixed.Start())
	require.Len(t, *made, 1)
	require.Equal(t, int64(1), gvisorStackCalls.Load())
	firstListener := (*made)[0]
	firstUDPNat := mixed.System.udpNat
	firstDispatcher := mixed.System.dispatcher
	firstForwarder := mixed.udpForwarder
	firstStack := mixed.stack
	firstEndpoint := mixed.endpoint
	require.NotNil(t, firstUDPNat)
	require.NotNil(t, firstDispatcher)
	require.NotNil(t, firstForwarder)
	require.NotNil(t, firstStack)
	require.NotNil(t, firstEndpoint)
	require.Equal(t, uint32(udpNatStateStarted), firstForwarder.udpNat.state.Load())

	require.NoError(t, mixed.Start())
	require.Len(t, *made, 1, "duplicate Mixed.Start built another listener")
	require.Equal(t, int64(1), gvisorStackCalls.Load(), "duplicate Mixed.Start built another gVisor stack")
	require.Same(t, firstListener, mixed.System.tcpListener)
	require.Same(t, firstUDPNat, mixed.System.udpNat)
	require.Same(t, firstDispatcher, mixed.System.dispatcher)
	require.Same(t, firstForwarder, mixed.udpForwarder)
	require.Same(t, firstStack, mixed.stack)

	require.NoError(t, mixed.Close())
	require.GreaterOrEqual(t, firstListener.closeCalls.Load(), int64(1), "Mixed.Close missed the System listener")
	require.Equal(t, uint32(udpNatStateClosed), firstUDPNat.state.Load(), "Mixed.Close missed the System UDP NAT")
	require.Equal(t, uint32(udpNatStateClosed), firstForwarder.udpNat.state.Load(), "Mixed.Close missed the gVisor UDP NAT")
	require.True(t, firstDispatcher.closed.Load(), "Mixed.Close missed the System dispatcher")
	require.False(t, mixed.started)
	require.True(t, mixed.closed)

	require.NoError(t, mixed.Close())
	require.ErrorIs(t, mixed.Start(), os.ErrClosed)
	require.Equal(t, int64(1), gvisorStackCalls.Load())
	require.Len(t, *made, 1)
}

func TestMixedLifecycleSecondHalfFailuresReleaseSystemAndPartialGVisor(t *testing.T) {
	t.Run("gVisor stack", func(t *testing.T) {
		mixed, _, made := newMixedLifecycleFixture(t)
		var (
			capturedDispatcher *ForwardDispatcher
			capturedUDPNat     *UDPNat
		)
		mixed.newGVisorStack = func(endpoint stack.LinkEndpoint) (*stack.Stack, error) {
			capturedDispatcher = mixed.System.dispatcher
			capturedUDPNat = mixed.System.udpNat
			return nil, errors.New("injected mixed stack failure")
		}

		err := mixed.Start()
		require.ErrorContains(t, err, "injected mixed stack failure")
		require.Len(t, *made, 1, "System.start should have published its listener before the injected failure")
		require.GreaterOrEqual(t, (*made)[0].closeCalls.Load(), int64(1), "failed Mixed.Start leaked the System listener")
		require.NotNil(t, capturedUDPNat)
		require.Equal(t, uint32(udpNatStateClosed), capturedUDPNat.state.Load(), "failed Mixed.Start leaked the System UDP NAT")
		require.NotNil(t, capturedDispatcher)
		require.True(t, capturedDispatcher.closed.Load(), "failed Mixed.Start did not close the System dispatcher")
		require.Nil(t, mixed.stack)
		require.Nil(t, mixed.endpoint)
		require.Nil(t, mixed.udpForwarder)
		require.False(t, mixed.started)
		require.True(t, mixed.closed)
		require.True(t, mixed.System.closing.Load())
		require.ErrorIs(t, mixed.Start(), os.ErrClosed)
		require.NoError(t, mixed.Close())
		require.NoError(t, mixed.Close())
		require.Len(t, *made, 1)
	})

	t.Run("udp forwarder", func(t *testing.T) {
		mixed, _, made := newMixedLifecycleFixture(t)
		var (
			capturedDispatcher *ForwardDispatcher
			capturedUDPNat     *UDPNat
			capturedForwarder  *UDPForwarder
		)
		mixed.newGVisorStack = func(endpoint stack.LinkEndpoint) (*stack.Stack, error) {
			capturedDispatcher = mixed.System.dispatcher
			capturedUDPNat = mixed.System.udpNat
			return NewGVisorStack(endpoint)
		}
		mixed.startUDPForwarder = func(forwarder *UDPForwarder) error {
			capturedForwarder = forwarder
			if err := forwarder.Start(); err != nil {
				return err
			}
			return errors.New("injected mixed UDP forwarder failure")
		}

		err := mixed.Start()
		require.ErrorContains(t, err, "injected mixed UDP forwarder failure")
		require.NotNil(t, capturedForwarder)
		require.Equal(t, uint32(udpNatStateClosed), capturedForwarder.udpNat.state.Load(),
			"failed Mixed.Start leaked the started gVisor UDP NAT")
		require.NotNil(t, capturedUDPNat)
		require.Equal(t, uint32(udpNatStateClosed), capturedUDPNat.state.Load(), "failed Mixed.Start leaked the System UDP NAT")
		require.NotNil(t, capturedDispatcher)
		require.True(t, capturedDispatcher.closed.Load(), "failed Mixed.Start did not close the System dispatcher")
		require.GreaterOrEqual(t, (*made)[0].closeCalls.Load(), int64(1), "failed Mixed.Start leaked the System listener")
		require.Nil(t, mixed.stack)
		require.Nil(t, mixed.endpoint)
		require.Nil(t, mixed.udpForwarder)
		require.False(t, mixed.started)
		require.True(t, mixed.closed)
		require.True(t, mixed.System.closing.Load())
		require.ErrorIs(t, mixed.Start(), os.ErrClosed)
		require.NoError(t, mixed.Close())
		require.NoError(t, mixed.Close())
	})
}

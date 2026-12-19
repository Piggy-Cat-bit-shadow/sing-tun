//go:build linux && !android

package tun

import (
	"context"
	"net"
	"net/netip"
	"testing"

	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

// dnsBackendTestHandler records the destination each flow judge is asked about. The auto-redirect
// DNS wrapper sits in front of it, so a rewrite is observable as the recorded destination and as
// the verdict's Destination.
type dnsBackendTestHandler struct {
	destinations []netip.AddrPort
}

func (h *dnsBackendTestHandler) JudgeFlow(_ uint8, _ netip.AddrPort, destination netip.AddrPort, _ []byte) FlowVerdict {
	h.destinations = append(h.destinations, destination)
	return FlowVerdict{Action: ActionFlow}
}

func (h *dnsBackendTestHandler) NewDNSPacket([]byte, M.Socksaddr, M.Socksaddr, N.PacketWriter) {}

func (h *dnsBackendTestHandler) NewConnectionEx(context.Context, net.Conn, M.Socksaddr, M.Socksaddr, N.CloseHandlerFunc) {
}

func (h *dnsBackendTestHandler) NewPacketConnectionEx(context.Context, N.PacketConn, M.Socksaddr, M.Socksaddr, N.CloseHandlerFunc) {
}

func (h *dnsBackendTestHandler) lastDestination(t *testing.T) netip.AddrPort {
	t.Helper()
	require.NotEmpty(t, h.destinations)
	return h.destinations[len(h.destinations)-1]
}

func dnsBackendTestOptions() Options {
	return Options{
		Name:                 "b04lifecycle",
		MTU:                  1500,
		AutoRoute:            true,
		AutoRedirectMarkMode: true,
		Inet4Address:         []netip.Prefix{netip.MustParsePrefix("172.19.0.1/30")},
		Inet6Address:         []netip.Prefix{netip.MustParsePrefix("fdfe:dcba:9876::1/126")},
		DNSMode:              DNSModeHijack,
		IPRoute2TableIndex:   2022,
		IPRoute2RuleIndex:    9000,
	}
}

func newDNSBackendTestAutoRedirect(t *testing.T, options *Options, handler AutoRedirectHandler) *autoRedirect {
	t.Helper()
	redirectValue, err := NewAutoRedirect(AutoRedirectOptions{
		TunOptions:      options,
		Context:         context.Background(),
		Handler:         handler,
		Logger:          logger.NOP(),
		TableName:       "b04lifecycle",
		DisableNFTables: false,
	})
	require.NoError(t, err)
	return redirectValue.(*autoRedirect)
}

func TestAutoRedirectDNSFallbackFollowsValueCopiedStackHandler(t *testing.T) {
	options := dnsBackendTestOptions()
	handler := &dnsBackendTestHandler{}
	redirect := newDNSBackendTestAutoRedirect(t, &options, handler)
	require.True(t, redirect.useNFTables, "precondition: the initial backend selection is nftables")
	require.False(t, options.autoRedirectIPTablesDNS)
	require.NotNil(t, options.autoRedirectDNS)

	// This is the value copy the consumer hands to NewStack before autoRedirect.Start runs.
	stackCopy := options
	require.False(t, stackCopy.autoRedirectIPTablesDNS)
	wrapped, err := wrapStackHandler(StackOptions{TunOptions: stackCopy, Handler: handler})
	require.NoError(t, err)
	deferred, isDeferred := wrapped.(*deferredDNSHijackHandler)
	require.True(t, isDeferred, "initial nftables selection must keep the pre-Start handler shape, got %T", wrapped)
	require.NotNil(t, deferred)

	source := netip.MustParseAddrPort("[fdfe:dcba:9876::1]:40000")
	original := netip.MustParseAddrPort("[2001:4860:4860::8888]:53")
	rewritten := netip.MustParseAddrPort("[fdfe:dcba:9876::2]:53")
	verdict := wrapped.JudgeFlow(uint8(header.UDPProtocolNumber), source, original, nil)
	require.Equal(t, ActionFlow, verdict.Action)
	require.False(t, verdict.Destination.IsValid(), "nftables mode must leave the IPv6 DNS destination to the kernel rule")
	require.Equal(t, original, handler.lastDestination(t))
	require.Len(t, handler.destinations, 1)

	// The nftables probe failed and Start's fallback selected iptables. Publish the same decision
	// Start publishes through both the snapshot and the shared state.
	redirect.useNFTables = false
	redirect.publishBackendDNSMode()
	require.True(t, options.autoRedirectIPTablesDNS)
	require.False(t, stackCopy.autoRedirectIPTablesDNS, "precondition: the copied bool snapshot is stale")
	require.True(t, stackCopy.autoRedirectDNS.current(), "the shared backend state must follow the fallback")

	// The handler built before Start must now rewrite IPv6 DNS, with exactly one judge call.
	verdict = wrapped.JudgeFlow(uint8(header.UDPProtocolNumber), source, original, nil)
	require.Equal(t, ActionFlow, verdict.Action)
	require.Equal(t, rewritten, verdict.Destination)
	require.Equal(t, rewritten, handler.lastDestination(t))
	require.Len(t, handler.destinations, 2, "the flow was judged more than once per call")

	// A stack built from the same copy after the fallback selects the direct wrapper, and passing
	// an already wrapped handler back must not stack a second wrapper.
	directValue, err := wrapStackHandler(StackOptions{TunOptions: stackCopy, Handler: handler})
	require.NoError(t, err)
	direct, isDirect := directValue.(*dnsHijackHandler)
	require.True(t, isDirect, "after fallback a fresh wrap must be the iptables DNS wrapper, got %T", directValue)
	againValue, err := wrapStackHandler(StackOptions{TunOptions: stackCopy, Handler: directValue})
	require.NoError(t, err)
	again, isAgain := againValue.(*dnsHijackHandler)
	require.True(t, isAgain)
	require.Same(t, direct, again)
	unwrapAgain, err := wrapStackHandler(StackOptions{TunOptions: stackCopy, Handler: deferred})
	require.NoError(t, err)
	require.Same(t, deferred, unwrapAgain, "a deferred wrapper handed back must not be wrapped a second time")

	// The decision is live in both directions: if a restart selects nftables again the same
	// already-built wrapper stops rewriting, so a stale fallback cannot shadow the new backend.
	redirect.useNFTables = true
	redirect.publishBackendDNSMode()
	require.False(t, options.autoRedirectIPTablesDNS)
	verdict = wrapped.JudgeFlow(uint8(header.UDPProtocolNumber), source, original, nil)
	require.False(t, verdict.Destination.IsValid())
	require.Equal(t, original, handler.lastDestination(t))
}

func TestAutoRedirectDNSPolicyMatrix(t *testing.T) {
	source := netip.MustParseAddrPort("[fdfe:dcba:9876::1]:40000")
	original := netip.MustParseAddrPort("[2001:4860:4860::8888]:53")
	rewritten := netip.MustParseAddrPort("[fdfe:dcba:9876::2]:53")

	t.Run("explicit iptables", func(t *testing.T) {
		options := dnsBackendTestOptions()
		handler := &dnsBackendTestHandler{}
		redirectValue, err := NewAutoRedirect(AutoRedirectOptions{
			TunOptions:      &options,
			Context:         context.Background(),
			Handler:         handler,
			Logger:          logger.NOP(),
			TableName:       "b04lifecycle",
			DisableNFTables: true,
		})
		require.NoError(t, err)
		redirect := redirectValue.(*autoRedirect)
		require.False(t, redirect.useNFTables)
		require.True(t, options.autoRedirectIPTablesDNS, "explicit iptables must publish the enabled snapshot in the constructor")

		wrapped, err := wrapStackHandler(StackOptions{TunOptions: options, Handler: handler})
		require.NoError(t, err)
		direct, isDirect := wrapped.(*dnsHijackHandler)
		require.True(t, isDirect, "explicit iptables must select the direct wrapper, got %T", wrapped)
		require.NotNil(t, direct)
		verdict := wrapped.JudgeFlow(uint8(header.UDPProtocolNumber), source, original, nil)
		require.Equal(t, rewritten, verdict.Destination)
		require.Equal(t, rewritten, handler.lastDestination(t))
	})

	for _, mode := range []string{DNSModeDisabled, DNSModeNative} {
		t.Run(mode, func(t *testing.T) {
			options := dnsBackendTestOptions()
			options.DNSMode = mode
			handler := &dnsBackendTestHandler{}
			redirectValue, err := NewAutoRedirect(AutoRedirectOptions{
				TunOptions:      &options,
				Context:         context.Background(),
				Handler:         handler,
				Logger:          logger.NOP(),
				TableName:       "b04lifecycle",
				DisableNFTables: true,
			})
			require.NoError(t, err)
			redirect := redirectValue.(*autoRedirect)
			require.True(t, options.autoRedirectIPTablesDNS, "iptables backend is selected, but DNS hijack is explicitly off")

			wrapped, err := wrapStackHandler(StackOptions{TunOptions: options, Handler: handler})
			require.NoError(t, err)
			originalHandler, isOriginal := wrapped.(*dnsBackendTestHandler)
			require.True(t, isOriginal, "DNSMode %q must not install a rewrite wrapper, got %T", mode, wrapped)
			require.Same(t, handler, originalHandler)
			verdict := wrapped.JudgeFlow(uint8(header.UDPProtocolNumber), source, original, nil)
			require.False(t, verdict.Destination.IsValid())
			require.Equal(t, original, handler.lastDestination(t))

			// Even if a later state change says iptables, the explicit DNS policy still wins.
			redirect.useNFTables = true
			redirect.publishBackendDNSMode()
			redirect.useNFTables = false
			redirect.publishBackendDNSMode()
			wrapped, err = wrapStackHandler(StackOptions{TunOptions: options, Handler: handler})
			require.NoError(t, err)
			require.Same(t, handler, wrapped)
		})
	}

	t.Run("IPv4 only", func(t *testing.T) {
		options := dnsBackendTestOptions()
		options.Inet6Address = nil
		handler := &dnsBackendTestHandler{}
		redirectValue, err := NewAutoRedirect(AutoRedirectOptions{
			TunOptions:      &options,
			Context:         context.Background(),
			Handler:         handler,
			Logger:          logger.NOP(),
			TableName:       "b04lifecycle",
			DisableNFTables: true,
		})
		require.NoError(t, err)
		redirect := redirectValue.(*autoRedirect)
		require.True(t, options.autoRedirectIPTablesDNS)
		require.Nil(t, redirect.tunOptions.Inet6Address)

		wrapped, err := wrapStackHandler(StackOptions{TunOptions: options, Handler: handler})
		require.NoError(t, err)
		originalHandler, isOriginal := wrapped.(*dnsBackendTestHandler)
		require.True(t, isOriginal, "an IPv4-only stack has no IPv6 DNS address to rewrite, got %T", wrapped)
		require.Same(t, handler, originalHandler)
		destination4 := netip.MustParseAddrPort("203.0.113.9:53")
		wrapped.JudgeFlow(uint8(header.UDPProtocolNumber), netip.MustParseAddrPort("172.19.0.1:40000"), destination4, nil)
		require.Equal(t, destination4, handler.lastDestination(t))
	})

	t.Run("nftables success", func(t *testing.T) {
		options := dnsBackendTestOptions()
		handler := &dnsBackendTestHandler{}
		redirect := newDNSBackendTestAutoRedirect(t, &options, handler)
		require.True(t, redirect.useNFTables)
		redirect.publishBackendDNSMode()
		require.False(t, options.autoRedirectIPTablesDNS)

		copyBeforeStart := options
		wrapped, err := wrapStackHandler(StackOptions{TunOptions: copyBeforeStart, Handler: handler})
		require.NoError(t, err)
		_, isDeferred := wrapped.(*deferredDNSHijackHandler)
		require.True(t, isDeferred)
		verdict := wrapped.JudgeFlow(uint8(header.UDPProtocolNumber), source, original, nil)
		require.False(t, verdict.Destination.IsValid(), "nftables success must leave IPv6 DNS to the kernel rule")
		require.Equal(t, original, handler.lastDestination(t))
	})

	t.Run("legacy snapshot gate still works", func(t *testing.T) {
		options := dnsBackendTestOptions()
		options.autoRedirectIPTablesDNS = true
		handler := &dnsBackendTestHandler{}
		wrapped, err := wrapStackHandler(StackOptions{TunOptions: options, Handler: handler})
		require.NoError(t, err)
		direct, isDirect := wrapped.(*dnsHijackHandler)
		require.True(t, isDirect, "a caller setting only the legacy snapshot flag must still get the wrapper, got %T", wrapped)
		require.NotNil(t, direct)
		verdict := wrapped.JudgeFlow(uint8(header.UDPProtocolNumber), source, original, nil)
		require.Equal(t, rewritten, verdict.Destination)
	})

	t.Run("nil handler with deferred wrapper", func(t *testing.T) {
		options := dnsBackendTestOptions()
		redirect := newDNSBackendTestAutoRedirect(t, &options, &dnsBackendTestHandler{})
		stackCopy := options
		wrapped, err := wrapStackHandler(StackOptions{TunOptions: stackCopy})
		require.NoError(t, err)
		require.Nil(t, wrapped, "a deferred wrapper must not turn a nil sink into a live dispatcher")
		redirect.useNFTables = false
		redirect.publishBackendDNSMode()
		wrapped, err = wrapStackHandler(StackOptions{TunOptions: stackCopy})
		require.NoError(t, err)
		require.IsType(t, &dnsHijackHandler{}, wrapped)
	})
}

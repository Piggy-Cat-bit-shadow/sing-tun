//go:build linux && !android

package tun

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/logger"

	"github.com/stretchr/testify/require"
)

// TestNetnsAutoRedirectFallbackReachesPrestartStackDNSHandler runs inside a real network
// namespace with real nftables probing and real iptables rules. It forces only the probe result
// to fail (the probe itself ran against the real kernel), so Start takes the production
// nftables -> iptables fallback path. The stack handler is built from an Options value copy
// BEFORE Start, exactly as sing-box does, and must rewrite IPv6 DNS after the fallback.
func TestNetnsAutoRedirectFallbackReachesPrestartStackDNSHandler(t *testing.T) {
	requireNetnsTest(t)
	const tunName = "b04tun-fall"
	// iptables limits a chain name to 28 characters and the longest suffix is 20, so the table
	// name must stay within 8 characters for the fallback rules to be created.
	const tableName = "b04fall"
	netnsTestTun(t, tunName)
	options := netnsTestOptions(tunName)
	handler := &dnsBackendTestHandler{}
	redirectValue, err := NewAutoRedirect(AutoRedirectOptions{
		TunOptions:      options,
		Context:         context.Background(),
		Handler:         handler,
		Logger:          logger.NOP(),
		InterfaceFinder: control.NewDefaultInterfaceFinder(),
		TableName:       tableName,
	})
	require.NoError(t, err)
	redirect := redirectValue.(*autoRedirect)
	require.True(t, redirect.useNFTables, "precondition: the constructor selects nftables")
	require.False(t, options.autoRedirectIPTablesDNS)
	redirect.probeNFTablesError = errors.New("injected nftables probe failure for the iptables fallback test")

	// Consumer order: value-copy Options and build the stack handler before autoRedirect.Start.
	stackOptions := StackOptions{TunOptions: *options, Handler: handler}
	wrapped, err := wrapStackHandler(stackOptions)
	require.NoError(t, err)
	_, isDeferred := wrapped.(*deferredDNSHijackHandler)
	require.True(t, isDeferred, "a value-copied pre-Start handler must stay capable of following the fallback, got %T", wrapped)

	source := netip.MustParseAddrPort("[fdfe:dcba:9876::1]:40000")
	original := netip.MustParseAddrPort("[2001:4860:4860::8888]:53")
	rewritten := netip.MustParseAddrPort("[fdfe:dcba:9876::2]:53")
	verdict := wrapped.JudgeFlow(uint8(header.UDPProtocolNumber), source, original, nil)
	require.False(t, verdict.Destination.IsValid(), "before Start the nftables selection leaves IPv6 DNS to the kernel")
	require.Equal(t, original, handler.lastDestination(t))

	require.NoError(t, redirect.Start())
	t.Cleanup(func() { _ = redirect.Close() })
	require.False(t, redirect.useNFTables, "the injected probe failure must select iptables")
	require.True(t, options.autoRedirectIPTablesDNS)
	require.False(t, stackOptions.TunOptions.autoRedirectIPTablesDNS, "precondition: the value copy's snapshot is stale")

	// The nftables table was never set up; the real iptables fallback rules exist in the netns.
	ruleset := netnsTestRun(t, "nft", "list", "ruleset")
	require.NotContains(t, ruleset, "table inet "+tableName,
		"the failed nftables probe must not leave the auto-redirect table behind")
	saved := netnsTestRun(t, "iptables-save")
	require.Contains(t, saved, tableName+"-prerouting", "the iptables fallback rules were not installed")
	require.Contains(t, saved, tableName+"-output", "the iptables fallback rules were not installed")

	// iptables only rewrites IPv4 UDP DNS in the kernel. After the fallback the already-built
	// handler must be the one rewriting the IPv6 query to the TUN DNS address.
	verdict = wrapped.JudgeFlow(uint8(header.UDPProtocolNumber), source, original, nil)
	require.Equal(t, ActionFlow, verdict.Action)
	require.Equal(t, rewritten, verdict.Destination)
	require.Equal(t, rewritten, handler.lastDestination(t))
	require.Len(t, handler.destinations, 2)

	// A stack rebuilt after the fallback gets the direct wrapper, and wrapping it again is a no-op.
	direct, err := wrapStackHandler(StackOptions{TunOptions: *options, Handler: handler})
	require.NoError(t, err)
	require.IsType(t, &dnsHijackHandler{}, direct)
	again, err := wrapStackHandler(StackOptions{TunOptions: *options, Handler: direct})
	require.NoError(t, err)
	require.Equal(t, direct, again)
	require.NoError(t, redirect.Close())
}

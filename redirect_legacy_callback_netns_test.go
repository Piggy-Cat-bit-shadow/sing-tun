//go:build linux && !android

package tun

import (
	"context"
	"testing"

	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/logger"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestNetnsIPTablesIPv6DNSHijackTPROXYLegacyCallbackAbsent(t *testing.T) {
	requireNetnsTest(t)
	const tunName = "b2tun-b251leg"
	netnsTestTun(t, tunName)
	options := netnsTestOptions(tunName)
	redirect, err := NewAutoRedirect(AutoRedirectOptions{
		TunOptions:         options,
		Context:            context.Background(),
		Handler:            netnsTestHandler{},
		Logger:             logger.NOP(),
		InterfaceFinder:    control.NewDefaultInterfaceFinder(),
		TableName:          "b2leg",
		DisableNFTables:    true,
		AndroidVPNService:  true,
		CustomRedirectPort: func() int { return 4443 },
		CustomRedirectListenerFD: func() (int, error) {
			return unix.Socket(unix.AF_INET6, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
		},
	})
	require.NoError(t, err)
	autoRedirect := redirect.(*autoRedirect)
	t.Cleanup(func() { _ = autoRedirect.Close() })
	require.NoError(t, autoRedirect.Start(), "a legacy caller without the packet callback must still start")
	require.Zero(t, autoRedirect.redirectPacketPort)
	require.True(t, autoRedirect.customRedirectTransparent)
	saved := netnsTestRun(t, "ip6tables-save")
	require.NotContains(t, saved, "b2leg-prerouting-dns",
		"without a packet relay the IPv6 DNS TPROXY rules must be skipped, not installed with a bad port")
}

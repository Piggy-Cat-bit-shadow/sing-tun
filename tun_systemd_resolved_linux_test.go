//go:build linux && !android

package tun

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestSystemdResolvedDisablesDoTForTheTUNLink is sing-tun T2 at the command level.
//
// `resolvectl` is replaced by a script that records its arguments, so the assertion is about the
// exact commands this code issues for the TUN link - which is what `resolvectl dnsovertls <link> no`
// would be observed as on a host with systemd-resolved. Under a global DNSOverTLS=yes, resolved
// would otherwise insist on DoT towards the TUN's plain DNS server and every query that reaches the
// tunnel would time out before falling back.
func TestSystemdResolvedDisablesDoTForTheTUNLink(t *testing.T) {
	binDir := t.TempDir()
	logPath := filepath.Join(binDir, "resolvectl.log")
	resolvectl := "#!/bin/sh\nprintf '%s\\n' \"$*\" >> " + logPath + "\n"
	require.NoError(t, os.WriteFile(filepath.Join(binDir, "resolvectl"), []byte(resolvectl), 0o755))
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	tun := &NativeTun{options: Options{
		Name:         "b22tun0",
		Inet4Address: []netip.Prefix{netip.MustParsePrefix("172.19.0.1/30")},
		Inet6Address: []netip.Prefix{netip.MustParsePrefix("fdfe:dcba:9876::1/126")},
	}}
	require.NoError(t, tun.setSearchDomainForSystemdResolved())

	var lines []string
	require.Eventually(t, func() bool {
		content, err := os.ReadFile(logPath)
		if err != nil {
			return false
		}
		lines = strings.Split(strings.TrimSpace(string(content)), "\n")
		return len(lines) >= 4
	}, 5*time.Second, 20*time.Millisecond, "resolvectl did not receive all four TUN-link commands "+
		"(dnsovertls, domain, default-route, dns)")
	require.NotEmpty(t, lines)

	require.Equal(t, "dnsovertls b22tun0 no", lines[0],
		"DoT must be disabled for the TUN link before the link's DNS server and default route are "+
			"announced; got %q", lines)
	require.Equal(t, "domain b22tun0 ~.", lines[1])
	require.Equal(t, "default-route b22tun0 true", lines[2])
	require.True(t, strings.HasPrefix(lines[3], "dns b22tun0 "), "the DNS address must be announced last; got %q", lines[3])
}

func TestSystemdResolvedDoTIsNotRequiredWhenTheCommandIsMissing(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	tun := &NativeTun{options: Options{Name: "b22tun1", Inet4Address: []netip.Prefix{netip.MustParsePrefix("172.19.0.1/30")}}}
	// No resolvectl on PATH: the platform hook is optional and Start must not fail because of it.
	require.NoError(t, tun.setSearchDomainForSystemdResolved())
}

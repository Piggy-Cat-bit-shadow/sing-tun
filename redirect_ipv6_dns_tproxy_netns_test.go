//go:build linux && !android

package tun

import (
	"regexp"
	"testing"
)

func TestNetnsIPTablesIPv6DNSHijackTPROXY(t *testing.T) {
	requireNetnsTest(t)
	const tunName = "b2tun-b251dns"
	netnsTestTun(t, tunName)
	options := netnsTestOptions(tunName)
	_ = netnsTestRedirect(t, options, true, nil)

	saved := netnsTestRun(t, "ip6tables-save")
	for _, fragment := range []string{
		"-A PREROUTING -p udp -m udp --dport 53 -m mark --mark 0x4000000 -j b2test-prerouting-dns",
		"-A b2test-prerouting-dns -i lo -j RETURN",
		"-A b2test-prerouting-dns -m conntrack --ctdir REPLY -j RETURN",
	} {
		if !regexp.MustCompile(regexp.QuoteMeta(fragment)).MatchString(saved) {
			t.Fatalf("the IPv6 DNS hijack rules are missing %q:\n%s", fragment, saved)
		}
	}
	// The local-address gate and the UDP TPROXY chain have dynamically numbered names.
	for _, pattern := range []string{
		`-A b2test-local-\d+ -d ::1/128 -g b2test-cont-\d+`,
		`-A b2test-local-\d+ -d fdfe:dcba:9876::/126 -g b2test-cont-\d+`,
		`-A b2test-cont-\d+ -p udp -j TPROXY --on-port \d+ --on-ip :: --tproxy-mark 0xc000000/0xffffffff`,
	} {
		if !regexp.MustCompile(pattern).MatchString(saved) {
			t.Fatalf("the IPv6 DNS hijack rules do not match %q:\n%s", pattern, saved)
		}
	}
}

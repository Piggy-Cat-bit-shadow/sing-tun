package tun

import (
	"runtime"
	"testing"

	"github.com/sagernet/sing-tun/gtcpip/header"
)

// TestGoLocalMSSDarwinIPv6Clamp pins the XNU in6_pseudo checksum ceiling. Only a path MSS for
// IPv6 on Darwin is lowered, and only when it exceeds 0xf1fe - TCP protocol - TCP header size;
// IPv4, other operating systems, and already-small paths keep their existing MSS.
func TestGoLocalMSSDarwinIPv6Clamp(t *testing.T) {
	darwinIPv6Max := 0xf1fe - int(header.TCPProtocolNumber) - header.TCPMinimumSize
	if darwinIPv6Max != 0xf1e4 {
		t.Fatalf("Darwin IPv6 MSS ceiling = %#x, want 0xf1e4", darwinIPv6Max)
	}
	for _, testCase := range []struct {
		name      string
		goos      string
		ipVersion uint8
		mss       int
		want      uint16
	}{
		{name: "darwin-ipv6-above", goos: "darwin", ipVersion: 6, mss: 64000, want: uint16(darwinIPv6Max)},
		{name: "darwin-ipv6-at", goos: "darwin", ipVersion: 6, mss: darwinIPv6Max, want: uint16(darwinIPv6Max)},
		{name: "darwin-ipv6-one-below", goos: "darwin", ipVersion: 6, mss: darwinIPv6Max - 1, want: uint16(darwinIPv6Max - 1)},
		{name: "darwin-ipv6-above-by-one", goos: "darwin", ipVersion: 6, mss: darwinIPv6Max + 1, want: uint16(darwinIPv6Max)},
		{name: "darwin-ipv6-normal-mtu", goos: "darwin", ipVersion: 6, mss: 1440, want: 1440},
		{name: "darwin-ipv6-floor", goos: "darwin", ipVersion: 6, mss: 10, want: uint16(header.TCPMinimumSendMSS)},
		{name: "darwin-ipv4-unchanged", goos: "darwin", ipVersion: 4, mss: 64000, want: 64000},
		{name: "linux-ipv6-unchanged", goos: "linux", ipVersion: 6, mss: 64000, want: 64000},
		{name: "windows-ipv6-unchanged", goos: "windows", ipVersion: 6, mss: 64000, want: 64000},
		{name: "linux-ipv6-upper-bound", goos: "linux", ipVersion: 6, mss: 70000, want: uint16(header.TCPMaximumMSS)},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			if got := goLocalMSS(testCase.mss, testCase.goos, testCase.ipVersion); got != testCase.want {
				t.Fatalf("goLocalMSS(%d, %q, %d) = %d, want %d", testCase.mss, testCase.goos, testCase.ipVersion, got, testCase.want)
			}
		})
	}
	t.Run("runtime-goos-dispatch", func(t *testing.T) {
		want := uint16(64000)
		if runtime.GOOS == "darwin" {
			want = uint16(darwinIPv6Max)
		}
		if got := goLocalMSS(64000, runtime.GOOS, 6); got != want {
			t.Fatalf("goLocalMSS(64000, %q, 6) = %d, want %d", runtime.GOOS, got, want)
		}
	})
}

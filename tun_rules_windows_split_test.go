package tun

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/require"
)

func testAutoRouteRanges(t *testing.T, goos string, options *Options) []netip.Prefix {
	t.Helper()
	ranges, err := options.buildAutoRouteRanges(goos, false)
	require.NoError(t, err)
	return ranges
}

func TestWindowsAutoRouteSplitDefaultDualStack(t *testing.T) {
	options := &Options{
		AutoRoute:    true,
		Inet4Address: []netip.Prefix{netip.MustParsePrefix("10.0.0.1/24")},
		Inet6Address: []netip.Prefix{netip.MustParsePrefix("fd00::1/64")},
	}
	require.ElementsMatch(t, []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/0"),
		netip.MustParsePrefix("0.0.0.0/1"),
		netip.MustParsePrefix("128.0.0.0/1"),
		netip.MustParsePrefix("::/0"),
		netip.MustParsePrefix("::/1"),
		netip.MustParsePrefix("8000::/1"),
	}, testAutoRouteRanges(t, "windows", options))
}

func TestWindowsAutoRouteSplitDisabledCases(t *testing.T) {
	base := func() *Options {
		return &Options{
			AutoRoute:    true,
			Inet4Address: []netip.Prefix{netip.MustParsePrefix("10.0.0.1/24")},
			Inet6Address: []netip.Prefix{netip.MustParsePrefix("fd00::1/64")},
		}
	}
	testCases := []struct {
		name string
		goos string
		edit func(*Options)
		want []netip.Prefix
	}{
		{
			name: "linux does not split",
			goos: "linux",
			want: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")},
		},
		{
			name: "windows auto route off",
			goos: "windows",
			edit: func(options *Options) { options.AutoRoute = false },
		},
		{
			name: "windows explicit IPv4 route list",
			goos: "windows",
			edit: func(options *Options) {
				options.Inet4RouteAddress = []netip.Prefix{
					netip.MustParsePrefix("192.0.2.0/24"),
					netip.MustParsePrefix("198.51.100.0/24"),
				}
			},
			want: []netip.Prefix{
				netip.MustParsePrefix("192.0.2.0/24"),
				netip.MustParsePrefix("198.51.100.0/24"),
				netip.MustParsePrefix("::/0"),
			},
		},
		{
			name: "windows explicit IPv6 route list",
			goos: "windows",
			edit: func(options *Options) {
				options.Inet6RouteAddress = []netip.Prefix{netip.MustParsePrefix("2001:db8::/32")}
			},
			want: []netip.Prefix{
				netip.MustParsePrefix("0.0.0.0/0"),
				netip.MustParsePrefix("2001:db8::/32"),
			},
		},
		{
			name: "windows explicit IPv4 and IPv6 route lists",
			goos: "windows",
			edit: func(options *Options) {
				options.Inet4RouteAddress = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
				options.Inet6RouteAddress = []netip.Prefix{netip.MustParsePrefix("2001:db8::/32")}
			},
			want: []netip.Prefix{
				netip.MustParsePrefix("192.0.2.0/24"),
				netip.MustParsePrefix("2001:db8::/32"),
			},
		},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			options := base()
			if testCase.edit != nil {
				testCase.edit(options)
			}
			require.ElementsMatch(t, testCase.want, testAutoRouteRanges(t, testCase.goos, options))
		})
	}
}

func TestWindowsAutoRouteSplitExclusionBranches(t *testing.T) {
	t.Run("full exclusions skip split routes", func(t *testing.T) {
		options := &Options{
			AutoRoute:                true,
			Inet4Address:             []netip.Prefix{netip.MustParsePrefix("10.0.0.1/24")},
			Inet6Address:             []netip.Prefix{netip.MustParsePrefix("fd00::1/64")},
			Inet4RouteExcludeAddress: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
			Inet6RouteExcludeAddress: []netip.Prefix{netip.MustParsePrefix("::/0")},
		}
		require.Empty(t, testAutoRouteRanges(t, "windows", options))
	})
	t.Run("explicit route lists still subtract exclusions", func(t *testing.T) {
		options := &Options{
			AutoRoute:                true,
			Inet4Address:             []netip.Prefix{netip.MustParsePrefix("10.0.0.1/24")},
			Inet6Address:             []netip.Prefix{netip.MustParsePrefix("fd00::1/64")},
			Inet4RouteAddress:        []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")},
			Inet4RouteExcludeAddress: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/9")},
			Inet6RouteAddress:        []netip.Prefix{netip.MustParsePrefix("2001:db8::/32")},
			Inet6RouteExcludeAddress: []netip.Prefix{netip.MustParsePrefix("2001:db8::/33")},
		}
		require.ElementsMatch(t, []netip.Prefix{
			netip.MustParsePrefix("10.128.0.0/9"),
			netip.MustParsePrefix("2001:db8:8000::/33"),
		}, testAutoRouteRanges(t, "windows", options))
	})
}

//go:build linux && !android

package tun

import (
	"net"
	"os/exec"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/netlink"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/logger"
	"github.com/stretchr/testify/require"

	"golang.org/x/sys/unix"
)

// The live half of the R15/R11 assertions. They run inside a private network namespace (see
// evidence-B2-2/scripts/05-netns-monitor.sh): the counters and the routing table they read contain
// only what they built, so "no update" is not a statement about a busy host's traffic.
//
//	SING_TUN_NETNS_TEST=1 ip netns exec b22mon ./b22-tun.test -test.run TestNetns -test.v

func requireDummyLink(t *testing.T, name string) *netlink.Dummy {
	t.Helper()
	link := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name}}
	err := netlink.LinkAdd(link)
	if err != nil {
		existing, getErr := netlink.LinkByName(name)
		require.NoError(t, getErr, "add dummy link: %v", err)
		require.NoError(t, netlink.LinkDel(existing))
		require.NoError(t, netlink.LinkAdd(link))
	}
	t.Cleanup(func() {
		_ = netlink.LinkDel(link)
	})
	require.NoError(t, netlink.LinkSetUp(link))
	return link
}

// runIP runs an iproute2 command. Some shapes the contract needs - a blackhole default route, a
// multipath default route, a route with no Dst, Src or Gw - are refused by the netlink library's
// own validation, and iproute2 expresses them directly.
func runIP(t *testing.T, args ...string) {
	t.Helper()
	command := exec.Command("ip", args...)
	output, err := command.CombinedOutput()
	require.NoError(t, err, "ip %v: %s", args, output)
}

// addPrefixRoutes adds both shapes a large routing table churns: device routes (scope link) and
// gateway routes (via an address on the same link). Neither can change the default interface.
func addPrefixRoutes(t *testing.T, link *netlink.Dummy, count int) {
	t.Helper()
	for index := range count {
		deviceDestination := &net.IPNet{IP: net.IPv4(10, 30, byte(index), 0), Mask: net.CIDRMask(24, 32)}
		err := netlink.RouteAdd(&netlink.Route{
			LinkIndex: link.Index,
			Scope:     netlink.SCOPE_LINK,
			Dst:       deviceDestination,
			Table:     unix.RT_TABLE_MAIN,
		})
		require.NoError(t, err, "add device route %d (%s) on link %d", index, deviceDestination.String(), link.Index)

		gatewayDestination := &net.IPNet{IP: net.IPv4(10, 40, byte(index), 0), Mask: net.CIDRMask(24, 32)}
		err = netlink.RouteAdd(&netlink.Route{
			LinkIndex: link.Index,
			Gw:        net.IPv4(10, 20, 0, 2),
			Dst:       gatewayDestination,
			Table:     unix.RT_TABLE_MAIN,
		})
		require.NoError(t, err, "add gateway route %d (%s)", index, gatewayDestination.String())
	}
}

func deletePrefixRoutes(t *testing.T, link *netlink.Dummy, count int) {
	t.Helper()
	for index := range count {
		err := netlink.RouteDel(&netlink.Route{
			LinkIndex: link.Index,
			Scope:     netlink.SCOPE_LINK,
			Dst:       &net.IPNet{IP: net.IPv4(10, 30, byte(index), 0), Mask: net.CIDRMask(24, 32)},
			Table:     unix.RT_TABLE_MAIN,
		})
		require.NoError(t, err)
		err = netlink.RouteDel(&netlink.Route{
			LinkIndex: link.Index,
			Gw:        net.IPv4(10, 20, 0, 2),
			Dst:       &net.IPNet{IP: net.IPv4(10, 40, byte(index), 0), Mask: net.CIDRMask(24, 32)},
			Table:     unix.RT_TABLE_MAIN,
		})
		require.NoError(t, err)
	}
}

// TestNetnsNetworkUpdateMonitorWakesOnlyForDefaultRoutes is R15's counter assertion: with a large
// number of prefix routes added and removed, the monitor must not wake at all; a default route
// appearing or disappearing must wake it exactly once per change.
func TestNetnsNetworkUpdateMonitorWakesOnlyForDefaultRoutes(t *testing.T) {
	requireNetnsTest(t)
	monitor, err := NewNetworkUpdateMonitor(logger.NOP())
	require.NoError(t, err)
	var updates atomic.Int64
	monitor.RegisterCallback(func() {
		updates.Add(1)
	})
	require.NoError(t, monitor.Start())
	t.Cleanup(func() {
		_ = monitor.Close()
	})
	// Creating the link after the monitor is subscribed is what makes the drain below meaningful:
	// the link creation and its up transition are updates, and they prove the socket is live.
	link := requireDummyLink(t, "b22mon")
	// The address makes 10.20.0.2 an on-link gateway for the gateway-route half of the churn.
	require.NoError(t, netlink.AddrAdd(link, &netlink.Addr{IPNet: &net.IPNet{IP: net.IPv4(10, 20, 0, 1), Mask: net.CIDRMask(16, 32)}}))
	require.Eventually(t, func() bool { return updates.Load() > 0 }, 5*time.Second, 20*time.Millisecond,
		"the link creation did not reach the monitor, so the measurement below would be vacuous")
	time.Sleep(1500 * time.Millisecond)
	before := updates.Load()

	const routeCount = 100
	addPrefixRoutes(t, link, routeCount)
	time.Sleep(1500 * time.Millisecond)
	require.Equal(t, before, updates.Load(),
		"%d device routes and %d gateway routes added woke the monitor %d time(s); a large routing "+
			"table churning cannot change the default interface, so every wake is a full environment "+
			"recompute for nothing",
		routeCount, routeCount, updates.Load()-before)

	deletePrefixRoutes(t, link, routeCount)
	time.Sleep(1500 * time.Millisecond)
	require.Equal(t, before, updates.Load(),
		"%d device routes and %d gateway routes deleted woke the monitor %d time(s)",
		routeCount, routeCount, updates.Load()-before)

	runIP(t, "route", "add", "default", "dev", link.Attrs().Name)
	require.Eventually(t, func() bool { return updates.Load() > before }, 5*time.Second, 20*time.Millisecond,
		"a default route appearing did not wake the monitor")
	afterDefault := updates.Load()

	runIP(t, "route", "del", "default", "dev", link.Attrs().Name)
	require.Eventually(t, func() bool { return updates.Load() > afterDefault }, 5*time.Second, 20*time.Millisecond,
		"a default route disappearing did not wake the monitor")
}

// TestNetnsDefaultInterfaceSkipsBlackholeAndMultipathDefaults is R11: a blackhole default route is
// not an egress path, and a multipath default route lists its candidates in the route instead of
// carrying one LinkIndex.
func TestNetnsDefaultInterfaceSkipsBlackholeAndMultipathDefaults(t *testing.T) {
	requireNetnsTest(t)
	link := requireDummyLink(t, "b22dflt")
	secondLink := requireDummyLink(t, "b22dfl2")
	require.NoError(t, netlink.AddrAdd(link, &netlink.Addr{IPNet: &net.IPNet{IP: net.IPv4(10, 77, 0, 1), Mask: net.CIDRMask(24, 32)}}))
	require.NoError(t, netlink.AddrAdd(secondLink, &netlink.Addr{IPNet: &net.IPNet{IP: net.IPv4(10, 78, 0, 1), Mask: net.CIDRMask(24, 32)}}))

	finder := control.NewDefaultInterfaceFinder()
	require.NoError(t, finder.Update())
	monitor, err := NewDefaultInterfaceMonitor(closeTestNetworkMonitor{}, logger.NOP(), DefaultInterfaceMonitorOptions{
		InterfaceFinder: finder,
	})
	require.NoError(t, err)
	m := monitor.(*defaultInterfaceMonitor)

	runIP(t, "route", "add", "blackhole", "default", "table", "main")
	require.NoError(t, finder.Update())
	require.ErrorIs(t, m.checkUpdate(), ErrNoRoute,
		"a host whose only default route is a blackhole has no egress interface, and the blackhole "+
			"route carries no link index to report")
	require.Nil(t, m.DefaultInterface())

	runIP(t, "route", "add", "default", "via", "10.77.0.2", "dev", link.Attrs().Name, "metric", "100")
	require.NoError(t, finder.Update())
	require.NoError(t, m.checkUpdate())
	require.NotNil(t, m.DefaultInterface())
	require.Equal(t, link.Attrs().Name, m.DefaultInterface().Name,
		"with a blackhole and a unicast default route the unicast one is the egress interface")
	runIP(t, "route", "del", "default", "via", "10.77.0.2", "dev", link.Attrs().Name)
	require.NoError(t, finder.Update())
	require.ErrorIs(t, m.checkUpdate(), ErrNoRoute,
		"with the unicast default gone the blackhole is all that is left, and it is not an egress path")

	// The metric keeps the multipath route distinct from the blackhole default above: IPv4 route
	// identity is (prefix, metric, table), so two default routes with the same metric collide
	// whatever their type.
	runIP(t, "route", "add", "default", "metric", "200", "nexthop", "via", "10.77.0.2", "dev", link.Attrs().Name, "weight", "1",
		"nexthop", "via", "10.78.0.2", "dev", secondLink.Attrs().Name, "weight", "2")
	require.NoError(t, finder.Update())
	require.NoError(t, m.checkUpdate())
	require.NotNil(t, m.DefaultInterface())
	require.Equal(t, link.Attrs().Name, m.DefaultInterface().Name,
		"a multipath default route's egress interface is its first live nexthop's")

	// The route carries no route-level LinkIndex - its candidates exist only in the nexthops - so
	// an implementation that reads route.LinkIndex has nothing to report here.
	routes, err := netlink.RouteListFiltered(netlink.FAMILY_V4, &netlink.Route{Table: unix.RT_TABLE_MAIN}, netlink.RT_FILTER_TABLE)
	require.NoError(t, err)
	var multipath *netlink.Route
	for index := range routes {
		if routes[index].Dst == nil && len(routes[index].MultiPath) > 1 {
			multipath = &routes[index]
			break
		}
	}
	require.NotNil(t, multipath, "the multipath default route was not listed")
	require.Equal(t, 0, multipath.LinkIndex,
		"precondition: a multipath default route carries no route-level link index")

	// The first candidate's interface goes down: the kernel keeps the route and marks that nexthop
	// dead, so the egress interface is now the second candidate.
	runIP(t, "link", "set", link.Attrs().Name, "down")
	require.NoError(t, finder.Update())
	require.NoError(t, m.checkUpdate())
	require.NotNil(t, m.DefaultInterface())
	require.Equal(t, secondLink.Attrs().Name, m.DefaultInterface().Name,
		"a dead nexthop must be skipped: the live candidate of the multipath default route is on "+
			"the second interface")

	require.NoError(t, netlink.LinkSetUp(link))
}

//go:build linux && !android

package tun

import (
	"github.com/sagernet/netlink"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"

	"golang.org/x/sys/unix"
)

// checkUpdate picks the interface the kernel would use for an internet destination.
//
// Only a unicast default route is a candidate (sing-tun R11). A blackhole or unreachable default
// route is a policy verdict, not an egress path: taking its LinkIndex reported an interface that
// cannot carry the traffic and, on a host with a blackhole default and a real one, the lookup also
// had to wonder which came first. A multipath default route lists its candidates in the route
// itself; the first one whose nexthop is not dead is the one the kernel would use. And the walk
// stops at the first candidate instead of materialising every route in the table, which is what
// made this cost grow with the routing table (R15's second half).
func (m *defaultInterfaceMonitor) checkUpdate() error {
	var linkIndex int
	err := netlink.RouteListFilteredIter(netlink.FAMILY_ALL, &netlink.Route{Table: unix.RT_TABLE_MAIN}, netlink.RT_FILTER_TABLE, func(route netlink.Route) bool {
		if route.Dst != nil || route.Type != unix.RTN_UNICAST {
			return true
		}
		if len(route.MultiPath) == 0 {
			linkIndex = route.LinkIndex
		} else if nexthop := common.Find(route.MultiPath, func(it *netlink.NexthopInfo) bool {
			return it.Flags&unix.RTNH_F_DEAD == 0
		}); nexthop != nil {
			linkIndex = nexthop.LinkIndex
		}
		return linkIndex == 0
	})
	if err != nil {
		return E.Cause(err, "list routes")
	}
	if linkIndex == 0 {
		return ErrNoRoute
	}

	link, err := netlink.LinkByIndex(linkIndex)
	if err != nil {
		return E.Cause(err, "find link by index")
	}

	newInterface, err := m.interfaceFinder.ByIndex(link.Attrs().Index)
	if err != nil {
		return E.Cause(err, "find updated interface: ", link.Attrs().Name)
	}
	changed, ok := m.publishDefaultInterface(newInterface)
	if !ok || !changed {
		return nil
	}
	m.emit(newInterface, 0)
	return nil
}

//go:build linux

package tun

import (
	"errors"
	"net"
	"net/netip"
	"slices"

	"github.com/sagernet/netlink"
	E "github.com/sagernet/sing/common/exceptions"
	"go4.org/netipx"
	"golang.org/x/sys/unix"
)

// These indirections are the Linux option-update backend. Production points at netlink; the
// pure-logic convergence tests replace them with an in-memory netlink model.
var (
	linuxLinkByName        = netlink.LinkByName
	linuxRuleList          = linuxRuleListOwned
	linuxRuleDel           = linuxRuleDelOwned
	linuxRuleAdd           = linuxRuleAddOwned
	linuxRouteAdd          = netlink.RouteAdd
	linuxRouteDel          = netlink.RouteDel
	linuxRouteListFiltered = netlink.RouteListFiltered
	linuxAddrAdd           = netlink.AddrAdd
	linuxAddrDel           = netlink.AddrDel
	linuxAddrList          = netlink.AddrList
)

func linuxAlreadyExists(err error) bool {
	return errors.Is(err, unix.EEXIST) || errors.Is(err, unix.EADDRINUSE)
}

func linuxMissing(err error) bool {
	return errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ESRCH) || errors.Is(err, unix.EADDRNOTAVAIL)
}

func linuxLinkAddress(prefix netip.Prefix) *netlink.Addr {
	address := &netlink.Addr{IPNet: prefixToIPNet(prefix)}
	if prefix.Addr().Is6() {
		// Linux briefly leaves even NOARP TUN addresses tentative and may select a source from another interface.
		address.Flags = unix.IFA_F_NODAD
	}
	return address
}

func linuxInstalledAddresses(tunLink netlink.Link) ([]netip.Prefix, error) {
	installed, err := linuxAddrList(tunLink, netlink.FAMILY_ALL)
	if err != nil {
		return nil, E.Cause(err, "list addresses")
	}
	prefixes := make([]netip.Prefix, 0, len(installed))
	for _, address := range installed {
		prefix, _ := netipx.FromStdIPNet(address.IPNet)
		prefixes = append(prefixes, prefix)
	}
	return prefixes, nil
}

// updateLinuxAddressesTracked is updateAddresses with an undo closure. Unlike a retry from a
// stale diff it records only what it actually installed, so a rollback never deletes an address
// that was already present externally.
type linuxAddressChanges struct {
	added   []netip.Prefix
	removed []netip.Prefix
	owner   uint8
}

func updateLinuxAddressesTracked(tunLink netlink.Link, previous, addresses []netip.Prefix) (func() error, error) {
	undo, _, err := updateLinuxAddressesTrackedChanges(tunLink, previous, addresses)
	return undo, err
}

// updateLinuxAddressesTrackedChanges is updateLinuxAddressesTracked plus the addresses whose
// kernel route side effects belong to this address phase. Route rollback uses that list so it
// never deletes a route another writer installed concurrently while the update was in flight.
func updateLinuxAddressesTrackedChanges(tunLink netlink.Link, previous, addresses []netip.Prefix) (func() error, linuxAddressChanges, error) {
	restoreAddresses := append([]netip.Prefix(nil), previous...)
	var removed, added []netip.Prefix
	changes := func() linuxAddressChanges {
		return linuxAddressChanges{added: added, removed: removed}
	}
	undo := func() error {
		var errs error
		for _, address := range added {
			err := linuxAddrDel(tunLink, &netlink.Addr{IPNet: prefixToIPNet(address)})
			if err != nil && !linuxMissing(err) {
				errs = E.Errors(errs, E.Cause(err, "rollback delete address ", address))
			}
		}
		installed, err := linuxInstalledAddresses(tunLink)
		if err != nil {
			return E.Errors(errs, err)
		}
		for _, address := range restoreAddresses {
			if slices.Contains(installed, address) {
				continue
			}
			err = linuxAddrAdd(tunLink, linuxLinkAddress(address))
			if err != nil && !linuxAlreadyExists(err) {
				errs = E.Errors(errs, E.Cause(err, "rollback add address ", address))
			}
		}
		return errs
	}

	for _, address := range difference(previous, addresses) {
		err := linuxAddrDel(tunLink, &netlink.Addr{IPNet: prefixToIPNet(address)})
		if err != nil {
			if linuxMissing(err) {
				continue
			}
			return undo, changes(), E.Cause(err, "delete address ", address)
		}
		removed = append(removed, address)
	}
	currentPrevious := previous
	if len(removed) > 0 && len(addresses) > 0 {
		// Linux can remove secondary IPv4 addresses together with the primary address of a subnet.
		installed, err := linuxInstalledAddresses(tunLink)
		if err != nil {
			return undo, changes(), err
		}
		currentPrevious = installed
	}
	for _, address := range difference(addresses, currentPrevious) {
		err := linuxAddrAdd(tunLink, linuxLinkAddress(address))
		if err != nil {
			if linuxAlreadyExists(err) {
				continue
			}
			return undo, changes(), E.Cause(err, "add address ", address)
		}
		added = append(added, address)
	}
	return undo, changes(), nil
}

// addLinuxRule is the single-rule half of addRules with an explicit "was it actually added"
// answer for the update transaction.
func addLinuxRule(rule *netlink.Rule, owner uint8) (bool, error) {
	if rule.Priority < 0 {
		rule.Priority = nextIndex6()
	}
	err := linuxRuleAdd(rule, owner)
	if err != nil {
		if rule.Type == unix.FR_ACT_UNREACHABLE && errors.Is(err, unix.EAFNOSUPPORT) {
			socketFd, socketErr := unix.Socket(rule.Family, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
			if socketErr == nil {
				unix.Close(socketFd)
			} else if errors.Is(socketErr, unix.EAFNOSUPPORT) {
				return false, nil
			}
		}
		return false, err
	}
	// A kernel before Linux 4.10 accepts a rule carrying a uid range and silently drops the
	// range, which would send the excluded user's traffic through the tunnel instead of letting
	// the rule skip it. Read the rule back and refuse to run on such a kernel.
	if rule.UIDRange != nil {
		installedRules, listErr := netlink.RuleListFiltered(rule.Family, &netlink.Rule{Priority: rule.Priority}, netlink.RT_FILTER_PRIORITY)
		if listErr != nil {
			return true, E.Cause(listErr, "read back the installed uid range rule")
		}
		if !slices.ContainsFunc(installedRules, func(it netlink.Rule) bool {
			return it.UIDRange != nil
		}) {
			return true, E.New("uid range rules are not supported by the kernel (Linux 4.10 or later is required)")
		}
	}
	return true, nil
}

// linuxRouteState is the full identity of one route as the kernel returned it. linuxRoute is the
// desired-route vocabulary used to compute option diffs; this richer state is what an implicit
// side effect (adding/removing an address makes the kernel add/remove connected and local routes,
// and may drop policy-table routes when the last IPv4 address goes away) has to restore exactly.
type linuxRouteState struct {
	destination netip.Prefix
	gateway     netip.Addr
	source      netip.Prefix
	linkIndex   int
	table       int
	family      int
	protocol    netlink.RouteProtocol
	scope       netlink.Scope
	routeType   int
	flags       int
	priority    int
	mtu         int
	tos         int
}

func linuxRouteStateFromNetlink(route netlink.Route) linuxRouteState {
	var destination netip.Prefix
	if route.Dst == nil {
		destination, _ = netipx.FromStdIPNet(defaultDestination(route.Family))
	} else {
		destination, _ = netipx.FromStdIPNet(route.Dst)
	}
	gateway, _ := netipx.FromStdIP(route.Gw)
	var source netip.Prefix
	if route.Src != nil {
		source, _ = netipx.FromStdIPNet(route.Src)
	}
	return linuxRouteState{
		destination: destination,
		gateway:     gateway,
		source:      source,
		linkIndex:   route.LinkIndex,
		table:       route.Table,
		family:      route.Family,
		protocol:    route.Protocol,
		scope:       route.Scope,
		routeType:   route.Type,
		flags:       route.Flags,
		priority:    route.Priority,
		mtu:         route.MTU,
		tos:         route.Tos,
	}
}

func (s linuxRouteState) netlinkRoute() *netlink.Route {
	route := &netlink.Route{
		Dst:       prefixToIPNet(s.destination),
		LinkIndex: s.linkIndex,
		Table:     s.table,
		Family:    s.family,
		Protocol:  s.protocol,
		Scope:     s.scope,
		Type:      s.routeType,
		Flags:     s.flags,
		Priority:  s.priority,
		MTU:       s.mtu,
		Tos:       s.tos,
	}
	if s.gateway.IsValid() {
		route.Gw = s.gateway.AsSlice()
	}
	if s.source.IsValid() {
		route.Src = prefixToIPNet(s.source)
	}
	return route
}

const (
	linuxMainRouteTable  = 254
	linuxLocalRouteTable = 255
)

func linuxRouteStateTables(previous, next Options) []int {
	var tables []int
	for _, table := range []int{
		previous.IPRoute2TableIndex,
		next.IPRoute2TableIndex,
		linuxMainRouteTable,
		linuxLocalRouteTable,
	} {
		if table > 0 && !slices.Contains(tables, table) {
			tables = append(tables, table)
		}
	}
	return tables
}

func linuxSnapshotLinkRoutes(tunLink netlink.Link, tables []int) ([]linuxRouteState, error) {
	linkIndex := tunLink.Attrs().Index
	var states []linuxRouteState
	for _, table := range tables {
		filter := &netlink.Route{LinkIndex: linkIndex, Table: table}
		routes, err := linuxRouteListFiltered(netlink.FAMILY_ALL, filter, netlink.RT_FILTER_TABLE|netlink.RT_FILTER_OIF)
		if err != nil {
			return nil, E.Cause(err, "list route states")
		}
		for _, route := range routes {
			state := linuxRouteStateFromNetlink(route)
			if !slices.Contains(states, state) {
				states = append(states, state)
			}
		}
	}
	return states, nil
}

// restoreLinuxLinkRoutes restores only the kernel-generated route side effects attributable to
// the address changes that actually happened in this transaction. The optional changes argument
// is always supplied by the update path; omitting it preserves the legacy whole-snapshot helper
// behaviour used by the direct unit test.
func restoreLinuxLinkRoutes(tunLink netlink.Link, snapshot []linuxRouteState, tables []int, scopedChanges ...linuxAddressChanges) error {
	linkIndex := tunLink.Attrs().Index
	unrestricted := len(scopedChanges) == 0
	var changes linuxAddressChanges
	if !unrestricted {
		changes = scopedChanges[0]
	}
	current, err := linuxSnapshotLinkRoutes(tunLink, tables)
	if err != nil {
		return err
	}
	var errs error
	for _, state := range current {
		if slices.Contains(snapshot, state) {
			continue
		}
		if !unrestricted && !linuxImplicitRouteForAddedAddresses(state, linkIndex, changes.added) {
			continue
		}
		if deleteErr := linuxRouteDel(state.netlinkRoute()); deleteErr != nil && !linuxMissing(deleteErr) {
			errs = E.Errors(errs, E.Cause(deleteErr, "rollback delete implicit route ", state.destination))
		}
	}
	current, err = linuxSnapshotLinkRoutes(tunLink, tables)
	if err != nil {
		return E.Errors(errs, err)
	}
	for _, state := range snapshot {
		if slices.Contains(current, state) {
			continue
		}
		if !unrestricted && !linuxMissingRouteDependsOnRemovedAddresses(state, linkIndex, changes.removed) &&
			!linuxOwnedPolicyRouteForChanges(state, linkIndex, changes.owner) {
			continue
		}
		if addErr := linuxRouteAdd(state.netlinkRoute()); addErr != nil && !linuxAlreadyExists(addErr) {
			errs = E.Errors(errs, E.Cause(addErr, "rollback restore implicit route ", state.destination))
		}
	}
	return errs
}

// linuxImplicitRouteForAddress matches the exact routes the Linux kernel creates for an address:
// the connected prefix in main, the host/local route in local, and (IPv4) the broadcast route in
// local. Protocol kernel plus the family-specific table/scope/type, the address as prefsrc, and
// the changed address prefix distinguish them from TUN-owned policy routes and from routes
// installed by another manager during the same window.
func linuxImplicitRouteForAddress(state linuxRouteState, linkIndex int, address netip.Prefix) bool {
	if state.linkIndex != linkIndex || int(state.protocol) != unix.RTPROT_KERNEL {
		return false
	}
	if state.gateway.IsValid() && !state.gateway.IsUnspecified() {
		return false
	}
	if state.source.IsValid() && state.source.Addr() != address.Addr() {
		return false
	}
	host := netip.PrefixFrom(address.Addr(), address.Addr().BitLen())
	if state.table == linuxMainRouteTable && state.destination == address.Masked() {
		if int(state.routeType) != unix.RTN_UNICAST {
			return false
		}
		if address.Addr().Is4() {
			return int(state.scope) == unix.RT_SCOPE_LINK
		}
		return int(state.scope) == unix.RT_SCOPE_UNIVERSE
	}
	if state.table == linuxLocalRouteTable && state.destination == host {
		if int(state.routeType) != unix.RTN_LOCAL {
			return false
		}
		if address.Addr().Is4() {
			return int(state.scope) == unix.RT_SCOPE_HOST
		}
		return int(state.scope) == unix.RT_SCOPE_UNIVERSE
	}
	if address.Addr().Is4() && address.Bits() < 31 && state.table == linuxLocalRouteTable {
		mask := net.CIDRMask(address.Bits(), 32)
		addressBytes := address.Addr().As4()
		for index := range addressBytes {
			addressBytes[index] |= ^mask[index]
		}
		broadcast := netip.AddrFrom4(addressBytes)
		if state.destination == netip.PrefixFrom(broadcast, 32) &&
			int(state.routeType) == unix.RTN_BROADCAST &&
			int(state.scope) == unix.RT_SCOPE_LINK {
			return true
		}
	}
	return false
}

func linuxImplicitRouteForAddedAddresses(state linuxRouteState, linkIndex int, added []netip.Prefix) bool {
	for _, address := range added {
		if linuxImplicitRouteForAddress(state, linkIndex, address) {
			return true
		}
	}
	return false
}

// linuxMissingRouteDependsOnRemovedAddresses matches snapshot routes which the address removal
// could actually have dropped: kernel implicit routes for the removed address, or policy routes
// whose gateway/source lived in the removed prefix (for example the TUN's default route via the
// removed subnet's gateway, dropped when the last IPv4 address left the interface).
func linuxMissingRouteDependsOnRemovedAddresses(state linuxRouteState, linkIndex int, removed []netip.Prefix) bool {
	for _, address := range removed {
		if linuxImplicitRouteForAddress(state, linkIndex, address) {
			return true
		}
		masked := address.Masked()
		if state.linkIndex != linkIndex {
			continue
		}
		if state.gateway.IsValid() && !state.gateway.IsUnspecified() &&
			(state.gateway == address.Addr() || masked.Contains(state.gateway)) {
			return true
		}
		if state.source.IsValid() && !state.source.Addr().IsUnspecified() &&
			(state.source.Addr() == address.Addr() || masked.Contains(state.source.Addr())) {
			return true
		}
	}
	return false
}

// An owned policy route can be on-link (no gateway and no source beyond the interface address).
// Removing the interface's last IPv4 address makes the kernel drop it even though neither its
// gateway nor source points into the removed prefix. The FRA_PROTOCOL owner tag is the ownership
// evidence: the tag is reserved for this TUN and is not shared with other managers.
func linuxOwnedPolicyRouteForChanges(state linuxRouteState, linkIndex int, owner uint8) bool {
	return owner != 0 && state.linkIndex == linkIndex && uint8(state.protocol) == owner
}

// applyLinuxOptionsUpdate applies one complete old -> next transition transactionally. Every
// successful mutation registers its inverse before the next step can fail; a failure runs them
// all and returns the original cause (joined with any rollback errors), leaving the previous
// options cache accurate for a same-value retry. Additions/removals treat the already-there and
// already-gone cases idempotently, so replay after a failed rollback also converges.
func applyLinuxOptionsUpdate(tunLink netlink.Link, previous, next Options, owner uint8) error {
	oldAddresses := slices.Concat(previous.Inet4Address, previous.Inet6Address)
	addresses := slices.Concat(next.Inet4Address, next.Inet6Address)
	oldRoutes, err := previous.routes(tunLink)
	if err != nil {
		return err
	}
	routes, err := next.routes(tunLink)
	if err != nil {
		return err
	}
	oldRules, rules := previous.rules(), next.rules()
	var undo optionUpdateUndo

	for index, rule := range ruleDifference(oldRules, rules) {
		err = linuxRuleDel(rule, owner)
		if err != nil {
			if linuxMissing(err) {
				continue
			}
			return undo.rollback(E.Cause(err, "delete rule ", index))
		}
		removed := rule
		undo.push(func() error {
			if restoreErr := linuxRuleAdd(removed, owner); restoreErr != nil && !linuxAlreadyExists(restoreErr) {
				return E.Cause(restoreErr, "restore rule")
			}
			return nil
		})
	}
	// A route with the desired key can pre-exist (another program installed it, or an earlier
	// owner left it). Start treats that as an error and leaves it in place; the update
	// transaction must do the same instead of deleting an entry it did not create.
	ownedRoutes, err := installedOwnedRoutes(tunLink.Attrs().Index, previous.IPRoute2TableIndex, owner)
	if err != nil {
		return undo.rollback(E.Cause(err, "list owned routes"))
	}
	for _, route := range difference(oldRoutes, routes) {
		if !slices.Contains(ownedRoutes, route) {
			continue
		}
		err = linuxRouteDel(route.netlinkRouteOwned(owner))
		if err != nil {
			if linuxMissing(err) {
				continue
			}
			return undo.rollback(E.Cause(err, "delete route ", route.destination))
		}
		removed := route
		undo.push(func() error {
			if restoreErr := linuxRouteAdd(removed.netlinkRouteOwned(owner)); restoreErr != nil && !linuxAlreadyExists(restoreErr) {
				return E.Cause(restoreErr, "restore route ", removed.destination)
			}
			return nil
		})
	}

	routeStateTables := linuxRouteStateTables(previous, next)
	routesBeforeAddress, err := linuxSnapshotLinkRoutes(tunLink, routeStateTables)
	if err != nil {
		return undo.rollback(err)
	}
	var addressUndo func() error
	var addressChanges linuxAddressChanges
	restoreAddressPhase := func() error {
		var errs error
		if addressUndo != nil {
			errs = E.Errors(errs, addressUndo())
		}
		errs = E.Errors(errs, restoreLinuxLinkRoutes(tunLink, routesBeforeAddress, routeStateTables, addressChanges))
		return errs
	}
	var changes linuxAddressChanges
	addressUndo, changes, err = updateLinuxAddressesTrackedChanges(tunLink, oldAddresses, addresses)
	changes.owner = owner
	addressChanges = changes
	if err != nil {
		if restoreErr := restoreAddressPhase(); restoreErr != nil {
			return undo.rollback(E.Errors(err, restoreErr))
		}
		return undo.rollback(err)
	}
	undo.push(restoreAddressPhase)
	if !slices.Equal(oldAddresses, addresses) {
		// Address replacement can drop the interface's routes, including those in policy routing
		// tables. Re-read the actual table list before adding what the target is missing.
		oldRoutes, err = installedRoutes(tunLink, next.IPRoute2TableIndex)
		if err != nil {
			return undo.rollback(err)
		}
	}
	for _, route := range difference(routes, oldRoutes) {
		err = linuxRouteAdd(route.netlinkRouteOwned(owner))
		if err != nil {
			if linuxAlreadyExists(err) {
				continue
			}
			return undo.rollback(E.Cause(err, "add route ", route.destination))
		}
		added := route
		undo.push(func() error {
			if restoreErr := linuxRouteDel(added.netlinkRouteOwned(owner)); restoreErr != nil && !linuxMissing(restoreErr) {
				return E.Cause(restoreErr, "rollback delete route ", added.destination)
			}
			return nil
		})
	}
	for index, rule := range ruleDifference(rules, oldRules) {
		added, addErr := addLinuxRule(rule, owner)
		if added {
			addedRule := rule
			undo.push(func() error {
				if restoreErr := linuxRuleDel(addedRule, owner); restoreErr != nil && !linuxMissing(restoreErr) {
					return E.Cause(restoreErr, "rollback delete rule")
				}
				return nil
			})
		}
		if addErr != nil {
			return undo.rollback(E.Cause(addErr, "add rule ", index, "/", len(rules)))
		}
	}
	return nil
}

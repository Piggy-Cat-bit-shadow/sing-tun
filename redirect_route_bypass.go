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

func (r *autoRedirect) setupBypassRoute(addresses routeAddresses) {
	if !r.hasAddressFilter() {
		return
	}
	r.bypassRouteAccess.Lock()
	defer r.bypassRouteAccess.Unlock()
	r.bypassRouteTableIndex = chooseRouteTableIndex(r.tunOptions.IPRoute2TableIndex, r.redirectRouteTableIndex, r.tproxyRouteTableIndex)
	r.bypassAddresses = addresses
	err := r.rebuildBypassRouteLocked()
	if err != nil {
		r.cleanupBypassRouteLocked()
		r.logger.Warn("address set destinations keep their pre-match bypass: setup bypass route: ", err)
		return
	}
	r.bypassRouteActive = true
}

func (r *autoRedirect) updateBypassRoute() error {
	r.bypassRouteAccess.Lock()
	defer r.bypassRouteAccess.Unlock()
	if !r.bypassRouteActive {
		return nil
	}
	return r.rebuildBypassRouteLocked()
}

func (r *autoRedirect) updateBypassRouteAddresses(addresses routeAddresses) error {
	r.bypassRouteAccess.Lock()
	defer r.bypassRouteAccess.Unlock()
	if !r.bypassRouteActive {
		return nil
	}
	r.bypassAddresses = addresses
	return r.rebuildBypassRouteLocked()
}

func (r *autoRedirect) cleanupBypassRoute() {
	r.bypassRouteAccess.Lock()
	defer r.bypassRouteAccess.Unlock()
	r.bypassRouteActive = false
	r.cleanupBypassRouteLocked()
}

func (r *autoRedirect) cleanupBypassRouteLocked() {
	for _, rule := range r.bypassInstalledRules {
		_ = netlink.RuleDel(rule)
	}
	r.bypassInstalledRules = nil
	for index := range r.bypassInstalledRoutes {
		route := r.bypassInstalledRoutes[index]
		_ = netlink.RouteDel(&route)
	}
	r.bypassInstalledRoutes = nil
	r.bypassRouteTableIndex = 0
	r.bypassRouteDportUnsupported = false
}

func (r *autoRedirect) rebuildBypassRouteLocked() error {
	for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
		if family == unix.AF_INET && !r.enableIPv4 || family == unix.AF_INET6 && !r.enableIPv6 {
			continue
		}
		err := r.rebuildBypassRouteFamilyLocked(family)
		if err != nil {
			return err
		}
	}
	return nil
}

func (r *autoRedirect) rebuildBypassRouteFamilyLocked(family int) error {
	tunPrefixes := r.tunOptions.Inet4Address
	include := r.bypassAddresses.include4
	exclude := r.bypassAddresses.exclude4
	if family == unix.AF_INET6 {
		tunPrefixes = r.tunOptions.Inet6Address
		include = r.bypassAddresses.include6
		exclude = r.bypassAddresses.exclude6
	}
	set, err := bypassAddressSet(family, include, exclude, tunPrefixes)
	if err != nil {
		return E.Cause(err, "build bypass address set")
	}
	ruleList, err := netlink.RuleList(family)
	if err != nil {
		return E.Cause(err, "list rules")
	}
	if len(set.Ranges()) == 0 {
		return E.Errors(
			r.removeInstalledBypassRoutesLocked(family),
			r.removeInstalledBypassRulesLocked(family),
		)
	}
	sources := r.bypassRouteSources(family, ruleList)
	// netd rebuilds its rules and tables asynchronously after a network
	// change, so an update can observe them half-built; the repopulated
	// tables generate route events that schedule another rebuild.
	if len(sources) == 0 {
		r.logger.Debug("bypass route family ", family, ": no source tables, keeping current routes")
		return nil
	}
	routes, err := buildBypassRoutes(family, set, sources, r.bypassRouteTableIndex)
	if err != nil {
		return E.Cause(err, "build bypass routes")
	}
	if len(routes) == 0 {
		r.logger.Debug("bypass route family ", family, ": no routes built from ", len(sources), " sources, keeping current routes")
		return nil
	}
	changed, err := r.reconcileBypassRoutesLocked(family, routes)
	if err != nil {
		return err
	}
	if changed > 0 {
		r.logger.Debug("bypass route family ", family, ": ", changed, " of ", len(routes), " routes changed, from ", len(sources), " sources")
	}
	return r.reconcileBypassRouteRuleLocked(family, ruleList)
}

func (r *autoRedirect) reconcileBypassRouteRuleLocked(family int, ruleList []netlink.Rule) error {
	desired := r.bypassRouteRule(family)
	var otherFamilyRules, installedRules []*netlink.Rule
	for _, installed := range r.bypassInstalledRules {
		if installed.Family == family {
			installedRules = append(installedRules, installed)
		} else {
			otherFamilyRules = append(otherFamilyRules, installed)
		}
	}
	desiredExists := false
	for index := range ruleList {
		current := &ruleList[index]
		if current.Table != r.bypassRouteTableIndex {
			continue
		}
		if bypassRouteRuleMatches(current, desired) {
			desiredExists = true
			break
		}
	}
	var (
		keptRules []*netlink.Rule
		errs      error
	)
	for _, installed := range installedRules {
		if !bypassRulePresent(ruleList, installed) {
			// Removed outside this instance; no longer ours to track or delete.
			continue
		}
		if desiredExists && bypassRouteRuleMatches(installed, desired) {
			keptRules = append(keptRules, installed)
			continue
		}
		if err := netlink.RuleDel(installed); err != nil && !bypassOwnershipMissing(err) {
			errs = E.Errors(errs, E.Cause(err, "delete old bypass rule"))
			keptRules = append(keptRules, installed)
		}
	}
	if desiredExists {
		// A matching rule was already present. It is kept whether or not this instance added it;
		// only a rule created here is recorded for later deletion.
		r.bypassInstalledRules = append(otherFamilyRules, keptRules...)
		return errs
	}
	if err := netlink.RuleAdd(desired); err != nil {
		r.bypassInstalledRules = append(otherFamilyRules, keptRules...)
		if E.IsMulti(err, unix.EEXIST) {
			// A concurrent identical rule appeared between list and add. It was not added by us.
			return errs
		}
		return E.Errors(errs, E.Cause(err, "add bypass rule"))
	}
	r.bypassInstalledRules = append(otherFamilyRules, keptRules...)
	r.bypassInstalledRules = append(r.bypassInstalledRules, desired)
	if desired.Dport == nil {
		return errs
	}
	// Kernels before 4.17 skip the unknown FRA_DPORT_RANGE attribute but keep
	// the invert flag, leaving a rule that never matches. Verify the rule we just added; never
	// infer that every Dport-less rule in the table came from this add.
	currentAfter, err := netlink.RuleListFiltered(family, &netlink.Rule{Table: r.bypassRouteTableIndex}, netlink.RT_FILTER_TABLE)
	if err != nil {
		return E.Errors(errs, E.Cause(err, "list bypass rules after add"))
	}
	for index := range currentAfter {
		if bypassRouteRuleMatches(&currentAfter[index], desired) {
			return errs
		}
	}
	var addedWithoutDport *netlink.Rule
	for index := range currentAfter {
		current := &currentAfter[index]
		if current.Dport != nil || !bypassRuleSameBase(current, desired) {
			continue
		}
		if bypassRulePresent(ruleList, current) {
			continue
		}
		addedWithoutDport = current
		break
	}
	if addedWithoutDport == nil {
		// The rule vanished or the table changed under us; leave all foreign rules untouched.
		return errs
	}
	if err = netlink.RuleDel(addedWithoutDport); err != nil && !bypassOwnershipMissing(err) {
		// Track the actual rule so cleanup can retry removing what we just created.
		r.bypassInstalledRules[len(r.bypassInstalledRules)-1] = addedWithoutDport
		return E.Errors(errs, E.Cause(err, "delete bypass rule without destination port support"))
	}
	r.bypassInstalledRules = r.bypassInstalledRules[:len(r.bypassInstalledRules)-1]
	r.bypassRouteDportUnsupported = true
	r.logger.Warn("bypass rule: destination port match unsupported by kernel, DNS queries to bypassed addresses skip hijack")
	fallback := r.bypassRouteRule(family)
	if err = netlink.RuleAdd(fallback); err != nil {
		if E.IsMulti(err, unix.EEXIST) {
			return errs
		}
		return E.Errors(errs, E.Cause(err, "add bypass rule without destination port"))
	}
	r.bypassInstalledRules = append(r.bypassInstalledRules, fallback)
	return errs
}

func bypassOwnershipMissing(err error) bool {
	return errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ESRCH)
}

func bypassRouteRuleMatches(left *netlink.Rule, right *netlink.Rule) bool {
	return left != nil && right != nil && left.Table == right.Table && bypassRouteRuleEquals(left, right)
}

func bypassRuleSameBase(left *netlink.Rule, right *netlink.Rule) bool {
	return left != nil && right != nil &&
		left.Table == right.Table &&
		left.Priority == right.Priority &&
		left.Invert == right.Invert
}

func bypassRulePresent(ruleList []netlink.Rule, rule *netlink.Rule) bool {
	for index := range ruleList {
		if bypassRouteRuleMatches(&ruleList[index], rule) {
			return true
		}
	}
	return false
}

func bypassRouteRuleEquals(left *netlink.Rule, right *netlink.Rule) bool {
	if left.Priority != right.Priority || left.Invert != right.Invert {
		return false
	}
	if left.Dport == nil || right.Dport == nil {
		return left.Dport == right.Dport
	}
	return *left.Dport == *right.Dport
}

func (r *autoRedirect) reconcileBypassRoutesLocked(family int, desired []netlink.Route) (int, error) {
	current, err := netlink.RouteListFiltered(family, &netlink.Route{Table: r.bypassRouteTableIndex}, netlink.RT_FILTER_TABLE)
	if err != nil {
		return 0, E.Cause(err, "list bypass routes")
	}
	for index := range current {
		if current[index].Dst == nil {
			current[index].Dst = defaultDestination(family)
		}
	}
	normalized := make([]netlink.Route, len(desired))
	copy(normalized, desired)
	for index := range normalized {
		if normalized[index].Dst == nil {
			normalized[index].Dst = defaultDestination(family)
		}
		if normalized[index].Family == 0 {
			normalized[index].Family = family
		}
	}
	var otherFamilyRoutes, installedRoutes []netlink.Route
	for _, installed := range r.bypassInstalledRoutes {
		if bypassRouteFamilyOf(&installed) == family {
			installedRoutes = append(installedRoutes, installed)
		} else {
			otherFamilyRoutes = append(otherFamilyRoutes, installed)
		}
	}
	// Drop owned entries that disappeared outside this process (netd flushes are expected).
	var presentInstalled []netlink.Route
	for index := range installedRoutes {
		for currentIndex := range current {
			if bypassRouteSame(&installedRoutes[index], &current[currentIndex]) {
				presentInstalled = append(presentInstalled, installedRoutes[index])
				break
			}
		}
	}
	var (
		keptRoutes []netlink.Route
		changed    int
		errs       error
	)
	for index := range presentInstalled {
		installed := presentInstalled[index]
		isDesired := false
		for desiredIndex := range normalized {
			if bypassRouteSame(&installed, &normalized[desiredIndex]) {
				isDesired = true
				break
			}
		}
		if isDesired {
			keptRoutes = append(keptRoutes, installed)
			continue
		}
		if err = netlink.RouteDel(&installed); err != nil && !bypassOwnershipMissing(err) {
			errs = E.Errors(errs, E.Cause(err, "delete old bypass route ", installed.Dst))
			keptRoutes = append(keptRoutes, installed)
		} else {
			changed++
		}
	}
	survivors := append(otherFamilyRoutes, keptRoutes...)
	if changed > 0 {
		current, err = netlink.RouteListFiltered(family, &netlink.Route{Table: r.bypassRouteTableIndex}, netlink.RT_FILTER_TABLE)
		if err != nil {
			r.bypassInstalledRoutes = survivors
			return changed, E.Errors(errs, E.Cause(err, "list bypass routes after delete"))
		}
		for index := range current {
			if current[index].Dst == nil {
				current[index].Dst = defaultDestination(family)
			}
		}
	}
	for index := range normalized {
		desiredRoute := &normalized[index]
		owned := false
		for keptIndex := range keptRoutes {
			if bypassRouteSame(&keptRoutes[keptIndex], desiredRoute) {
				owned = true
				break
			}
		}
		if owned {
			continue
		}
		var existingSameDestination *netlink.Route
		for currentIndex := range current {
			if bypassRouteSameDestination(&current[currentIndex], desiredRoute) {
				existingSameDestination = &current[currentIndex]
				break
			}
		}
		if existingSameDestination != nil {
			if bypassRouteEquals(existingSameDestination, desiredRoute) {
				// An identical route was already present but was not installed by this instance.
				// Leave it untouched and do not claim ownership of it.
				continue
			}
			errs = E.Errors(errs, E.New("bypass route destination ", desiredRoute.Dst.String(), " is owned by an unrelated route"))
			continue
		}
		if err = netlink.RouteReplace(desiredRoute); err != nil {
			r.bypassInstalledRoutes = survivors
			return changed, E.Errors(errs, E.Cause(err, "add bypass route ", desiredRoute.Dst))
		}
		keptRoutes = append(keptRoutes, *desiredRoute)
		survivors = append(survivors, *desiredRoute)
		current = append(current, *desiredRoute)
		changed++
	}
	r.bypassInstalledRoutes = survivors
	return changed, errs
}

func bypassRouteFamilyOf(route *netlink.Route) int {
	if route.Family == unix.AF_INET || route.Family == unix.AF_INET6 {
		return route.Family
	}
	if route.Dst != nil {
		if route.Dst.IP.To4() != nil {
			return unix.AF_INET
		}
		return unix.AF_INET6
	}
	return 0
}

func bypassRouteSameDestination(left *netlink.Route, right *netlink.Route) bool {
	if left == nil || right == nil {
		return false
	}
	if left.Dst == nil || right.Dst == nil {
		return left.Dst == nil && right.Dst == nil
	}
	return left.Dst.String() == right.Dst.String()
}

func bypassRouteSame(left *netlink.Route, right *netlink.Route) bool {
	return bypassRouteSameDestination(left, right) && bypassRouteEquals(left, right)
}

func (r *autoRedirect) removeInstalledBypassRulesLocked(family int) error {
	var (
		remaining []*netlink.Rule
		errs      error
	)
	for _, installed := range r.bypassInstalledRules {
		if installed.Family != family {
			remaining = append(remaining, installed)
			continue
		}
		if err := netlink.RuleDel(installed); err != nil && !bypassOwnershipMissing(err) {
			remaining = append(remaining, installed)
			errs = E.Errors(errs, E.Cause(err, "delete installed bypass rule"))
		}
	}
	r.bypassInstalledRules = remaining
	return errs
}

func (r *autoRedirect) removeInstalledBypassRoutesLocked(family int) error {
	var (
		remaining []netlink.Route
		errs      error
	)
	for index := range r.bypassInstalledRoutes {
		installed := r.bypassInstalledRoutes[index]
		if bypassRouteFamilyOf(&installed) != family {
			remaining = append(remaining, installed)
			continue
		}
		if err := netlink.RouteDel(&installed); err != nil && !bypassOwnershipMissing(err) {
			remaining = append(remaining, installed)
			errs = E.Errors(errs, E.Cause(err, "delete installed bypass route ", installed.Dst))
		}
	}
	r.bypassInstalledRoutes = remaining
	return errs
}

func bypassRouteEquals(left *netlink.Route, right *netlink.Route) bool {
	return left.LinkIndex == right.LinkIndex &&
		left.Scope == right.Scope &&
		left.Priority == right.Priority &&
		left.Gw.Equal(right.Gw) &&
		routeSourceEquals(left.Src, right.Src)
}

func routeSourceEquals(left *net.IPNet, right *net.IPNet) bool {
	if left == nil || right == nil {
		return left == right
	}
	return left.IP.Equal(right.IP) && slices.Equal(left.Mask, right.Mask)
}

func (r *autoRedirect) bypassRouteRule(family int) *netlink.Rule {
	rule := netlink.NewRule()
	rule.Priority = r.androidVPNServiceRulePriority() + 2
	rule.Family = family
	rule.Table = r.bypassRouteTableIndex
	if !r.bypassRouteDportUnsupported && r.tunOptions.DNSModeOrDefault() == DNSModeHijack {
		dnsAddress := r.tunOptions.Inet4DNSAddress
		if family == unix.AF_INET6 {
			dnsAddress = r.tunOptions.Inet6DNSAddress
		}
		dnsServers, _ := dnsAddress()
		if len(dnsServers) > 0 {
			rule.Invert = true
			rule.Dport = netlink.NewRulePortRange(53, 53)
		}
	}
	return rule
}

func (r *autoRedirect) bypassRouteSources(family int, ruleList []netlink.Rule) []netlink.Route {
	tables := discoverAndroidVPNServiceTables(ruleList)
	sourceTables := slices.Concat(tables.localNetwork, tables.physical)
	var specificRoutes []netlink.Route
	var defaultRoutes []netlink.Route
	for _, sourceTable := range sourceTables {
		routes, listErr := netlink.RouteListFiltered(family, &netlink.Route{Table: sourceTable}, netlink.RT_FILTER_TABLE)
		if listErr != nil {
			continue
		}
		for _, route := range routes {
			if route.Type != 0 && route.Type != unix.RTN_UNICAST {
				continue
			}
			if routeDestination(family, route.Dst).Bits() == 0 {
				defaultRoutes = append(defaultRoutes, route)
			} else {
				specificRoutes = append(specificRoutes, route)
			}
		}
	}
	slices.SortStableFunc(specificRoutes, func(left netlink.Route, right netlink.Route) int {
		return routeDestination(family, right.Dst).Bits() - routeDestination(family, left.Dst).Bits()
	})
	return append(specificRoutes, defaultRoutes...)
}

func buildBypassRoutes(family int, set *netipx.IPSet, sources []netlink.Route, tableIndex int) ([]netlink.Route, error) {
	remaining := set
	var routes []netlink.Route
	for _, source := range sources {
		if len(remaining.Ranges()) == 0 {
			break
		}
		destination := routeDestination(family, source.Dst)
		if !destination.IsValid() {
			continue
		}
		part, err := intersectPrefix(remaining, destination)
		if err != nil {
			return nil, err
		}
		if len(part.Ranges()) == 0 {
			continue
		}
		for _, prefix := range part.Prefixes() {
			route := source
			route.Dst = prefixToIPNet(prefix)
			route.Table = tableIndex
			// NetworkStack IpClientLinkObserver imports every kernel and ra
			// route on the interface into LinkProperties regardless of table.
			route.Protocol = unix.RTPROT_STATIC
			routes = append(routes, route)
		}
		var remainingBuilder netipx.IPSetBuilder
		remainingBuilder.AddSet(remaining)
		remainingBuilder.RemoveSet(part)
		remaining, err = remainingBuilder.IPSet()
		if err != nil {
			return nil, err
		}
	}
	return routes, nil
}

func bypassAddressSet(family int, include []netip.Prefix, exclude []netip.Prefix, tunPrefixes []netip.Prefix) (*netipx.IPSet, error) {
	var builder netipx.IPSetBuilder
	if len(include) > 0 {
		builder.AddPrefix(unspecifiedPrefix(family))
		for _, prefix := range include {
			if prefixMatchesFamily(family, prefix) {
				builder.RemovePrefix(prefix)
			}
		}
	}
	for _, prefix := range exclude {
		if prefixMatchesFamily(family, prefix) {
			builder.AddPrefix(prefix)
		}
	}
	for _, prefix := range tunPrefixes {
		builder.RemovePrefix(prefix.Masked())
	}
	return builder.IPSet()
}

func prefixMatchesFamily(family int, prefix netip.Prefix) bool {
	return (family == unix.AF_INET) == prefix.Addr().Is4()
}

func unspecifiedPrefix(family int) netip.Prefix {
	if family == unix.AF_INET {
		return netip.PrefixFrom(netip.IPv4Unspecified(), 0)
	}
	return netip.PrefixFrom(netip.IPv6Unspecified(), 0)
}

func intersectPrefix(set *netipx.IPSet, prefix netip.Prefix) (*netipx.IPSet, error) {
	var prefixBuilder netipx.IPSetBuilder
	prefixBuilder.AddPrefix(prefix)
	prefixSet, err := prefixBuilder.IPSet()
	if err != nil {
		return nil, err
	}
	var builder netipx.IPSetBuilder
	builder.AddSet(set)
	builder.Intersect(prefixSet)
	return builder.IPSet()
}

func routeDestination(family int, destination *net.IPNet) netip.Prefix {
	if destination == nil {
		return unspecifiedPrefix(family)
	}
	prefix, valid := netipx.FromStdIPNet(destination)
	if !valid {
		return netip.Prefix{}
	}
	return prefix
}

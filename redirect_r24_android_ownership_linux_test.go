//go:build linux && !android

package tun

import (
	"net/netip"
	"strconv"
	"strings"
	"testing"

	"github.com/sagernet/netlink"
	"github.com/sagernet/sing/common/logger"

	"golang.org/x/sys/unix"
)

func r24AddOwnershipProbeRule(t *testing.T, rule *netlink.Rule) {
	t.Helper()
	if err := netlink.RuleAdd(rule); err != nil {
		t.Fatalf("add ownership probe rule %+v: %v", rule, err)
	}
	t.Cleanup(func() { _ = netlink.RuleDel(rule) })
}

func r24AddOwnershipProbeRoute(t *testing.T, table int, destination string) {
	t.Helper()
	tableText := strconv.Itoa(table)
	netnsTestRun(t, "ip", "-4", "route", "add", "blackhole", destination, "table", tableText)
	t.Cleanup(func() {
		_ = netnsTestRunErr("ip", "-4", "route", "del", "blackhole", destination, "table", tableText)
	})
}

func r24RuleTables(t *testing.T, family int) map[int]int {
	t.Helper()
	rules, err := netlink.RuleList(family)
	if err != nil {
		t.Fatalf("list rules: %v", err)
	}
	tables := make(map[int]int)
	for _, rule := range rules {
		tables[rule.Table]++
	}
	return tables
}

func r24ForeignRouteStillPresent(t *testing.T, table int, destination string) bool {
	t.Helper()
	output := netnsTestRun(t, "ip", "-4", "route", "show", "table", strconv.Itoa(table))
	return strings.Contains(output, "blackhole "+destination)
}

// The Android bypass table cleanup must not treat everything in its randomly chosen table as
// owned. Before the fix it deleted every rule pointing at bypassRouteTableIndex and flushed the
// whole IPv4/IPv6 table, including foreign entries.
func TestR24AndroidBypassCleanupPreservesForeignTableEntries(t *testing.T) {
	requireNetnsTest(t)
	const table = 30930
	foreignRule := netlink.NewRule()
	foreignRule.Family = unix.AF_INET
	foreignRule.Priority = 12345
	foreignRule.Table = table
	foreignRule.IifName = "lo"
	r24AddOwnershipProbeRule(t, foreignRule)
	r24AddOwnershipProbeRoute(t, table, "203.0.113.0/24")
	if before := r24RuleTables(t, unix.AF_INET)[table]; before != 1 {
		t.Fatalf("precondition: foreign rule count in table %d = %d, want 1", table, before)
	}
	if !r24ForeignRouteStillPresent(t, table, "203.0.113.0/24") {
		t.Fatal("precondition: foreign route is absent")
	}

	redirect := &autoRedirect{
		tunOptions:            &Options{},
		logger:                logger.NOP(),
		bypassRouteTableIndex: table,
	}
	redirect.cleanupBypassRouteLocked()

	if got := r24RuleTables(t, unix.AF_INET)[table]; got != 1 {
		t.Errorf("Android bypass cleanup deleted a foreign rule in its table: remaining=%d\n%s", got, netnsTestRun(t, "ip", "-4", "rule", "show"))
	}
	if !r24ForeignRouteStillPresent(t, table, "203.0.113.0/24") {
		t.Errorf("Android bypass cleanup flushed a foreign route from its table:\n%s", netnsTestRun(t, "ip", "-4", "route", "show", "table", strconv.Itoa(table)))
	}
}

// A network update that computes an empty bypass set must remove only routes/rules this
// instance installed. Before the fix it deleted all table rules and flushRouteTableFamily.
func TestR24AndroidBypassEmptyRebuildPreservesForeignTableEntries(t *testing.T) {
	requireNetnsTest(t)
	const table = 30931
	foreignRule := netlink.NewRule()
	foreignRule.Family = unix.AF_INET
	foreignRule.Priority = 12346
	foreignRule.Table = table
	foreignRule.IifName = "lo"
	r24AddOwnershipProbeRule(t, foreignRule)
	r24AddOwnershipProbeRoute(t, table, "203.0.113.0/24")

	redirect := &autoRedirect{
		tunOptions:            &Options{},
		logger:                logger.NOP(),
		enableIPv4:            true,
		bypassRouteTableIndex: table,
		bypassAddresses:       routeAddresses{},
	}
	if err := redirect.rebuildBypassRouteFamilyLocked(unix.AF_INET); err != nil {
		t.Fatalf("rebuild empty bypass family: %v", err)
	}
	if got := r24RuleTables(t, unix.AF_INET)[table]; got != 1 {
		t.Errorf("Android bypass empty rebuild deleted a foreign rule in its table: remaining=%d", got)
	}
	if !r24ForeignRouteStillPresent(t, table, "203.0.113.0/24") {
		t.Errorf("Android bypass empty rebuild flushed a foreign route from its table:\n%s", netnsTestRun(t, "ip", "-4", "route", "show", "table", strconv.Itoa(table)))
	}
}

// Reconcile may add/replace keys that belong to this instance, but must not delete foreign routes
// (different destination) from the same bypass table. Cleanup afterwards may remove only the
// route this reconcile added.
func TestR24AndroidBypassRouteReconcilePreservesForeignRoute(t *testing.T) {
	requireNetnsTest(t)
	const table = 30932
	r24AddOwnershipProbeRoute(t, table, "198.51.100.0/24")
	loopback, err := netlink.LinkByName("lo")
	if err != nil {
		t.Fatalf("find lo: %v", err)
	}
	desired := netlink.Route{
		LinkIndex: loopback.Attrs().Index,
		Dst:       prefixToIPNet(netip.MustParsePrefix("203.0.113.0/24")),
		Table:     table,
		Family:    unix.AF_INET,
		Protocol:  unix.RTPROT_STATIC,
		Type:      unix.RTN_UNICAST,
		Scope:     netlink.SCOPE_LINK,
	}
	redirect := &autoRedirect{
		tunOptions:            &Options{},
		logger:                logger.NOP(),
		enableIPv4:            true,
		bypassRouteTableIndex: table,
	}
	changed, err := redirect.reconcileBypassRoutesLocked(unix.AF_INET, []netlink.Route{desired})
	if err != nil {
		t.Fatalf("reconcile bypass routes: %v", err)
	}
	if changed == 0 {
		t.Fatal("precondition: reconcile reported no change")
	}
	if !r24ForeignRouteStillPresent(t, table, "198.51.100.0/24") {
		t.Errorf("Android bypass route reconcile deleted a foreign route:\n%s", netnsTestRun(t, "ip", "-4", "route", "show", "table", strconv.Itoa(table)))
	}
	redirect.cleanupBypassRouteLocked()
	if !r24ForeignRouteStillPresent(t, table, "198.51.100.0/24") {
		t.Errorf("Android bypass cleanup after reconcile deleted a foreign route:\n%s", netnsTestRun(t, "ip", "-4", "route", "show", "table", strconv.Itoa(table)))
	}
	if strings.Contains(netnsTestRun(t, "ip", "-4", "route", "show", "table", strconv.Itoa(table)), "203.0.113.0/24") {
		t.Errorf("Android bypass cleanup did not remove the route it installed:\n%s", netnsTestRun(t, "ip", "-4", "route", "show", "table", strconv.Itoa(table)))
	}
}

// Reconcile of the bypass rule used to delete every other rule in the table. Keep the foreign
// rule, add the desired priority/androidVPNService+2 rule, then remove only the owned one.
func TestR24AndroidBypassRuleReconcilePreservesForeignRule(t *testing.T) {
	requireNetnsTest(t)
	const table = 30933
	foreignRule := netlink.NewRule()
	foreignRule.Family = unix.AF_INET
	foreignRule.Priority = 12347
	foreignRule.Table = table
	foreignRule.IifName = "lo"
	r24AddOwnershipProbeRule(t, foreignRule)
	redirect := &autoRedirect{
		tunOptions:            &Options{IPRoute2RuleIndex: 9000, DNSMode: DNSModeDisabled},
		logger:                logger.NOP(),
		enableIPv4:            true,
		bypassRouteTableIndex: table,
	}
	ruleList, err := netlink.RuleList(unix.AF_INET)
	if err != nil {
		t.Fatalf("list rules: %v", err)
	}
	if err = redirect.reconcileBypassRouteRuleLocked(unix.AF_INET, ruleList); err != nil {
		t.Fatalf("reconcile bypass rule: %v", err)
	}
	if got := r24RuleTables(t, unix.AF_INET)[table]; got != 2 {
		t.Errorf("Android bypass rule reconcile: rule count in table = %d, want 2 (foreign + owned)", got)
	}
	redirect.cleanupBypassRouteLocked()
	if got := r24RuleTables(t, unix.AF_INET)[table]; got != 1 {
		t.Errorf("Android bypass cleanup removed foreign rule(s): remaining count=%d, want 1\n%s", got, netnsTestRun(t, "ip", "-4", "rule", "show"))
	}
}

// Real Android-shaped source rules/routes fed through the full bypass rebuild: build routes from
// netd-style source table, install the DNS split bypass rule (Dport 53), preserve foreign entries
// in the bypass table, and remove only the installed entries on cleanup.
func TestR24AndroidBypassFullRebuildOwnsOnlyItsEntries(t *testing.T) {
	requireNetnsTest(t)
	const (
		tunName       = "r24byp"
		bypassTable   = 30935
		sourceTable   = 31000
		sourcePrio    = 32000
		foreignRuleNo = 12348
	)
	netnsTestTun(t, tunName)
	netnsTestRun(t, "ip", "-4", "route", "add", "203.0.113.0/24", "dev", "lo", "table", strconv.Itoa(sourceTable))
	t.Cleanup(func() {
		_ = netnsTestRunErr("ip", "-4", "route", "del", "203.0.113.0/24", "dev", "lo", "table", strconv.Itoa(sourceTable))
	})
	sourceRule := netlink.NewRule()
	sourceRule.Family = unix.AF_INET
	sourceRule.Priority = sourcePrio
	sourceRule.Mask = androidNetIDMask
	sourceRule.Table = sourceTable
	r24AddOwnershipProbeRule(t, sourceRule)
	foreignRule := netlink.NewRule()
	foreignRule.Family = unix.AF_INET
	foreignRule.Priority = foreignRuleNo
	foreignRule.Table = bypassTable
	foreignRule.IifName = "lo"
	r24AddOwnershipProbeRule(t, foreignRule)
	r24AddOwnershipProbeRoute(t, bypassTable, "198.51.100.0/24")
	options := &Options{
		Name:                   tunName,
		MTU:                    1500,
		Inet4Address:           []netip.Prefix{netip.MustParsePrefix("172.19.0.1/30")},
		AutoRedirectMarkMode:   true,
		AutoRedirectInputMark:  0x01000000,
		AutoRedirectOutputMark: 0x02000000,
		AutoRedirectResetMark:  0x04000000,
		AutoRedirectTProxyMark: 0x06000000,
		IPRoute2RuleIndex:      9000,
		AutoRedirectNFQueue:    100,
		DNSMode:                DNSModeHijack,
	}
	redirect := &autoRedirect{
		tunOptions:            options,
		logger:                logger.NOP(),
		enableIPv4:            true,
		bypassRouteTableIndex: bypassTable,
		bypassAddresses: routeAddresses{
			exclude4: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")},
		},
	}
	ruleList, err := netlink.RuleList(unix.AF_INET)
	if err != nil {
		t.Fatalf("list Android source rules: %v", err)
	}
	sources := redirect.bypassRouteSources(unix.AF_INET, ruleList)
	addressSet, err := bypassAddressSet(unix.AF_INET, nil, redirect.bypassAddresses.exclude4, options.Inet4Address)
	if err != nil {
		t.Fatalf("build Android bypass set: %v", err)
	}
	desiredRoutes, err := buildBypassRoutes(unix.AF_INET, addressSet, sources, bypassTable)
	if err != nil {
		t.Fatalf("build Android bypass routes: %v", err)
	}
	t.Logf("Android-shaped bypass sources=%+v desired=%+v", sources, desiredRoutes)
	if err := redirect.rebuildBypassRouteFamilyLocked(unix.AF_INET); err != nil {
		t.Fatalf("full Android bypass rebuild: %v", err)
	}
	if len(redirect.bypassInstalledRoutes) != 1 || len(redirect.bypassInstalledRules) != 1 {
		t.Fatalf("owned tracking after rebuild: routes=%d rules=%d, want 1/1", len(redirect.bypassInstalledRoutes), len(redirect.bypassInstalledRules))
	}
	tableText := strconv.Itoa(bypassTable)
	routes := netnsTestRun(t, "ip", "-4", "route", "show", "table", tableText)
	if !strings.Contains(routes, "203.0.113.0/24") || !r24ForeignRouteStillPresent(t, bypassTable, "198.51.100.0/24") {
		t.Errorf("full rebuild routes are not complete/ownership-scoped:\n%s", routes)
	}
	if got := r24RuleTables(t, unix.AF_INET)[bypassTable]; got != 2 {
		t.Errorf("full rebuild rule count in bypass table=%d, want 2 (foreign + owned)\n%s", got, netnsTestRun(t, "ip", "-4", "rule", "show"))
	}
	redirect.cleanupBypassRouteLocked()
	routes = netnsTestRun(t, "ip", "-4", "route", "show", "table", tableText)
	if strings.Contains(routes, "203.0.113.0/24") {
		t.Errorf("cleanup left the installed bypass route:\n%s", routes)
	}
	if !r24ForeignRouteStillPresent(t, bypassTable, "198.51.100.0/24") {
		t.Errorf("cleanup removed the foreign bypass route:\n%s", routes)
	}
	if got := r24RuleTables(t, unix.AF_INET)[bypassTable]; got != 1 {
		t.Errorf("cleanup rule count in bypass table=%d, want 1 (foreign)\n%s", got, netnsTestRun(t, "ip", "-4", "rule", "show"))
	}
}

// setupAndroidVPNServiceRules is the other Android-only ownership domain that guessed a stale
// rule from priority+mark. It used to delete a foreign priority-9000 mark-X rule even when that
// rule pointed to another table. Update/cleanup must likewise preserve it.
func TestR24AndroidVPNSetupPreservesUnownedRule(t *testing.T) {
	requireNetnsTest(t)
	const (
		tunName  = "r24vpn"
		priority = 9150
		table    = 30934
	)
	netnsTestTun(t, tunName)
	options := &Options{
		Name:                   tunName,
		MTU:                    1500,
		Inet4Address:           []netip.Prefix{netip.MustParsePrefix("172.19.0.1/30")},
		AutoRedirectMarkMode:   true,
		AutoRedirectInputMark:  0x01000000,
		AutoRedirectOutputMark: 0x02000000,
		AutoRedirectResetMark:  0x04000000,
		AutoRedirectTProxyMark: 0x06000000,
		IPRoute2RuleIndex:      priority,
		AutoRedirectNFQueue:    100,
		DNSMode:                DNSModeDisabled,
	}
	foreignRule := netlink.NewRule()
	foreignRule.Family = unix.AF_INET
	foreignRule.Priority = priority
	foreignRule.Mark = options.AutoRedirectInputMark
	foreignRule.MarkSet = true
	foreignRule.Mask = int(options.AutoRedirectInputMark | options.AutoRedirectOutputMark | options.AutoRedirectResetMark)
	foreignRule.Table = table
	foreignRule.IifName = "lo"
	r24AddOwnershipProbeRule(t, foreignRule)
	redirect := &autoRedirect{
		tunOptions:        options,
		logger:            logger.NOP(),
		enableIPv4:        true,
		androidVPNService: true,
	}
	redirect.androidMarkMask = options.AutoRedirectInputMark | options.AutoRedirectOutputMark | options.AutoRedirectResetMark
	if err := redirect.setupAndroidVPNServiceRules(); err != nil {
		t.Fatalf("setup Android VPN service rules: %v", err)
	}
	t.Cleanup(redirect.cleanupAndroidVPNServiceRules)
	if got := r24RuleTables(t, unix.AF_INET)[table]; got != 1 {
		t.Errorf("Android VPN setup deleted an unowned same-priority/same-mark rule in table %d: remaining=%d\n%s", table, got, netnsTestRun(t, "ip", "-4", "rule", "show"))
	}
	if len(redirect.androidVPNServiceRules) == 0 {
		t.Fatal("Android VPN setup did not record its own rules")
	}
	// Force the tracked update path to delete/replace the rule it installed; the foreign rule
	// must survive both update and final cleanup.
	options.AutoRedirectInputMark = 0x08000000
	redirect.androidMarkMask |= options.AutoRedirectInputMark
	if err := redirect.updateAndroidVPNServiceRules(); err != nil {
		t.Fatalf("update Android VPN service rules: %v", err)
	}
	if got := r24RuleTables(t, unix.AF_INET)[table]; got != 1 {
		t.Errorf("Android VPN update deleted the foreign rule: remaining=%d\n%s", got, netnsTestRun(t, "ip", "-4", "rule", "show"))
	}
	redirect.cleanupAndroidVPNServiceRules()
	if got := r24RuleTables(t, unix.AF_INET)[table]; got != 1 {
		t.Errorf("Android VPN cleanup deleted the foreign rule: remaining=%d\n%s", got, netnsTestRun(t, "ip", "-4", "rule", "show"))
	}
}

// A pre-existing rule that happens to exactly equal the rule discovery would install is not
// evidence that this instance added it. setup must leave it alone and must not claim it for close.
func TestR24AndroidVPNSetupDoesNotClaimIdenticalExistingRule(t *testing.T) {
	requireNetnsTest(t)
	const (
		tunName  = "r24vpni"
		priority = 9152
	)
	netnsTestTun(t, tunName)
	tunLink, err := netlink.LinkByName(tunName)
	if err != nil {
		t.Fatalf("find tun: %v", err)
	}
	options := &Options{
		Name:                   tunName,
		MTU:                    1500,
		Inet4Address:           []netip.Prefix{netip.MustParsePrefix("172.19.0.1/30")},
		AutoRedirectMarkMode:   true,
		AutoRedirectInputMark:  0x01000000,
		AutoRedirectOutputMark: 0x02000000,
		AutoRedirectResetMark:  0x04000000,
		AutoRedirectTProxyMark: 0x06000000,
		IPRoute2RuleIndex:      priority,
		AutoRedirectNFQueue:    100,
		DNSMode:                DNSModeDisabled,
	}
	redirect := &autoRedirect{
		tunOptions:        options,
		logger:            logger.NOP(),
		enableIPv4:        true,
		androidVPNService: true,
	}
	redirect.androidMarkMask = options.AutoRedirectInputMark | options.AutoRedirectOutputMark | options.AutoRedirectResetMark
	existing := netlink.NewRule()
	existing.Family = unix.AF_INET
	existing.Priority = priority
	existing.Mark = options.AutoRedirectInputMark
	existing.MarkSet = true
	existing.Mask = int(int32(redirect.androidMarkMask))
	existing.Table = tunLink.Attrs().Index + androidRouteTableOffsetFromIndex
	r24AddOwnershipProbeRule(t, existing)
	if err = redirect.setupAndroidVPNServiceRules(); err != nil {
		t.Fatalf("setup Android VPN service rules: %v", err)
	}
	t.Cleanup(redirect.cleanupAndroidVPNServiceRules)
	if len(redirect.androidVPNServiceRules) != 0 {
		t.Fatalf("setup claimed %d pre-existing identical rules it did not add", len(redirect.androidVPNServiceRules))
	}
	redirect.cleanupAndroidVPNServiceRules()
	if got := r24RuleTables(t, unix.AF_INET)[existing.Table]; got != 1 {
		t.Errorf("cleanup deleted a pre-existing identical rule this instance did not add: remaining=%d", got)
	}
}

//go:build linux

package tun

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"reflect"
	"slices"
	"testing"

	"github.com/sagernet/netlink"
	"github.com/sagernet/sing/common/ranges"
	"golang.org/x/sys/unix"
)

func ownershipTestOptions(name string, table, priority int, dualStack bool) Options {
	options := Options{
		Name:               name,
		MTU:                1500,
		AutoRoute:          true,
		DNSMode:            DNSModeDisabled,
		Inet4Address:       []netip.Prefix{netip.MustParsePrefix("10.229.0.1/30")},
		IPRoute2TableIndex: table,
		IPRoute2RuleIndex:  priority,
	}
	if dualStack {
		options.Inet6Address = []netip.Prefix{netip.MustParsePrefix("fdfe:dcba:9876::1/126")}
	}
	return options
}

func ownershipTestRequireRootTUN(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("real-kernel ownership check: run as uid 0 in a user+network namespace")
	}
	if _, err := os.Stat("/dev/net/tun"); err != nil {
		t.Skipf("no /dev/net/tun: %v", err)
	}
}

func ownershipTestRules(t *testing.T) []linuxOwnedRule {
	t.Helper()
	rules, err := linuxRuleListOwned(netlink.FAMILY_ALL)
	if err != nil {
		t.Fatalf("list rules: %v", err)
	}
	return rules
}

func ownershipTestRuleCount(rules []linuxOwnedRule, owner uint8) int {
	count := 0
	for _, rule := range rules {
		if rule.Owner == owner {
			count++
		}
	}
	return count
}

func ownershipTestSameRuleDescriptor(left, right netlink.Rule) bool {
	// The wire parser reports the action in Type; NewRule leaves it zero and infers it from Table.
	left.Type = 0
	right.Type = 0
	return reflect.DeepEqual(left, right)
}

func ownershipTestHasDescriptor(rules []linuxOwnedRule, want netlink.Rule) bool {
	return slices.ContainsFunc(rules, func(rule linuxOwnedRule) bool {
		return ownershipTestSameRuleDescriptor(rule.Rule, want)
	})
}

func ownershipTestUnsetOwner(owner uint8) {
	rules, err := linuxRuleListOwned(netlink.FAMILY_ALL)
	if err != nil {
		return
	}
	for _, rule := range rules {
		if rule.Owner != owner {
			continue
		}
		copied := rule.Rule
		_ = linuxRuleDelOwned(&copied, owner)
	}
}

// TestLinuxOwnedRuleRoundTripUsesOriginatorProtocol exercises the raw FRA_PROTOCOL encoding and
// parsing on the kernel. Three otherwise identical rules (one foreign, two TUN-owned) must be
// distinct, and unsetting one owner must leave the other two untouched, including a repeated
// unset that has nothing left to remove.
func TestLinuxOwnedRuleRoundTripUsesOriginatorProtocol(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("real-kernel netlink rule test: run as uid 0 in a user+network namespace")
	}
	ownerA, err := acquireLinuxOwner()
	if err != nil {
		t.Fatal(err)
	}
	ownerB, err := acquireLinuxOwner()
	if err != nil {
		t.Fatal(err)
	}
	options := ownershipTestOptions(fmt.Sprintf("owr%05d", os.Getpid()), 24400+os.Getpid()%500, 9000, true)
	descriptors := options.rules()
	if len(descriptors) == 0 {
		t.Fatal("precondition: AutoRoute built no rules")
	}

	foreign := *descriptors[0]
	foreign.Type = 0
	if err = netlink.RuleAdd(&foreign); err != nil {
		t.Fatalf("add foreign identical rule: %v", err)
	}
	t.Cleanup(func() {
		_ = netlink.RuleDel(&foreign)
	})
	t.Cleanup(func() {
		ownershipTestUnsetOwner(ownerA)
		ownershipTestUnsetOwner(ownerB)
	})
	if err = addRules(options.rules(), ownerA); err != nil {
		t.Fatalf("add first owner's rules: %v", err)
	}
	if err = addRules(options.rules(), ownerB); err != nil {
		t.Fatalf("add second owner's identical rules: %v", err)
	}

	rules := ownershipTestRules(t)
	if got := ownershipTestRuleCount(rules, ownerA); got != len(descriptors) {
		t.Fatalf("owner A has %d rules, want %d", got, len(descriptors))
	}
	if got := ownershipTestRuleCount(rules, ownerB); got != len(descriptors) {
		t.Fatalf("owner B has %d rules, want %d", got, len(descriptors))
	}
	if !ownershipTestHasDescriptor(rules, foreign) {
		t.Fatal("foreign rule disappeared while adding the two owned sets")
	}

	first := &NativeTun{options: options, owner: ownerA}
	if err = first.unsetRules(); err != nil {
		t.Fatalf("unset first owner: %v", err)
	}
	rules = ownershipTestRules(t)
	if got := ownershipTestRuleCount(rules, ownerA); got != 0 {
		t.Fatalf("unset first owner left %d rules", got)
	}
	if got := ownershipTestRuleCount(rules, ownerB); got != len(descriptors) {
		t.Fatalf("unset first owner changed second owner's rules: got %d, want %d", got, len(descriptors))
	}
	if !ownershipTestHasDescriptor(rules, foreign) {
		t.Fatal("unset first owner deleted the foreign identical rule")
	}
	if err = first.unsetRules(); err != nil {
		t.Fatalf("repeated unset first owner: %v", err)
	}
	rules = ownershipTestRules(t)
	if ownershipTestRuleCount(rules, ownerA) != 0 ||
		ownershipTestRuleCount(rules, ownerB) != len(descriptors) ||
		!ownershipTestHasDescriptor(rules, foreign) {
		t.Fatal("repeated unset changed an owner's rule set")
	}

	second := &NativeTun{options: options, owner: ownerB}
	if err = second.unsetRules(); err != nil {
		t.Fatalf("unset second owner: %v", err)
	}
	rules = ownershipTestRules(t)
	if got := ownershipTestRuleCount(rules, ownerB); got != 0 {
		t.Fatalf("unset second owner left %d rules", got)
	}
	if !ownershipTestHasDescriptor(rules, foreign) {
		t.Fatal("unset second owner deleted the foreign identical rule")
	}
}

func ownershipTestAddForeignRules(t *testing.T, priority int) []netlink.Rule {
	t.Helper()
	var foreign []netlink.Rule
	for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
		rule := netlink.NewRule()
		rule.Family = family
		rule.Priority = priority
		rule.Table = 27777
		rule.IifName = "lo"
		if err := netlink.RuleAdd(rule); err != nil {
			t.Fatalf("add foreign rule family=%d: %v", family, err)
		}
		foreign = append(foreign, *rule)
	}
	t.Cleanup(func() {
		for index := range foreign {
			_ = netlink.RuleDel(&foreign[index])
		}
	})
	return foreign
}

func ownershipTestCheckForeign(t *testing.T, foreign []netlink.Rule) {
	t.Helper()
	rules := ownershipTestRules(t)
	for _, rule := range foreign {
		if !ownershipTestHasDescriptor(rules, rule) {
			t.Fatalf("foreign rule family=%d priority=%d table=%d disappeared", rule.Family, rule.Priority, rule.Table)
		}
	}
}

func TestLinuxAutoRouteOwnershipLifecycle(t *testing.T) {
	ownershipTestRequireRootTUN(t)
	pid := os.Getpid()
	baseTable := 25000 + pid%500*5
	for index, testCase := range []struct {
		name           string
		firstPriority  int
		secondPriority int
		dualStack      bool
	}{
		{name: "same-priority-ipv4-ipv6", firstPriority: 9000, secondPriority: 9000, dualStack: true},
		{name: "different-priority-ipv4-ipv6", firstPriority: 9100, secondPriority: 9250, dualStack: true},
		{name: "same-priority-ipv4", firstPriority: 9000, secondPriority: 9000, dualStack: false},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			firstName := fmt.Sprintf("owa%d%d", index, pid%10000)
			secondName := fmt.Sprintf("owb%d%d", index, pid%10000)
			table := baseTable + index*3
			foreign := ownershipTestAddForeignRules(t, testCase.firstPriority+5)

			firstStack, err := New(ownershipTestOptions(firstName, table, testCase.firstPriority, testCase.dualStack))
			if err != nil {
				t.Fatalf("create first TUN: %v", err)
			}
			first := firstStack.(*NativeTun)
			t.Cleanup(func() {
				_ = first.Close()
				_ = exec.Command("ip", "link", "del", firstName).Run()
				ownershipTestUnsetOwner(first.owner)
			})
			if err = first.start(); err != nil {
				t.Fatalf("start first TUN: %v", err)
			}
			rules := ownershipTestRules(t)
			firstRuleCount := ownershipTestRuleCount(rules, first.owner)
			if firstRuleCount == 0 {
				t.Fatal("first TUN installed no rules with its owner tag")
			}
			if !slices.ContainsFunc(rules, func(rule linuxOwnedRule) bool {
				return rule.Owner == first.owner && rule.Rule.Family == unix.AF_INET
			}) {
				t.Fatal("first TUN installed no IPv4 rule with its owner tag")
			}
			if testCase.dualStack && !slices.ContainsFunc(rules, func(rule linuxOwnedRule) bool {
				return rule.Owner == first.owner && rule.Rule.Family == unix.AF_INET6
			}) {
				t.Fatal("first TUN installed no IPv6 rule with its owner tag")
			}
			ownershipTestCheckForeign(t, foreign)

			secondStack, err := New(ownershipTestOptions(secondName, table+1, testCase.secondPriority, testCase.dualStack))
			if err != nil {
				t.Fatalf("create second TUN: %v", err)
			}
			second := secondStack.(*NativeTun)
			t.Cleanup(func() {
				_ = second.Close()
				_ = exec.Command("ip", "link", "del", secondName).Run()
				ownershipTestUnsetOwner(second.owner)
			})
			if first.owner == second.owner {
				t.Fatal("two live TUN instances received the same originator tag")
			}
			if err = second.start(); err != nil {
				t.Fatalf("start second TUN: %v", err)
			}
			rules = ownershipTestRules(t)
			if got := ownershipTestRuleCount(rules, first.owner); got != firstRuleCount {
				t.Fatalf("second start changed first owner's rule count: got %d, want %d", got, firstRuleCount)
			}
			if ownershipTestRuleCount(rules, second.owner) == 0 {
				t.Fatal("second TUN installed no rules with its owner tag")
			}
			ownershipTestCheckForeign(t, foreign)

			if err = first.start(); err != nil {
				t.Fatalf("repeated start: %v", err)
			}
			rules = ownershipTestRules(t)
			if got := ownershipTestRuleCount(rules, first.owner); got != firstRuleCount {
				t.Fatalf("repeated start duplicated first owner's rules: got %d, want %d", got, firstRuleCount)
			}
			ownershipTestCheckForeign(t, foreign)

			if err = first.Close(); err != nil {
				t.Fatalf("close first TUN: %v", err)
			}
			rules = ownershipTestRules(t)
			if got := ownershipTestRuleCount(rules, first.owner); got != 0 {
				t.Fatalf("closing first TUN left %d of its rules", got)
			}
			if got := ownershipTestRuleCount(rules, second.owner); got == 0 {
				t.Fatal("closing first TUN removed second TUN's rules")
			}
			ownershipTestCheckForeign(t, foreign)

			if err = second.Close(); err != nil {
				t.Fatalf("close second TUN: %v", err)
			}
			rules = ownershipTestRules(t)
			if got := ownershipTestRuleCount(rules, second.owner); got != 0 {
				t.Fatalf("closing second TUN left %d of its rules", got)
			}
			ownershipTestCheckForeign(t, foreign)
		})
	}
}

func TestLinuxAutoRouteFailedStartRollsBackOnlyOwnRoutes(t *testing.T) {
	ownershipTestRequireRootTUN(t)
	pid := os.Getpid()
	name := fmt.Sprintf("owf%d", pid%100000)
	options := ownershipTestOptions(name, 27000+pid%500, 9000, false)
	options.Inet4RouteAddress = []netip.Prefix{
		netip.MustParsePrefix("198.18.0.0/16"),
		netip.MustParsePrefix("198.19.0.0/16"),
	}
	firstStack, err := New(options)
	if err != nil {
		t.Fatalf("create TUN: %v", err)
	}
	first := firstStack.(*NativeTun)
	t.Cleanup(func() {
		_ = first.Close()
		_ = exec.Command("ip", "link", "del", name).Run()
		ownershipTestUnsetOwner(first.owner)
	})
	link, err := netlink.LinkByName(name)
	if err != nil {
		t.Fatal(err)
	}
	planned, err := first.options.routes(link)
	if err != nil {
		t.Fatal(err)
	}
	if len(planned) != 2 {
		t.Fatalf("precondition: planned %d routes, want exactly two", len(planned))
	}
	if err = netlink.LinkSetUp(link); err != nil {
		t.Fatalf("bring TUN link up before installing the pre-existing route: %v", err)
	}
	foreign := planned[len(planned)-1]
	if err = netlink.RouteAdd(foreign.netlinkRoute()); err != nil {
		t.Fatalf("install pre-existing route: %v", err)
	}
	t.Cleanup(func() {
		_ = netlink.RouteDel(foreign.netlinkRoute())
	})

	if err = first.start(); err == nil {
		t.Fatal("start succeeded despite the pre-existing overlapping route")
	}
	before, err := installedRoutes(link, options.IPRoute2TableIndex)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(before, foreign) {
		t.Fatalf("failed start deleted the pre-existing route %+v", foreign)
	}
	owned, err := installedOwnedRoutes(link.Attrs().Index, options.IPRoute2TableIndex, first.owner)
	if err != nil {
		t.Fatal(err)
	}
	if len(owned) != 0 {
		t.Fatalf("failed start left %d owned routes behind: %+v", len(owned), owned)
	}
	rules := ownershipTestRules(t)
	if got := ownershipTestRuleCount(rules, first.owner); got != 0 {
		t.Fatalf("failed start left %d owned rules behind", got)
	}

	if err = netlink.RouteDel(foreign.netlinkRoute()); err != nil {
		t.Fatalf("remove pre-existing route before retry: %v", err)
	}
	if err = first.start(); err != nil {
		t.Fatalf("retry after removing the conflicting route: %v", err)
	}
	owned, err = installedOwnedRoutes(link.Attrs().Index, options.IPRoute2TableIndex, first.owner)
	if err != nil {
		t.Fatal(err)
	}
	if len(owned) != len(planned) {
		t.Fatalf("successful retry owns %d routes, want %d", len(owned), len(planned))
	}
	rules = ownershipTestRules(t)
	if ownershipTestRuleCount(rules, first.owner) == 0 {
		t.Fatal("successful retry installed no owned rules")
	}
}

func TestLinuxAutoRouteRuleAddFailureCompensatesOwnObjects(t *testing.T) {
	ownershipTestRequireRootTUN(t)
	pid := os.Getpid()
	name := fmt.Sprintf("owc%d", pid%100000)
	table := 28000 + pid%500
	foreign := ownershipTestAddForeignRules(t, 9005)
	firstStack, err := New(ownershipTestOptions(name, table, 9000, true))
	if err != nil {
		t.Fatalf("create TUN: %v", err)
	}
	first := firstStack.(*NativeTun)
	t.Cleanup(func() {
		_ = first.Close()
		_ = exec.Command("ip", "link", "del", name).Run()
		ownershipTestUnsetOwner(first.owner)
	})
	link, err := netlink.LinkByName(name)
	if err != nil {
		t.Fatal(err)
	}
	planned, err := first.options.routes(link)
	if err != nil {
		t.Fatal(err)
	}

	baseAdd := linuxRuleAdd
	injected := errors.New("injected rule add failure")
	calls := 0
	linuxRuleAdd = func(rule *netlink.Rule, owner uint8) error {
		calls++
		if calls == 3 {
			return injected
		}
		return baseAdd(rule, owner)
	}
	restored := false
	restoreAdd := func() {
		if !restored {
			restored = true
			linuxRuleAdd = baseAdd
		}
	}
	defer restoreAdd()
	if err = first.start(); err == nil {
		t.Fatal("start succeeded despite the injected rule add failure")
	}
	restoreAdd()
	rules := ownershipTestRules(t)
	if got := ownershipTestRuleCount(rules, first.owner); got != 0 {
		t.Fatalf("failed start left %d owned rules behind", got)
	}
	ownershipTestCheckForeign(t, foreign)
	owned, err := installedOwnedRoutes(link.Attrs().Index, table, first.owner)
	if err != nil {
		t.Fatal(err)
	}
	if len(owned) != 0 {
		t.Fatalf("failed start left %d owned routes behind: %+v", len(owned), owned)
	}

	if err = first.start(); err != nil {
		t.Fatalf("retry after rule add failure: %v", err)
	}
	rules = ownershipTestRules(t)
	if ownershipTestRuleCount(rules, first.owner) == 0 {
		t.Fatal("successful retry installed no owned rules")
	}
	owned, err = installedOwnedRoutes(link.Attrs().Index, table, first.owner)
	if err != nil {
		t.Fatal(err)
	}
	if len(owned) != len(planned) {
		t.Fatalf("successful retry owns %d routes, want %d", len(owned), len(planned))
	}
	ownershipTestCheckForeign(t, foreign)
}

// Mark, UID range, interface and goto rules use different netlink attributes from the table
// rules exercised above. They must round-trip through FRA_PROTOCOL cleanup as well.
func TestLinuxOwnedRuleAttributeVariantsCleanup(t *testing.T) {
	ownershipTestRequireRootTUN(t)
	pid := os.Getpid()
	variants := []struct {
		name      string
		configure func(*Options)
	}{
		{
			name: "auto-redirect-marks",
			configure: func(options *Options) {
				options.AutoRedirectMarkMode = true
				options.IPRoute2AutoRedirectFallbackRuleIndex = DefaultIPRoute2AutoRedirectFallbackRuleIndex
			},
		},
		{
			name: "uid-range",
			configure: func(options *Options) {
				options.ExcludeUID = []ranges.Range[uint32]{ranges.NewSingle(uint32(0))}
			},
		},
		{
			name: "include-interface-goto",
			configure: func(options *Options) {
				options.IncludeInterface = []string{"lo"}
			},
		},
	}
	for index, variant := range variants {
		t.Run(variant.name, func(t *testing.T) {
			name := fmt.Sprintf("owv%d%d", index, pid%10000)
			options := ownershipTestOptions(name, 29000+pid%500+index, 9000, true)
			variant.configure(&options)
			stack, err := New(options)
			if err != nil {
				t.Fatalf("create TUN: %v", err)
			}
			native := stack.(*NativeTun)
			t.Cleanup(func() {
				_ = native.Close()
				_ = exec.Command("ip", "link", "del", name).Run()
				ownershipTestUnsetOwner(native.owner)
			})
			if err = native.start(); err != nil {
				t.Fatalf("start TUN: %v", err)
			}
			if got := ownershipTestRuleCount(ownershipTestRules(t), native.owner); got == 0 {
				t.Fatal("start installed no rules with the owner tag")
			}
			if err = native.unsetRules(); err != nil {
				t.Fatalf("unset owned rules: %v", err)
			}
			if got := ownershipTestRuleCount(ownershipTestRules(t), native.owner); got != 0 {
				t.Fatalf("unset left %d owned rules", got)
			}
		})
	}
}

// Originator tags are returned to the pool after a clean Close, so a long-lived process can keep
// creating TUNs. A stale NativeTun from the closed generation must not be able to clean the next
// instance that reuses the tag.
func TestLinuxClosedNativeTunCannotCleanANewOwnersObjects(t *testing.T) {
	ownershipTestRequireRootTUN(t)
	pid := os.Getpid()
	baseTable := 30000 + pid%500
	firstName := fmt.Sprintf("owx%d", pid%100000)
	firstStack, err := New(ownershipTestOptions(firstName, baseTable, 9000, true))
	if err != nil {
		t.Fatal(err)
	}
	first := firstStack.(*NativeTun)
	firstOwner := first.owner
	if err = first.start(); err != nil {
		t.Fatal(err)
	}
	if err = first.Close(); err != nil {
		t.Fatalf("close first TUN: %v", err)
	}
	if !first.ownerReleased {
		t.Fatal("a clean Close did not return the originator tag to the pool")
	}

	secondName := fmt.Sprintf("owy%d", pid%100000)
	secondStack, err := New(ownershipTestOptions(secondName, baseTable+1, 9000, true))
	if err != nil {
		t.Fatal(err)
	}
	second := secondStack.(*NativeTun)
	t.Cleanup(func() {
		_ = second.Close()
		_ = exec.Command("ip", "link", "del", secondName).Run()
		ownershipTestUnsetOwner(second.owner)
	})
	if second.owner != firstOwner {
		t.Fatalf("the lowest free originator was not reused: first=%d second=%d", firstOwner, second.owner)
	}
	if err = second.start(); err != nil {
		t.Fatal(err)
	}
	secondRules := ownershipTestRuleCount(ownershipTestRules(t), second.owner)
	if secondRules == 0 {
		t.Fatal("second TUN installed no owned rules")
	}
	if err = first.unsetRules(); err != nil {
		t.Fatalf("stale unsetRules: %v", err)
	}
	if err = first.start(); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("stale start returned %v, want os.ErrClosed", err)
	}
	if err = first.Close(); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("second Close returned %v, want os.ErrClosed", err)
	}
	if got := ownershipTestRuleCount(ownershipTestRules(t), second.owner); got != secondRules {
		t.Fatalf("stale first instance changed the new owner's rules: got %d, want %d", got, secondRules)
	}
	if err = first.UpdateOptions(first.options); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("stale UpdateOptions returned %v, want os.ErrClosed", err)
	}
}

// The kernel drops the TUN's on-link (gateway-less) policy route when the last IPv4 address is
// removed. Rollback restores the old address, but not that route automatically; the owner tag is
// the evidence that this missing policy route belongs to this TUN and must be put back.
func TestLinuxRollbackRestoresOwnedOnlinkPolicyRoute(t *testing.T) {
	ownershipTestRequireRootTUN(t)
	pid := os.Getpid()
	name := fmt.Sprintf("owl%d", pid%100000)
	previous := ownershipTestOptions(name, 31000+pid%500, 19000, false)
	previous.Inet4Gateway = netip.IPv4Unspecified()
	previous.Inet4Address = []netip.Prefix{netip.MustParsePrefix("10.55.0.1/30")}
	previous.Inet4RouteAddress = []netip.Prefix{netip.MustParsePrefix("198.18.0.0/15")}
	tun, err := New(previous)
	if err != nil {
		t.Fatal(err)
	}
	native := tun.(*NativeTun)
	t.Cleanup(func() {
		_ = native.Close()
		_ = exec.Command("ip", "link", "del", name).Run()
		ownershipTestUnsetOwner(native.owner)
	})
	if err = native.start(); err != nil {
		t.Fatal(err)
	}
	link, err := netlink.LinkByName(name)
	if err != nil {
		t.Fatal(err)
	}
	owned := func() []linuxRoute {
		routes, listErr := installedOwnedRoutes(link.Attrs().Index, previous.IPRoute2TableIndex, native.owner)
		if listErr != nil {
			t.Fatal(listErr)
		}
		return routes
	}
	before := owned()
	if len(before) != 1 || before[0].gateway.IsValid() {
		t.Fatalf("expected one owned gateway-less policy route, got %+v", before)
	}
	next := previous
	next.Inet4Address = []netip.Prefix{netip.MustParsePrefix("10.55.1.1/30")}
	baseAdd := linuxAddrAdd
	t.Cleanup(func() { linuxAddrAdd = baseAdd })
	injected := errors.New("injected onlink rollback address failure")
	linuxAddrAdd = func(link netlink.Link, address *netlink.Addr) error {
		if prefixFromNetlinkAddress(address) == next.Inet4Address[0] {
			return injected
		}
		return baseAdd(link, address)
	}
	if err = native.UpdateOptions(next); !errors.Is(err, injected) {
		t.Fatalf("expected injected address failure, got %v", err)
	}
	addresses, err := linuxInstalledAddresses(link)
	if err != nil || !slices.Contains(addresses, previous.Inet4Address[0]) {
		t.Fatalf("expected old address restored, got %+v, %v", addresses, err)
	}
	if after := owned(); !slices.Equal(before, after) {
		t.Fatalf("old address restored, but rollback lost the owned on-link policy route: before=%+v after=%+v", before, after)
	}
}

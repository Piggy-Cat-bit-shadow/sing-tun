//go:build linux

package tun

import (
	"errors"
	"net/netip"
	"reflect"
	"slices"
	"sync"
	"testing"

	"github.com/sagernet/netlink"
	"go4.org/netipx"
	"golang.org/x/sys/unix"
)

// linuxUpdateFake is an in-memory netlink model. It lets the Linux option transaction's failure
// injection and rollback behaviour run without CAP_NET_ADMIN or a real TUN device.
type linuxUpdateFake struct {
	access         sync.Mutex
	link           netlink.Link
	routes         []linuxRoute
	routeProtocols map[linuxRoute]netlink.RouteProtocol
	rules          []linuxOwnedRule
	addresses      []netip.Prefix
	failOp         string
	failCount      int
}

var errInjectedLinuxUpdate = errors.New("injected netlink update failure")

const testLinuxOwner uint8 = 200

func newLinuxUpdateNative(options Options) *NativeTun {
	return &NativeTun{options: options, owner: testLinuxOwner}
}

func newLinuxUpdateFake(t *testing.T) *linuxUpdateFake {
	t.Helper()
	fake := &linuxUpdateFake{
		link:           &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: 7, Name: "tun0"}},
		routeProtocols: make(map[linuxRoute]netlink.RouteProtocol),
	}
	oldLink, oldRuleDel, oldRuleAdd := linuxLinkByName, linuxRuleDel, linuxRuleAdd
	oldRuleList := linuxRuleList
	oldRouteAdd, oldRouteDel, oldRouteList := linuxRouteAdd, linuxRouteDel, linuxRouteListFiltered
	oldAddrAdd, oldAddrDel, oldAddrList := linuxAddrAdd, linuxAddrDel, linuxAddrList
	linuxLinkByName = func(string) (netlink.Link, error) { return fake.link, nil }
	linuxRuleList = fake.ruleList
	linuxRuleDel = fake.ruleDel
	linuxRuleAdd = fake.ruleAdd
	linuxRouteAdd = fake.routeAdd
	linuxRouteDel = fake.routeDel
	linuxRouteListFiltered = fake.routeListFiltered
	linuxAddrAdd = fake.addrAdd
	linuxAddrDel = fake.addrDel
	linuxAddrList = fake.addrList
	t.Cleanup(func() {
		linuxLinkByName, linuxRuleDel, linuxRuleAdd = oldLink, oldRuleDel, oldRuleAdd
		linuxRuleList = oldRuleList
		linuxRouteAdd, linuxRouteDel, linuxRouteListFiltered = oldRouteAdd, oldRouteDel, oldRouteList
		linuxAddrAdd, linuxAddrDel, linuxAddrList = oldAddrAdd, oldAddrDel, oldAddrList
	})
	return fake
}

func (f *linuxUpdateFake) failNext(operation string) {
	f.access.Lock()
	f.failOp = operation
	f.failCount = 1
	f.access.Unlock()
}

func (f *linuxUpdateFake) maybeFail(operation string) error {
	if f.failOp == operation && f.failCount > 0 {
		f.failCount--
		return errInjectedLinuxUpdate
	}
	return nil
}

func (f *linuxUpdateFake) seed(options Options, owner uint8) {
	f.access.Lock()
	defer f.access.Unlock()
	var err error
	f.routes, err = options.routes(f.link)
	if err != nil {
		panic(err)
	}
	f.rules = f.rules[:0]
	for _, rule := range options.rules() {
		f.rules = append(f.rules, linuxOwnedRule{Rule: *rule, Owner: owner})
	}
	for _, route := range f.routes {
		f.routeProtocols[route] = netlink.RouteProtocol(owner)
	}
	f.addresses = append(f.addresses[:0], options.Inet4Address...)
	f.addresses = append(f.addresses, options.Inet6Address...)
}

func (f *linuxUpdateFake) matches(options Options, owner uint8) error {
	wantRoutes, err := options.routes(f.link)
	if err != nil {
		return err
	}
	f.access.Lock()
	defer f.access.Unlock()
	if len(f.routes) != len(wantRoutes) {
		return errors.New("route count differs from desired options")
	}
	for _, want := range wantRoutes {
		found := false
		for _, got := range f.routes {
			if got == want {
				found = true
				break
			}
		}
		if !found {
			return errors.New("route table differs from desired options")
		}
	}
	wantRules := options.rules()
	if len(f.rules) != len(wantRules) {
		return errors.New("rule count differs from desired options")
	}
	for _, want := range wantRules {
		found := false
		for index := range f.rules {
			if f.rules[index].Owner == owner && reflect.DeepEqual(f.rules[index].Rule, *want) {
				found = true
				break
			}
		}
		if !found {
			return errors.New("rule set differs from desired options")
		}
	}
	var wantAddresses []netip.Prefix
	wantAddresses = append(wantAddresses, options.Inet4Address...)
	wantAddresses = append(wantAddresses, options.Inet6Address...)
	if len(f.addresses) != len(wantAddresses) {
		return errors.New("address set differs from desired options")
	}
	for _, want := range wantAddresses {
		found := false
		for _, got := range f.addresses {
			if got == want {
				found = true
				break
			}
		}
		if !found {
			return errors.New("address set differs from desired options")
		}
	}
	return nil
}

func (f *linuxUpdateFake) ruleDel(rule *netlink.Rule, owner uint8) error {
	f.access.Lock()
	defer f.access.Unlock()
	if err := f.maybeFail("ruleDel"); err != nil {
		return err
	}
	for index := range f.rules {
		if f.rules[index].Owner == owner && reflect.DeepEqual(f.rules[index].Rule, *rule) {
			f.rules = append(f.rules[:index], f.rules[index+1:]...)
			return nil
		}
	}
	return unix.ENOENT
}

func (f *linuxUpdateFake) ruleList(_ int) ([]linuxOwnedRule, error) {
	f.access.Lock()
	defer f.access.Unlock()
	return append([]linuxOwnedRule(nil), f.rules...), nil
}

func (f *linuxUpdateFake) ruleAdd(rule *netlink.Rule, owner uint8) error {
	f.access.Lock()
	defer f.access.Unlock()
	if err := f.maybeFail("ruleAdd"); err != nil {
		return err
	}
	for index := range f.rules {
		if f.rules[index].Owner == owner && reflect.DeepEqual(f.rules[index].Rule, *rule) {
			return unix.EEXIST
		}
	}
	f.rules = append(f.rules, linuxOwnedRule{Rule: *rule, Owner: owner})
	return nil
}

func linuxRouteFromNetlink(route *netlink.Route) linuxRoute {
	var destination netip.Prefix
	if route.Dst == nil {
		destination, _ = netipx.FromStdIPNet(defaultDestination(route.Family))
	} else {
		destination, _ = netipx.FromStdIPNet(route.Dst)
	}
	gateway, _ := netipx.FromStdIP(route.Gw)
	return linuxRoute{destination: destination, gateway: gateway, linkIndex: route.LinkIndex, table: route.Table}
}

func (f *linuxUpdateFake) routeAdd(route *netlink.Route) error {
	f.access.Lock()
	defer f.access.Unlock()
	if err := f.maybeFail("routeAdd"); err != nil {
		return err
	}
	converted := linuxRouteFromNetlink(route)
	for _, existing := range f.routes {
		if existing == converted {
			return unix.EEXIST
		}
	}
	f.routes = append(f.routes, converted)
	f.routeProtocols[converted] = route.Protocol
	return nil
}

func (f *linuxUpdateFake) routeDel(route *netlink.Route) error {
	f.access.Lock()
	defer f.access.Unlock()
	if err := f.maybeFail("routeDel"); err != nil {
		return err
	}
	converted := linuxRouteFromNetlink(route)
	for index := range f.routes {
		if f.routes[index] == converted {
			f.routes = append(f.routes[:index], f.routes[index+1:]...)
			delete(f.routeProtocols, converted)
			return nil
		}
	}
	return unix.ESRCH
}

func (f *linuxUpdateFake) routeListFiltered(_ int, filter *netlink.Route, _ uint64) ([]netlink.Route, error) {
	f.access.Lock()
	defer f.access.Unlock()
	var result []netlink.Route
	for _, route := range f.routes {
		if route.table != filter.Table || route.linkIndex != filter.LinkIndex {
			continue
		}
		converted := route.netlinkRoute()
		converted.Table = route.table
		converted.LinkIndex = route.linkIndex
		converted.Protocol = f.routeProtocols[route]
		result = append(result, *converted)
	}
	return result, nil
}

func prefixFromNetlinkAddress(address *netlink.Addr) netip.Prefix {
	prefix, _ := netipx.FromStdIPNet(address.IPNet)
	return prefix
}

func (f *linuxUpdateFake) addrAdd(_ netlink.Link, address *netlink.Addr) error {
	f.access.Lock()
	defer f.access.Unlock()
	if err := f.maybeFail("addrAdd"); err != nil {
		return err
	}
	prefix := prefixFromNetlinkAddress(address)
	for _, existing := range f.addresses {
		if existing == prefix {
			return unix.EEXIST
		}
	}
	f.addresses = append(f.addresses, prefix)
	return nil
}

func (f *linuxUpdateFake) addrDel(_ netlink.Link, address *netlink.Addr) error {
	f.access.Lock()
	defer f.access.Unlock()
	if err := f.maybeFail("addrDel"); err != nil {
		return err
	}
	prefix := prefixFromNetlinkAddress(address)
	for index := range f.addresses {
		if f.addresses[index] == prefix {
			f.addresses = append(f.addresses[:index], f.addresses[index+1:]...)
			return nil
		}
	}
	return unix.EADDRNOTAVAIL
}

func (f *linuxUpdateFake) addrList(_ netlink.Link, _ int) ([]netlink.Addr, error) {
	f.access.Lock()
	defer f.access.Unlock()
	result := make([]netlink.Addr, 0, len(f.addresses))
	for _, prefix := range f.addresses {
		result = append(result, netlink.Addr{IPNet: prefixToIPNet(prefix)})
	}
	return result, nil
}

func linuxUpdateOptionsPair() (Options, Options) {
	previous := Options{
		Name:               "tun0",
		MTU:                1500,
		Inet4Address:       []netip.Prefix{netip.MustParsePrefix("10.0.0.1/30")},
		Inet6Address:       []netip.Prefix{netip.MustParsePrefix("fd00::1/126")},
		AutoRoute:          true,
		DNSMode:            DNSModeDisabled,
		IPRoute2TableIndex: 2022,
		IPRoute2RuleIndex:  9000,
	}
	next := previous
	next.Inet4Address = []netip.Prefix{netip.MustParsePrefix("10.0.1.1/30")}
	next.Inet4RouteAddress = []netip.Prefix{netip.MustParsePrefix("198.18.0.0/15")}
	next.IncludeInterface = []string{"eth0"}
	return previous, next
}

func TestLinuxUpdateOptionsCloseAfterFailureCleansPreviousStateOnly(t *testing.T) {
	previous, next := linuxUpdateOptionsPair()
	fake := newLinuxUpdateFake(t)
	fake.seed(previous, testLinuxOwner)
	native := newLinuxUpdateNative(previous)
	fake.failNext("routeAdd")
	if err := native.UpdateOptions(next); err == nil {
		t.Fatal("UpdateOptions succeeded despite injected routeAdd failure")
	}
	if err := fake.matches(previous, testLinuxOwner); err != nil {
		t.Fatalf("failure did not restore the previous state: %v", err)
	}
	if err := native.Close(); err != nil {
		t.Fatalf("Close after failed UpdateOptions: %v", err)
	}
	fake.access.Lock()
	defer fake.access.Unlock()
	if len(fake.addresses) != 0 || len(fake.routes) != 0 || len(fake.rules) != 0 {
		t.Fatalf("Close after failed update left addresses=%d routes=%d rules=%d", len(fake.addresses), len(fake.routes), len(fake.rules))
	}
}

func TestLinuxUpdateOptionsFailureRollsBackAndSameValueRetryConverges(t *testing.T) {
	previous, next := linuxUpdateOptionsPair()
	for _, operation := range []string{"ruleDel", "routeDel", "addrDel", "addrAdd", "routeAdd", "ruleAdd"} {
		t.Run(operation, func(t *testing.T) {
			fake := newLinuxUpdateFake(t)
			fake.seed(previous, testLinuxOwner)
			native := newLinuxUpdateNative(previous)
			// Confirm the transition actually exercises every stage we inject at.
			oldRules, newRules := previous.rules(), next.rules()
			if operation == "ruleDel" && len(ruleDifference(oldRules, newRules)) == 0 {
				t.Fatal("precondition: no rule deletion in the test transition")
			}
			if operation == "ruleAdd" && len(ruleDifference(newRules, oldRules)) == 0 {
				t.Fatal("precondition: no rule addition in the test transition")
			}
			fake.failNext(operation)
			err := native.UpdateOptions(next)
			if err == nil {
				t.Fatalf("UpdateOptions returned nil although %s was injected to fail", operation)
			}
			if !errors.Is(err, errInjectedLinuxUpdate) {
				t.Fatalf("UpdateOptions error %v does not wrap the injected cause", err)
			}
			if !reflect.DeepEqual(native.options, previous) {
				t.Fatal("a failed UpdateOptions published the unapplied target into t.options")
			}
			if err = fake.matches(previous, testLinuxOwner); err != nil {
				t.Fatalf("failed UpdateOptions left partial state: %v", err)
			}

			// The caller retries the exact same arguments. It must replay the whole transition and
			// end with both the kernel model and the cache equal to the target.
			if err = native.UpdateOptions(next); err != nil {
				t.Fatalf("same-value retry after %s failure: %v", operation, err)
			}
			if !reflect.DeepEqual(native.options, next) {
				t.Fatal("successful retry did not publish the target options")
			}
			if err = fake.matches(next, testLinuxOwner); err != nil {
				t.Fatalf("same-value retry did not converge to the target: %v", err)
			}
			// Repeating the same arguments again is a successful no-op.
			if err = native.UpdateOptions(next); err != nil {
				t.Fatalf("idempotent UpdateOptions: %v", err)
			}
			if err = fake.matches(next, testLinuxOwner); err != nil {
				t.Fatalf("idempotent UpdateOptions changed state: %v", err)
			}
		})
	}
}

// Even if a rollback action itself fails, the retry uses idempotent add/delete tolerance and a
// full old -> target replay instead of asking for a diff against an unpublished target.
func TestLinuxUpdateOptionsRetryAfterRollbackFailureConverges(t *testing.T) {
	previous, next := linuxUpdateOptionsPair()
	fake := newLinuxUpdateFake(t)
	fake.seed(previous, testLinuxOwner)
	native := newLinuxUpdateNative(previous)
	fake.access.Lock()
	fake.failOp = "ruleAdd"
	fake.failCount = 2 // one target-rule failure plus one restore-rule failure during rollback
	fake.access.Unlock()
	if err := native.UpdateOptions(next); err == nil {
		t.Fatal("UpdateOptions succeeded despite the injected failure")
	}
	if !reflect.DeepEqual(native.options, previous) {
		t.Fatal("failed UpdateOptions published the target")
	}
	if err := native.UpdateOptions(next); err != nil {
		t.Fatalf("retry after rollback failure: %v", err)
	}
	if err := fake.matches(next, testLinuxOwner); err != nil {
		t.Fatalf("retry after rollback failure did not converge: %v", err)
	}
}

func TestLinuxUpdateRollbackRestoresImplicitRoutes(t *testing.T) {
	previous, next := linuxUpdateOptionsPair()
	previous.Inet4Gateway = netip.MustParseAddr("10.0.0.2")
	next.Inet4Gateway = previous.Inet4Gateway
	routeAddress := []netip.Prefix{netip.MustParsePrefix("198.18.0.0/15")}
	previous.Inet4RouteAddress = routeAddress
	next.Inet4RouteAddress = routeAddress

	fake := newLinuxUpdateFake(t)
	fake.seed(previous, testLinuxOwner)
	oldRoutes, err := previous.routes(fake.link)
	if err != nil {
		t.Fatal(err)
	}
	newRoutes, err := next.routes(fake.link)
	if err != nil {
		t.Fatal(err)
	}
	shared := slices.IndexFunc(oldRoutes, func(route linuxRoute) bool {
		return route.destination.Addr().Is4() && slices.Contains(newRoutes, route)
	})
	if shared < 0 {
		t.Fatal("precondition: fixture has no shared IPv4 route")
	}
	implied := oldRoutes[shared]
	addedRoute := linuxRoute{
		destination: next.Inet4Address[0].Masked(),
		linkIndex:   fake.link.Attrs().Index,
		table:       linuxMainRouteTable,
	}
	baseAdd, baseDel := linuxAddrAdd, linuxAddrDel
	t.Cleanup(func() {
		linuxAddrAdd, linuxAddrDel = baseAdd, baseDel
	})
	linuxAddrDel = func(link netlink.Link, address *netlink.Addr) error {
		if err := baseDel(link, address); err != nil {
			return err
		}
		fake.access.Lock()
		defer fake.access.Unlock()
		switch prefixFromNetlinkAddress(address) {
		case previous.Inet4Address[0]:
			// The kernel drops the connected/policy routes that depended on the last IPv4 address.
			fake.routes = slices.DeleteFunc(fake.routes, func(route linuxRoute) bool { return route == implied })
		case next.Inet4Address[0]:
			fake.routes = slices.DeleteFunc(fake.routes, func(route linuxRoute) bool { return route == addedRoute })
		}
		return nil
	}
	linuxAddrAdd = func(link netlink.Link, address *netlink.Addr) error {
		if err := baseAdd(link, address); err != nil {
			return err
		}
		if prefixFromNetlinkAddress(address) == next.Inet4Address[0] {
			fake.access.Lock()
			if !slices.Contains(fake.routes, addedRoute) {
				fake.routes = append(fake.routes, addedRoute)
			}
			fake.access.Unlock()
		}
		return nil
	}
	fake.failNext("routeAdd")
	native := newLinuxUpdateNative(previous)
	if err = native.UpdateOptions(next); err == nil {
		t.Fatal("expected injected routeAdd failure")
	}
	if err = fake.matches(previous, testLinuxOwner); err != nil {
		t.Fatalf("rollback did not restore the previous state including implicit routes: %v", err)
	}
	fake.access.Lock()
	extraAfterFailure := slices.Contains(fake.routes, addedRoute)
	fake.access.Unlock()
	if extraAfterFailure {
		t.Fatal("rollback left an implicitly added connected route behind")
	}

	// Same-value retry converges to the target (including the connected route of the new address).
	if err = native.UpdateOptions(next); err != nil {
		t.Fatalf("same-value retry: %v", err)
	}
	fake.access.Lock()
	for _, wanted := range newRoutes {
		if !slices.Contains(fake.routes, wanted) {
			fake.access.Unlock()
			t.Fatalf("retry did not install target route %v", wanted.destination)
		}
	}
	hasConnected := slices.Contains(fake.routes, addedRoute)
	fake.access.Unlock()
	if !hasConnected {
		t.Fatal("successful retry did not leave the new address's implicit route installed")
	}
	// Close removes the old route set and the connected route that belonged to its address.
	if err = native.Close(); err != nil {
		t.Fatalf("Close after recovered update: %v", err)
	}
	fake.access.Lock()
	defer fake.access.Unlock()
	if len(fake.addresses) != 0 || len(fake.routes) != 0 || len(fake.rules) != 0 {
		t.Fatalf("Close left addresses=%d routes=%d rules=%d", len(fake.addresses), len(fake.routes), len(fake.rules))
	}
}

// Rollback must restore the implicit old route that the address change dropped, while leaving a
// route another manager installed during the same address window untouched. Restricting the undo
// by explicit address ownership is what separates those two snapshot-extra/missing directions.
func TestLinuxUpdateRollbackPreservesConcurrentRouteAndRestoresImplicitRoute(t *testing.T) {
	previous, next := linuxUpdateOptionsPair()
	previous.Inet4Gateway = netip.MustParseAddr("10.0.0.2")
	next.Inet4Gateway = previous.Inet4Gateway
	routeAddress := []netip.Prefix{netip.MustParsePrefix("198.18.0.0/15")}
	previous.Inet4RouteAddress = routeAddress
	next.Inet4RouteAddress = routeAddress

	fake := newLinuxUpdateFake(t)
	fake.seed(previous, testLinuxOwner)
	oldRoutes, err := previous.routes(fake.link)
	if err != nil {
		t.Fatal(err)
	}
	shared := slices.IndexFunc(oldRoutes, func(route linuxRoute) bool {
		return route.destination.Addr().Is4()
	})
	if shared < 0 {
		t.Fatal("precondition: fixture has no shared IPv4 policy route")
	}
	implied := oldRoutes[shared]
	addedRoute := linuxRoute{
		destination: next.Inet4Address[0].Masked(),
		linkIndex:   fake.link.Attrs().Index,
		table:       linuxMainRouteTable,
	}
	foreign := linuxRoute{
		destination: netip.MustParsePrefix("203.0.113.0/24"),
		linkIndex:   fake.link.Attrs().Index,
		table:       linuxMainRouteTable,
	}

	baseAdd, baseDel := linuxAddrAdd, linuxAddrDel
	t.Cleanup(func() {
		linuxAddrAdd, linuxAddrDel = baseAdd, baseDel
	})
	linuxAddrDel = func(link netlink.Link, address *netlink.Addr) error {
		if err := baseDel(link, address); err != nil {
			return err
		}
		fake.access.Lock()
		defer fake.access.Unlock()
		switch prefixFromNetlinkAddress(address) {
		case previous.Inet4Address[0]:
			fake.routes = slices.DeleteFunc(fake.routes, func(route linuxRoute) bool { return route == implied })
		case next.Inet4Address[0]:
			fake.routes = slices.DeleteFunc(fake.routes, func(route linuxRoute) bool { return route == addedRoute })
		}
		return nil
	}
	linuxAddrAdd = func(link netlink.Link, address *netlink.Addr) error {
		if err := baseAdd(link, address); err != nil {
			return err
		}
		if prefixFromNetlinkAddress(address) == next.Inet4Address[0] {
			fake.access.Lock()
			if !slices.Contains(fake.routes, addedRoute) {
				fake.routes = append(fake.routes, addedRoute)
			}
			if !slices.Contains(fake.routes, foreign) {
				fake.routes = append(fake.routes, foreign)
				fake.routeProtocols[foreign] = 99
			}
			fake.access.Unlock()
		}
		return nil
	}

	fake.failNext("routeAdd")
	native := newLinuxUpdateNative(previous)
	if err = native.UpdateOptions(next); err == nil {
		t.Fatal("expected injected routeAdd failure")
	}
	fake.access.Lock()
	if !slices.Contains(fake.routes, foreign) {
		fake.access.Unlock()
		t.Fatal("rollback deleted a route another manager installed during the address window")
	}
	if !slices.Contains(fake.routes, implied) {
		fake.access.Unlock()
		t.Fatal("rollback did not restore the old implicit/policy route dropped by the address removal")
	}
	if slices.Contains(fake.routes, addedRoute) {
		fake.access.Unlock()
		t.Fatal("rollback left the added address's implicit connected route behind")
	}
	fake.access.Unlock()

	if err = native.UpdateOptions(next); err != nil {
		t.Fatalf("same-value retry after rollback: %v", err)
	}
	fake.access.Lock()
	if !slices.Contains(fake.routes, foreign) {
		fake.access.Unlock()
		t.Fatal("successful retry deleted the concurrently installed route")
	}
	if !slices.Contains(fake.routes, addedRoute) {
		fake.access.Unlock()
		t.Fatal("successful retry left the new address's implicit route missing")
	}
	fake.access.Unlock()

	if err = native.Close(); err != nil {
		t.Fatalf("Close after recovered update: %v", err)
	}
	fake.access.Lock()
	defer fake.access.Unlock()
	if !slices.Contains(fake.routes, foreign) {
		t.Fatal("Close deleted the route owned by another manager")
	}
	if len(fake.routes) != 1 || fake.routes[0] != foreign {
		t.Fatalf("Close left routes besides the foreign one: %+v", fake.routes)
	}
	if len(fake.addresses) != 0 || len(fake.rules) != 0 {
		t.Fatalf("Close left addresses=%d rules=%d", len(fake.addresses), len(fake.rules))
	}
}

func TestLinuxRestoreLinkRoutesRemovesExtraAndRestoresMissing(t *testing.T) {
	previous, _ := linuxUpdateOptionsPair()
	fake := newLinuxUpdateFake(t)
	fake.seed(previous, testLinuxOwner)
	tables := []int{previous.IPRoute2TableIndex, linuxMainRouteTable, linuxLocalRouteTable}
	snapshot, err := linuxSnapshotLinkRoutes(fake.link, tables)
	if err != nil {
		t.Fatal(err)
	}
	if len(snapshot) == 0 {
		t.Fatal("precondition: empty route snapshot")
	}
	missing := snapshot[0]
	extra := linuxRouteState{
		destination: netip.MustParsePrefix("10.9.0.0/24"),
		linkIndex:   fake.link.Attrs().Index,
		table:       linuxMainRouteTable,
	}
	fake.access.Lock()
	fake.routes = slices.DeleteFunc(fake.routes, func(route linuxRoute) bool {
		return route.destination == missing.destination && route.table == missing.table
	})
	fake.routes = append(fake.routes, extra.netlinkRouteToLinuxRoute())
	fake.access.Unlock()
	if err = restoreLinuxLinkRoutes(fake.link, snapshot, tables); err != nil {
		t.Fatalf("restore link routes: %v", err)
	}
	current, err := linuxSnapshotLinkRoutes(fake.link, tables)
	if err != nil {
		t.Fatal(err)
	}
	if len(current) != len(snapshot) {
		t.Fatalf("restored route count = %d, want %d", len(current), len(snapshot))
	}
	for _, state := range snapshot {
		if !slices.Contains(current, state) {
			t.Fatalf("restore lost route %v", state.destination)
		}
	}
	// A repeated restore is idempotent and does not duplicate routes.
	if err = restoreLinuxLinkRoutes(fake.link, snapshot, tables); err != nil {
		t.Fatalf("second restore link routes: %v", err)
	}
	current, _ = linuxSnapshotLinkRoutes(fake.link, tables)
	if len(current) != len(snapshot) {
		t.Fatalf("second restore route count = %d, want %d", len(current), len(snapshot))
	}
}

func (s linuxRouteState) netlinkRouteToLinuxRoute() linuxRoute {
	return linuxRouteFromNetlink(s.netlinkRoute())
}

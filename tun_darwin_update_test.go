//go:build darwin

package tun

import (
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"syscall"
	"testing"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

var errInjectedDarwinRoute = errors.New("injected Darwin route failure")

// This test documents the Darwin EEXIST atomic-replacement contract. It is included in the
// GOOS=darwin test-binary cross-compilation; no macOS runner was available in this lane.
func TestDarwinRouteEEXISTUsesAtomicChangeAndKeepsExistingOnFailure(t *testing.T) {
	oldLookup, oldExec, oldFlush := darwinInterfaceByName, darwinRouteExec, darwinFlushDNSCache
	t.Cleanup(func() {
		darwinInterfaceByName, darwinRouteExec, darwinFlushDNSCache = oldLookup, oldExec, oldFlush
	})
	darwinInterfaceByName = func(string) (*net.Interface, error) {
		return &net.Interface{Index: 7, Name: "utun0"}, nil
	}
	darwinFlushDNSCache = func() {}

	var (
		access     sync.Mutex
		commands   []int
		addCalls   int
		changeFail bool
	)
	reset := func(fail bool) {
		access.Lock()
		commands = nil
		addCalls = 0
		changeFail = fail
		access.Unlock()
	}
	darwinRouteExec = func(_ darwinRoute, command int) error {
		access.Lock()
		defer access.Unlock()
		commands = append(commands, command)
		switch command {
		case unix.RTM_ADD:
			addCalls++
			if addCalls == 1 {
				return unix.EEXIST
			}
		case unix.RTM_CHANGE:
			if changeFail {
				return errInjectedDarwinRoute
			}
		}
		return nil
	}
	options := Options{
		Name:         "utun0",
		MTU:          1500,
		AutoRoute:    true,
		Inet4Address: []netip.Prefix{netip.MustParsePrefix("10.0.0.1/30")},
	}
	native := &NativeTun{options: options}

	// The first ADD reports EEXIST. A rejected atomic CHANGE fails the update without deleting
	// the pre-existing route (no RTM_DELETE before the failed CHANGE).
	reset(true)
	err := native.updateRoutesFor(options, nil)
	if !errors.Is(err, errInjectedDarwinRoute) {
		t.Fatalf("updateRoutesFor error = %v, want the injected CHANGE failure", err)
	}
	access.Lock()
	if len(commands) < 2 || commands[0] != unix.RTM_ADD || commands[1] != unix.RTM_CHANGE {
		access.Unlock()
		t.Fatalf("EEXIST path commands = %v, want ADD then atomic CHANGE", commands)
	}
	for _, command := range commands {
		if command == unix.RTM_DELETE {
			access.Unlock()
			t.Fatal("EEXIST failure path deleted the existing route before the replacement succeeded")
		}
	}
	access.Unlock()

	// With CHANGE supported, the replacement succeeds without a delete/add pair.
	reset(false)
	if err = native.updateRoutesFor(options, nil); err != nil {
		t.Fatalf("updateRoutesFor with successful RTM_CHANGE: %v", err)
	}
	access.Lock()
	sawChange := false
	for _, command := range commands {
		if command == unix.RTM_CHANGE {
			sawChange = true
		}
		if command == unix.RTM_DELETE {
			access.Unlock()
			t.Fatal("EEXIST success path used delete+add instead of atomic CHANGE")
		}
	}
	access.Unlock()
	if !sawChange {
		t.Fatal("EEXIST success path never issued RTM_CHANGE")
	}
	if len(native.routes) == 0 {
		t.Fatal("successful route update recorded no routes")
	}
}

// The first route is an EEXIST replacement that succeeds via RTM_CHANGE; the second route's ADD
// fails. Rolling back the first change must restore the route value that existed before the
// CHANGE, not DELETE the replacement and leave the pre-existing route lost.
func TestDarwinRouteChangeSuccessRollbackRestoresPreviousRouteValue(t *testing.T) {
	oldInterface, oldExec, oldLookup, oldFlush := darwinInterfaceByName, darwinRouteExec, darwinRouteLookup, darwinFlushDNSCache
	t.Cleanup(func() {
		darwinInterfaceByName, darwinRouteExec, darwinRouteLookup, darwinFlushDNSCache = oldInterface, oldExec, oldLookup, oldFlush
	})
	darwinInterfaceByName = func(string) (*net.Interface, error) {
		return &net.Interface{Index: 7, Name: "utun0"}, nil
	}
	darwinFlushDNSCache = func() {}

	firstDestination := netip.MustParsePrefix("198.18.0.0/16")
	secondDestination := netip.MustParsePrefix("198.19.0.0/16")
	previousRoute := darwinRoute{
		destination:    firstDestination,
		gateway:        netip.MustParseAddr("192.0.2.1"),
		interfaceIndex: 9,
		scoped:         false,
	}
	routes := map[netip.Prefix]darwinRoute{firstDestination: previousRoute}
	var (
		access          sync.Mutex
		commands        []int
		executedRoutes  []darwinRoute
		injectedFailure = errors.New("injected second route add failure")
	)
	darwinRouteLookup = func(entry darwinRoute) (darwinRoute, bool, error) {
		access.Lock()
		defer access.Unlock()
		route, found := routes[entry.destination]
		return route, found, nil
	}
	darwinRouteExec = func(entry darwinRoute, command int) error {
		access.Lock()
		defer access.Unlock()
		commands = append(commands, command)
		executedRoutes = append(executedRoutes, entry)
		switch command {
		case unix.RTM_ADD:
			if _, exists := routes[entry.destination]; exists {
				return unix.EEXIST
			}
			if entry.destination == secondDestination {
				return injectedFailure
			}
			routes[entry.destination] = entry
			return nil
		case unix.RTM_CHANGE:
			if _, exists := routes[entry.destination]; !exists {
				return unix.ESRCH
			}
			routes[entry.destination] = entry
			return nil
		case unix.RTM_DELETE:
			if _, exists := routes[entry.destination]; !exists {
				return unix.ESRCH
			}
			delete(routes, entry.destination)
			return nil
		default:
			return nil
		}
	}

	options := Options{
		Name:              "utun0",
		MTU:               1500,
		AutoRoute:         true,
		Inet4Address:      []netip.Prefix{netip.MustParsePrefix("10.0.0.1/30")},
		Inet4RouteAddress: []netip.Prefix{firstDestination, secondDestination},
	}
	native := &NativeTun{options: options}
	var undo optionUpdateUndo
	err := native.updateRoutesFor(options, &undo)
	if !errors.Is(err, injectedFailure) {
		t.Fatalf("updateRoutesFor error = %v, want injected second route failure", err)
	}
	rollbackErr := undo.rollback(err)
	if !errors.Is(rollbackErr, injectedFailure) {
		t.Fatalf("rollback error = %v, want original injected failure", rollbackErr)
	}
	access.Lock()
	defer access.Unlock()
	restored, exists := routes[firstDestination]
	if !exists {
		t.Fatal("rollback deleted the pre-existing route instead of restoring it")
	}
	if restored != previousRoute {
		t.Fatalf("rollback restored %+v, want pre-existing %+v", restored, previousRoute)
	}
	if _, exists = routes[secondDestination]; exists {
		t.Fatal("failed second route was left installed")
	}
	for index, command := range commands {
		if command == unix.RTM_DELETE && executedRoutes[index].destination == firstDestination {
			t.Fatal("rollback of a successful CHANGE issued RTM_DELETE for the first route")
		}
	}
	sawRestoreChange := false
	for index, command := range commands {
		if command == unix.RTM_CHANGE && executedRoutes[index] == previousRoute {
			sawRestoreChange = true
		}
	}
	if !sawRestoreChange {
		t.Fatal("rollback did not issue RTM_CHANGE with the pre-existing route value")
	}
}

// Exercise the actual x/net/route RIB decode -> darwinRoute -> route message encode path with a
// synthetic RIB entry whose gateway is a link-layer sockaddr. Mocking darwinRouteLookup alone
// would miss the gateway type loss that made the reverse CHANGE encode IPv6 "::" instead.
func TestDarwinRouteRIBLinkGatewayRoundTrip(t *testing.T) {
	destination := netip.MustParsePrefix("198.18.0.0/16")
	linkGateway := &route.LinkAddr{
		Index: 9,
		Name:  "en0",
		Addr:  []byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x55},
	}
	original := &route.RouteMessage{
		Version: unix.RTM_VERSION,
		Type:    unix.RTM_GET,
		Flags:   unix.RTF_UP | unix.RTF_GATEWAY | unix.RTF_STATIC,
		Index:   9,
		Seq:     1,
		Addrs:   make([]route.Addr, syscall.RTAX_NETMASK+1),
	}
	original.Addrs[syscall.RTAX_DST] = &route.Inet4Addr{IP: destination.Addr().As4()}
	original.Addrs[syscall.RTAX_NETMASK] = &route.Inet4Addr{IP: [4]byte{255, 255, 0, 0}}
	original.Addrs[syscall.RTAX_GATEWAY] = linkGateway
	rib, err := original.Marshal()
	if err != nil {
		t.Fatalf("marshal synthetic RIB: %v", err)
	}

	parsed, found, err := lookupDarwinRouteRIB(rib, darwinRoute{destination: destination})
	if err != nil {
		t.Fatalf("parse synthetic RIB: %v", err)
	}
	if !found {
		t.Fatal("synthetic RIB route was not found")
	}
	if parsed.gateway.IsValid() {
		t.Fatalf("link-layer gateway became an IP gateway: %v", parsed.gateway)
	}
	if parsed.gatewayLink == nil ||
		parsed.gatewayLink.Index != linkGateway.Index ||
		parsed.gatewayLink.Name != linkGateway.Name ||
		!slices.Equal(parsed.gatewayLink.Addr, linkGateway.Addr) {
		t.Fatalf("lookup lost link-layer gateway: got %+v, want %+v", parsed.gatewayLink, linkGateway)
	}
	message, err := parsed.routeMessage(unix.RTM_CHANGE)
	if err != nil {
		t.Fatalf("build restore CHANGE: %v", err)
	}
	if message.Type != unix.RTM_CHANGE || message.Flags != original.Flags {
		t.Fatalf("restore message type/flags = %d/%#x, want %d/%#x",
			message.Type, message.Flags, unix.RTM_CHANGE, original.Flags)
	}
	restoreGateway, ok := message.Addrs[syscall.RTAX_GATEWAY].(*route.LinkAddr)
	if !ok {
		t.Fatalf("restore CHANGE encoded gateway as %T, want *route.LinkAddr", message.Addrs[syscall.RTAX_GATEWAY])
	}
	if restoreGateway.Index != linkGateway.Index ||
		restoreGateway.Name != linkGateway.Name ||
		!slices.Equal(restoreGateway.Addr, linkGateway.Addr) {
		t.Fatalf("restore CHANGE changed link-layer gateway: got %+v, want %+v", restoreGateway, linkGateway)
	}
	encoded, err := message.Marshal()
	if err != nil {
		t.Fatalf("marshal restore CHANGE: %v", err)
	}
	roundTripMessages, err := route.ParseRIB(route.RIBTypeRoute, encoded)
	if err != nil {
		t.Fatalf("reparse restore CHANGE: %v", err)
	}
	if len(roundTripMessages) != 1 {
		t.Fatalf("reparsed restore message count = %d, want 1", len(roundTripMessages))
	}
	roundTripMessage := roundTripMessages[0].(*route.RouteMessage)
	roundTripGateway, ok := roundTripMessage.Addrs[syscall.RTAX_GATEWAY].(*route.LinkAddr)
	if !ok || roundTripGateway.Index != linkGateway.Index ||
		roundTripGateway.Name != linkGateway.Name ||
		!slices.Equal(roundTripGateway.Addr, linkGateway.Addr) {
		t.Fatalf("wire round trip changed gateway: %+v", roundTripMessage.Addrs[syscall.RTAX_GATEWAY])
	}
}

//go:build windows

package tun

import (
	"errors"
	"net/netip"
	"reflect"
	"sync"
	"testing"

	"github.com/sagernet/sing-tun/internal/winipcfg"
	"golang.org/x/sys/windows"
)

type windowsUpdateFake struct {
	access        sync.Mutex
	addresses     map[winipcfg.AddressFamily][]netip.Prefix
	routes        []winipcfg.RouteData
	familyCalls   int
	flushDNSCalls int
	flushRoutes   int
	failOp        string
	failCount     int
}

var errInjectedWindowsUpdate = errors.New("injected Windows option update failure")

func newWindowsUpdateFake(t *testing.T) *windowsUpdateFake {
	t.Helper()
	fake := &windowsUpdateFake{addresses: make(map[winipcfg.AddressFamily][]netip.Prefix)}
	oldLUID, oldSetAddresses := windowsAdapterLUID, windowsSetIPAddressesForFamily
	oldDeleteAddress, oldAddAddress := windowsDeleteIPAddress, windowsAddIPAddress
	oldFlushDNS, oldDisableRegistration := windowsFlushDNS, windowsDisableDNSRegistration
	oldConfigureFamily, oldEnforce := windowsConfigureFamily, windowsEnforceInterfaceOptions
	oldDeleteRoute, oldAddRoute, oldFlushResolver := windowsDeleteRoute, windowsAddRoute, windowsFlushResolverCache
	windowsAdapterLUID = func(*NativeTun) winipcfg.LUID { return winipcfg.LUID(7) }
	windowsSetIPAddressesForFamily = fake.setAddresses
	windowsDeleteIPAddress = fake.deleteAddress
	windowsAddIPAddress = fake.addAddress
	windowsFlushDNS = fake.flushDNS
	windowsDisableDNSRegistration = func(winipcfg.LUID) error { return nil }
	windowsConfigureFamily = fake.configureFamily
	windowsEnforceInterfaceOptions = func(*NativeTun, winipcfg.LUID, []winipcfg.AddressFamily, Options) {}
	windowsDeleteRoute = fake.deleteRoute
	windowsAddRoute = fake.addRoute
	windowsFlushResolverCache = func() error { fake.access.Lock(); fake.flushRoutes++; fake.access.Unlock(); return nil }
	t.Cleanup(func() {
		windowsAdapterLUID, windowsSetIPAddressesForFamily = oldLUID, oldSetAddresses
		windowsDeleteIPAddress, windowsAddIPAddress = oldDeleteAddress, oldAddAddress
		windowsFlushDNS, windowsDisableDNSRegistration = oldFlushDNS, oldDisableRegistration
		windowsConfigureFamily, windowsEnforceInterfaceOptions = oldConfigureFamily, oldEnforce
		windowsDeleteRoute, windowsAddRoute, windowsFlushResolverCache = oldDeleteRoute, oldAddRoute, oldFlushResolver
	})
	return fake
}

func (f *windowsUpdateFake) failNext(operation string) {
	f.access.Lock()
	f.failOp = operation
	f.failCount = 1
	f.access.Unlock()
}

func (f *windowsUpdateFake) maybeFail(operation string) error {
	if f.failOp == operation && f.failCount > 0 {
		f.failCount--
		return errInjectedWindowsUpdate
	}
	return nil
}

func windowsRoutesForOptions(t *testing.T, options Options) ([]winipcfg.RouteData, []winipcfg.AddressFamily) {
	t.Helper()
	routeRanges, err := options.BuildAutoRouteRanges(false)
	if err != nil {
		t.Fatal(err)
	}
	gateway4, gateway6 := options.Inet4GatewayAddr(), options.Inet6GatewayAddr()
	routes := make([]winipcfg.RouteData, 0, len(routeRanges))
	for _, destination := range routeRanges {
		gateway := gateway4
		if destination.Addr().Is6() {
			gateway = gateway6
		}
		routes = append(routes, winipcfg.RouteData{Destination: destination, NextHop: gateway})
	}
	return routes, routeFamilies(routeRanges)
}

func (f *windowsUpdateFake) seed(t *testing.T, options Options) ([]winipcfg.RouteData, []winipcfg.AddressFamily) {
	t.Helper()
	f.access.Lock()
	f.addresses[windows.AF_INET] = append([]netip.Prefix(nil), options.Inet4Address...)
	f.addresses[windows.AF_INET6] = append([]netip.Prefix(nil), options.Inet6Address...)
	f.access.Unlock()
	routes, families := windowsRoutesForOptions(t, options)
	f.routes = append([]winipcfg.RouteData(nil), routes...)
	return routes, families
}

func (f *windowsUpdateFake) setAddresses(_ winipcfg.LUID, family winipcfg.AddressFamily, addresses []netip.Prefix) error {
	f.access.Lock()
	defer f.access.Unlock()
	if err := f.maybeFail("setAddresses"); err != nil {
		return err
	}
	f.addresses[family] = append([]netip.Prefix(nil), addresses...)
	return nil
}

func (f *windowsUpdateFake) deleteAddress(_ winipcfg.LUID, address netip.Prefix) error {
	f.access.Lock()
	defer f.access.Unlock()
	if err := f.maybeFail("deleteAddress"); err != nil {
		return err
	}
	for family, addresses := range f.addresses {
		for index := range addresses {
			if addresses[index] == address {
				f.addresses[family] = append(addresses[:index], addresses[index+1:]...)
				return nil
			}
		}
	}
	return windows.ERROR_NOT_FOUND
}

func (f *windowsUpdateFake) addAddress(_ winipcfg.LUID, address netip.Prefix) error {
	f.access.Lock()
	defer f.access.Unlock()
	if err := f.maybeFail("addAddress"); err != nil {
		return err
	}
	family := winipcfg.AddressFamily(windows.AF_INET)
	if address.Addr().Is6() {
		family = windows.AF_INET6
	}
	for _, existing := range f.addresses[family] {
		if existing == address {
			return windows.ERROR_OBJECT_ALREADY_EXISTS
		}
	}
	f.addresses[family] = append(f.addresses[family], address)
	return nil
}

func (f *windowsUpdateFake) flushDNS(_ winipcfg.LUID, _ winipcfg.AddressFamily) error {
	f.access.Lock()
	defer f.access.Unlock()
	if err := f.maybeFail("flushDNS"); err != nil {
		return err
	}
	f.flushDNSCalls++
	return nil
}

func (f *windowsUpdateFake) configureFamily(_ *NativeTun, _ winipcfg.LUID, _ winipcfg.AddressFamily, _ Options) error {
	f.access.Lock()
	defer f.access.Unlock()
	if err := f.maybeFail("configureFamily"); err != nil {
		return err
	}
	f.familyCalls++
	return nil
}

func (f *windowsUpdateFake) deleteRoute(_ winipcfg.LUID, route winipcfg.RouteData) error {
	f.access.Lock()
	defer f.access.Unlock()
	if err := f.maybeFail("deleteRoute"); err != nil {
		return err
	}
	for index := range f.routes {
		if f.routes[index] == route {
			f.routes = append(f.routes[:index], f.routes[index+1:]...)
			return nil
		}
	}
	return windows.ERROR_NOT_FOUND
}

func (f *windowsUpdateFake) addRoute(_ winipcfg.LUID, route winipcfg.RouteData) error {
	f.access.Lock()
	defer f.access.Unlock()
	if err := f.maybeFail("addRoute"); err != nil {
		return err
	}
	for _, existing := range f.routes {
		if existing == route {
			return windows.ERROR_OBJECT_ALREADY_EXISTS
		}
	}
	f.routes = append(f.routes, route)
	return nil
}

func (f *windowsUpdateFake) matches(options Options) error {
	f.access.Lock()
	defer f.access.Unlock()
	if len(f.addresses[windows.AF_INET]) != len(options.Inet4Address) || len(f.addresses[windows.AF_INET6]) != len(options.Inet6Address) {
		return errors.New("address count differs from desired options")
	}
	for _, want := range options.Inet4Address {
		found := false
		for _, got := range f.addresses[windows.AF_INET] {
			if got == want {
				found = true
				break
			}
		}
		if !found {
			return errors.New("IPv4 address set differs from desired options")
		}
	}
	for _, want := range options.Inet6Address {
		found := false
		for _, got := range f.addresses[windows.AF_INET6] {
			if got == want {
				found = true
				break
			}
		}
		if !found {
			return errors.New("IPv6 address set differs from desired options")
		}
	}
	return nil
}

func (f *windowsUpdateFake) matchesRoutes(routes []winipcfg.RouteData) bool {
	f.access.Lock()
	defer f.access.Unlock()
	if len(f.routes) != len(routes) {
		return false
	}
	for _, want := range routes {
		found := false
		for _, got := range f.routes {
			if got == want {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func windowsUpdateOptionsPair() (Options, Options) {
	previous := Options{
		Name:               "tun0",
		MTU:                1500,
		Inet4Address:       []netip.Prefix{netip.MustParsePrefix("10.0.0.1/30")},
		Inet6Address:       []netip.Prefix{netip.MustParsePrefix("fd00::1/126")},
		AutoRoute:          true,
		IPRoute2TableIndex: 2022,
	}
	next := previous
	next.Inet4Address = []netip.Prefix{netip.MustParsePrefix("10.0.1.1/30")}
	next.Inet4RouteAddress = []netip.Prefix{netip.MustParsePrefix("198.18.0.0/15")}
	return previous, next
}

func TestWindowsUpdateOptionsFailureRollsBackAndSameValueRetryConverges(t *testing.T) {
	previous, next := windowsUpdateOptionsPair()
	nextRoutes, nextFamilies := windowsRoutesForOptions(t, next)
	for _, operation := range []string{"deleteAddress", "addAddress", "configureFamily", "deleteRoute", "addRoute"} {
		t.Run(operation, func(t *testing.T) {
			fake := newWindowsUpdateFake(t)
			previousRoutes, previousFamilies := fake.seed(t, previous)
			native := &NativeTun{options: previous, routes: append([]winipcfg.RouteData(nil), previousRoutes...), routeFamilies: previousFamilies}
			fake.failNext(operation)
			err := native.UpdateOptions(next)
			if err == nil {
				t.Fatalf("UpdateOptions succeeded despite injecting %s failure", operation)
			}
			if !errors.Is(err, errInjectedWindowsUpdate) {
				t.Fatalf("UpdateOptions error %v does not wrap the injected cause", err)
			}
			if !reflect.DeepEqual(native.options, previous) {
				t.Fatal("failed UpdateOptions published the target options")
			}
			if err = fake.matches(previous); err != nil {
				t.Fatalf("failed UpdateOptions left address state partial: %v", err)
			}
			if !fake.matchesRoutes(previousRoutes) {
				t.Fatal("failed UpdateOptions left route state partial")
			}
			if !reflect.DeepEqual(native.routes, previousRoutes) || !reflect.DeepEqual(native.routeFamilies, previousFamilies) {
				t.Fatal("failed UpdateOptions left the route cache partial")
			}

			if err = native.UpdateOptions(next); err != nil {
				t.Fatalf("same-value retry after %s failure: %v", operation, err)
			}
			if !reflect.DeepEqual(native.options, next) {
				t.Fatal("successful retry did not publish target options")
			}
			if err = fake.matches(next); err != nil {
				t.Fatalf("same-value retry did not converge addresses: %v", err)
			}
			if !fake.matchesRoutes(nextRoutes) || !reflect.DeepEqual(native.routes, nextRoutes) || !reflect.DeepEqual(native.routeFamilies, nextFamilies) {
				t.Fatal("same-value retry did not converge routes")
			}
			if err = native.UpdateOptions(next); err != nil {
				t.Fatalf("idempotent UpdateOptions: %v", err)
			}
			if err = fake.matches(next); err != nil {
				t.Fatalf("idempotent UpdateOptions changed addresses: %v", err)
			}
		})
	}
}

func TestWindowsUpdateOptionsRetryAfterRollbackFailureConverges(t *testing.T) {
	previous, next := windowsUpdateOptionsPair()
	fake := newWindowsUpdateFake(t)
	previousRoutes, previousFamilies := fake.seed(t, previous)
	native := &NativeTun{options: previous, routes: previousRoutes, routeFamilies: previousFamilies}
	fake.access.Lock()
	fake.failOp = "addAddress"
	fake.failCount = 2 // the target add fails, and so does the first rollback re-add
	fake.access.Unlock()
	if err := native.UpdateOptions(next); err == nil {
		t.Fatal("UpdateOptions succeeded despite injected failures")
	}
	if !reflect.DeepEqual(native.options, previous) {
		t.Fatal("failed UpdateOptions published the target options")
	}
	if err := native.UpdateOptions(next); err != nil {
		t.Fatalf("retry after rollback failure: %v", err)
	}
	if err := fake.matches(next); err != nil {
		t.Fatalf("retry after rollback failure did not converge addresses: %v", err)
	}
	nextRoutes, _ := windowsRoutesForOptions(t, next)
	if !fake.matchesRoutes(nextRoutes) {
		t.Fatal("retry after rollback failure did not converge routes")
	}
}

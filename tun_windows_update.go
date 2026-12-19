//go:build windows

package tun

import (
	"errors"
	"net/netip"

	"github.com/sagernet/sing-tun/internal/winipcfg"
	"github.com/sagernet/sing/common/windnsapi"
	"golang.org/x/sys/windows"
)

// These indirections are the Windows option-update backend. Production points at the adapter's
// LUID and winipcfg; the convergence tests replace them with an in-memory model so no real
// adapter or administrator privilege is required.
var (
	windowsAdapterLUID             = func(t *NativeTun) winipcfg.LUID { return winipcfg.LUID(t.adapter.LUID()) }
	windowsSetIPAddressesForFamily = func(luid winipcfg.LUID, family winipcfg.AddressFamily, addresses []netip.Prefix) error {
		return luid.SetIPAddressesForFamily(family, addresses)
	}
	windowsDeleteIPAddress        = func(luid winipcfg.LUID, address netip.Prefix) error { return luid.DeleteIPAddress(address) }
	windowsAddIPAddress           = func(luid winipcfg.LUID, address netip.Prefix) error { return luid.AddIPAddress(address) }
	windowsFlushDNS               = func(luid winipcfg.LUID, family winipcfg.AddressFamily) error { return luid.FlushDNS(family) }
	windowsDisableDNSRegistration = func(luid winipcfg.LUID) error { return luid.DisableDNSRegistration() }
	windowsConfigureFamily        = func(t *NativeTun, luid winipcfg.LUID, family winipcfg.AddressFamily, options Options) error {
		return t.configureFamily(luid, family, options)
	}
	windowsEnforceInterfaceOptions = func(t *NativeTun, luid winipcfg.LUID, families []winipcfg.AddressFamily, options Options) {
		t.enforceInterfaceOptionsFor(luid, families, options)
	}
	windowsDeleteRoute = func(luid winipcfg.LUID, route winipcfg.RouteData) error {
		return luid.DeleteRoute(route.Destination, route.NextHop)
	}
	windowsAddRoute = func(luid winipcfg.LUID, route winipcfg.RouteData) error {
		return luid.AddRoute(route.Destination, route.NextHop, route.Metric)
	}
	windowsFlushResolverCache = windnsapi.FlushResolverCache
)

func windowsObjectMissing(err error) bool {
	return errors.Is(err, windows.ERROR_NOT_FOUND) ||
		errors.Is(err, windows.ERROR_OBJECT_NOT_FOUND) ||
		errors.Is(err, windows.ERROR_FILE_NOT_FOUND) ||
		errors.Is(err, windows.ERROR_PATH_NOT_FOUND)
}

func windowsObjectAlreadyExists(err error) bool {
	return errors.Is(err, windows.ERROR_OBJECT_ALREADY_EXISTS) ||
		errors.Is(err, windows.ERROR_FILE_EXISTS) ||
		errors.Is(err, windows.ERROR_ALREADY_EXISTS)
}

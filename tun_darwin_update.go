//go:build darwin

package tun

import (
	"errors"
	"net"
	"net/netip"
	"unsafe"

	E "github.com/sagernet/sing/common/exceptions"
	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

// These indirections are the Darwin option-update backend. Production points at the ioctl/route
// socket implementations; they also let the transaction logic be compiled and driven by tests.
var (
	darwinAddressIoctl    = addressIoctl
	darwinInterfaceByName = net.InterfaceByName
	darwinRouteExec       = func(entry darwinRoute, command int) error { return entry.exec(command) }
	darwinRouteLookup     = lookupDarwinRoute
	darwinFlushDNSCache   = flushDNSCache
)

// lookupDarwinRoute reads the existing route that RTM_CHANGE is about to replace. RTM_ADD only
// reports EEXIST; it does not return the route it collided with, so the old value is needed to
// register a real inverse (RTM_CHANGE back to the old route) instead of deleting what another
// writer had installed before this update.
func lookupDarwinRoute(entry darwinRoute) (darwinRoute, bool, error) {
	ribMessage, err := route.FetchRIB(unix.AF_UNSPEC, route.RIBTypeRoute, 0)
	if err != nil {
		return darwinRoute{}, false, E.Cause(err, "fetch routing table")
	}
	return lookupDarwinRouteRIB(ribMessage, entry)
}

// lookupDarwinRouteRIB is the parse/convert half of lookupDarwinRoute, kept separate so a
// synthetic RIB can exercise the actual x/net/route decoding and re-encoding seam without a Mac.
func lookupDarwinRouteRIB(ribMessage []byte, entry darwinRoute) (darwinRoute, bool, error) {
	routeMessages, err := route.ParseRIB(route.RIBTypeRoute, ribMessage)
	if err != nil {
		return darwinRoute{}, false, E.Cause(err, "parse routing table")
	}
	var candidates []darwinRoute
	for _, rawRouteMessage := range routeMessages {
		routeMessage, ok := rawRouteMessage.(*route.RouteMessage)
		if !ok || len(routeMessage.Addrs) <= unix.RTAX_NETMASK {
			continue
		}
		destination, ok := darwinLookupPrefix(routeMessage)
		if !ok || destination != entry.destination {
			continue
		}
		gateway := netip.Addr{}
		var gatewayLink *route.LinkAddr
		interfaceIndex := routeMessage.Index
		switch gatewayAddress := routeMessage.Addrs[unix.RTAX_GATEWAY].(type) {
		case *route.Inet4Addr:
			gateway = netip.AddrFrom4(gatewayAddress.IP)
		case *route.Inet6Addr:
			gateway = netip.AddrFrom16(gatewayAddress.IP)
		case *route.LinkAddr:
			gatewayLink = gatewayAddress
			if interfaceIndex == 0 {
				interfaceIndex = gatewayAddress.Index
			}
		default:
			continue
		}
		scoped := routeMessage.Flags&unix.RTF_IFSCOPE != 0
		if scoped != entry.scoped || (entry.scoped && interfaceIndex != entry.interfaceIndex) {
			continue
		}
		candidates = append(candidates, darwinRoute{
			destination:     destination,
			gateway:         gateway,
			interfaceIndex:  interfaceIndex,
			scoped:          scoped,
			gatewayLink:     gatewayLink,
			originalMessage: routeMessage,
		})
	}
	if len(candidates) == 0 {
		return darwinRoute{}, false, nil
	}
	for _, candidate := range candidates {
		if candidate == entry {
			return candidate, true, nil
		}
	}
	return candidates[0], true, nil
}

func darwinLookupPrefix(routeMessage *route.RouteMessage) (netip.Prefix, bool) {
	switch destination := routeMessage.Addrs[unix.RTAX_DST].(type) {
	case *route.Inet4Addr:
		mask, ok := routeMessage.Addrs[unix.RTAX_NETMASK].(*route.Inet4Addr)
		if !ok {
			return netip.Prefix{}, false
		}
		ones, bits := net.IPMask(mask.IP[:]).Size()
		if bits != 32 {
			return netip.Prefix{}, false
		}
		return netip.PrefixFrom(netip.AddrFrom4(destination.IP), ones).Masked(), true
	case *route.Inet6Addr:
		mask, ok := routeMessage.Addrs[unix.RTAX_NETMASK].(*route.Inet6Addr)
		if !ok {
			return netip.Prefix{}, false
		}
		ones, bits := net.IPMask(mask.IP[:]).Size()
		if bits != 128 {
			return netip.Prefix{}, false
		}
		return netip.PrefixFrom(netip.AddrFrom16(destination.IP), ones).Masked(), true
	default:
		return netip.Prefix{}, false
	}
}

func darwinRemoveAddress(name string, address netip.Prefix) error {
	if address.Addr().Is4() {
		var request struct {
			Name [unix.IFNAMSIZ]byte
			Addr unix.RawSockaddrInet4
		}
		copy(request.Name[:], name)
		request.Addr = unix.RawSockaddrInet4{Len: unix.SizeofSockaddrInet4, Family: unix.AF_INET, Addr: address.Addr().As4()}
		return darwinAddressIoctl(unix.AF_INET, unix.SIOCDIFADDR, unsafe.Pointer(&request))
	}
	var request ifReq6
	copy(request.Name[:], name)
	request.Addr = unix.RawSockaddrInet6{Len: unix.SizeofSockaddrInet6, Family: unix.AF_INET6, Addr: address.Addr().As16()}
	return darwinAddressIoctl(unix.AF_INET6, SIOCDIFADDR_IN6, unsafe.Pointer(&request))
}

func darwinAddAddress(name string, address netip.Prefix) error {
	if address.Addr().Is4() {
		var request ifAliasReq
		copy(request.Name[:], name)
		request.Addr = unix.RawSockaddrInet4{Len: unix.SizeofSockaddrInet4, Family: unix.AF_INET, Addr: address.Addr().As4()}
		request.Dstaddr = request.Addr
		request.Mask = unix.RawSockaddrInet4{Len: unix.SizeofSockaddrInet4, Family: unix.AF_INET, Addr: [4]byte(net.CIDRMask(address.Bits(), 32))}
		return darwinAddressIoctl(unix.AF_INET, unix.SIOCAIFADDR, unsafe.Pointer(&request))
	}
	var request ifAliasReq6
	copy(request.Name[:], name)
	request.Addr = unix.RawSockaddrInet6{Len: unix.SizeofSockaddrInet6, Family: unix.AF_INET6, Addr: address.Addr().As16()}
	request.Mask = unix.RawSockaddrInet6{Len: unix.SizeofSockaddrInet6, Family: unix.AF_INET6, Addr: [16]byte(net.CIDRMask(address.Bits(), 128))}
	request.Flags = IN6_IFF_NODAD | IN6_IFF_SECURED
	request.Lifetime = addrLifetime6{Vltime: ND6_INFINITE_LIFETIME, Pltime: ND6_INFINITE_LIFETIME}
	return darwinAddressIoctl(unix.AF_INET6, SIOCAIFADDR_IN6, unsafe.Pointer(&request))
}

func darwinAddressMissing(err error) bool {
	return errors.Is(err, unix.ENOENT) || errors.Is(err, unix.EADDRNOTAVAIL) || errors.Is(err, unix.EINVAL)
}

func darwinAddressExists(err error) bool {
	return errors.Is(err, unix.EEXIST) || errors.Is(err, unix.EADDRINUSE)
}

// updateDarwinAddressesTracked is the Darwin half of an option update with an undo closure. It
// records only addresses whose ioctl actually succeeded, so a rollback never removes an address
// that was already present before the update.
func updateDarwinAddressesTracked(previous, next *Options) (func() error, error) {
	var removed, added []netip.Prefix
	undo := func() error {
		var errs error
		for _, address := range added {
			err := darwinRemoveAddress(next.Name, address)
			if err != nil && !darwinAddressMissing(err) {
				errs = errors.Join(errs, E.Cause(err, "rollback remove address ", address))
			}
		}
		for _, address := range removed {
			err := darwinAddAddress(next.Name, address)
			if err != nil && !darwinAddressExists(err) {
				errs = errors.Join(errs, E.Cause(err, "rollback add address ", address))
			}
		}
		return errs
	}
	for _, address := range difference(previous.Inet4Address, next.Inet4Address) {
		err := darwinRemoveAddress(next.Name, address)
		if err != nil {
			if darwinAddressMissing(err) {
				continue
			}
			return undo, E.Cause(err, "remove address ", address)
		}
		removed = append(removed, address)
	}
	for _, address := range difference(previous.Inet6Address, next.Inet6Address) {
		err := darwinRemoveAddress(next.Name, address)
		if err != nil {
			if darwinAddressMissing(err) {
				continue
			}
			return undo, E.Cause(err, "remove address ", address)
		}
		removed = append(removed, address)
	}
	for _, address := range difference(next.Inet4Address, previous.Inet4Address) {
		err := darwinAddAddress(next.Name, address)
		if err != nil {
			if darwinAddressExists(err) {
				continue
			}
			return undo, E.Cause(err, "add address ", address)
		}
		added = append(added, address)
	}
	for _, address := range difference(next.Inet6Address, previous.Inet6Address) {
		err := darwinAddAddress(next.Name, address)
		if err != nil {
			if darwinAddressExists(err) {
				continue
			}
			return undo, E.Cause(err, "add address ", address)
		}
		added = append(added, address)
	}
	return undo, nil
}

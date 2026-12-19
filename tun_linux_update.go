//go:build linux

package tun

import (
	"errors"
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
	linuxRuleList          = netlink.RuleList
	linuxRuleDel           = netlink.RuleDel
	linuxRuleAdd           = netlink.RuleAdd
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
func updateLinuxAddressesTracked(tunLink netlink.Link, previous, addresses []netip.Prefix) (func() error, error) {
	restoreAddresses := append([]netip.Prefix(nil), previous...)
	var removed, added []netip.Prefix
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
			return undo, E.Cause(err, "delete address ", address)
		}
		removed = append(removed, address)
	}
	currentPrevious := previous
	if len(removed) > 0 && len(addresses) > 0 {
		// Linux can remove secondary IPv4 addresses together with the primary address of a subnet.
		installed, err := linuxInstalledAddresses(tunLink)
		if err != nil {
			return undo, err
		}
		currentPrevious = installed
	}
	for _, address := range difference(addresses, currentPrevious) {
		err := linuxAddrAdd(tunLink, linuxLinkAddress(address))
		if err != nil {
			if linuxAlreadyExists(err) {
				continue
			}
			return undo, E.Cause(err, "add address ", address)
		}
		added = append(added, address)
	}
	return undo, nil
}

// addLinuxRule is the single-rule half of addRules with an explicit "was it actually added"
// answer for the update transaction.
func addLinuxRule(rule *netlink.Rule) (bool, error) {
	if rule.Priority < 0 {
		rule.Priority = nextIndex6()
	}
	err := linuxRuleAdd(rule)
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

// applyLinuxOptionsUpdate applies one complete old -> next transition transactionally. Every
// successful mutation registers its inverse before the next step can fail; a failure runs them
// all and returns the original cause (joined with any rollback errors), leaving the previous
// options cache accurate for a same-value retry. Additions/removals treat the already-there and
// already-gone cases idempotently, so replay after a failed rollback also converges.
func applyLinuxOptionsUpdate(tunLink netlink.Link, previous, next Options) error {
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
		err = linuxRuleDel(rule)
		if err != nil {
			if linuxMissing(err) {
				continue
			}
			return undo.rollback(E.Cause(err, "delete rule ", index))
		}
		removed := rule
		undo.push(func() error {
			if restoreErr := linuxRuleAdd(removed); restoreErr != nil && !linuxAlreadyExists(restoreErr) {
				return E.Cause(restoreErr, "restore rule")
			}
			return nil
		})
	}
	for _, route := range difference(oldRoutes, routes) {
		err = linuxRouteDel(route.netlinkRoute())
		if err != nil {
			if linuxMissing(err) {
				continue
			}
			return undo.rollback(E.Cause(err, "delete route ", route.destination))
		}
		removed := route
		undo.push(func() error {
			if restoreErr := linuxRouteAdd(removed.netlinkRoute()); restoreErr != nil && !linuxAlreadyExists(restoreErr) {
				return E.Cause(restoreErr, "restore route ", removed.destination)
			}
			return nil
		})
	}

	addressUndo, err := updateLinuxAddressesTracked(tunLink, oldAddresses, addresses)
	if err != nil {
		if addressUndo != nil {
			if restoreErr := addressUndo(); restoreErr != nil {
				return undo.rollback(E.Errors(err, restoreErr))
			}
		}
		return undo.rollback(err)
	}
	undo.push(addressUndo)
	refreshRoutes := len(routes) > 0 && len(difference(previous.Inet4Address, next.Inet4Address)) > 0
	if refreshRoutes {
		// Removing the last IPv4 address also drops the interface's IPv4 routes, including those in policy routing tables.
		oldRoutes, err = installedRoutes(tunLink, next.IPRoute2TableIndex)
		if err != nil {
			return undo.rollback(err)
		}
	}
	for _, route := range difference(routes, oldRoutes) {
		err = linuxRouteAdd(route.netlinkRoute())
		if err != nil {
			if linuxAlreadyExists(err) {
				continue
			}
			return undo.rollback(E.Cause(err, "add route ", route.destination))
		}
		added := route
		undo.push(func() error {
			if restoreErr := linuxRouteDel(added.netlinkRoute()); restoreErr != nil && !linuxMissing(restoreErr) {
				return E.Cause(restoreErr, "rollback delete route ", added.destination)
			}
			return nil
		})
	}
	for index, rule := range ruleDifference(rules, oldRules) {
		added, addErr := addLinuxRule(rule)
		if added {
			addedRule := rule
			undo.push(func() error {
				if restoreErr := linuxRuleDel(addedRule); restoreErr != nil && !linuxMissing(restoreErr) {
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

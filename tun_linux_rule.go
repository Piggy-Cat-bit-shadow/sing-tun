//go:build linux

package tun

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"sync"

	"github.com/sagernet/netlink"
	"github.com/sagernet/netlink/nl"
	E "github.com/sagernet/sing/common/exceptions"
	"golang.org/x/sys/unix"
)

// linuxOwnedRule is a fib rule together with the 8-bit originator tag
// (FRA_PROTOCOL) that says which TUN instance installed it. fib rules are
// ordered by priority, not addressed by it: several rules share one priority,
// and unrelated programs install rules at the priorities this package uses.
// Deleting by priority (or even by the selector alone) therefore removed rules
// owned by another program or another TUN instance. FRA_PROTOCOL is kernel
// metadata, not part of packet matching, and the kernel treats two otherwise
// identical rules with different originator tags as distinct entries.
//
// sagernet/netlink does not expose FRA_PROTOCOL, so this file carries the small
// amount of rtnetlink wire encoding needed to set and read it. The encoding
// mirrors netlink's RuleAdd/RuleListFiltered for the fields used by Options.
type linuxOwnedRule struct {
	Rule  netlink.Rule
	Owner uint8
}

// Originator values reserved for this package's live TUN instances. RTPROT values 0..192 include
// kernel, boot, routing-suite and user-daemon values; 200..254 are outside that well-known set.
// A tag is also checked against every protocol currently present in the rule and route tables.
var linuxOwnerPool struct {
	access sync.Mutex
	used   map[uint8]struct{}
}

func acquireLinuxOwner() (uint8, error) {
	linuxOwnerPool.access.Lock()
	defer linuxOwnerPool.access.Unlock()
	rules, err := linuxRuleListOwned(netlink.FAMILY_ALL)
	if err != nil {
		return 0, E.Cause(err, "list rules for ownership")
	}
	used := make(map[uint8]struct{}, len(linuxOwnerPool.used)+len(rules))
	for owner := range linuxOwnerPool.used {
		used[owner] = struct{}{}
	}
	for _, rule := range rules {
		if rule.Owner != 0 {
			used[rule.Owner] = struct{}{}
		}
	}
	if routes, routeErr := netlink.RouteList(nil, netlink.FAMILY_ALL); routeErr == nil {
		for _, route := range routes {
			if route.Protocol != 0 {
				used[uint8(route.Protocol)] = struct{}{}
			}
		}
	}
	for owner := uint8(200); owner <= 254; owner++ {
		if _, loaded := used[owner]; loaded {
			continue
		}
		if linuxOwnerPool.used == nil {
			linuxOwnerPool.used = make(map[uint8]struct{})
		}
		linuxOwnerPool.used[owner] = struct{}{}
		return owner, nil
	}
	return 0, E.New("no unused Linux originator protocol for this TUN")
}

// releaseLinuxOwner returns a tag to the pool only after the instance removed its rules and
// routes. A failed cleanup keeps the tag reserved so a later TUN cannot inherit leftovers it did
// not create.
func releaseLinuxOwner(owner uint8) {
	if owner == 0 {
		return
	}
	linuxOwnerPool.access.Lock()
	delete(linuxOwnerPool.used, owner)
	linuxOwnerPool.access.Unlock()
}

func linuxRuleAddOwned(rule *netlink.Rule, owner uint8) error {
	req := nl.NewNetlinkRequest(unix.RTM_NEWRULE, unix.NLM_F_CREATE|unix.NLM_F_EXCL|unix.NLM_F_ACK)
	if err := ruleHandleOwned(rule, owner, req); err != nil {
		return err
	}
	_, err := req.Execute(unix.NETLINK_ROUTE, 0)
	return err
}

func linuxRuleDelOwned(rule *netlink.Rule, owner uint8) error {
	req := nl.NewNetlinkRequest(unix.RTM_DELRULE, unix.NLM_F_ACK)
	if err := ruleHandleOwned(rule, owner, req); err != nil {
		return err
	}
	_, err := req.Execute(unix.NETLINK_ROUTE, 0)
	return err
}

func ruleHandleOwned(rule *netlink.Rule, owner uint8, req *nl.NetlinkRequest) error {
	msg := nl.NewRtMsg()
	msg.Family = unix.AF_UNSPEC
	msg.Protocol = unix.RTPROT_BOOT
	msg.Scope = unix.RT_SCOPE_UNIVERSE
	msg.Table = unix.RT_TABLE_UNSPEC
	msg.Type = unix.RTN_UNSPEC
	if rule.Type > 0 {
		msg.Type = uint8(rule.Type)
	} else if rule.Table >= 0 {
		msg.Type = unix.FR_ACT_TO_TBL
	} else if rule.Goto >= 0 {
		msg.Type = unix.FR_ACT_GOTO
	} else if req.NlMsghdr.Flags&unix.NLM_F_CREATE > 0 {
		msg.Type = unix.FR_ACT_NOP
	}
	if rule.Invert {
		msg.Flags |= netlink.FibRuleInvert
	}
	if rule.Family != 0 {
		msg.Family = uint8(rule.Family)
	}
	if rule.Table >= 0 && rule.Table < 256 {
		msg.Table = uint8(rule.Table)
	}
	if rule.Tos != 0 {
		msg.Tos = uint8(rule.Tos)
	}

	var dstFamily uint8
	var rtAttrs []*nl.RtAttr
	if rule.Dst.IsValid() {
		msg.Dst_len = uint8(rule.Dst.Bits())
		msg.Family = uint8(nl.GetIPFamily(rule.Dst.Addr().AsSlice()))
		dstFamily = msg.Family
		rtAttrs = append(rtAttrs, nl.NewRtAttr(unix.RTA_DST, rulePrefixBytes(rule.Dst)))
	}
	if rule.Src.IsValid() {
		msg.Src_len = uint8(rule.Src.Bits())
		msg.Family = uint8(nl.GetIPFamily(rule.Src.Addr().AsSlice()))
		if dstFamily != 0 && dstFamily != msg.Family {
			return fmt.Errorf("source and destination ip are not the same IP family")
		}
		rtAttrs = append(rtAttrs, nl.NewRtAttr(unix.RTA_SRC, rulePrefixBytes(rule.Src)))
	}

	req.AddData(msg)
	for _, attr := range rtAttrs {
		req.AddData(attr)
	}
	if rule.Priority >= 0 {
		req.AddData(nl.NewRtAttr(nl.FRA_PRIORITY, ruleUint32(uint32(rule.Priority))))
	}
	if rule.MarkSet {
		req.AddData(nl.NewRtAttr(nl.FRA_FWMARK, ruleUint32(rule.Mark)))
	}
	if rule.Mask != -1 {
		req.AddData(nl.NewRtAttr(nl.FRA_FWMASK, ruleUint32(uint32(rule.Mask))))
	}
	if rule.Flow >= 0 {
		req.AddData(nl.NewRtAttr(nl.FRA_FLOW, ruleUint32(uint32(rule.Flow))))
	}
	if rule.TunID > 0 {
		value := make([]byte, 8)
		binary.NativeEndian.PutUint64(value, uint64(rule.TunID))
		req.AddData(nl.NewRtAttr(nl.FRA_TUN_ID, value))
	}
	if rule.Table >= 0 {
		req.AddData(nl.NewRtAttr(nl.FRA_TABLE, ruleUint32(uint32(rule.Table))))
		if rule.SuppressPrefixlen >= 0 {
			req.AddData(nl.NewRtAttr(nl.FRA_SUPPRESS_PREFIXLEN, ruleUint32(uint32(rule.SuppressPrefixlen))))
		}
		if rule.SuppressIfgroup >= 0 {
			req.AddData(nl.NewRtAttr(nl.FRA_SUPPRESS_IFGROUP, ruleUint32(uint32(rule.SuppressIfgroup))))
		}
	}
	if rule.IifName != "" {
		req.AddData(nl.NewRtAttr(nl.FRA_IIFNAME, []byte(rule.IifName+"\x00")))
	}
	if rule.OifName != "" {
		req.AddData(nl.NewRtAttr(nl.FRA_OIFNAME, []byte(rule.OifName+"\x00")))
	}
	if rule.Goto >= 0 {
		req.AddData(nl.NewRtAttr(nl.FRA_GOTO, ruleUint32(uint32(rule.Goto))))
	}
	if rule.IPProto > 0 {
		req.AddData(nl.NewRtAttr(nl.FRA_IP_PROTO, []byte{uint8(rule.IPProto)}))
	}
	if rule.Dport != nil {
		value := make([]byte, 4)
		binary.NativeEndian.PutUint16(value[0:2], rule.Dport.Start)
		binary.NativeEndian.PutUint16(value[2:4], rule.Dport.End)
		req.AddData(nl.NewRtAttr(nl.FRA_DPORT_RANGE, value))
	}
	if rule.Sport != nil {
		value := make([]byte, 4)
		binary.NativeEndian.PutUint16(value[0:2], rule.Sport.Start)
		binary.NativeEndian.PutUint16(value[2:4], rule.Sport.End)
		req.AddData(nl.NewRtAttr(nl.FRA_SPORT_RANGE, value))
	}
	if rule.UIDRange != nil {
		value := make([]byte, 8)
		binary.NativeEndian.PutUint32(value[0:4], rule.UIDRange.Start)
		binary.NativeEndian.PutUint32(value[4:8], rule.UIDRange.End)
		req.AddData(nl.NewRtAttr(nl.FRA_UID_RANGE, value))
	}
	req.AddData(nl.NewRtAttr(nl.FRA_PROTOCOL, []byte{owner}))
	return nil
}

func rulePrefixBytes(prefix netip.Prefix) []byte {
	if prefix.Addr().Is4() {
		addr := prefix.Addr().As4()
		return addr[:]
	}
	addr := prefix.Addr().As16()
	return addr[:]
}

func ruleUint32(value uint32) []byte {
	data := make([]byte, 4)
	binary.NativeEndian.PutUint32(data, value)
	return data
}

func linuxRuleListOwned(family int) ([]linuxOwnedRule, error) {
	req := nl.NewNetlinkRequest(unix.RTM_GETRULE, unix.NLM_F_DUMP|unix.NLM_F_REQUEST)
	req.AddData(nl.NewIfInfomsg(family))
	msgs, err := req.Execute(unix.NETLINK_ROUTE, unix.RTM_NEWRULE)
	if err != nil {
		return nil, err
	}
	rules := make([]linuxOwnedRule, 0, len(msgs))
	for _, raw := range msgs {
		msg := nl.DeserializeRtMsg(raw)
		attrs, err := nl.ParseRouteAttr(raw[msg.Len():])
		if err != nil {
			return nil, err
		}
		rule := netlink.NewRule()
		rule.Family = int(msg.Family)
		rule.Type = msg.Type
		rule.Invert = msg.Flags&netlink.FibRuleInvert > 0
		rule.Tos = uint(msg.Tos)
		owner := uint8(0)
		for _, attr := range attrs {
			switch attr.Attr.Type {
			case unix.RTA_TABLE:
				rule.Table = int(binary.NativeEndian.Uint32(attr.Value[0:4]))
			case nl.FRA_SRC:
				addr, _ := netip.AddrFromSlice(attr.Value)
				if addr.Is4In6() {
					addr = netip.AddrFrom4(addr.As4())
				}
				rule.Src = netip.PrefixFrom(addr, int(msg.Src_len))
			case nl.FRA_DST:
				addr, _ := netip.AddrFromSlice(attr.Value)
				if addr.Is4In6() {
					addr = netip.AddrFrom4(addr.As4())
				}
				rule.Dst = netip.PrefixFrom(addr, int(msg.Dst_len))
			case nl.FRA_FWMARK:
				rule.Mark = binary.NativeEndian.Uint32(attr.Value[0:4])
				rule.MarkSet = true
			case nl.FRA_FWMASK:
				rule.Mask = int(binary.NativeEndian.Uint32(attr.Value[0:4]))
			case nl.FRA_TUN_ID:
				rule.TunID = uint(binary.NativeEndian.Uint64(attr.Value[0:8]))
			case nl.FRA_IIFNAME:
				rule.IifName = string(attr.Value[:len(attr.Value)-1])
			case nl.FRA_OIFNAME:
				rule.OifName = string(attr.Value[:len(attr.Value)-1])
			case nl.FRA_SUPPRESS_PREFIXLEN:
				value := binary.NativeEndian.Uint32(attr.Value[0:4])
				if value != 0xffffffff {
					rule.SuppressPrefixlen = int(value)
				}
			case nl.FRA_SUPPRESS_IFGROUP:
				value := binary.NativeEndian.Uint32(attr.Value[0:4])
				if value != 0xffffffff {
					rule.SuppressIfgroup = int(value)
				}
			case nl.FRA_FLOW:
				rule.Flow = int(binary.NativeEndian.Uint32(attr.Value[0:4]))
			case nl.FRA_GOTO:
				rule.Goto = int(binary.NativeEndian.Uint32(attr.Value[0:4]))
			case nl.FRA_PRIORITY:
				rule.Priority = int(binary.NativeEndian.Uint32(attr.Value[0:4]))
			case nl.FRA_IP_PROTO:
				rule.IPProto = int(attr.Value[0])
			case nl.FRA_DPORT_RANGE:
				rule.Dport = netlink.NewRulePortRange(binary.NativeEndian.Uint16(attr.Value[0:2]), binary.NativeEndian.Uint16(attr.Value[2:4]))
			case nl.FRA_SPORT_RANGE:
				rule.Sport = netlink.NewRulePortRange(binary.NativeEndian.Uint16(attr.Value[0:2]), binary.NativeEndian.Uint16(attr.Value[2:4]))
			case nl.FRA_UID_RANGE:
				rule.UIDRange = netlink.NewRuleUIDRange(binary.NativeEndian.Uint32(attr.Value[0:4]), binary.NativeEndian.Uint32(attr.Value[4:8]))
			case nl.FRA_PROTOCOL:
				if len(attr.Value) > 0 {
					owner = attr.Value[0]
				}
			}
		}
		rules = append(rules, linuxOwnedRule{Rule: *rule, Owner: owner})
	}
	return rules, nil
}

//go:build linux && !android

package tun

import (
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"

	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// These tests need CAP_NET_ADMIN, a writable netfilter ruleset and a /dev/net/tun. They are meant
// to be started inside a private network namespace by evidence-B2-1/scripts/04-netns-rules.sh,
// which is also what makes the assertions exact: the ruleset they read contains only what they
// built.
//
//	SING_TUN_NETNS_TEST=1 ip netns exec b2sut ./sing-tun-netns.test -test.run TestNetns -test.v
func requireNetnsTest(t *testing.T) {
	t.Helper()
	if os.Getenv("SING_TUN_NETNS_TEST") != "1" {
		t.Skip("set SING_TUN_NETNS_TEST=1 and run inside a network namespace")
	}
	if os.Geteuid() != 0 {
		t.Skip("the auto-redirect rules need root")
	}
}

func netnsTestRun(t *testing.T, name string, args ...string) string {
	t.Helper()
	output, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %s: %s: %s", name, strings.Join(args, " "), err, output)
	}
	return string(output)
}

func netnsTestTun(t *testing.T, name string) {
	t.Helper()
	netnsTestRun(t, "ip", "tuntap", "add", "dev", name, "mode", "tun")
	t.Cleanup(func() {
		_ = exec.Command("ip", "link", "del", name).Run()
	})
	netnsTestRun(t, "ip", "link", "set", name, "up")
	netnsTestRun(t, "ip", "addr", "add", "172.19.0.1/30", "dev", name)
	netnsTestRun(t, "ip", "addr", "add", "fdfe:dcba:9876::1/126", "dev", name)
}

func netnsTestOptions(name string) *Options {
	return &Options{
		Name:                 name,
		MTU:                  1500,
		Inet4Address:         []netip.Prefix{netip.MustParsePrefix("172.19.0.1/30")},
		Inet6Address:         []netip.Prefix{netip.MustParsePrefix("fdfe:dcba:9876::1/126")},
		DNSMode:              DNSModeHijack,
		AutoRoute:            true,
		AutoRedirectMarkMode: true,
		IPRoute2TableIndex:   2022,
		IPRoute2RuleIndex:    9000,
		AutoRedirectNFQueue:  100,
	}
}

type netnsTestHandler struct{}

func (netnsTestHandler) JudgeFlow(uint8, netip.AddrPort, netip.AddrPort, []byte) FlowVerdict {
	return FlowVerdict{Action: ActionFlow}
}
func (netnsTestHandler) NewDNSPacket([]byte, M.Socksaddr, M.Socksaddr, N.PacketWriter) {}
func (netnsTestHandler) NewConnectionEx(context.Context, net.Conn, M.Socksaddr, M.Socksaddr, N.CloseHandlerFunc) {
}
func (netnsTestHandler) NewPacketConnectionEx(context.Context, N.PacketConn, M.Socksaddr, M.Socksaddr, N.CloseHandlerFunc) {
}

func netnsTestRedirect(t *testing.T, options *Options, disableNFTables bool, routeAddressSet func() ([]netip.Prefix, []netip.Prefix, error)) *autoRedirect {
	t.Helper()
	redirect, err := NewAutoRedirect(AutoRedirectOptions{
		TunOptions:      options,
		Context:         context.Background(),
		Handler:         netnsTestHandler{},
		Logger:          logger.NOP(),
		InterfaceFinder: control.NewDefaultInterfaceFinder(),
		TableName:       "b2test",
		DisableNFTables: disableNFTables,
		RouteAddressSet: routeAddressSet,
	})
	if err != nil {
		t.Fatalf("create auto redirect: %v", err)
	}
	autoRedirect, isAutoRedirect := redirect.(*autoRedirect)
	if !isAutoRedirect {
		t.Fatalf("unexpected auto redirect implementation %T", redirect)
	}
	if err = autoRedirect.Start(); err != nil {
		t.Fatalf("start auto redirect: %v", err)
	}
	t.Cleanup(func() {
		_ = autoRedirect.Close()
	})
	return autoRedirect
}

func netnsTestNFT(t *testing.T) string {
	t.Helper()
	return netnsTestRun(t, "nft", "list", "ruleset")
}

// nftRule is the part of `nft -j list ruleset` a mark assertion needs. The text form normalises a
// masked write into (value & mask) | xor and a whole-value write into the same shape, so masks are
// read from the JSON expression tree instead of from its rendering.
type nftRule struct {
	Family string            `json:"family"`
	Table  string            `json:"table"`
	Chain  string            `json:"chain"`
	Expr   []json.RawMessage `json:"expr"`
}

func netnsTestNFTRules(t *testing.T) []nftRule {
	t.Helper()
	var document struct {
		Nftables []struct {
			Rule *nftRule `json:"rule"`
		} `json:"nftables"`
	}
	output := netnsTestRun(t, "nft", "-j", "list", "ruleset")
	if err := json.Unmarshal([]byte(output), &document); err != nil {
		t.Fatalf("parse nftables json: %v\n%s", err, output)
	}
	var rules []nftRule
	for _, item := range document.Nftables {
		if item.Rule != nil {
			rules = append(rules, *item.Rule)
		}
	}
	if len(rules) == 0 {
		t.Fatalf("the nftables ruleset has no rules:\n%s", output)
	}
	return rules
}

// markWrite is one packet/conntrack mark store: the bits it overwrites and the value it writes.
type markWrite struct {
	conntrack bool
	// clearsOthers is true when the expression first ANDs the mark with the value, which is how
	// nft represents "write this whole value" (mask == xor). A preserve-mask write is only ORed.
	clearsOthers bool
	mask         uint32
	xor          uint32
}

// parseMarkWrite reads the value tree nft produces for a `mangle` expression:
//
//	{"|": [{"&": [{"meta": {"key": "mark"}}, A]}, B]}   -> whole-value write, mask = A|B, xor = B
//	{"|": [{"meta": {"key": "mark"}}, B]}               -> preserve write, mask = ^B, xor = B
func parseMarkWrite(value json.RawMessage) (clearsOthers bool, mask uint32, xor uint32, ok bool) {
	var operation struct {
		Or []json.RawMessage `json:"|"`
	}
	if err := json.Unmarshal(value, &operation); err != nil || len(operation.Or) != 2 {
		return false, 0, 0, false
	}
	if err := json.Unmarshal(operation.Or[1], &xor); err != nil {
		return false, 0, 0, false
	}
	var and struct {
		And []json.RawMessage `json:"&"`
	}
	if err := json.Unmarshal(operation.Or[0], &and); err == nil && len(and.And) == 2 {
		var andMask uint32
		if err = json.Unmarshal(and.And[1], &andMask); err != nil {
			return false, 0, 0, false
		}
		return true, andMask | xor, xor, true
	}
	return false, ^xor, xor, true
}

func markWrites(t *testing.T, rules []nftRule) []markWrite {
	t.Helper()
	var writes []markWrite
	for _, rule := range rules {
		for _, rawExpression := range rule.Expr {
			var expression struct {
				Mangle *struct {
					Key   json.RawMessage `json:"key"`
					Value json.RawMessage `json:"value"`
				} `json:"mangle"`
			}
			if err := json.Unmarshal(rawExpression, &expression); err != nil || expression.Mangle == nil {
				continue
			}
			key := string(expression.Mangle.Key)
			if !strings.Contains(key, `"mark"`) {
				continue
			}
			clearsOthers, mask, xor, ok := parseMarkWrite(expression.Mangle.Value)
			if !ok {
				continue
			}
			writes = append(writes, markWrite{
				conntrack:    strings.Contains(key, `"ct"`),
				clearsOthers: clearsOthers,
				mask:         mask,
				xor:          xor,
			})
		}
	}
	return writes
}

// markMatch is one mark comparison: the bits it compares and the value it expects.
type markMatch struct {
	conntrack bool
	masked    bool
	mask      uint32
	value     uint32
}

func markMatches(t *testing.T, rules []nftRule) []markMatch {
	t.Helper()
	var matches []markMatch
	for _, rule := range rules {
		for _, rawExpression := range rule.Expr {
			var expression struct {
				Match *struct {
					Op    string          `json:"op"`
					Left  json.RawMessage `json:"left"`
					Right uint32          `json:"right"`
				} `json:"match"`
			}
			if err := json.Unmarshal(rawExpression, &expression); err != nil || expression.Match == nil {
				continue
			}
			if expression.Match.Op != "==" {
				continue
			}
			left := string(expression.Match.Left)
			if !strings.Contains(left, `"mark"`) {
				continue
			}
			match := markMatch{conntrack: strings.Contains(left, `"ct"`), value: expression.Match.Right}
			var and struct {
				And []json.RawMessage `json:"&"`
			}
			if err := json.Unmarshal(expression.Match.Left, &and); err == nil && len(and.And) == 2 {
				if err = json.Unmarshal(and.And[1], &match.mask); err != nil {
					continue
				}
				match.masked = true
			}
			matches = append(matches, match)
		}
	}
	return matches
}

// The route address set is only worth anything if the kernel ruleset follows it. This asserts the
// nftables set's elements, which is the exact place a destination is excluded from the redirect.
func TestNetnsRouteAddressSetReachesNFTables(t *testing.T) {
	requireNetnsTest(t)
	const tunName = "b2tun-routeset"
	netnsTestTun(t, tunName)

	var (
		access  sync.Mutex
		include = []netip.Prefix{netip.MustParsePrefix("10.10.0.0/16")}
	)
	redirect := netnsTestRedirect(t, netnsTestOptions(tunName), false, func() ([]netip.Prefix, []netip.Prefix, error) {
		access.Lock()
		defer access.Unlock()
		return include, nil, nil
	})

	before := netnsTestNFT(t)
	if !strings.Contains(before, "inet4_route_address_set") {
		t.Fatalf("the nftables ruleset has no route address set:\n%s", before)
	}
	if !strings.Contains(before, "10.10.0.0/16") {
		t.Fatalf("the initial route address set does not carry 10.10.0.0/16:\n%s", before)
	}

	access.Lock()
	include = []netip.Prefix{netip.MustParsePrefix("192.168.0.0/16")}
	access.Unlock()
	if err := redirect.UpdateRouteAddressSet(); err != nil {
		t.Fatalf("update route address set: %v", err)
	}

	after := netnsTestNFT(t)
	if !strings.Contains(after, "192.168.0.0/16") {
		t.Fatalf("the updated route address set does not carry 192.168.0.0/16:\n%s", after)
	}
	if strings.Contains(after, "10.10.0.0/16") {
		t.Fatalf("the updated route address set still carries the old 10.10.0.0/16:\n%s", after)
	}
	t.Logf("B2-01 route address set: nftables elements followed 10.10.0.0/16 -> 192.168.0.0/16")
}

// The nftables DNS hijack must cover the sources the iptables probe considers ours - link-local
// IPv4/IPv6 and the machine's own addresses - must leave a resolver on loopback alone, and must
// write the input mark on a taken-over flow.
func TestNetnsNFTablesDNSHijackRules(t *testing.T) {
	requireNetnsTest(t)
	const tunName = "b2tun-nftdns"
	netnsTestTun(t, tunName)
	netnsTestRedirect(t, netnsTestOptions(tunName), false, nil)

	ruleset := netnsTestNFT(t)
	for _, fragment := range []string{
		"ip saddr 169.254.0.0/16",
		"0xffc0 == 0xfe80",
		`iifname "lo"`,
		`oifname != "lo"`,
		"172.19.0.2",
		"fdfe:dcba:9876::2",
	} {
		if !strings.Contains(ruleset, fragment) {
			t.Fatalf("the nftables DNS hijack rules are missing %q:\n%s", fragment, ruleset)
		}
	}

	// The rule that DNATs a hijacked DNS flow to the TUN DNS address must write the input mark
	// first, or the taken-over flow is never routed into the TUN.
	foundHijackRule := false
	for _, rule := range netnsTestNFTRules(t) {
		body, err := json.Marshal(rule.Expr)
		if err != nil {
			t.Fatalf("marshal rule: %v", err)
		}
		if !strings.Contains(string(body), "dnat") || !strings.Contains(string(body), "172.19.0.2") {
			continue
		}
		foundHijackRule = true
		hasInputMarkWrite := false
		for _, write := range markWrites(t, []nftRule{rule}) {
			if !write.conntrack && write.clearsOthers && write.xor == DefaultAutoRedirectInputMark {
				hasInputMarkWrite = true
			}
		}
		if !hasInputMarkWrite {
			t.Fatalf("the DNS hijack DNAT rule does not write the input mark as a whole value:\n%s", body)
		}
	}
	if !foundHijackRule {
		t.Fatalf("no DNS hijack DNAT rule to the TUN DNS address was found:\n%s", ruleset)
	}
	t.Logf("B2-01/B2-02 nftables DNS hijack rules present, hijack rule writes the input mark")
}

// The iptables backend cannot express a dynamic set in its rules - the destination filter lives in
// the nfqueue judge - so this asserts the static rules that carry the DNS semantics, and that the
// judge's filter object follows the callback. The dynamic kernel half is covered by the nftables
// test above and by the packet test in the product harness.
func TestNetnsIPTablesDNSAndMarkRules(t *testing.T) {
	requireNetnsTest(t)
	const tunName = "b2tun-ipt"
	netnsTestTun(t, tunName)

	var (
		access  sync.Mutex
		include = []netip.Prefix{netip.MustParsePrefix("10.20.0.0/16")}
	)
	options := netnsTestOptions(tunName)
	redirect := netnsTestRedirect(t, options, true, func() ([]netip.Prefix, []netip.Prefix, error) {
		access.Lock()
		defer access.Unlock()
		return include, nil, nil
	})

	saved := netnsTestRun(t, "iptables-save") + netnsTestRun(t, "ip6tables-save")
	for _, fragment := range []string{
		"-s 169.254.0.0/16 -p udp -m udp --dport 53 -j DNAT --to-destination 172.19.0.2",
		"-s fe80::/10",
		"-i lo -j RETURN",
		// input mark: whole value written, whole value matched
		"--set-xmark 0x4000000/0xffffffff",
		// output mark: only its own bit is written
		"--set-xmark 0x8000000/0x8000000",
		// the conntrack mirror carries input and output only
		"--set-xmark 0x4000000/0xc000000",
		"--set-xmark 0x8000000/0xc000000",
	} {
		if !strings.Contains(saved, fragment) {
			t.Fatalf("the iptables rules are missing %q:\n%s", fragment, saved)
		}
	}

	filter := redirect.nfqueueHandler.addressFilter.Load()
	if filter == nil {
		t.Fatal("the nfqueue handler has no address filter")
	}
	if !filter.allow(netip.MustParseAddr("10.20.0.1")) {
		t.Fatal("the initial address filter rejects a destination inside the include set")
	}
	if filter.allow(netip.MustParseAddr("8.8.8.8")) {
		t.Fatal("the initial address filter accepts a destination outside the include set")
	}

	access.Lock()
	include = []netip.Prefix{netip.MustParsePrefix("192.168.0.0/16")}
	access.Unlock()
	if err := redirect.UpdateRouteAddressSet(); err != nil {
		t.Fatalf("update route address set: %v", err)
	}
	filter = redirect.nfqueueHandler.addressFilter.Load()
	if !filter.allow(netip.MustParseAddr("192.168.0.5")) {
		t.Fatal("the updated address filter rejects a destination inside the new include set")
	}
	if filter.allow(netip.MustParseAddr("10.20.0.1")) {
		t.Fatal("the updated address filter still accepts a destination inside the old include set")
	}
	t.Logf("B2-01 iptables rules and dynamic judge filter present")
}

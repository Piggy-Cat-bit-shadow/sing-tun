//go:build linux && !android

package tun

import (
	"context"
	"os/exec"
	"strconv"
	"strings"
	"testing"

	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/logger"
)

// A policy rule at priority 1 is not evidence that this redirect created it. Before this test,
// setupRedirectRoutes called cleanupStaleRouteRules(1, 0), which flushed the referenced table and
// deleted every priority-1 rule with mark 0 and a table above 255. These rules and routes model a
// host's own policy routing (or another TUN); starting auto-redirect must not take them over.
func TestR24RedirectStartPreservesForeignPriorityOneRuleAndTable(t *testing.T) {
	requireNetnsTest(t)
	const (
		tunName    = "r24own-foreign"
		foreignTbl = 30924
	)
	netnsTestTun(t, tunName)
	netnsTestRun(t, "ip", "-4", "rule", "add", "priority", "1", "iif", "lo", "table", "30924")
	netnsTestRun(t, "ip", "-4", "route", "add", "blackhole", "203.0.113.0/24", "table", "30924")
	t.Cleanup(func() {
		_ = netnsTestRunErr("ip", "-4", "rule", "del", "priority", "1", "iif", "lo", "table", "30924")
	})

	rulesBefore := netnsTestRun(t, "ip", "-4", "rule", "show")
	routesBefore := netnsTestRun(t, "ip", "-4", "route", "show", "table", "30924")
	if !strings.Contains(rulesBefore, "lookup 30924") ||
		!strings.Contains(routesBefore, "blackhole 203.0.113.0/24") {
		t.Fatalf("precondition: foreign policy rule/route not installed:\n%s%s", rulesBefore, routesBefore)
	}

	_ = netnsTestRedirect(t, netnsTestOptions(tunName), false, nil)

	if rulesAfter := netnsTestRun(t, "ip", "-4", "rule", "show"); !strings.Contains(rulesAfter, "lookup 30924") {
		t.Errorf("auto-redirect Start deleted a pre-existing priority-1 policy rule it did not own:\n%s", rulesAfter)
	}
	if routesAfter := netnsTestRun(t, "ip", "-4", "route", "show", "table", "30924"); !strings.Contains(routesAfter, "blackhole 203.0.113.0/24") {
		t.Errorf("auto-redirect Start flushed a pre-existing policy table it did not own:\n%s", routesAfter)
	}
}

func netnsTestRunErr(name string, args ...string) string {
	output, _ := exec.Command(name, args...).CombinedOutput()
	return string(output)
}

// Even when another program happens to use the random table selected at Start, Close is only
// allowed to remove the local-loopback routes this redirect installs, not every route in the table.
func TestR24RedirectClosePreservesForeignRouteInRedirectTable(t *testing.T) {
	requireNetnsTest(t)
	const tunName = "r24own-table"
	netnsTestTun(t, tunName)
	redirect := netnsTestRedirect(t, netnsTestOptions(tunName), false, nil)
	table := strconv.Itoa(redirect.redirectRouteTableIndex)
	netnsTestRun(t, "ip", "-4", "route", "add", "blackhole", "203.0.113.0/24", "table", table)
	t.Cleanup(func() { _ = netnsTestRunErr("ip", "-4", "route", "del", "blackhole", "203.0.113.0/24", "table", table) })
	if before := netnsTestRun(t, "ip", "-4", "route", "show", "table", table); !strings.Contains(before, "blackhole 203.0.113.0/24") {
		t.Fatalf("precondition: foreign route is missing:\n%s", before)
	}
	if err := redirect.Close(); err != nil {
		t.Fatalf("close redirect: %v", err)
	}
	if after := netnsTestRun(t, "ip", "-4", "route", "show", "table", table); !strings.Contains(after, "blackhole 203.0.113.0/24") {
		t.Errorf("redirect Close flushed a foreign route from its randomly chosen table %s:\n%s", table, after)
	}
}

// TPROXY owns one IPv6 local route in its own randomly chosen table. Teardown used to flush the
// whole table; a colliding foreign route has to survive just like one in the main redirect table.
func TestR24RedirectClosePreservesForeignRouteInTProxyTable(t *testing.T) {
	requireNetnsTest(t)
	const tunName = "r24own-tproxy"
	netnsTestTun(t, tunName)
	redirect := netnsTestRedirect(t, netnsTestOptions(tunName), true, nil)
	if redirect.tproxyRouteTableIndex == 0 {
		t.Fatal("precondition: iptables IPv6 TPROXY table was not installed")
	}
	table := strconv.Itoa(redirect.tproxyRouteTableIndex)
	netnsTestRun(t, "ip", "-6", "route", "add", "blackhole", "2001:db8:dead::/48", "table", table)
	t.Cleanup(func() {
		_ = netnsTestRunErr("ip", "-6", "route", "del", "blackhole", "2001:db8:dead::/48", "table", table)
	})
	if before := netnsTestRun(t, "ip", "-6", "route", "show", "table", table); !strings.Contains(before, "blackhole 2001:db8:dead::/48") {
		t.Fatalf("precondition: foreign IPv6 route is missing:\n%s", before)
	}
	if err := redirect.Close(); err != nil {
		t.Fatalf("close redirect: %v", err)
	}
	if after := netnsTestRun(t, "ip", "-6", "route", "show", "table", table); !strings.Contains(after, "blackhole 2001:db8:dead::/48") {
		t.Errorf("redirect Close flushed a foreign IPv6 route from its TPROXY table %s:\n%s", table, after)
	}
}

// A second redirect with the same table name cannot bind the NFQUEUE already owned by the first.
// Its failed Start is allowed to release only what it created. The old unconditional Close path
// deleted the first instance's nftables table even though this instance never installed a rule.
func TestR24FailedSecondInstancePreservesRunningNFTables(t *testing.T) {
	requireNetnsTest(t)
	const (
		firstTun  = "r24m1-nft"
		secondTun = "r24m2-nft"
	)
	netnsTestTun(t, firstTun)
	first := netnsTestRedirect(t, netnsTestOptions(firstTun), false, nil)
	before := netnsTestNFT(t)
	if !strings.Contains(before, "table inet b2test") {
		t.Fatalf("precondition: first instance has no nftables table:\n%s", before)
	}

	netnsTestTun(t, secondTun)
	options := netnsTestOptions(secondTun)
	redirectValue, err := NewAutoRedirect(AutoRedirectOptions{
		TunOptions:      options,
		Context:         context.Background(),
		Handler:         netnsTestHandler{},
		Logger:          logger.NOP(),
		InterfaceFinder: control.NewDefaultInterfaceFinder(),
		TableName:       "b2test",
	})
	if err != nil {
		t.Fatalf("create second redirect: %v", err)
	}
	second := redirectValue.(*autoRedirect)
	t.Cleanup(func() { _ = second.Close() })
	startErr := second.Start()
	if startErr == nil {
		t.Fatal("the second instance unexpectedly bound the same NFQUEUE")
	}
	after := netnsTestNFT(t)
	if !strings.Contains(after, "table inet b2test") {
		t.Fatalf("failed second Start removed the first instance's live nftables table: %v\n%s", startErr, after)
	}
	if err = first.UpdateRouteAddressSet(); err != nil {
		t.Fatalf("first instance no longer usable after second Start failed: %v", err)
	}
}

// Same rollback bug on the iptables backend. The second instance fails at NFQUEUE before setup
// and its Close removes every chain prefixed with its table name, including those of instance one.
func TestR24FailedSecondInstancePreservesRunningIPTables(t *testing.T) {
	requireNetnsTest(t)
	const (
		firstTun  = "r24m1-ipt"
		secondTun = "r24m2-ipt"
	)
	netnsTestTun(t, firstTun)
	first := netnsTestRedirect(t, netnsTestOptions(firstTun), true, nil)
	before := netnsTestRun(t, "iptables-save")
	if !strings.Contains(before, "b2test-prerouting") {
		t.Fatalf("precondition: first instance has no iptables chains:\n%s", before)
	}

	netnsTestTun(t, secondTun)
	options := netnsTestOptions(secondTun)
	redirectValue, err := NewAutoRedirect(AutoRedirectOptions{
		TunOptions:      options,
		Context:         context.Background(),
		Handler:         netnsTestHandler{},
		Logger:          logger.NOP(),
		InterfaceFinder: control.NewDefaultInterfaceFinder(),
		TableName:       "b2test",
		DisableNFTables: true,
	})
	if err != nil {
		t.Fatalf("create second redirect: %v", err)
	}
	second := redirectValue.(*autoRedirect)
	t.Cleanup(func() { _ = second.Close() })
	startErr := second.Start()
	if startErr == nil {
		t.Fatal("the second instance unexpectedly bound the same NFQUEUE")
	}
	after := netnsTestRun(t, "iptables-save")
	if !strings.Contains(after, "b2test-prerouting") {
		t.Fatalf("failed second Start removed the first instance's live iptables rules: %v\n%s", startErr, after)
	}
	if err = first.UpdateRouteAddressSet(); err != nil {
		t.Fatalf("first instance no longer usable after second Start failed: %v", err)
	}
}

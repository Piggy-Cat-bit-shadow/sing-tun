//go:build linux

package tun

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// iptablesRuleCaptureRedirect builds a redirect whose rule generation is observable without a
// real iptables binary or CAP_NET_ADMIN. The fake binary records the arguments of every command
// the production builder runs; only chains built with -A are read back below.
func iptablesRuleCaptureRedirect(t *testing.T) (*autoRedirect, *iptablesFamily) {
	t.Helper()
	directory := t.TempDir()
	script := filepath.Join(directory, "fake-iptables")
	logPath := filepath.Join(directory, "iptables-calls.log")
	const scriptContent = `#!/bin/bash
printf '%s\000' "$@" >> "$SINGTUN_IPTABLES_TEST_LOG"
printf '\n' >> "$SINGTUN_IPTABLES_TEST_LOG"
exit 0
`
	if err := os.WriteFile(script, []byte(scriptContent), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SINGTUN_IPTABLES_TEST_LOG", logPath)
	options := &Options{
		Name:                   "utun-test",
		AutoRedirectInputMark:  DefaultAutoRedirectInputMark,
		AutoRedirectOutputMark: DefaultAutoRedirectOutputMark,
		AutoRedirectResetMark:  DefaultAutoRedirectResetMark,
		AutoRedirectTProxyMark: DefaultAutoRedirectTProxyMark,
	}
	redirect := &autoRedirect{
		tunOptions:         options,
		tableName:          "singtun-iptables-test",
		customRedirectPort: 7895,
	}
	redirect.configureMarks(false)
	return redirect, &iptablesFamily{path: script}
}

// iptablesAppendedRules parses the captured command lines into arguments of -A commands, keyed
// by chain. Everything else (-N, -I, ...) is intentionally ignored: the tests below compare the
// order of rules inside freshly built chains.
func iptablesAppendedRules(t *testing.T, logPath string) map[string][][]string {
	t.Helper()
	content, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	rules := make(map[string][][]string)
	for _, line := range strings.Split(string(content), "\n") {
		if line == "" {
			continue
		}
		args := strings.Split(line, "\x00")
		if len(args) > 0 && args[len(args)-1] == "" {
			args = args[:len(args)-1]
		}
		if len(args) < 4 || args[0] != "-w" || args[1] != "-t" || args[3] != "-A" {
			continue
		}
		if len(args) < 6 {
			t.Fatalf("malformed -A invocation %q", args)
		}
		chain := args[4]
		rules[chain] = append(rules[chain], slices.Clone(args[5:]))
	}
	return rules
}

// iptablesBranchTarget returns the child chain that a builder branched into via " -j <target>".
func iptablesBranchTarget(t *testing.T, rules [][]string, prefix string) string {
	t.Helper()
	for _, rule := range rules {
		if len(rule) == 2 && rule[0] == "-j" && strings.HasPrefix(rule[1], prefix) {
			return rule[1]
		}
	}
	t.Fatalf("no jump to a chain with prefix %q in %q", prefix, rules)
	return ""
}

func iptablesLocalGateIndex(t *testing.T, rules [][]string, prefix string) int {
	t.Helper()
	for index, rule := range rules {
		if len(rule) == 2 && rule[0] == "-j" && strings.HasPrefix(rule[1], prefix) {
			return index
		}
	}
	t.Fatalf("no jump to a local chain with prefix %q in %q", prefix, rules)
	return -1
}

func iptablesRequireRule(t *testing.T, chain string, rules [][]string, index int, want []string) {
	t.Helper()
	if index >= len(rules) {
		t.Fatalf("%s has %d appended rules, want rule %d %q\nall rules: %q", chain, len(rules), index, want, rules)
	}
	if !slices.Equal(rules[index], want) {
		t.Fatalf("%s rule %d:\n got %q\nwant %q\nall rules: %q", chain, index, rules[index], want, rules)
	}
}

// TestIPTablesAutoRedirectHijackGuards pins the conntrack and loopback guards that keep the
// iptables auto-redirect from taking over replies, already-established connections and IPv6 DNS
// queries that the host sends to itself. Each guard has to stay in front of the redirect rules,
// while the loopback guard must not precede the TPROXY rule for traffic already marked by it.
func TestIPTablesAutoRedirectHijackGuards(t *testing.T) {
	replyReturn := []string{"-m", "conntrack", "--ctdir", "REPLY", "-j", "RETURN"}
	notNewRelatedReturn := []string{"-m", "conntrack", "!", "--ctstate", "NEW,RELATED", "-j", "RETURN"}
	loopbackReturn := []string{"-i", "lo", "-j", "RETURN"}
	for _, testCase := range []struct {
		name            string
		isIPv6          bool
		tproxy          bool
		wantTProxyRules bool
	}{
		{name: "ipv4-redirect", isIPv6: false, tproxy: false},
		{name: "ipv6-tproxy", isIPv6: true, tproxy: true, wantTProxyRules: true},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			redirect, family := iptablesRuleCaptureRedirect(t)
			family.isIPv6 = testCase.isIPv6
			family.tproxy = testCase.tproxy
			if err := redirect.setupIPTablesForFamily(family); err != nil {
				t.Fatalf("setupIPTablesForFamily: %v", err)
			}
			rules := iptablesAppendedRules(t, os.Getenv("SINGTUN_IPTABLES_TEST_LOG"))
			table := redirect.tableName

			preroutingMark := rules[table+"-prerouting-mark"]
			includeChain := iptablesBranchTarget(t, preroutingMark, table+"-include-")
			includeRules := rules[includeChain]
			// The new reply guard leads the branch, before the pre-existing loopback and
			// configured exclusions. A reply must never be marked or redirected as a new flow.
			iptablesRequireRule(t, includeChain, includeRules, 0, replyReturn)
			iptablesRequireRule(t, includeChain, includeRules, 1, loopbackReturn)

			if !testCase.wantTProxyRules {
				return
			}
			outputMark := iptablesMark(redirect.tunOptions.AutoRedirectOutputMark, redirect.packetMarkMask(redirect.tunOptions.AutoRedirectOutputMark))
			resetMark := iptablesMark(redirect.tunOptions.AutoRedirectResetMark, redirect.packetMarkMask(redirect.tunOptions.AutoRedirectResetMark))
			tproxyPacketMark := iptablesMark(redirect.tproxyMark, redirect.packetMarkMask(redirect.tproxyMark))
			tproxyAction := []string{
				"-p", "tcp", "-j", "TPROXY",
				"--on-port", strconv.Itoa(int(redirect.redirectPort())), "--tproxy-mark", tproxyPacketMark,
			}

			outputTProxy := rules[table+"-output-tproxy"]
			iptablesRequireRule(t, table+"-output-tproxy", outputTProxy, 0, replyReturn)
			iptablesRequireRule(t, table+"-output-tproxy", outputTProxy, 1, []string{"-m", "mark", "--mark", resetMark, "-j", "RETURN"})
			iptablesRequireRule(t, table+"-output-tproxy", outputTProxy, 3, []string{"-m", "mark", "--mark", tproxyPacketMark, "-j", "RETURN"})
			// Only NEW and RELATED output flows may be marked and sent to TPROXY; an existing
			// connection's later packets must fall through without being hijacked.
			iptablesRequireRule(t, table+"-output-tproxy", outputTProxy, 4, notNewRelatedReturn)
			// Every exclusion and the local-gate jump follow the guard rather than
			// preceding it, so none of them can bypass it for an existing flow.
			if localGate := iptablesLocalGateIndex(t, outputTProxy, table+"-local-"); localGate <= 4 {
				t.Fatalf("%s local gate at %d is not after the NEW,RELATED guard at 4: %q", table+"-output-tproxy", localGate, outputTProxy)
			}

			preroutingTProxy := rules[table+"-prerouting-tproxy"]
			iptablesRequireRule(t, table+"-prerouting-tproxy", preroutingTProxy, 0, append([]string{"-m", "mark", "--mark", tproxyPacketMark}, tproxyAction...))
			// Local-to-local IPv6 DNS traffic returns before any TPROXY match, but only after the
			// already-marked flow is allowed to proceed (rule 0 above).
			iptablesRequireRule(t, table+"-prerouting-tproxy", preroutingTProxy, 1, loopbackReturn)
			iptablesRequireRule(t, table+"-prerouting-tproxy", preroutingTProxy, 2, []string{"-m", "mark", "--mark", outputMark, "-j", "RETURN"})
			iptablesRequireRule(t, table+"-prerouting-tproxy", preroutingTProxy, 3, []string{"-m", "mark", "--mark", resetMark, "-j", "RETURN"})
			iptablesRequireRule(t, table+"-prerouting-tproxy", preroutingTProxy, 4,
				append([]string{"-m", "connmark", "--mark", iptablesMark(redirect.tproxyMark, redirect.ctMarkMask), "-m", "conntrack", "--ctdir", "ORIGINAL"}, tproxyAction...))
			iptablesRequireRule(t, table+"-prerouting-tproxy", preroutingTProxy, 5, notNewRelatedReturn)
			if localGate := iptablesLocalGateIndex(t, preroutingTProxy, table+"-local-"); localGate <= 5 {
				t.Fatalf("%s local gate at %d is not after the NEW,RELATED guard at 5: %q", table+"-prerouting-tproxy", localGate, preroutingTProxy)
			}
		})
	}
}

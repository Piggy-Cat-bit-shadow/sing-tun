//go:build linux && !android

package tun

import (
	"context"
	"net/netip"
	"testing"

	"github.com/sagernet/sing/common/logger"
)

func TestNewAutoRedirectInitializesNativeInputMarkMask(t *testing.T) {
	tunOptions := &Options{}
	_, err := NewAutoRedirect(AutoRedirectOptions{
		Context:    context.Background(),
		Logger:     logger.NOP(),
		TunOptions: tunOptions,
	})
	if err != nil {
		t.Fatalf("create auto redirect: %v", err)
	}
	if tunOptions.AutoRedirectInputMarkMask != ^uint32(0) {
		t.Fatalf("native input mark mask is 0x%08x, want the whole-mark mask 0xffffffff for nftables",
			tunOptions.AutoRedirectInputMarkMask)
	}
}

func TestNativeInputRulesUseInputMarkMask(t *testing.T) {
	testCases := []struct {
		name          string
		inputMark     uint32
		outputMark    uint32
		resetMark     uint32
		tproxyMark    uint32
		inputMarkMask uint32
	}{
		{
			name:          "default marks",
			inputMark:     DefaultAutoRedirectInputMark,
			outputMark:    DefaultAutoRedirectOutputMark,
			resetMark:     DefaultAutoRedirectResetMark,
			tproxyMark:    DefaultAutoRedirectTProxyMark,
			inputMarkMask: ^uint32(0),
		},
		{
			name:          "Android-style marks keep the mask union",
			inputMark:     0x01000000,
			outputMark:    0x02000000,
			resetMark:     0x04000000,
			tproxyMark:    0x06000000,
			inputMarkMask: 0x07000000,
		},
		{
			name:          "Android custom tproxy mark outside the union stays in the input mask",
			inputMark:     0x01000000,
			outputMark:    0x02000000,
			resetMark:     0x04000000,
			tproxyMark:    0x20000000,
			inputMarkMask: 0x27000000,
		},
		{
			name:          "explicit narrow input mask",
			inputMark:     0x04000000,
			outputMark:    0x08000000,
			resetMark:     0x10000000,
			tproxyMark:    0x0c000000,
			inputMarkMask: 0x12000000,
		},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			options := &Options{
				AutoRoute:                             true,
				AutoRedirectMarkMode:                  true,
				AutoRedirectInputMark:                 testCase.inputMark,
				AutoRedirectInputMarkMask:             testCase.inputMarkMask,
				AutoRedirectOutputMark:                testCase.outputMark,
				AutoRedirectResetMark:                 testCase.resetMark,
				AutoRedirectTProxyMark:                testCase.tproxyMark,
				Inet4Address:                          []netip.Prefix{netip.MustParsePrefix("172.19.0.1/30")},
				Inet6Address:                          []netip.Prefix{netip.MustParsePrefix("fdfe:dcba:9876::1/126")},
				IPRoute2RuleIndex:                     10000,
				IPRoute2TableIndex:                    2022,
				IPRoute2AutoRedirectFallbackRuleIndex: 10010,
			}
			unknownUnion := testCase.inputMark | testCase.outputMark | testCase.resetMark | testCase.tproxyMark
			var inputRules, outputRules int
			for _, rule := range options.rules() {
				if !rule.MarkSet {
					continue
				}
				switch uint32(rule.Mark) {
				case testCase.inputMark:
					inputRules++
					if uint32(rule.Mask) != testCase.inputMarkMask {
						t.Fatalf("input rule mask is 0x%08x, want 0x%08x (union is 0x%08x)",
							uint32(rule.Mask), testCase.inputMarkMask, unknownUnion)
					}
				case testCase.outputMark:
					outputRules++
					if uint32(rule.Mask) != unknownUnion {
						t.Fatalf("output rule mask is 0x%08x, want the unchanged union 0x%08x",
							uint32(rule.Mask), unknownUnion)
					}
				}
			}
			if inputRules != 2 {
				t.Fatalf("found %d input mark rules, want one IPv4 and one IPv6 rule", inputRules)
			}
			if outputRules != 4 {
				t.Fatalf("found %d output mark rules, want two address families and their fallback rules", outputRules)
			}
		})
	}
}

func TestAndroidNativeInputMarkMaskIncludesCustomTProxy(t *testing.T) {
	const (
		inputMark  = uint32(0x01000000)
		outputMark = uint32(0x02000000)
		resetMark  = uint32(0x04000000)
		tproxyMark = uint32(0x20000000)
	)
	got := autoRedirectNativeInputMarkMask(
		true,
		inputMark,
		outputMark,
		resetMark,
		tproxyMark,
		inputMark|outputMark|resetMark,
	)
	want := inputMark | outputMark | resetMark | tproxyMark
	if got != want {
		t.Fatalf("Android native input mark mask is 0x%08x, want the full union including custom tproxy 0x%08x", got, want)
	}
	if nonAndroid := autoRedirectNativeInputMarkMask(false, inputMark, outputMark, resetMark, tproxyMark, ^uint32(0)); nonAndroid != ^uint32(0) {
		t.Fatalf("non-Android native input mark mask is 0x%08x, want the packetMarkMask value 0xffffffff", nonAndroid)
	}
}

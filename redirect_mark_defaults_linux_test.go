//go:build linux && !android

package tun

import (
	"context"
	"testing"

	"github.com/sagernet/sing/common/logger"
)

// NewAutoRedirect is the only place that fills the effective marks the Linux data path then uses
// for the nfqueue verdicts, the ip rules and the iptables matches. If a default is not applied
// here, the packet mark stays zero and every later comparison silently stops matching.
func TestNewAutoRedirectAppliesDefaultMarks(t *testing.T) {
	tunOptions := &Options{}
	redirect, err := NewAutoRedirect(AutoRedirectOptions{
		Context:    context.Background(),
		Logger:     logger.NOP(),
		TunOptions: tunOptions,
	})
	if err != nil {
		t.Fatalf("create auto redirect: %v", err)
	}
	if _, isAutoRedirect := redirect.(*autoRedirect); !isAutoRedirect {
		t.Fatalf("unexpected auto redirect implementation %T", redirect)
	}
	testCases := []struct {
		name     string
		actual   uint32
		expected uint32
	}{
		{"input", tunOptions.AutoRedirectInputMark, DefaultAutoRedirectInputMark},
		{"output", tunOptions.AutoRedirectOutputMark, DefaultAutoRedirectOutputMark},
		{"reset", tunOptions.AutoRedirectResetMark, DefaultAutoRedirectResetMark},
		{"tproxy", tunOptions.AutoRedirectTProxyMark, DefaultAutoRedirectTProxyMark},
	}
	for _, testCase := range testCases {
		if testCase.actual != testCase.expected {
			t.Fatalf("the %s mark is 0x%08x instead of the default 0x%08x", testCase.name, testCase.actual, testCase.expected)
		}
		if testCase.actual&0x00FFFFFF != 0 {
			t.Fatalf("the effective %s mark 0x%08x uses the low bits other programs mark their packets with", testCase.name, testCase.actual)
		}
	}
	if tunOptions.AutoRedirectTProxyMark != tunOptions.AutoRedirectInputMark|tunOptions.AutoRedirectOutputMark {
		t.Fatalf("the effective tproxy mark 0x%08x is not the input and the output mark together (0x%08x)",
			tunOptions.AutoRedirectTProxyMark, tunOptions.AutoRedirectInputMark|tunOptions.AutoRedirectOutputMark)
	}
}

func TestNewAutoRedirectKeepsConfiguredMarks(t *testing.T) {
	tunOptions := &Options{
		AutoRedirectInputMark:  0x1a2,
		AutoRedirectOutputMark: 0x1a3,
		AutoRedirectResetMark:  0x1a4,
		AutoRedirectTProxyMark: 0x1a5,
	}
	_, err := NewAutoRedirect(AutoRedirectOptions{
		Context:    context.Background(),
		Logger:     logger.NOP(),
		TunOptions: tunOptions,
	})
	if err != nil {
		t.Fatalf("create auto redirect: %v", err)
	}
	if tunOptions.AutoRedirectInputMark != 0x1a2 ||
		tunOptions.AutoRedirectOutputMark != 0x1a3 ||
		tunOptions.AutoRedirectResetMark != 0x1a4 ||
		tunOptions.AutoRedirectTProxyMark != 0x1a5 {
		t.Fatalf("configured marks were rewritten to 0x%08x, 0x%08x, 0x%08x and 0x%08x",
			tunOptions.AutoRedirectInputMark, tunOptions.AutoRedirectOutputMark,
			tunOptions.AutoRedirectResetMark, tunOptions.AutoRedirectTProxyMark)
	}
}

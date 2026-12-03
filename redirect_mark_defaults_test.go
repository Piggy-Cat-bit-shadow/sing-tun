package tun

import "testing"

// The auto-redirect marks are stored in the same packet mark as marks owned by other programs: a
// policy routing rule, a QoS chain, netd's VPN bits on Android. A default in the low bits collides
// with them - their marks are read as our verdicts and our marks overwrite theirs - so every
// default has to live in bits 26 to 28, the window netd leaves free. TPROXY is applied to packets
// that also carry the input and the output mark, so it needs both bits.
func TestAutoRedirectDefaultMarksAvoidForeignBits(t *testing.T) {
	const (
		foreignMarkBits = 0x00FFFFFF
		signBit         = 0x80000000
	)
	testCases := []struct {
		name      string
		value     uint32
		singleBit bool
	}{
		{"input", DefaultAutoRedirectInputMark, true},
		{"output", DefaultAutoRedirectOutputMark, true},
		{"reset", DefaultAutoRedirectResetMark, true},
		{"tproxy", DefaultAutoRedirectTProxyMark, false},
	}
	for _, testCase := range testCases {
		if testCase.value == 0 {
			t.Fatalf("the default %s mark is unset", testCase.name)
		}
		if testCase.value&foreignMarkBits != 0 {
			t.Fatalf("the default %s mark 0x%08x uses the low bits other programs mark their packets with", testCase.name, testCase.value)
		}
		if testCase.value&signBit != 0 {
			t.Fatalf("the default %s mark 0x%08x sets the sign bit, so the union mask is negative as an int", testCase.name, testCase.value)
		}
		if testCase.singleBit && testCase.value&(testCase.value-1) != 0 {
			t.Fatalf("the default %s mark 0x%08x is not a single bit, so it overlaps another verdict", testCase.name, testCase.value)
		}
	}
	if DefaultAutoRedirectInputMark == DefaultAutoRedirectOutputMark ||
		DefaultAutoRedirectInputMark == DefaultAutoRedirectResetMark ||
		DefaultAutoRedirectOutputMark == DefaultAutoRedirectResetMark {
		t.Fatalf("the input, output and reset defaults must be distinct bits, got 0x%08x, 0x%08x and 0x%08x",
			DefaultAutoRedirectInputMark, DefaultAutoRedirectOutputMark, DefaultAutoRedirectResetMark)
	}
	if DefaultAutoRedirectTProxyMark != DefaultAutoRedirectInputMark|DefaultAutoRedirectOutputMark {
		t.Fatalf("the default tproxy mark 0x%08x must be the input and the output mark together (0x%08x)",
			DefaultAutoRedirectTProxyMark, DefaultAutoRedirectInputMark|DefaultAutoRedirectOutputMark)
	}
}

// AutoRedirectOutputMarkOrDefault decides the mark the redirect server and the nfqueue handler put
// on their own sockets, so its fallback must not be a mark that collides with other programs
// either, while an explicitly configured mark has to be kept.
func TestAutoRedirectOutputMarkOrDefault(t *testing.T) {
	var options Options
	mark := options.AutoRedirectOutputMarkOrDefault()
	if mark != DefaultAutoRedirectOutputMark {
		t.Fatalf("an unset output mark resolves to 0x%08x instead of the default 0x%08x", mark, DefaultAutoRedirectOutputMark)
	}
	if mark&0x00FFFFFF != 0 {
		t.Fatalf("the default output mark 0x%08x uses the low bits other programs mark their packets with", mark)
	}
	options.AutoRedirectOutputMark = 0x04000000
	if mark = options.AutoRedirectOutputMarkOrDefault(); mark != 0x04000000 {
		t.Fatalf("a configured output mark is replaced by 0x%08x", mark)
	}
}

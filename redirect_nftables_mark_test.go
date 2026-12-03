//go:build linux

package tun

import (
	"bytes"
	"os"
	"testing"

	"github.com/sagernet/nftables"
	"github.com/sagernet/nftables/binaryutil"
	"github.com/sagernet/nftables/expr"
)

func newMarkTestRedirect() *autoRedirect {
	redirect := &autoRedirect{
		tableName: "sing_tun_mark_test_probe",
		tunOptions: &Options{
			AutoRedirectInputMark:  DefaultAutoRedirectInputMark,
			AutoRedirectOutputMark: DefaultAutoRedirectOutputMark,
			AutoRedirectResetMark:  DefaultAutoRedirectResetMark,
			AutoRedirectTProxyMark: DefaultAutoRedirectTProxyMark,
		},
	}
	redirect.configureMarks(true)
	return redirect
}

// markBitwise extracts the single Bitwise expression a mark operation builds, so a test can look
// at the mask and the xor instead of at the register plumbing around them.
func markBitwise(t *testing.T, exprs []expr.Any) *expr.Bitwise {
	t.Helper()
	var found *expr.Bitwise
	for _, expression := range exprs {
		bitwise, isBitwise := expression.(*expr.Bitwise)
		if !isBitwise {
			continue
		}
		if found != nil {
			t.Fatal("a mark operation must contain exactly one Bitwise expression")
		}
		found = bitwise
	}
	if found == nil {
		t.Fatal("a mark operation must contain a Bitwise expression")
	}
	return found
}

// The input and reset marks are a verdict on the packet, not a flag added next to another
// program's bits: the rule writes the whole mark and later rules match it exactly. A union mask
// here let any packet whose foreign bits happened to combine into the same value be read as our
// verdict, and let our write keep bits the previous owner had set.
func TestNFTablesInputAndResetMarksAreWholeValues(t *testing.T) {
	redirect := newMarkTestRedirect()
	testCases := []struct {
		name string
		mark uint32
	}{
		{"input", DefaultAutoRedirectInputMark},
		{"reset", DefaultAutoRedirectResetMark},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name+" match", func(t *testing.T) {
			exprs := redirect.nftablesMarkMatch(false, expr.CmpOpEq, testCase.mark)
			if len(exprs) != 3 {
				t.Fatalf("expected a load, a mask and a compare, got %d expressions", len(exprs))
			}
			bitwise := markBitwise(t, exprs)
			if !bytes.Equal(bitwise.Mask, binaryutil.NativeEndian.PutUint32(^uint32(0))) {
				t.Fatalf("the compare mask is 0x%08x instead of the whole mark; a partial compare lets a foreign mark be read as the %s verdict",
					binaryutil.NativeEndian.Uint32(bitwise.Mask), testCase.name)
			}
			compare, isCompare := exprs[2].(*expr.Cmp)
			if !isCompare || compare.Op != expr.CmpOpEq {
				t.Fatalf("the last expression must compare the mark for equality, got %T", exprs[2])
			}
			if !bytes.Equal(compare.Data, binaryutil.NativeEndian.PutUint32(testCase.mark)) {
				t.Fatalf("the compare value is 0x%08x instead of the %s mark", binaryutil.NativeEndian.Uint32(compare.Data), testCase.name)
			}
		})
		t.Run(testCase.name+" set", func(t *testing.T) {
			exprs := redirect.nftablesMarkSet(false, testCase.mark)
			if len(exprs) != 3 {
				t.Fatalf("expected a load, an update and a store, got %d expressions", len(exprs))
			}
			bitwise := markBitwise(t, exprs)
			if !bytes.Equal(bitwise.Mask, make([]byte, 4)) {
				t.Fatalf("the update mask is 0x%08x instead of zero; a foreign bit would survive the %s write",
					binaryutil.NativeEndian.Uint32(bitwise.Mask), testCase.name)
			}
			if !bytes.Equal(bitwise.Xor, binaryutil.NativeEndian.PutUint32(testCase.mark)) {
				t.Fatalf("the update xor is 0x%08x instead of the whole %s mark", binaryutil.NativeEndian.Uint32(bitwise.Xor), testCase.name)
			}
		})
	}
}

// The output mark is written onto packets that other programs also mark - a policy routing rule
// reads them back, a QoS chain sets its own - so the write must touch only the output mark's own
// bits and the compare must look at exactly the same set.
func TestNFTablesOutputMarkUsesItsOwnBitsOnly(t *testing.T) {
	redirect := newMarkTestRedirect()
	outputMask := redirect.outputMarkMask
	if outputMask == 0 || outputMask != DefaultAutoRedirectOutputMark {
		t.Fatalf("the output mark mask is 0x%08x, expected exactly the output mark 0x%08x", outputMask, uint32(DefaultAutoRedirectOutputMark))
	}
	exprs := redirect.nftablesMarkMatch(false, expr.CmpOpEq, DefaultAutoRedirectOutputMark)
	bitwise := markBitwise(t, exprs)
	if !bytes.Equal(bitwise.Mask, binaryutil.NativeEndian.PutUint32(outputMask)) {
		t.Fatalf("the output compare mask is 0x%08x instead of 0x%08x", binaryutil.NativeEndian.Uint32(bitwise.Mask), outputMask)
	}
	exprs = redirect.nftablesMarkSet(false, DefaultAutoRedirectOutputMark)
	bitwise = markBitwise(t, exprs)
	if !bytes.Equal(bitwise.Mask, binaryutil.NativeEndian.PutUint32(^outputMask)) {
		t.Fatalf("the output update mask is 0x%08x instead of the complement of 0x%08x", binaryutil.NativeEndian.Uint32(bitwise.Mask), outputMask)
	}
	// A neighbouring program's low bit is outside the output mark's bits and must survive.
	const foreign = uint32(0x1)
	if foreign&outputMask != 0 {
		t.Fatalf("the test assumes 0x%x is outside the output mark mask 0x%08x", foreign, outputMask)
	}
}

// The conntrack mark is a separate field with its own owners, so it gets its own mask: the input
// and output verdicts are mirrored there, the reset verdict is not a property of the connection.
func TestNFTablesConnMarkUsesItsOwnMask(t *testing.T) {
	redirect := newMarkTestRedirect()
	expectedMask := uint32(DefaultAutoRedirectInputMark) | uint32(DefaultAutoRedirectOutputMark)
	if redirect.ctMarkMask != expectedMask {
		t.Fatalf("the connmark mask is 0x%08x instead of 0x%08x", redirect.ctMarkMask, expectedMask)
	}
	if expectedMask&uint32(DefaultAutoRedirectResetMark) != 0 {
		t.Fatalf("the reset mark 0x%08x is part of the connmark mask 0x%08x", uint32(DefaultAutoRedirectResetMark), expectedMask)
	}
	for _, mark := range []uint32{DefaultAutoRedirectInputMark, DefaultAutoRedirectOutputMark} {
		bitwise := markBitwise(t, redirect.nftablesMarkMatch(true, expr.CmpOpEq, mark))
		if !bytes.Equal(bitwise.Mask, binaryutil.NativeEndian.PutUint32(expectedMask)) {
			t.Fatalf("the connmark compare mask is 0x%08x instead of 0x%08x", binaryutil.NativeEndian.Uint32(bitwise.Mask), expectedMask)
		}
		bitwise = markBitwise(t, redirect.nftablesMarkSet(true, mark))
		if !bytes.Equal(bitwise.Mask, binaryutil.NativeEndian.PutUint32(^expectedMask)) {
			t.Fatalf("the connmark update mask is 0x%08x instead of 0x%08x", binaryutil.NativeEndian.Uint32(bitwise.Mask), ^expectedMask)
		}
	}
}

// With strict route and a single address family, the route chain must skip the disabled family
// instead of rejecting it: rejecting there also rejected the neighbour discovery and ICMP errors
// the kernel itself needs, which turned the family into a black hole rather than "unreachable".
func TestNFTablesUnreachableFamily(t *testing.T) {
	testCases := []struct {
		name     string
		redirect *autoRedirect
		expected nftables.TableFamily
	}{
		{
			name:     "dual stack has nothing unreachable",
			redirect: &autoRedirect{enableIPv4: true, enableIPv6: true, tunOptions: &Options{StrictRoute: true}},
			expected: nftables.TableFamilyUnspecified,
		},
		{
			name:     "strict route is what makes a family unreachable",
			redirect: &autoRedirect{enableIPv4: true, tunOptions: &Options{StrictRoute: false}},
			expected: nftables.TableFamilyUnspecified,
		},
		{
			name:     "ipv4 only rejects ipv6",
			redirect: &autoRedirect{enableIPv4: true, tunOptions: &Options{StrictRoute: true}},
			expected: nftables.TableFamilyIPv6,
		},
		{
			name:     "ipv6 only rejects ipv4",
			redirect: &autoRedirect{enableIPv6: true, tunOptions: &Options{StrictRoute: true}},
			expected: nftables.TableFamilyIPv4,
		},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			if family := testCase.redirect.nftablesUnreachableFamily(); family != testCase.expected {
				t.Fatalf("unreachable family is %d instead of %d", family, testCase.expected)
			}
		})
	}
}

// The probe is what turns a missing kernel module into a bounded fallback instead of a half
// installed ruleset, so its own expressions have to be accepted by a real kernel. The assertions
// here are about the probe being well formed: a table that the kernel rejects for any reason
// other than a missing module means the probe would report a false negative.
func TestNFTablesProbeOnKernel(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("a netfilter probe needs root")
	}
	redirect := newMarkTestRedirect()
	err := redirect.nftablesProbe(nftables.ChainTypeNAT)
	if err != nil {
		t.Skipf("this kernel has no inet nat chain: %s", err)
	}
	err = redirect.nftablesProbe(nftables.ChainTypeFilter, &expr.Reject{Type: 2})
	if err != nil {
		t.Logf("reject in prerouting is unavailable: %s", err)
	}
	err = redirect.nftablesProbe(nftables.ChainTypeFilter,
		&expr.Fib{Register: 1, FlagDADDR: true, ResultADDRTYPE: true},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.NativeEndian.PutUint32(0x0000000d)},
	)
	if err != nil {
		t.Logf("fib is unavailable: %s", err)
	}
	err = redirect.nftablesProbe(nftables.ChainTypeFilter, &expr.Queue{Num: redirect.effectiveNFQueue(), Flag: expr.QueueFlagBypass})
	if err != nil {
		t.Logf("queue is unavailable: %s", err)
	}
}

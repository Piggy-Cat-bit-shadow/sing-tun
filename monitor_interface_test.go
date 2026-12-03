package tun

import (
	"net/netip"
	"testing"

	"github.com/sagernet/sing/common/control"
	"github.com/stretchr/testify/require"
)

// InterfaceChanged is the single definition of "the platform's interface state moved" (sing-tun
// R20 exports it), so its verdicts are the ones every platform monitor acts on.

func interfaceSnapshot() *control.Interface {
	return &control.Interface{
		Index:        7,
		Name:         "en0",
		MTU:          1500,
		HardwareAddr: []byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x07},
		Flags:        0x1,
		Addresses: []netip.Prefix{
			netip.MustParsePrefix("192.0.2.10/24"),
			netip.MustParsePrefix("2001:db8:1:2:3:4:5:6/64"),
		},
	}
}

func TestInterfaceChangedDetectsEachObservableField(t *testing.T) {
	original := interfaceSnapshot()
	require.False(t, InterfaceChanged(original, interfaceSnapshot()), "an identical interface was reported as changed")

	change := func(mutate func(*control.Interface)) *control.Interface {
		changed := interfaceSnapshot()
		mutate(changed)
		return changed
	}
	testCases := []struct {
		name     string
		changed  *control.Interface
		expected bool
	}{
		{"index", change(func(it *control.Interface) { it.Index = 8 }), true},
		{"mtu", change(func(it *control.Interface) { it.MTU = 1400 }), true},
		{"name", change(func(it *control.Interface) { it.Name = "en1" }), true},
		{"hardware address", change(func(it *control.Interface) { it.HardwareAddr = []byte{0x02, 0, 0, 0, 0, 8} }), true},
		{"flags", change(func(it *control.Interface) { it.Flags = 0x2 }), true},
		{"added IPv4 address", change(func(it *control.Interface) {
			it.Addresses = append(it.Addresses, netip.MustParsePrefix("198.51.100.7/24"))
		}), true},
		{"removed IPv6 address", change(func(it *control.Interface) {
			it.Addresses = it.Addresses[:1]
		}), true},
		{"reordered addresses only", change(func(it *control.Interface) {
			it.Addresses = []netip.Prefix{it.Addresses[1], it.Addresses[0]}
		}), false},
		{"duplicate address", change(func(it *control.Interface) {
			it.Addresses = append(it.Addresses, it.Addresses[0])
		}), false},
		{"IPv6 netmask beyond 64 bits does not matter", change(func(it *control.Interface) {
			it.Addresses[1] = netip.MustParsePrefix("2001:db8:1:2:3:4:5:6/128")
		}), false},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			require.Equal(t, testCase.expected, InterfaceChanged(original, testCase.changed))
		})
	}
}

func TestInterfaceChangedHandlesMissingStates(t *testing.T) {
	require.False(t, InterfaceChanged(nil, nil), "no interface to no interface is not a change")
	require.True(t, InterfaceChanged(nil, interfaceSnapshot()), "the first interface is a change")
	require.True(t, InterfaceChanged(interfaceSnapshot(), nil), "losing the interface is a change")
}

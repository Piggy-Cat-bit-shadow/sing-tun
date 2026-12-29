package tun

import (
	"context"
	"net/netip"
	"testing"

	"github.com/sagernet/sing-tun/gtcpip/header"

	"github.com/stretchr/testify/require"
)

func TestGoEngineDropNonUnicastForwardLoopbackMatrix(t *testing.T) {
	tcp := uint8(header.TCPProtocolNumber)
	udp := uint8(header.UDPProtocolNumber)
	testCases := []struct {
		name             string
		destination      string
		ipVersion        uint8
		protocol         uint8
		forwardMulticast bool
		forwardLoopback  bool
		wantDrop         bool
	}{
		{
			name:        "IPv4 loopback default drops",
			destination: "127.0.0.1",
			ipVersion:   4,
			protocol:    tcp,
			wantDrop:    true,
		},
		{
			name:            "IPv4 loopback opt-in forwards",
			destination:     "127.0.0.1",
			ipVersion:       4,
			protocol:        tcp,
			forwardLoopback: true,
		},
		{
			name:        "IPv6 loopback default drops",
			destination: "::1",
			ipVersion:   6,
			protocol:    udp,
			wantDrop:    true,
		},
		{
			name:            "IPv6 loopback opt-in forwards",
			destination:     "::1",
			ipVersion:       6,
			protocol:        udp,
			forwardLoopback: true,
		},
		{
			name:        "IPv4 global unicast default",
			destination: "1.1.1.1",
			ipVersion:   4,
			protocol:    tcp,
		},
		{
			name:            "IPv4 global unicast opt-in unchanged",
			destination:     "1.1.1.1",
			ipVersion:       4,
			protocol:        tcp,
			forwardLoopback: true,
		},
		{
			name:        "IPv6 global unicast default",
			destination: "2606:4700:4700::1111",
			ipVersion:   6,
			protocol:    udp,
		},
		{
			name:            "IPv6 global unicast opt-in unchanged",
			destination:     "2606:4700:4700::1111",
			ipVersion:       6,
			protocol:        udp,
			forwardLoopback: true,
		},
		{
			name:        "IPv4 broadcast default",
			destination: "255.255.255.255",
			ipVersion:   4,
			protocol:    udp,
			wantDrop:    true,
		},
		{
			name:            "IPv4 broadcast opt-in unchanged",
			destination:     "255.255.255.255",
			ipVersion:       4,
			protocol:        tcp,
			forwardLoopback: true,
			wantDrop:        true,
		},
		{
			name:        "IPv4 link local",
			destination: "169.254.1.1",
			ipVersion:   4,
			protocol:    udp,
			wantDrop:    true,
		},
		{
			name:            "IPv4 link local opt-in unchanged",
			destination:     "169.254.1.1",
			ipVersion:       4,
			protocol:        udp,
			forwardLoopback: true,
			wantDrop:        true,
		},
		{
			name:        "IPv6 link local",
			destination: "fe80::1",
			ipVersion:   6,
			protocol:    udp,
			wantDrop:    true,
		},
		{
			name:            "IPv6 link local opt-in unchanged",
			destination:     "fe80::1",
			ipVersion:       6,
			protocol:        udp,
			forwardLoopback: true,
			wantDrop:        true,
		},
		{
			name:        "IPv4 multicast UDP default drops",
			destination: "224.0.0.1",
			ipVersion:   4,
			protocol:    udp,
			wantDrop:    true,
		},
		{
			name:             "IPv4 multicast UDP existing opt-in forwards",
			destination:      "224.0.0.1",
			ipVersion:        4,
			protocol:         udp,
			forwardMulticast: true,
		},
		{
			name:             "IPv6 multicast UDP existing opt-in forwards",
			destination:      "ff02::1",
			ipVersion:        6,
			protocol:         udp,
			forwardMulticast: true,
		},
		{
			name:             "IPv4 multicast TCP still drops",
			destination:      "224.0.0.1",
			ipVersion:        4,
			protocol:         tcp,
			forwardMulticast: true,
			wantDrop:         true,
		},
		{
			name:             "IPv6 multicast TCP still drops",
			destination:      "ff02::1",
			ipVersion:        6,
			protocol:         tcp,
			forwardMulticast: true,
			wantDrop:         true,
		},
		{
			name:             "IPv4 multicast loopback opt-in does not widen TCP",
			destination:      "224.0.0.1",
			ipVersion:        4,
			protocol:         tcp,
			forwardMulticast: true,
			forwardLoopback:  true,
			wantDrop:         true,
		},
		{
			name:             "IPv6 multicast loopback opt-in does not replace UDP guard",
			destination:      "ff02::1",
			ipVersion:        6,
			protocol:         udp,
			forwardMulticast: true,
			forwardLoopback:  true,
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			stack := &Go{
				broadcastAddr:    netip.MustParseAddr("255.255.255.255"),
				forwardMulticast: testCase.forwardMulticast,
				forwardLoopback:  testCase.forwardLoopback,
			}
			engine := &goEngine{stack: stack}
			parsed := &forwardPacket{
				ipVersion:   testCase.ipVersion,
				protocol:    testCase.protocol,
				destination: netip.AddrPortFrom(netip.MustParseAddr(testCase.destination), 12345),
			}
			require.Equal(t, testCase.wantDrop, engine.dropNonUnicast(parsed))
		})
	}
}

func TestGoStackForwardLoopbackOptionPropagation(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		stack, err := NewGo(StackOptions{
			Context:         context.Background(),
			ForwardLoopback: enabled,
		})
		require.NoError(t, err)
		require.Equal(t, enabled, stack.forwardLoopback)
	}
}

package tun

import (
	"encoding/binary"
	"net/netip"
	"testing"

	"github.com/sagernet/sing/common/control"
	"github.com/stretchr/testify/require"
)

// A Darwin routing message as it arrives on the AF_ROUTE socket: a 16-bit length, a version byte and
// a type byte, then a body whose first field is the addrs mask (which xnu leaves empty on
// RTM_IFINFO). Only the header is needed to classify the message, so these buffers carry a zeroed
// body of the right size.
func darwinTestMessage(messageType byte, bodyLength int) []byte {
	message := make([]byte, 4+bodyLength)
	binary.NativeEndian.PutUint16(message[0:2], uint16(len(message)))
	message[2] = darwinRTMVersion
	message[3] = messageType
	return message
}

func TestDarwinNetworkUpdateClassifiesInterfaceAndAddressMessages(t *testing.T) {
	testCases := []struct {
		name     string
		buffer   []byte
		expected bool
	}{
		{
			name:     "an interface message with empty ifm_addrs is an update",
			buffer:   darwinTestMessage(darwinRTMIfInfo, 16),
			expected: true,
		},
		{
			name:     "an interface message with a full ifm_addrs is an update",
			buffer:   darwinTestMessage(darwinRTMIfInfo, 20),
			expected: true,
		},
		{
			name:     "an interface2 message is an update",
			buffer:   darwinTestMessage(darwinRTMIfInfo2, 32),
			expected: true,
		},
		{
			name:     "an address message is an update",
			buffer:   darwinTestMessage(darwinRTMNewAddr, 12),
			expected: true,
		},
		{
			name:     "a deleted address message is an update",
			buffer:   darwinTestMessage(darwinRTMDelAddr, 12),
			expected: true,
		},
		{
			name:     "a route message is an update",
			buffer:   darwinTestMessage(darwinRTMAdd, 40),
			expected: true,
		},
		{
			name:     "a multicast address message is an update",
			buffer:   darwinTestMessage(darwinRTMNewMAddr, 8),
			expected: true,
		},
		{
			name:     "an unclassified message type is not an update",
			buffer:   darwinTestMessage(0x11, 8),
			expected: false,
		},
		{
			name:     "an empty read is not an update",
			buffer:   nil,
			expected: false,
		},
		{
			name:     "a wrong protocol version is reported rather than ignored",
			buffer:   func() []byte { message := darwinTestMessage(darwinRTMAdd, 40); message[2] = 4; return message }(),
			expected: true,
		},
		{
			name: "a batch of unclassified messages is not an update",
			buffer: append(
				darwinTestMessage(0x11, 8),
				darwinTestMessage(0x11, 8)...,
			),
			expected: false,
		},
		{
			name:     "a truncated message length is reported rather than ignored",
			buffer:   []byte{0x40, 0x00, darwinRTMVersion, darwinRTMAdd},
			expected: true,
		},
		{
			name: "one interface message in a batch is an update",
			buffer: append(
				darwinTestMessage(0x11, 8),
				darwinTestMessage(darwinRTMIfInfo, 16)...,
			),
			expected: true,
		},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			require.Equal(t, testCase.expected, darwinNetworkUpdate(testCase.buffer))
		})
	}
}

// TestDarwinInterfaceMessageLeadsToInterfaceChanged is the R20 pair: an interface message is what
// makes the monitor refresh, and the refresh is only an update when InterfaceChanged says the
// addresses moved. An address message on an otherwise identical interface must therefore reach a
// changed verdict, while a duplicate interface message must not.
func TestDarwinInterfaceMessageLeadsToInterfaceChanged(t *testing.T) {
	require.True(t, darwinNetworkUpdate(darwinTestMessage(darwinRTMNewAddr, 12)),
		"an address message must make the monitor re-read its interface")

	published := &control.Interface{
		Index:     4,
		Name:      "en0",
		MTU:       1500,
		Addresses: []netip.Prefix{netip.MustParsePrefix("192.0.2.10/24")},
	}
	refreshed := &control.Interface{
		Index:     4,
		Name:      "en0",
		MTU:       1500,
		Addresses: []netip.Prefix{netip.MustParsePrefix("192.0.2.10/24"), netip.MustParsePrefix("2001:db8::10/64")},
	}
	require.True(t, InterfaceChanged(published, refreshed),
		"the address the message announced must reach the callbacks")

	duplicate := &control.Interface{
		Index:     4,
		Name:      "en0",
		MTU:       1500,
		Addresses: []netip.Prefix{netip.MustParsePrefix("192.0.2.10/24")},
	}
	require.False(t, InterfaceChanged(published, duplicate),
		"a repeated interface message must not be reported as a change")
}

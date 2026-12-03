//go:build linux

package tun

import (
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/require"

	"golang.org/x/sys/unix"
)

// These tests build route-netlink buffers byte by byte, which is the only way to state the R15
// contract without a routing table: an update is a default route changing, an interface event, or
// something that is not a route at all - and the per-prefix routes that a large table rewrites
// constantly are not updates.

const (
	netlinkHeaderSize = 16 // struct nlmsghdr
	netlinkRtMsgSize  = 12 // struct rtmsg on amd64/arm64
	netlinkRtAttrSize = 4  // struct rtattr
)

func appendNetlinkMessage(buffer []byte, messageType uint16, payload []byte) []byte {
	length := netlinkHeaderSize + len(payload)
	message := make([]byte, netlinkHeaderSize, length)
	binary.NativeEndian.PutUint32(message[0:4], uint32(length))
	binary.NativeEndian.PutUint16(message[4:6], messageType)
	// flags, seq and pid stay zero
	message = append(message, payload...)
	return append(buffer, message...)
}

func netlinkRtMsg(dstLength uint8) []byte {
	payload := make([]byte, netlinkRtMsgSize)
	payload[0] = unix.AF_INET
	payload[1] = dstLength
	payload[4] = unix.RT_TABLE_MAIN
	return payload
}

func netlinkRtAttrs(attributes ...[]byte) []byte {
	var result []byte
	for _, attribute := range attributes {
		entry := make([]byte, netlinkRtAttrSize, netlinkRtAttrSize+len(attribute))
		binary.NativeEndian.PutUint16(entry[0:2], uint16(netlinkRtAttrSize+len(attribute)))
		entry = append(entry, attribute...)
		for len(entry)%4 != 0 {
			entry = append(entry, 0)
		}
		result = append(result, entry...)
	}
	return result
}

func netlinkRouteAttribute(attributeType uint16, value []byte) []byte {
	entry := make([]byte, netlinkRtAttrSize, netlinkRtAttrSize+len(value))
	binary.NativeEndian.PutUint16(entry[0:2], uint16(netlinkRtAttrSize+len(value)))
	binary.NativeEndian.PutUint16(entry[2:4], attributeType)
	return append(entry, value...)
}

func netlinkRouteMessage(messageType uint16, dstLength uint8, attributes ...[]byte) []byte {
	payload := append(netlinkRtMsg(dstLength), netlinkRtAttrs(attributes...)...)
	return appendNetlinkMessage(nil, messageType, payload)
}

func netlinkLinkIndex(index uint32) []byte {
	value := make([]byte, 4)
	binary.NativeEndian.PutUint32(value, index)
	return netlinkRouteAttribute(unix.RTA_OIF, value)
}

func netlinkGateway(gateway []byte) []byte {
	return netlinkRouteAttribute(unix.RTA_GATEWAY, gateway)
}

func TestIsNetworkUpdateFiltersNonDefaultRoutes(t *testing.T) {
	testCases := []struct {
		name     string
		buffer   []byte
		expected bool
	}{
		{
			name:     "a prefix route is not an update",
			buffer:   netlinkRouteMessage(unix.RTM_NEWROUTE, 24, netlinkLinkIndex(3)),
			expected: false,
		},
		{
			name:     "a deleted prefix route is not an update",
			buffer:   netlinkRouteMessage(unix.RTM_DELROUTE, 24, netlinkLinkIndex(3)),
			expected: false,
		},
		{
			name:     "a default route is an update",
			buffer:   netlinkRouteMessage(unix.RTM_NEWROUTE, 0, netlinkLinkIndex(3), netlinkGateway([]byte{10, 0, 0, 1})),
			expected: true,
		},
		{
			name:     "a deleted default route is an update",
			buffer:   netlinkRouteMessage(unix.RTM_DELROUTE, 0, netlinkLinkIndex(3)),
			expected: true,
		},
		{
			name:     "an interface event is an update",
			buffer:   appendNetlinkMessage(nil, unix.RTM_NEWLINK, nil),
			expected: true,
		},
		{
			name:     "an address event is an update",
			buffer:   appendNetlinkMessage(nil, unix.RTM_NEWADDR, nil),
			expected: true,
		},
		{
			name:     "a routing rule is an update",
			buffer:   appendNetlinkMessage(nil, unix.RTM_NEWRULE, nil),
			expected: true,
		},
		{
			name:     "an empty read is not an update",
			buffer:   nil,
			expected: false,
		},
		{
			name:     "a malformed read is an update",
			buffer:   []byte{0x10, 0x00, 0x01},
			expected: true,
		},
		{
			name: "many prefix routes in one read are not one update",
			buffer: func() []byte {
				var buffer []byte
				for index := range 64 {
					buffer = append(buffer, netlinkRouteMessage(unix.RTM_NEWROUTE, 24, netlinkLinkIndex(uint32(index+1)))...)
				}
				return buffer
			}(),
			expected: false,
		},
		{
			name: "one default route in a read of prefix routes is an update",
			buffer: func() []byte {
				var buffer []byte
				for index := range 64 {
					buffer = append(buffer, netlinkRouteMessage(unix.RTM_NEWROUTE, 24, netlinkLinkIndex(uint32(index+1)))...)
				}
				return append(buffer, netlinkRouteMessage(unix.RTM_NEWROUTE, 0, netlinkLinkIndex(64), netlinkGateway([]byte{10, 0, 0, 1}))...)
			}(),
			expected: true,
		},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			require.Equal(t, testCase.expected, isNetworkUpdate(testCase.buffer))
		})
	}
}

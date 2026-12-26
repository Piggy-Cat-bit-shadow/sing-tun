//go:build windows

package winicmptest

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing-tun/ping"
	"github.com/sagernet/sing/common/buf"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

func winReadICMPRequest(ident uint16, payload []byte) *buf.Buffer {
	raw := make([]byte, header.ICMPv6MinimumSize+len(payload))
	icmp := header.ICMPv6(raw)
	icmp.SetType(header.ICMPv6EchoRequest)
	icmp.SetIdent(ident)
	icmp.SetSequence(1)
	copy(raw[header.ICMPv6MinimumSize:], payload)
	return buf.As(raw).ToOwned()
}

func winReadICMPConn(t *testing.T) *ping.Conn {
	t.Helper()
	conn, err := ping.Connect(context.Background(), true, nil, netip.MustParseAddr("::1"), 0)
	require.NoError(t, err)
	winReadICMPTestConnections.Lock()
	winReadICMPTestConnections.connections = append(winReadICMPTestConnections.connections, conn)
	winReadICMPTestConnections.Unlock()
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(3*time.Second)))
	return conn
}

var winReadICMPTestConnections = struct {
	sync.Mutex
	connections []*ping.Conn
}{}

// This is a separate windows-only test package so its raw ICMP traffic runs in its own process
// and cannot affect the existing privileged ping tests. Within this process, closing a raw
// ICMPv6 socket before the next test sends makes Windows reject the later send with WSAEACCES;
// keep this file's sockets open through m.Run and close them only after all tests finished.
func TestMain(m *testing.M) {
	code := m.Run()
	winReadICMPTestConnections.Lock()
	for _, conn := range winReadICMPTestConnections.connections {
		_ = conn.Close()
	}
	winReadICMPTestConnections.Unlock()
	os.Exit(code)
}

func winReadICMPPattern(length int) []byte {
	pattern := make([]byte, length)
	for i := range pattern {
		pattern[i] = byte(i*131 + 17)
	}
	return pattern
}

func winReadICMPRequireReply(t *testing.T, response *buf.Buffer, ident uint16, payload []byte) {
	t.Helper()
	require.Equal(t, header.ICMPv6MinimumSize+len(payload), response.Len())
	require.GreaterOrEqual(t, response.Cap(), response.Len())
	reply := header.ICMPv6(response.Bytes())
	require.Equal(t, header.ICMPv6EchoReply, reply.Type())
	require.Equal(t, ident, reply.Ident())
	require.Equal(t, payload, response.Bytes()[header.ICMPv6MinimumSize:])
}

// TestWindowsIPv6ReadICMPAncillaryData receives an echo reply on the privileged IPv6 socket that
// listenPacket configured for hop-limit and traffic-class control data. Before the fix ReadICMP
// called the control-message receive path with a zero-sized control buffer. Windows returned
// WSAEMSGSIZE with oobn=48 even though all payload bytes had arrived, before ReadICMP could
// return them. The payload-only read used by the fix accepts this ancillary-bearing reply and
// preserves its type, identifier and complete payload.
func TestWindowsIPv6ReadICMPAncillaryData(t *testing.T) {
	payload := []byte("ancillary-path")
	conn := winReadICMPConn(t)
	const ident = uint16(0x5703)
	require.NoError(t, conn.WriteICMP(winReadICMPRequest(ident, payload)))
	response := buf.NewPacket()
	defer response.Release()
	require.NoError(t, conn.ReadICMP(response))
	winReadICMPRequireReply(t, response, ident, payload)
}

// TestWindowsIPv6ReadICMPPayloadBoundaries exercises the actual privileged IPv6 ICMP socket on
// loopback. buf.NewPacket's ceiling is 16384 bytes here; that is the caller buffer whose boundary
// the original failing test used. A payload that exceeds it must surface WSAEMSGSIZE and leave
// the buffer empty rather than presenting a truncated ICMPv6 message as a successful reply.
// IPv6's maximum payload length is 65535 including the ICMPv6 header, and that complete legal
// message must still be delivered intact when the caller supplies enough space.
func TestWindowsIPv6ReadICMPPayloadBoundaries(t *testing.T) {
	defaultBuffer := buf.NewPacket()
	capacity := defaultBuffer.Cap()
	freeBytes := len(defaultBuffer.FreeBytes())
	defaultBuffer.Release()
	require.Greater(t, capacity, header.ICMPv6MinimumSize)
	require.Equal(t, capacity, freeBytes)
	// As in TestWindowsIPv6ReadICMPAncillaryData, keep one raw socket for the whole table. A
	// failed oversized receive consumes that datagram, as the final subtest
	// verifies by receiving a fresh short echo reply on this same socket.
	conn := winReadICMPConn(t)

	for _, payloadSize := range []int{0, 1, 7, 8, 56, 128, 1400, 8000, 16000, capacity - header.ICMPv6MinimumSize} {
		payloadSize := payloadSize
		t.Run(fmt.Sprintf("fits/%d", payloadSize), func(t *testing.T) {
			pattern := winReadICMPPattern(payloadSize)
			const ident = uint16(0x5801)
			require.NoError(t, conn.WriteICMP(winReadICMPRequest(ident, pattern)))
			response := buf.NewPacket()
			defer response.Release()
			require.NoError(t, conn.ReadICMP(response))
			winReadICMPRequireReply(t, response, ident, pattern)
		})
	}
	for _, payloadSize := range []int{capacity - header.ICMPv6MinimumSize + 1, 32768, 65527} {
		payloadSize := payloadSize
		t.Run(fmt.Sprintf("exceeds-default-buffer/%d", payloadSize), func(t *testing.T) {
			pattern := winReadICMPPattern(payloadSize)
			const ident = uint16(0x5802)
			require.NoError(t, conn.WriteICMP(winReadICMPRequest(ident, pattern)))
			response := buf.NewPacket()
			defer response.Release()
			err := conn.ReadICMP(response)
			require.Error(t, err)
			require.ErrorIs(t, err, windows.WSAEMSGSIZE)
			require.Zero(t, response.Len(), "a truncated reply must not become a successful ICMPv6 message")
		})
	}

	const (
		maxICMPv6Message = 65535
		maxICMPv6Payload = maxICMPv6Message - header.ICMPv6MinimumSize
	)
	require.Equal(t, maxICMPv6Payload, 65527)
	maximum := winReadICMPPattern(maxICMPv6Payload)
	t.Run("maximum-legal-fits-65535", func(t *testing.T) {
		const ident = uint16(0x5803)
		require.NoError(t, conn.WriteICMP(winReadICMPRequest(ident, maximum)))
		response := buf.NewSize(maxICMPv6Message)
		defer response.Release()
		require.Equal(t, maxICMPv6Message, response.Cap())
		require.NoError(t, conn.ReadICMP(response))
		winReadICMPRequireReply(t, response, ident, maximum)
	})
	t.Run("maximum-legal-over-buffer-by-one-is-rejected", func(t *testing.T) {
		const ident = uint16(0x5804)
		require.NoError(t, conn.WriteICMP(winReadICMPRequest(ident, maximum)))
		response := buf.NewSize(maxICMPv6Message - 1)
		defer response.Release()
		err := conn.ReadICMP(response)
		require.Error(t, err)
		require.ErrorIs(t, err, windows.WSAEMSGSIZE)
		require.Zero(t, response.Len())
	})

	t.Run("small-reply-still-served-after-an-oversized-datagram", func(t *testing.T) {
		const oversizedIdent = uint16(0x5805)
		require.NoError(t, conn.WriteICMP(winReadICMPRequest(oversizedIdent, winReadICMPPattern(capacity))))
		oversized := buf.NewPacket()
		defer oversized.Release()
		require.ErrorIs(t, conn.ReadICMP(oversized), windows.WSAEMSGSIZE)
		require.Zero(t, oversized.Len())

		payload := []byte("next-reply")
		const ident = uint16(0x5806)
		require.NoError(t, conn.WriteICMP(winReadICMPRequest(ident, payload)))
		response := buf.NewPacket()
		defer response.Release()
		require.NoError(t, conn.ReadICMP(response))
		winReadICMPRequireReply(t, response, ident, payload)
	})
}

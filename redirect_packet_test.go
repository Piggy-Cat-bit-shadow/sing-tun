//go:build linux

package tun

import (
	"net"
	"net/netip"
	"testing"

	"github.com/sagernet/sing/common/buf"

	"github.com/stretchr/testify/require"
)

func TestRedirectPacketSocketRoundTrip(t *testing.T) {
	sender, peer, err := newRedirectPacketSocketPair()
	require.NoError(t, err)
	defer sender.Close()
	defer peer.Close()
	receiverConn, err := net.FileConn(peer)
	require.NoError(t, err)
	receiver := &redirectPacketSocket{conn: receiverConn}
	defer receiver.Close()

	flow := redirectPacketFlow{
		source:         netip.MustParseAddrPort("[2001:db8::1]:5353"),
		destination:    netip.MustParseAddr("2001:db8::2"),
		interfaceIndex: 7,
	}
	payload := []byte("dns-packet")
	packet := buf.NewSize(sender.FrontHeadroom() + len(payload))
	packet.Resize(sender.FrontHeadroom(), 0)
	_, err = packet.Write(payload)
	require.NoError(t, err)
	require.NoError(t, sender.WritePacket(packet, flow))

	gotPayload, gotFlow, err := receiver.ReadPacket(make([]byte, 2048))
	require.NoError(t, err)
	require.Equal(t, payload, gotPayload)
	require.Equal(t, flow, gotFlow)
}

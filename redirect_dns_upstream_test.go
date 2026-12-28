package tun

import (
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/stretchr/testify/require"
)

var (
	_ common.WithUpstream = (*dnsHijackPacketWriter)(nil)
	_ common.WithUpstream = (*dnsHijackPacketConn)(nil)
)

type dnsUpstreamTestPacketWriter struct{}

func (w *dnsUpstreamTestPacketWriter) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	buffer.Release()
	return nil
}

type dnsUpstreamTestPacketConn struct {
	readDestination  M.Socksaddr
	writeDestination M.Socksaddr
}

func (c *dnsUpstreamTestPacketConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	return c.readDestination, nil
}

func (c *dnsUpstreamTestPacketConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	c.writeDestination = destination
	buffer.Release()
	return nil
}

func (c *dnsUpstreamTestPacketConn) Close() error                     { return nil }
func (c *dnsUpstreamTestPacketConn) LocalAddr() net.Addr              { return nil }
func (c *dnsUpstreamTestPacketConn) SetDeadline(time.Time) error      { return nil }
func (c *dnsUpstreamTestPacketConn) SetReadDeadline(time.Time) error  { return nil }
func (c *dnsUpstreamTestPacketConn) SetWriteDeadline(time.Time) error { return nil }

func TestDNSHijackPacketWriterUpstream(t *testing.T) {
	target := &dnsUpstreamTestPacketWriter{}
	wrapped := &dnsHijackPacketWriter{
		writer:              target,
		originalDestination: M.Socksaddr{},
	}
	require.Same(t, target, common.Top(wrapped))
	unwrapped, ok := common.Cast[*dnsUpstreamTestPacketWriter](wrapped)
	require.True(t, ok)
	require.Same(t, target, unwrapped)
}

func TestDNSHijackPacketConnUpstream(t *testing.T) {
	target := &dnsUpstreamTestPacketConn{}
	wrapped := &dnsHijackPacketConn{
		PacketConn:           target,
		originalDestination:  M.Socksaddr{},
		rewrittenDestination: M.Socksaddr{},
	}
	require.Same(t, target, common.Top(wrapped))
	unwrapped, ok := common.Cast[*dnsUpstreamTestPacketConn](wrapped)
	require.True(t, ok)
	require.Same(t, target, unwrapped)
}

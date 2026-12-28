package tun

import (
	"context"
	"net"
	"net/netip"
	"runtime"
	"slices"

	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/control"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func isIPTablesDNSHijackSource(source netip.Addr, tunOptions *Options, interfaceFinder control.InterfaceFinder) bool {
	source = source.Unmap()
	if !source.IsValid() || tunOptions == nil {
		return false
	}
	if source.IsLinkLocalUnicast() {
		return true
	}
	tunPrefixes := tunOptions.Inet4Address
	if source.Is6() {
		tunPrefixes = tunOptions.Inet6Address
	}
	for _, prefix := range tunPrefixes {
		if prefix.Contains(source) {
			return true
		}
	}
	if interfaceFinder == nil {
		return false
	}
	interfaces := interfaceFinder.Interfaces()
	if len(interfaces) == 0 {
		_ = interfaceFinder.Update()
		interfaces = interfaceFinder.Interfaces()
	}
	for _, iface := range interfaces {
		isBridge := slices.Contains(tunOptions.BridgeInterface, iface.Name)
		for _, prefix := range iface.Addresses {
			addr := prefix.Addr().Unmap()
			if addr.Is4() != source.Is4() {
				continue
			}
			if isBridge {
				if addr == source {
					return true
				}
				continue
			}
			if iface.Name == "lo" || addr.IsGlobalUnicast() {
				if prefix.Masked().Contains(source) {
					return true
				}
			}
		}
	}
	return false
}

func wrapStackHandler(options StackOptions) (Handler, error) {
	if runtime.GOOS != "linux" && runtime.GOOS != "android" {
		return options.Handler, nil
	}
	if options.TunOptions.DNSModeOrDefault() != DNSModeHijack {
		return options.Handler, nil
	}
	dnsState := options.TunOptions.autoRedirectDNS
	legacyWrap := options.TunOptions.autoRedirectIPTablesDNS ||
		(runtime.GOOS == "android" && options.TunOptions.AutoRedirectMarkMode)
	deferred := false
	if dnsState != nil {
		// An autoRedirect exists. Before Start's probe its snapshot says nftables, but Start can
		// still fall back to iptables. Keep a handler that follows the live decision instead of
		// freezing the snapshot into the already-built stack.
		if !dnsState.current() && !legacyWrap {
			deferred = true
		}
	} else if !legacyWrap {
		return options.Handler, nil
	}
	if deferred && options.Handler == nil {
		// No handler was configured. Do not turn nil into a dispatcher with a nil sink merely to
		// keep a deferred wrapper alive before the backend decision.
		return nil, nil
	}
	switch options.Handler.(type) {
	case *dnsHijackHandler, *deferredDNSHijackHandler:
		// NewStack must not wrap a handler that already came from this function, so a retry or a
		// stack rebuilt from an updated Options keeps exactly one rewrite layer.
		return options.Handler, nil
	}
	inet6DNS, err := options.TunOptions.Inet6DNSAddress()
	if err != nil {
		return nil, err
	}
	if len(inet6DNS) == 0 {
		return options.Handler, nil
	}
	wrapped := &dnsHijackHandler{
		Handler:         options.Handler,
		tunOptions:      options.TunOptions,
		interfaceFinder: options.InterfaceFinder,
		dnsServer6:      inet6DNS[0],
		rewriteState:    dnsState,
		rewriteAlways:   legacyWrap && (dnsState == nil || !dnsState.current()),
	}
	if deferred {
		return &deferredDNSHijackHandler{dnsHijackHandler: wrapped}, nil
	}
	return wrapped, nil
}

type dnsHijackHandler struct {
	Handler
	tunOptions      Options
	interfaceFinder control.InterfaceFinder
	dnsServer6      netip.Addr
	// rewriteState is the live iptables-DNS backend decision when autoRedirect owns this stack.
	// rewriteAlways preserves the legacy opt-in gate for callers outside autoRedirect (Android
	// mark mode and tests that set autoRedirectIPTablesDNS directly).
	rewriteState  *autoRedirectDNSMode
	rewriteAlways bool
}

// deferredDNSHijackHandler is the pre-Start shape of the wrapper when nftables is the initial
// choice. It is deliberately a distinct type from *dnsHijackHandler while the snapshot says
// nftables, yet it still owns the rewrite state, so a later fallback activates the same single
// rewrite layer without rebuilding the stack. Its methods are the embedded handler's methods.
type deferredDNSHijackHandler struct {
	*dnsHijackHandler
}

func (h *dnsHijackHandler) shouldRewrite(network uint8, source netip.Addr, destination netip.AddrPort) bool {
	if !h.rewriteAlways && h.rewriteState != nil && !h.rewriteState.current() {
		return false
	}
	if (network != uint8(header.TCPProtocolNumber) && network != uint8(header.UDPProtocolNumber)) || destination.Port() != 53 {
		return false
	}
	if !source.Is6() || source.Is4In6() || !destination.Addr().Is6() || destination.Addr().Is4In6() {
		return false
	}
	// A query to a resolver on the loopback interface - systemd-resolved listens on 127.0.0.53,
	// and its client-side socket is local - belongs to that resolver. Rewriting it here would take
	// it away from the resolver the application asked, and the resolver's own split-DNS and
	// search-domain state with it.
	if destination.Addr().IsLoopback() {
		return false
	}
	if destination.Addr() == h.dnsServer6 {
		return false
	}
	return isIPTablesDNSHijackSource(source, &h.tunOptions, h.interfaceFinder)
}

func (h *dnsHijackHandler) JudgeFlow(network uint8, source netip.AddrPort, destination netip.AddrPort, firstPacket []byte) FlowVerdict {
	return h.JudgeFlowWithUser("", network, source, destination, firstPacket)
}

// JudgeFlowWithUser keeps the UserHandler capability across the DNS rewrite wrapper. Forwarding
// only the anonymous method made a UserHandler look like a plain Handler to the dispatcher, which
// then classified every named user's flow without the identity it was carrying.
func (h *dnsHijackHandler) JudgeFlowWithUser(user string, network uint8, source netip.AddrPort, destination netip.AddrPort, firstPacket []byte) FlowVerdict {
	if !h.shouldRewrite(network, source.Addr(), destination) {
		return h.judgeFlowWithUser(user, network, source, destination, firstPacket)
	}
	rewritten := netip.AddrPortFrom(h.dnsServer6, 53)
	verdict := h.judgeFlowWithUser(user, network, source, rewritten, firstPacket)
	if (verdict.Action == ActionFlow || (verdict.Action == ActionBypass && verdict.Port != nil)) && !verdict.Destination.IsValid() {
		verdict.Destination = rewritten
	}
	return verdict
}

func (h *dnsHijackHandler) judgeFlowWithUser(user string, network uint8, source netip.AddrPort, destination netip.AddrPort, firstPacket []byte) FlowVerdict {
	if handler, loaded := h.Handler.(UserHandler); loaded {
		return handler.JudgeFlowWithUser(user, network, source, destination, firstPacket)
	}
	// The wrapped handler never had a way to consume an identity; keep the ordinary Handler path
	// working exactly as before instead of dropping the packet.
	return h.Handler.JudgeFlow(network, source, destination, firstPacket)
}

func (h *dnsHijackHandler) NewDNSPacket(payload []byte, source M.Socksaddr, destination M.Socksaddr, writer N.PacketWriter) {
	h.NewDNSPacketWithUser("", payload, source, destination, writer)
}

func (h *dnsHijackHandler) NewDNSPacketWithUser(user string, payload []byte, source M.Socksaddr, destination M.Socksaddr, writer N.PacketWriter) {
	if destination.IsIP() && h.shouldRewrite(uint8(header.UDPProtocolNumber), source.Addr, destination.AddrPort()) {
		h.newDNSPacketWithUser(user, payload, source, M.SocksaddrFrom(h.dnsServer6, 53), &dnsHijackPacketWriter{
			writer:              writer,
			originalDestination: destination,
		})
		return
	}
	h.newDNSPacketWithUser(user, payload, source, destination, writer)
}

func (h *dnsHijackHandler) newDNSPacketWithUser(user string, payload []byte, source M.Socksaddr, destination M.Socksaddr, writer N.PacketWriter) {
	if handler, loaded := h.Handler.(UserHandler); loaded {
		handler.NewDNSPacketWithUser(user, payload, source, destination, writer)
		return
	}
	h.Handler.NewDNSPacket(payload, source, destination, writer)
}

func (h *dnsHijackHandler) NewConnectionEx(ctx context.Context, conn net.Conn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	if destination.IsIP() && h.shouldRewrite(uint8(header.TCPProtocolNumber), source.Addr, destination.AddrPort()) {
		destination = M.SocksaddrFrom(h.dnsServer6, 53)
	}
	h.Handler.NewConnectionEx(ctx, conn, source, destination, onClose)
}

func (h *dnsHijackHandler) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	if destination.IsIP() && h.shouldRewrite(uint8(header.UDPProtocolNumber), source.Addr, destination.AddrPort()) {
		rewritten := M.SocksaddrFrom(h.dnsServer6, 53)
		conn = &dnsHijackPacketConn{
			PacketConn:           conn,
			originalDestination:  destination,
			rewrittenDestination: rewritten,
		}
		destination = rewritten
	}
	h.Handler.NewPacketConnectionEx(ctx, conn, source, destination, onClose)
}

type dnsHijackPacketWriter struct {
	writer              N.PacketWriter
	originalDestination M.Socksaddr
}

func (w *dnsHijackPacketWriter) WritePacket(buffer *buf.Buffer, _ M.Socksaddr) error {
	return w.writer.WritePacket(buffer, w.originalDestination)
}

func (w *dnsHijackPacketWriter) Upstream() any {
	return w.writer
}

type dnsHijackPacketConn struct {
	N.PacketConn
	originalDestination  M.Socksaddr
	rewrittenDestination M.Socksaddr
}

func (c *dnsHijackPacketConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	destination, err := c.PacketConn.ReadPacket(buffer)
	if destination == c.originalDestination {
		destination = c.rewrittenDestination
	}
	return destination, err
}

func (c *dnsHijackPacketConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	if destination == c.rewrittenDestination {
		destination = c.originalDestination
	}
	return c.PacketConn.WritePacket(buffer, destination)
}

func (c *dnsHijackPacketConn) Upstream() any {
	return c.PacketConn
}

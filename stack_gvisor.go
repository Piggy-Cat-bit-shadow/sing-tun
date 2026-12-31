//go:build with_gvisor

package tun

import (
	"context"
	"net/netip"
	"os"
	"runtime"
	"sync"
	"time"

	"github.com/sagernet/gvisor/pkg/buffer"
	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/adapters/gonet"
	"github.com/sagernet/gvisor/pkg/tcpip/header"
	"github.com/sagernet/gvisor/pkg/tcpip/network/ipv4"
	"github.com/sagernet/gvisor/pkg/tcpip/network/ipv6"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/icmp"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/raw"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/tcp"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/udp"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
)

const WithGVisor = true

const DefaultNIC tcpip.NICID = 1

type GVisor struct {
	ctx                  context.Context
	tun                  GVisorTun
	inet4Address         netip.Addr
	inet6Address         netip.Addr
	inet4LoopbackAddress []netip.Addr
	inet6LoopbackAddress []netip.Addr
	icmpTimeout          time.Duration
	udpNATOptions        UDPNatOptions
	broadcastAddr        netip.Addr
	handler              Handler
	logger               logger.Logger
	stack                *stack.Stack
	endpoint             stack.LinkEndpoint
	dispatcher           *ForwardDispatcher
	icmpForwarder        *ICMPForwarder
	udpForwarder         *UDPForwarder
	lifecycleAccess      sync.Mutex
	started              bool
	closed               bool
	// Production leaves these nil and uses the real constructors. Tests set them to inject a
	// failure in the second half of Start, after the endpoint and dispatcher exist.
	newStack          func(endpoint stack.LinkEndpoint, options stack.NICOptions) (*stack.Stack, error)
	startUDPForwarder func(forwarder *UDPForwarder) error
}

type GVisorTun interface {
	Tun
	WritePacket(pkt *stack.PacketBuffer) (int, error)
	NewEndpoint() (stack.LinkEndpoint, stack.NICOptions, error)
}

func NewGVisor(
	options StackOptions,
) (Stack, error) {
	gTun, isGTun := options.Tun.(GVisorTun)
	if !isGTun {
		return nil, E.New("gVisor stack is unsupported on current platform")
	}

	var (
		inet4Address netip.Addr
		inet6Address netip.Addr
	)
	if len(options.TunOptions.Inet4Address) > 0 {
		inet4Address = options.TunOptions.Inet4Address[0].Addr()
	}
	if len(options.TunOptions.Inet6Address) > 0 {
		inet6Address = options.TunOptions.Inet6Address[0].Addr()
	}

	gStack := &GVisor{
		ctx:                  options.Context,
		tun:                  gTun,
		inet4Address:         inet4Address,
		inet6Address:         inet6Address,
		inet4LoopbackAddress: options.TunOptions.Inet4LoopbackAddress,
		inet6LoopbackAddress: options.TunOptions.Inet6LoopbackAddress,
		icmpTimeout:          options.ICMPTimeout,
		udpNATOptions: UDPNatOptions{
			Timeout:             options.UDPTimeout,
			Mapping:             options.UDPMapping,
			Filtering:           options.UDPFiltering,
			MaxSize:             options.UDPNATMax,
			PacketQueueCapacity: options.UDPNatPacketQueueCapacity,
			InterfaceFinder:     options.InterfaceFinder,
		},
		broadcastAddr: BroadcastAddr(options.TunOptions.Inet4Address),
		handler:       options.Handler,
		logger:        options.Logger,
	}
	return gStack, nil
}

func (t *GVisor) Start() error {
	t.lifecycleAccess.Lock()
	defer t.lifecycleAccess.Unlock()
	if t.closed {
		return os.ErrClosed
	}
	if t.started {
		// Already published. A second Start used to build another endpoint, stack and forwarders
		// and overwrite the fields that are the only owner of the first set.
		return nil
	}
	linkEndpoint, nicOptions, err := t.tun.NewEndpoint()
	if err != nil {
		return err
	}
	var dispatcher *ForwardDispatcher
	if t.handler != nil {
		dispatcher = NewForwardDispatcher(t.handler, &gvisorWriteback{tun: t.tun}, t.logger, t.udpNATOptions, t.icmpTimeout)
	}
	linkEndpoint = &LinkEndpointFilter{
		LinkEndpoint:         linkEndpoint,
		BroadcastAddress:     t.broadcastAddr,
		Writer:               t.tun,
		Dispatcher:           dispatcher,
		Inet4Address:         t.inet4Address,
		Inet6Address:         t.inet6Address,
		Inet4LoopbackAddress: t.inet4LoopbackAddress,
		Inet6LoopbackAddress: t.inet6LoopbackAddress,
	}
	newStack := t.newStack
	if newStack == nil {
		newStack = func(endpoint stack.LinkEndpoint, options stack.NICOptions) (*stack.Stack, error) {
			return newGVisorStack(endpoint, options, false, true)
		}
	}
	ipStack, err := newStack(linkEndpoint, nicOptions)
	if err != nil {
		// newGVisorStack already closed the partially built stack. The dispatcher and the
		// endpoint created above have no owner yet either.
		dispatcher.Close()
		linkEndpoint.Attach(nil)
		return err
	}
	ipStack.SetTransportProtocolHandler(tcp.ProtocolNumber, NewTCPForwarderWithLoopback(t.ctx, ipStack, t.handler, dispatcher, t.inet4LoopbackAddress, t.inet6LoopbackAddress, t.tun).HandlePacket)
	udpForwarder := NewUDPForwarder(t.ctx, ipStack, t.handler, dispatcher, t.udpNATOptions)
	startUDPForwarder := t.startUDPForwarder
	if startUDPForwarder == nil {
		startUDPForwarder = func(forwarder *UDPForwarder) error { return forwarder.Start() }
	}
	err = startUDPForwarder(udpForwarder)
	if err != nil {
		_ = udpForwarder.Close()
		dispatcher.Close()
		linkEndpoint.Attach(nil)
		ipStack.Close()
		for _, endpoint := range ipStack.CleanupEndpoints() {
			endpoint.Abort()
		}
		return err
	}
	ipStack.SetTransportProtocolHandler(udp.ProtocolNumber, udpForwarder.HandlePacket)
	icmpForwarder := NewICMPForwarder(ipStack, t.handler, dispatcher, t.logger)
	ipStack.SetTransportProtocolHandler(icmp.ProtocolNumber4, icmpForwarder.HandlePacket)
	ipStack.SetTransportProtocolHandler(icmp.ProtocolNumber6, icmpForwarder.HandlePacket)
	// Everything fallible is done. Publish the complete generation as one step.
	t.dispatcher = dispatcher
	t.udpForwarder = udpForwarder
	t.icmpForwarder = icmpForwarder
	t.stack = ipStack
	t.endpoint = linkEndpoint
	t.started = true
	return nil
}

func (t *GVisor) ResetNetwork() {
	t.lifecycleAccess.Lock()
	defer t.lifecycleAccess.Unlock()
	if t.udpForwarder != nil {
		t.udpForwarder.udpNat.Purge()
	}
	if t.icmpForwarder != nil {
		t.icmpForwarder.Purge()
	}
	t.dispatcher.ResetNetwork()
}

func (t *GVisor) Close() error {
	t.lifecycleAccess.Lock()
	defer t.lifecycleAccess.Unlock()
	t.closed = true
	t.started = false
	dispatcher := t.dispatcher
	icmpForwarder := t.icmpForwarder
	udpForwarder := t.udpForwarder
	ipStack := t.stack
	endpoint := t.endpoint
	t.dispatcher = nil
	t.icmpForwarder = nil
	t.udpForwarder = nil
	t.stack = nil
	t.endpoint = nil
	dispatcher.Close()
	if icmpForwarder != nil {
		icmpForwarder.Close()
	}
	if udpForwarder != nil {
		udpForwarder.Close()
	}
	if endpoint != nil {
		endpoint.Attach(nil)
	}
	if ipStack != nil {
		ipStack.Close()
		for _, endpoint := range ipStack.CleanupEndpoints() {
			endpoint.Abort()
		}
	}
	return nil
}

type gvisorWriteback struct {
	tun    GVisorTun
	access sync.Mutex
}

func (w *gvisorWriteback) ReturnHeadroom() int {
	return 0
}

func (w *gvisorWriteback) WriteReturnPackets(packets [][]byte) error {
	w.access.Lock()
	defer w.access.Unlock()
	var writeErrors []error
	for _, packet := range packets {
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
			Payload: buffer.MakeWithData(packet),
		})
		if header.IPVersion(packet) == header.IPv6Version {
			pkt.NetworkProtocolNumber = header.IPv6ProtocolNumber
		} else {
			pkt.NetworkProtocolNumber = header.IPv4ProtocolNumber
		}
		_, err := w.tun.WritePacket(pkt)
		pkt.DecRef()
		if err != nil {
			writeErrors = append(writeErrors, err)
		}
	}
	return E.Errors(writeErrors...)
}

func AddressFromAddr(destination netip.Addr) tcpip.Address {
	if destination.Is6() {
		return tcpip.AddrFrom16(destination.As16())
	} else {
		return tcpip.AddrFrom4(destination.As4())
	}
}

func AddrFromAddress(address tcpip.Address) netip.Addr {
	if address.Len() == 16 {
		return netip.AddrFrom16(address.As16())
	} else {
		return netip.AddrFrom4(address.As4())
	}
}

func NewGVisorStack(ep stack.LinkEndpoint) (*stack.Stack, error) {
	return NewGVisorStackWithOptions(ep, stack.NICOptions{}, false)
}

func NewGVisorStackWithOptions(ep stack.LinkEndpoint, opts stack.NICOptions, allowRawEndpoint bool) (*stack.Stack, error) {
	return newGVisorStack(ep, opts, allowRawEndpoint, false)
}

func newGVisorStack(ep stack.LinkEndpoint, opts stack.NICOptions, allowRawEndpoint bool, isLocalStack bool) (*stack.Stack, error) {
	stackOptions := stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{
			ipv4.NewProtocol,
			ipv6.NewProtocol,
		},
		TransportProtocols: []stack.TransportProtocolFactory{
			tcp.NewProtocol,
			udp.NewProtocol,
			icmp.NewProtocol4,
			icmp.NewProtocol6,
		},
	}
	if allowRawEndpoint {
		stackOptions.RawFactory = new(raw.EndpointFactory)
	}
	ipStack := stack.New(stackOptions)
	closeOnError := func(err error) (*stack.Stack, error) {
		ipStack.Close()
		for _, endpoint := range ipStack.CleanupEndpoints() {
			endpoint.Abort()
		}
		return nil, err
	}
	err := ipStack.CreateNICWithOptions(DefaultNIC, ep, opts)
	if err != nil {
		return closeOnError(gonet.TranslateNetstackError(err))
	}
	ipStack.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: DefaultNIC},
		{Destination: header.IPv6EmptySubnet, NIC: DefaultNIC},
	})
	err = ipStack.SetSpoofing(DefaultNIC, true)
	if err != nil {
		return closeOnError(gonet.TranslateNetstackError(err))
	}
	err = ipStack.SetPromiscuousMode(DefaultNIC, true)
	if err != nil {
		return closeOnError(gonet.TranslateNetstackError(err))
	}
	sOpt := tcpip.TCPSACKEnabled(true)
	ipStack.SetTransportProtocolOption(tcp.ProtocolNumber, &sOpt)
	mOpt := tcpip.TCPModerateReceiveBufferOption(true)
	ipStack.SetTransportProtocolOption(tcp.ProtocolNumber, &mOpt)
	if runtime.GOOS == "windows" {
		tcpRecoveryOpt := tcpip.TCPRecovery(0)
		err = ipStack.SetTransportProtocolOption(tcp.ProtocolNumber, &tcpRecoveryOpt)
	}
	if isLocalStack || runtime.GOOS == "ios" {
		const iOSBufferDefault = 1 << 15
		const iOSBufferMax = 1 << 17
		tcpRXBufOpt := tcpip.TCPReceiveBufferSizeRangeOption{
			Min:     tcpRXBufMinSize,
			Default: iOSBufferDefault,
			Max:     iOSBufferMax,
		}
		err = ipStack.SetTransportProtocolOption(tcp.ProtocolNumber, &tcpRXBufOpt)
		if err != nil {
			return closeOnError(gonet.TranslateNetstackError(err))
		}
		tcpTXBufOpt := tcpip.TCPSendBufferSizeRangeOption{
			Min:     tcpTXBufMinSize,
			Default: iOSBufferDefault,
			Max:     iOSBufferMax,
		}
		err = ipStack.SetTransportProtocolOption(tcp.ProtocolNumber, &tcpTXBufOpt)
		if err != nil {
			return closeOnError(gonet.TranslateNetstackError(err))
		}
	} else {
		tcpRXBufOpt := tcpip.TCPReceiveBufferSizeRangeOption{
			Min:     tcpRXBufMinSize,
			Default: tcpRXBufDefSize,
			Max:     tcpRXBufMaxSize,
		}
		err = ipStack.SetTransportProtocolOption(tcp.ProtocolNumber, &tcpRXBufOpt)
		if err != nil {
			return closeOnError(gonet.TranslateNetstackError(err))
		}
		tcpTXBufOpt := tcpip.TCPSendBufferSizeRangeOption{
			Min:     tcpTXBufMinSize,
			Default: tcpTXBufDefSize,
			Max:     tcpTXBufMaxSize,
		}
		err = ipStack.SetTransportProtocolOption(tcp.ProtocolNumber, &tcpTXBufOpt)
		if err != nil {
			return closeOnError(gonet.TranslateNetstackError(err))
		}
	}
	return ipStack, nil
}

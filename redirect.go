package tun

import (
	"context"
	"net/netip"
	"runtime"
	"sync"

	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// The default marks sit in bits 26 to 28, the window netd leaves free on Android and that other
// programs do not use for their own routing marks. Keeping every default below bit 31 also keeps
// the union of the four marks positive when it is used as an int, as the ip rule mask is on 32-bit
// systems. TPROXY is the input and the output mark together.
const (
	DefaultAutoRedirectInputMark  = 0x04000000
	DefaultAutoRedirectOutputMark = 0x08000000
	DefaultAutoRedirectResetMark  = 0x10000000
	DefaultAutoRedirectTProxyMark = 0x0c000000
	DefaultAutoRedirectNFQueue    = 100
)

type AutoRedirect interface {
	Start() error
	Close() error
	UpdateRouteAddressSet() error
}

type AutoRedirectHandler interface {
	JudgeFlow(network uint8, source netip.AddrPort, destination netip.AddrPort, firstPacket []byte) FlowVerdict
	NewDNSPacket(payload []byte, source M.Socksaddr, destination M.Socksaddr, writer N.PacketWriter)
	N.TCPConnectionHandlerEx
	N.UDPConnectionHandlerEx
}

type AutoRedirectOptions struct {
	TunOptions               *Options
	Context                  context.Context
	Handler                  AutoRedirectHandler
	Logger                   logger.Logger
	NetworkMonitor           NetworkUpdateMonitor
	InterfaceFinder          control.InterfaceFinder
	TableName                string
	DisableNFTables          bool
	CustomRedirectPort       func() int
	CustomRedirectListenerFD func() (int, error)
	CustomRedirectPacketFD   func() (int, error)
	RouteAddressSet          func() (include []netip.Prefix, exclude []netip.Prefix, err error)
	AndroidVPNService        bool
}

// autoRedirectDNSMode is the live answer to "does this stack have to rewrite DNS in userspace
// because the iptables rule set is in charge?". A consumer copies Options by value before
// autoRedirect.Start runs, so the bool snapshot it carries cannot follow a later nftables probe
// failure and iptables fallback. The state pointer is copied with Options and remains attached
// to the original struct, which is also the pointer autoRedirect mutates.
type autoRedirectDNSMode struct {
	access  sync.Mutex
	options *Options
}

func (s *autoRedirectDNSMode) set(iptablesDNS bool) {
	s.access.Lock()
	if s.options != nil {
		s.options.autoRedirectIPTablesDNS = iptablesDNS
	}
	s.access.Unlock()
}

func (s *autoRedirectDNSMode) current() bool {
	s.access.Lock()
	defer s.access.Unlock()
	return s.options != nil && s.options.autoRedirectIPTablesDNS
}

// netd's Fwmark owns bits 0-19 (netId, explicitlySelected, protectedFromVpn,
// permission) and bit 20 (uidBillingDone, written by the bw_* chains); bits
// 29-30 are the vendor field and bit 31 is ingress_cpu_wakeup. The mark is also
// mirrored into the connmark, where netd's StrictController owns bits 24-25.
const androidReservedMarkMask = 0xE31FFFFF

func effectiveMark(value uint32, defaultValue uint32) uint32 {
	if value == 0 || runtime.GOOS == "android" && value&androidReservedMarkMask != 0 {
		return defaultValue
	}
	return value
}

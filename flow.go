package tun

import (
	"net/netip"
	"time"

	"github.com/sagernet/sing/common/buf"
)

type FlowVerdict struct {
	Action       FlowAction
	Port         Port
	Destination  netip.AddrPort
	UDPTimeout   time.Duration
	NewTracker   func() FlowTracker
	NewInspector func() Inspector
}

type FlowAction uint8

const (
	ActionAccept FlowAction = iota
	ActionFlow
	ActionReject
	ActionDrop
	ActionBypass
	ActionHijackDNS
)

type FlowTracker interface {
	AttachFlow(handle FlowHandle)
	CountForward(n int)
	CountReverse(n int)
	FlowEstablished()
	CloseFlow(reason FlowCloseReason)
}

type FlowHandle interface {
	CloseFlow()
}

type Inspector interface {
	InspectForward(data []byte) InspectAction
	InspectReverse(data []byte) InspectAction
}

type InspectAction uint8

const (
	InspectAccept InspectAction = iota
	InspectContinue
	InspectReject
)

type FlowCloseReason uint8

const (
	FlowCloseReset FlowCloseReason = iota
	FlowCloseFinished
	FlowCloseTimeout
)

func (r FlowCloseReason) String() string {
	switch r {
	case FlowCloseFinished:
		return "finished"
	case FlowCloseTimeout:
		return "idle timeout"
	default:
		return "connection reset"
	}
}

type Port interface {
	PortAddresses() (v4 netip.Addr, v6 netip.Addr)
	PortMTU() uint32
	AttachReturn(returnPath Return) error
	DetachReturn(returnPath Return) error
	WritePackets(packets [][]byte) error
}

// RoutedPort is a Port that the local stack itself serves: a flow dispatched to it is written back
// into the stack instead of a physical link, and the stack's own packets are offered to the
// attached return path before they leave.
//
// It is a marker, not a second behaviour surface. The dispatcher only needs to know that a port
// registered this way may consume the stack's own packets, so that ReturnParsed can offer them to
// it and let everything else fall through unchanged.
type RoutedPort interface {
	Port
	RoutedPort()
}

// PacketBufferPort is the optional capability of a Port that can take ownership of whole packets
// instead of borrowing their bytes for the duration of WritePackets.
//
// The forward dispatcher stages packets between the read loop and Flush. For an ordinary Port it
// stages borrowed views (or a private copy when the frame carries GSO metadata); for a
// PacketBufferPort it allocates one headroomed buffer per packet and hands that ownership over.
// The port therefore copies the packet once, instead of the dispatcher copying it once and the
// port copying it again.
//
// # Ownership
//
// WritePacketBuffers takes ownership of EVERY buffer unconditionally: before it returns, for any
// return value, it must have released or transferred all of them. The dispatcher does not release
// them afterwards. This matches the transport client the MASQUE endpoint uses, whose
// WritePacketBuffers already consumes and releases the batch when no session is ready.
type PacketBufferPort interface {
	Port
	// PacketHeadroom is the free space the port needs in front of each packet.
	PacketHeadroom() int
	WritePacketBuffers(buffers []*buf.Buffer) error
}

type PortWithPathMTU interface {
	PathMTU(destination netip.Addr) uint32
}

type SelectorRange struct {
	Start uint16
	Count uint16
}

type PortWithSelectorRange interface {
	PortSelectorRanges(protocol uint8) []SelectorRange
	ExpandSelectorRanges(protocol uint8) bool
}

type PortWithSelectorReservation interface {
	ReserveSelector(protocol uint8, address netip.AddrPort) bool
	ReleaseSelector(protocol uint8, address netip.AddrPort)
}

type PortWithUpstream interface {
	UpstreamPort() any
}

func portCapability[T any](port any) (T, bool) {
	for port != nil {
		capability, matched := port.(T)
		if matched {
			return capability, true
		}
		wrapper, isWrapper := port.(PortWithUpstream)
		if !isWrapper {
			break
		}
		port = wrapper.UpstreamPort()
	}
	var zero T
	return zero, false
}

type Return interface {
	ReturnHeadroom() int
	ReturnPackets(packets [][]byte) [][]byte
}

// ReturnWithMask is the positional extension of Return for consumers that must know exactly which
// packets of the batch they handed over were consumed.
//
// ReturnPackets reports the packets that were NOT consumed. That is only usable when the returned
// slice still aliases the caller's packets: a port is allowed to return copies (or a fresh slice of
// copies), and a consumer that reconstructs the unconsumed set by pointer identity then writes the
// wrong packets - duplicated, lost, or with a prefix that does not belong to them. WireGuard's
// decrypted-packet path is exactly such a consumer: it has to hand the surviving packets back to
// wireguard-go with the original buffers and offset.
//
// ReturnPacketsMask returns one bool per input packet, in input order: true means the packet was
// consumed by the return path (written back or dropped) and must not be delivered again. The input
// slice may still be compacted, so a caller that needs the original order must keep its own copy of
// the buffers, which is what it already holds.
type ReturnWithMask interface {
	Return
	ReturnPacketsMask(packets [][]byte) []bool
}

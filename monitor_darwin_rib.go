package tun

import "encoding/binary"

// Darwin's routing-socket message types and protocol version (syscall.RTM_* on darwin, from
// zerrors_darwin_*.go). They are repeated here as numbers because this scanner is deliberately
// platform independent: what it reads is a wire format, not a system call, so the classification
// can be tested on every platform the module builds on instead of only on a Mac.
const (
	darwinRTMVersion   = 0x5
	darwinRTMAdd       = 0x1
	darwinRTMDelete    = 0x2
	darwinRTMChange    = 0x3
	darwinRTMGet       = 0x4
	darwinRTMLosing    = 0x5
	darwinRTMRedirect  = 0x6
	darwinRTMMiss      = 0x7
	darwinRTMLock      = 0x8
	darwinRTMResolve   = 0xb
	darwinRTMNewAddr   = 0xc
	darwinRTMDelAddr   = 0xd
	darwinRTMIfInfo    = 0xe
	darwinRTMNewMAddr  = 0xf
	darwinRTMDelMAddr  = 0x10
	darwinRTMIfInfo2   = 0x12
	darwinRTMNewMAddr2 = 0x13
	darwinRTMGet2      = 0x14
)

// darwinNetworkUpdate reports whether a read of the Darwin route socket contains a message the
// network monitor has to act on: a route message, an interface message (RTM_IFINFO, RTM_IFINFO2) or
// an interface address message (RTM_NEWADDR, RTM_DELADDR, RTM_NEWMADDR, RTM_DELMADDR,
// RTM_NEWMADDR2). sing-tun R20.
//
// x/net/route's ParseRIB is not the carrier here. It drops an RTM_IFINFO whose ifm_addrs is empty,
// and xnu's rt_ifmsg() sends exactly that on a link state change, so a Wi-Fi interface coming up
// produced no event at all; the fork only reacted to route messages. Walking the wire format
// itself counts the interface message whatever the rest of it holds, and the address messages
// ParseRIB did report are classified the same way.
//
// A buffer that cannot be parsed is reported as an update rather than ignored: hiding a change is
// the failure this function exists to prevent.
func darwinNetworkUpdate(data []byte) bool {
	for len(data) >= 4 {
		length := int(binary.NativeEndian.Uint16(data[:2]))
		if length < 4 || length > len(data) {
			return true
		}
		if data[2] != darwinRTMVersion {
			return true
		}
		if darwinMessageIsUpdate(data[3]) {
			return true
		}
		// Darwin routing messages are 32-bit aligned (x/net/route's rtmAlign is 4 for darwin), and
		// the header length already includes the padding in practice; align anyway so a message
		// that does not is not read as the next message's header.
		aligned := (length + 3) &^ 3
		if aligned > len(data) {
			return true
		}
		data = data[aligned:]
	}
	return false
}

func darwinMessageIsUpdate(messageType byte) bool {
	switch messageType {
	case darwinRTMAdd, darwinRTMDelete, darwinRTMChange, darwinRTMGet, darwinRTMLosing,
		darwinRTMRedirect, darwinRTMMiss, darwinRTMLock, darwinRTMResolve, darwinRTMGet2,
		darwinRTMNewAddr, darwinRTMDelAddr, darwinRTMIfInfo,
		darwinRTMNewMAddr, darwinRTMDelMAddr, darwinRTMIfInfo2, darwinRTMNewMAddr2:
		return true
	default:
		return false
	}
}

//go:build with_gvisor

package tun

import (
	"context"
	"net/netip"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type GVisorUser struct {
	UserHandler
	Name    string
	Context context.Context
}

// gVisorAnonymousUserMark is the normalized identity of the anonymous user. A packet mark
// that does not select a configured entry in Users collapses to this value, so every
// anonymous packet (no Users slice, an empty Users slice, or a mark outside the valid range)
// shares one identity. A valid mark is an index in [0, len(Users)); it is always
// non-negative, so -1 can never collide with a configured user.
const gVisorAnonymousUserMark int64 = -1

// gVisorUserForMark resolves a packet mark to the configured user it selects.
//
// Mark is an index into Users, not an opaque kernel mark: only marks in [0, len(Users))
// are valid. Any other mark is invalid and is treated as the anonymous/default user, for
// which this returns nil. Callers must then use their default Handler and the empty user
// name rather than indexing Users, so a stray or reserved mark can never panic and can
// never be mistaken for a real user.
func gVisorUserForMark(users []GVisorUser, mark uint32) *GVisorUser {
	if uint64(mark) >= uint64(len(users)) {
		return nil
	}
	return &users[mark]
}

// gVisorUserMark normalizes a packet mark to the identity used to keep per-user state
// apart. Valid marks stay themselves; every invalid mark collapses to
// gVisorAnonymousUserMark so all anonymous traffic shares one identity.
func gVisorUserMark(users []GVisorUser, mark uint32) int64 {
	if uint64(mark) >= uint64(len(users)) {
		return gVisorAnonymousUserMark
	}
	return int64(mark)
}

// gVisorUserName returns the authenticated user name a mark selects, or the empty
// anonymous name when the mark does not select a configured user.
func gVisorUserName(users []GVisorUser, mark uint32) string {
	user := gVisorUserForMark(users, mark)
	if user == nil {
		return ""
	}
	return user.Name
}

func (u *GVisorUser) JudgeFlow(network uint8, source netip.AddrPort, destination netip.AddrPort, firstPacket []byte) FlowVerdict {
	return u.JudgeFlowWithUser(u.Name, network, source, destination, firstPacket)
}

func (u *GVisorUser) NewDNSPacket(payload []byte, source M.Socksaddr, destination M.Socksaddr, writer N.PacketWriter) {
	u.NewDNSPacketWithUser(u.Name, payload, source, destination, writer)
}

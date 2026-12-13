//go:build !windows

package tun

import "net"

// kernelTestDialer keeps the peer's default socket configuration on platforms where the
// post-connect buffer settings are enough to keep the writer parked. Windows needs the receive
// buffer fixed before connect; see the windows counterpart.
func kernelTestDialer() net.Dialer {
	return net.Dialer{}
}

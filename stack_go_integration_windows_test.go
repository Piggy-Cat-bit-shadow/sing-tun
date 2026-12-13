package tun

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"syscall"
	"testing"

	"github.com/sagernet/sing-tun/internal/winipcfg"
	E "github.com/sagernet/sing/common/exceptions"

	"golang.org/x/sys/windows"
)

const (
	kernelConnectionRefused = windows.WSAECONNREFUSED
	kernelConnectionReset   = windows.WSAECONNRESET
)

// allowKernelPacketPort admits inbound UDP for one client port. The kernel packet test
// deliberately sends return datagrams from peers the client never contacted, and the
// Windows firewall is stateful for UDP: without an explicit rule it drops exactly those
// datagrams, which hides the NAT filtering behaviour under test. The test already needs
// administrator rights to create the TUN adapter, so the rule can be installed and
// removed around the client socket.
func allowKernelPacketPort(t *testing.T, port int) {
	t.Helper()
	ruleName := fmt.Sprintf("sing-tun kernel packet mapping %d-%d", os.Getpid(), port)
	output, err := exec.Command("netsh", "advfirewall", "firewall", "add", "rule",
		"name="+ruleName,
		"dir=in",
		"action=allow",
		"protocol=UDP",
		fmt.Sprintf("localport=%d", port),
		"profile=any",
		"enable=yes",
	).CombinedOutput()
	if err != nil {
		t.Fatalf("allow inbound UDP to port %d: %s: %v", port, output, err)
	}
	t.Cleanup(func() {
		_ = exec.Command("netsh", "advfirewall", "firewall", "delete", "rule", "name="+ruleName).Run()
	})
}

func kernelSetSocketBuffers(descriptor uintptr, size int) error {
	return E.Errors(
		windows.SetsockoptInt(windows.Handle(descriptor), windows.SOL_SOCKET, windows.SO_RCVBUF, size),
		windows.SetsockoptInt(windows.Handle(descriptor), windows.SOL_SOCKET, windows.SO_SNDBUF, size),
	)
}

// kernelTestDialer creates the test's peer socket with a bounded receive buffer BEFORE connect.
//
// Setting SO_RCVBUF after the handshake only changes the buffer; the window scale and the
// auto-tuning that grew a 4 KiB request into a 16 MiB receive window have already been negotiated.
// The backpressure cases need the peer's advertised window to stay bounded so a non-reading peer keeps
// the writer parked instead of absorbing the whole payload (a 16 MiB download completed before the
// stall check on the host where this was measured). 128 KiB is large enough that the transfer still
// moves once the reader starts; a 4 KiB fixed window made 16 MiB take longer than the 10 s budget.
func kernelTestDialer() net.Dialer {
	return net.Dialer{Control: func(_, _ string, raw syscall.RawConn) error {
		var setErr error
		if err := raw.Control(func(descriptor uintptr) {
			setErr = windows.SetsockoptInt(windows.Handle(descriptor), windows.SOL_SOCKET, windows.SO_RCVBUF, 128<<10)
		}); err != nil {
			return err
		}
		return setErr
	}}
}

func configureKernelInterface(t *testing.T, device Tun, options Options) {
	t.Helper()
	luid := winipcfg.LUID(device.(*NativeTun).adapter.LUID())
	for _, family := range []winipcfg.AddressFamily{windows.AF_INET, windows.AF_INET6} {
		addresses := options.Inet4Address
		if family == windows.AF_INET6 {
			addresses = options.Inet6Address
		}
		err := luid.SetIPAddressesForFamily(family, addresses)
		if err != nil {
			t.Fatal(err)
		}
		row, err := luid.IPInterface(family)
		if err != nil {
			t.Fatal(err)
		}
		row.NLMTU = options.MTU
		row.DadTransmits = 0
		row.RouterDiscoveryBehavior = winipcfg.RouterDiscoveryDisabled
		err = row.Set()
		if err != nil {
			t.Fatal(err)
		}
	}
}

//go:build linux

package tun

// The kernel-level half of the system-stack keepalive proof.
//
// A unit assertion on net.ListenConfig only shows that the value was passed to the API; it does
// not show that the accepted socket really carries a two-hour keepalive timer. This test starts
// the real System stack on the loopback range, accepts a real kernel TCP connection, and reads
// the kernel's own timer from ss. The pre-fix configuration (Go's default) shows a keepalive
// timer of about fifteen seconds; the fixed configuration shows about two hours.
//
// This test needs neither root nor a TUN device: the listener is an ordinary loopback socket.

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type keepAliveAcceptHandler struct {
	Handler
	accepted chan net.Conn
}

func (h *keepAliveAcceptHandler) NewConnectionEx(_ context.Context, conn net.Conn, _ M.Socksaddr, _ M.Socksaddr, _ N.CloseHandlerFunc) {
	select {
	case h.accepted <- conn:
	default:
		_ = conn.Close()
	}
}

var keepAliveTimerPattern = regexp.MustCompile(`timer:\(keepalive,([^,]+),`)

func parseKeepAliveTimer(value string) (time.Duration, error) {
	var total time.Duration
	for len(value) > 0 {
		digits := 0
		for digits < len(value) && value[digits] >= '0' && value[digits] <= '9' {
			digits++
		}
		if digits == 0 {
			return 0, fmt.Errorf("unexpected keepalive timer fragment %q", value)
		}
		count, err := strconv.Atoi(value[:digits])
		if err != nil {
			return 0, err
		}
		rest := value[digits:]
		var unit time.Duration
		var consumed int
		switch {
		case strings.HasPrefix(rest, "ms"):
			unit, consumed = time.Millisecond, 2
		case strings.HasPrefix(rest, "sec"):
			unit, consumed = time.Second, 3
		case strings.HasPrefix(rest, "min"):
			unit, consumed = time.Minute, 3
		case strings.HasPrefix(rest, "h"):
			unit, consumed = time.Hour, 1
		case strings.HasPrefix(rest, "d"):
			unit, consumed = 24*time.Hour, 1
		default:
			return 0, fmt.Errorf("unknown keepalive timer unit in %q", value)
		}
		total += time.Duration(count) * unit
		value = rest[consumed:]
	}
	return total, nil
}

// keepAliveTimerRemaining reads the kernel's keepalive timer for the established server socket
// bound to localPort.
func keepAliveTimerRemaining(t *testing.T, localPort uint16) time.Duration {
	t.Helper()
	output, err := exec.Command("ss", "-tno", "sport", "=", ":"+strconv.Itoa(int(localPort))).CombinedOutput()
	if err != nil {
		t.Fatalf("ss failed: %v\n%s", err, output)
	}
	for _, line := range strings.Split(string(output), "\n") {
		match := keepAliveTimerPattern.FindStringSubmatch(line)
		if match == nil {
			continue
		}
		remaining, err := parseKeepAliveTimer(match[1])
		if err != nil {
			t.Fatalf("parse keepalive timer %q: %v", match[1], err)
		}
		return remaining
	}
	t.Fatalf("ss held no keepalive timer for the accepted socket on port %d:\n%s", localPort, output)
	return 0
}

// dialThroughTheSystemClassifier dials the stack's listener on a local port the TCP NAT classifier
// already knows, which is how a real forwarded flow reaches acceptLoop. A plain dial has no NAT
// session and is dropped by design.
func dialThroughTheSystemClassifier(t *testing.T, system *System) (net.Conn, error) {
	t.Helper()
	server := netip.MustParseAddrPort("203.0.113.9:443")
	var lastErr error
	for attempt := range 20 {
		source := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(40000+attempt))
		natPort := system.tcpNat4.Lookup(source, server, 0)
		if natPort == 0 {
			continue
		}
		dialer := net.Dialer{
			Timeout:   2 * time.Second,
			LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(natPort)},
		}
		conn, err := dialer.Dial("tcp4", net.JoinHostPort("127.0.0.2", strconv.Itoa(int(system.tcpPort))))
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

func TestSystemStackTCPKeepAliveUsesTheTwoHourIdle(t *testing.T) {
	handler := &keepAliveAcceptHandler{accepted: make(chan net.Conn, 1)}
	device := NewMemoryTun(MemoryTunOptions{MTU: 1500})
	stackInstance, err := NewSystem(StackOptions{
		Context: context.Background(),
		Tun:     device,
		TunOptions: Options{
			Name:         "system-keepalive",
			MTU:          1500,
			Inet4Address: []netip.Prefix{netip.MustParsePrefix("127.0.0.2/24")},
		},
		Handler:    handler,
		Logger:     logger.NOP(),
		UDPTimeout: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	system, isSystem := stackInstance.(*System)
	if !isSystem {
		t.Fatalf("NewSystem returned %T", stackInstance)
	}
	if err = system.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = system.Close() })
	t.Cleanup(func() { _ = device.Close() })

	client, err := dialThroughTheSystemClassifier(t, system)
	if err != nil {
		t.Fatal("dial the system stack listener: ", err)
	}
	t.Cleanup(func() { _ = client.Close() })
	var accepted net.Conn
	select {
	case accepted = <-handler.accepted:
	case <-time.After(2 * time.Second):
		t.Fatal("the system stack accepted no connection")
	}
	t.Cleanup(func() { _ = accepted.Close() })

	remaining := keepAliveTimerRemaining(t, system.tcpPort)
	t.Logf("kernel keepalive timer on the accepted socket: %v", remaining)
	if remaining < time.Hour {
		t.Fatalf("the accepted socket's keepalive timer is %v, which is Go's default behaviour, "+
			"not the configured two-hour idle", remaining)
	}
}

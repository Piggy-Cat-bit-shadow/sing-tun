//go:build linux && !android

package tun

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"golang.org/x/sys/unix"
)

type r24LiveHandler struct {
	defaultAction FlowAction
	access        sync.RWMutex
	actions       map[uint16]FlowAction
	judges        atomic.Int64
	tcpAccepted   atomic.Int64
	udpAccepted   atomic.Int64
	dnsAccepted   atomic.Int64
}

func (h *r24LiveHandler) setAction(port uint16, action FlowAction) {
	h.access.Lock()
	if h.actions == nil {
		h.actions = make(map[uint16]FlowAction)
	}
	h.actions[port] = action
	h.access.Unlock()
}

func (h *r24LiveHandler) JudgeFlow(_ uint8, _, destination netip.AddrPort, _ []byte) FlowVerdict {
	h.judges.Add(1)
	action := h.defaultAction
	h.access.RLock()
	if h.actions != nil {
		if configured, loaded := h.actions[destination.Port()]; loaded {
			action = configured
		}
	}
	h.access.RUnlock()
	return FlowVerdict{Action: action}
}

func (h *r24LiveHandler) NewDNSPacket(payload []byte, _ M.Socksaddr, destination M.Socksaddr, writer N.PacketWriter) {
	h.dnsAccepted.Add(1)
	reply := buf.NewSize(len(payload))
	_, _ = reply.Write(payload)
	_ = writer.WritePacket(reply, destination)
}

func (h *r24LiveHandler) NewConnectionEx(_ context.Context, conn net.Conn, _, _ M.Socksaddr, onClose N.CloseHandlerFunc) {
	h.tcpAccepted.Add(1)
	go func() {
		defer conn.Close()
		if onClose != nil {
			defer onClose(nil)
		}
		if _, loaded := conn.(*GoConn); loaded {
			_ = conn.(interface{ HandshakeSuccess() error }).HandshakeSuccess()
		}
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		_, _ = io.Copy(conn, conn)
	}()
}

func (h *r24LiveHandler) NewPacketConnectionEx(_ context.Context, conn N.PacketConn, _, _ M.Socksaddr, onClose N.CloseHandlerFunc) {
	h.udpAccepted.Add(1)
	go func() {
		defer conn.Close()
		if onClose != nil {
			defer onClose(nil)
		}
		for {
			query := buf.NewPacket()
			source, err := conn.ReadPacket(query)
			if err != nil {
				query.Release()
				return
			}
			payload := append([]byte(nil), query.Bytes()...)
			query.Release()
			options := N.NewReadWaitOptions(nil, conn)
			reply := options.NewBufferSize(len(payload))
			_, _ = reply.Write(payload)
			options.PostReturn(reply)
			if err = conn.WritePacket(reply, source); err != nil {
				return
			}
		}
	}()
}

func r24StartRedirect(t *testing.T, options *Options, handler AutoRedirectHandler, disableNFTables bool, tableName string) *autoRedirect {
	t.Helper()
	redirectValue, err := NewAutoRedirect(AutoRedirectOptions{
		TunOptions:      options,
		Context:         context.Background(),
		Handler:         handler,
		Logger:          logger.NOP(),
		InterfaceFinder: control.NewDefaultInterfaceFinder(),
		TableName:       tableName,
		DisableNFTables: disableNFTables,
	})
	if err != nil {
		t.Fatalf("create auto redirect: %v", err)
	}
	redirect := redirectValue.(*autoRedirect)
	if err = redirect.Start(); err != nil {
		t.Fatalf("start auto redirect: %v", err)
	}
	t.Cleanup(func() { _ = redirect.Close() })
	return redirect
}

func r24EchoTCP(t *testing.T, network string, address string, payload []byte) {
	t.Helper()
	conn, err := net.DialTimeout(network, address, 3*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", address, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err = conn.Write(payload); err != nil {
		t.Fatalf("write: %v", err)
	}
	reply := make([]byte, len(payload))
	if _, err = io.ReadFull(conn, reply); err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(reply) != string(payload) {
		t.Fatalf("echo payload changed: got %x want %x", reply, payload)
	}
}

// The real kernel rule path, RedirectServer accept path and SO_ORIGINAL_DST are exercised without
// a TUN consumer: ActionAccept must redirect TCP to the local RedirectServer for both backends and
// both address families.
func TestR24LiveTCPAcceptRedirectServer(t *testing.T) {
	requireNetnsTest(t)
	for _, disableNFTables := range []bool{false, true} {
		for _, ipv6 := range []bool{false, true} {
			backend := "nft"
			if disableNFTables {
				backend = "iptables"
			}
			name := "r24acc"
			if ipv6 {
				name += "6"
			} else {
				name += "4"
			}
			if disableNFTables {
				name += "i"
			}
			t.Run(backend+"/ipv6="+map[bool]string{false: "false", true: "true"}[ipv6], func(t *testing.T) {
				netnsTestTun(t, name)
				if ipv6 {
					netnsTestRun(t, "ip", "-6", "route", "add", "2001:db8:24::/64", "dev", name)
				} else {
					netnsTestRun(t, "ip", "-4", "route", "add", "203.0.113.0/24", "dev", name)
				}
				options := netnsTestOptions(name)
				options.DNSMode = DNSModeDisabled
				handler := &r24LiveHandler{defaultAction: ActionAccept}
				// For ActionAccept there is no TUN consumer: the accepted connection belongs to
				// RedirectServer and is handled directly by the test handler.
				redirect := r24StartRedirect(t, options, handler, disableNFTables, "r24tcp")
				if !disableNFTables && redirect.redirectServer == nil {
					t.Fatal("nft backend unexpectedly has no redirect server")
				}
				address := "203.0.113.10:24443"
				network := "tcp4"
				if ipv6 {
					address = "[2001:db8:24::10]:24443"
					network = "tcp6"
				}
				r24EchoTCP(t, network, address, []byte("r24-tcp-accept-"+backend))
				deadline := time.Now().Add(time.Second)
				for handler.tcpAccepted.Load() != 1 && time.Now().Before(deadline) {
					time.Sleep(time.Millisecond)
				}
				if got := handler.tcpAccepted.Load(); got != 1 {
					t.Fatalf("handler accepted %d TCP connections, want 1", got)
				}
				if got := handler.judges.Load(); got == 0 {
					t.Fatal("NFQUEUE judge was not called")
				}
			})
		}
	}
}

type r24GoFixture struct {
	tun      Tun
	stack    Stack
	redirect *autoRedirect
	handler  *r24LiveHandler
	options  Options
}

var r24FixtureSequence atomic.Uint32

// r24StartGoAutoRedirect builds the same order as the production consumer: construct TUN and
// autoRedirect, construct the Go stack from the live Options (including its shared DNS backend
// state), then start stack -> TUN -> autoRedirect.
func r24StartGoAutoRedirect(t *testing.T, suffix string, action FlowAction, dnsMode string, disableNFTables bool, nfQueue uint16) *r24GoFixture {
	return r24StartAutoRedirect(t, "go", suffix, action, dnsMode, disableNFTables, nfQueue)
}

func r24StartAutoRedirect(t *testing.T, stackKind string, suffix string, action FlowAction, dnsMode string, disableNFTables bool, nfQueue uint16) *r24GoFixture {
	t.Helper()
	sequence := r24FixtureSequence.Add(1)
	name := fmt.Sprintf("r24g%s%02d", suffix, sequence)
	options := Options{
		Name:                                  name,
		MTU:                                   1500,
		AutoRoute:                             true,
		AutoRedirectMarkMode:                  true,
		Inet4Address:                          []netip.Prefix{netip.MustParsePrefix(fmt.Sprintf("198.18.24.%d/30", (sequence%50)*4+1))},
		Inet6Address:                          []netip.Prefix{netip.MustParsePrefix(fmt.Sprintf("fd73:24:%x::1/120", sequence))},
		DNSMode:                               dnsMode,
		IPRoute2RuleIndex:                     9000,
		IPRoute2AutoRedirectFallbackRuleIndex: DefaultIPRoute2AutoRedirectFallbackRuleIndex,
		AutoRedirectNFQueue:                   nfQueue,
		Logger:                                logger.NOP(),
	}
	device, err := New(options)
	if err != nil {
		t.Fatalf("create NativeTun: %v", err)
	}
	t.Cleanup(func() { _ = device.Close() })
	handler := &r24LiveHandler{defaultAction: action}
	redirectValue, err := NewAutoRedirect(AutoRedirectOptions{
		TunOptions:      &options,
		Context:         context.Background(),
		Handler:         handler,
		Logger:          logger.NOP(),
		InterfaceFinder: control.NewDefaultInterfaceFinder(),
		TableName:       "r24live",
		DisableNFTables: disableNFTables,
	})
	if err != nil {
		t.Fatalf("create auto redirect: %v", err)
	}
	redirect := redirectValue.(*autoRedirect)
	stack, err := NewStack(stackKind, StackOptions{
		Context:         context.Background(),
		Tun:             device,
		TunOptions:      options,
		Handler:         handler,
		Logger:          logger.NOP(),
		UDPTimeout:      time.Minute,
		ICMPTimeout:     time.Minute,
		InterfaceFinder: control.NewDefaultInterfaceFinder(),
	})
	if err != nil {
		t.Fatalf("create Go stack: %v", err)
	}
	t.Cleanup(func() { _ = stack.Close() })
	if err = stack.Start(); err != nil {
		t.Fatalf("start Go stack: %v", err)
	}
	if err = device.Start(); err != nil {
		t.Fatalf("start NativeTun: %v", err)
	}
	if err = redirect.Start(); err != nil {
		_ = stack.Close()
		t.Fatalf("start auto redirect: %v", err)
	}
	t.Cleanup(func() { _ = redirect.Close() })
	return &r24GoFixture{tun: device, stack: stack, redirect: redirect, handler: handler, options: options}
}

// System UDP takes a different path from the Go stack: the packet still passes the kernel
// NFQUEUE verdict and marks, then System's own UDP NAT calls the same handler surface.
func TestR24LiveUDPFlowSystemStack(t *testing.T) {
	requireNetnsTest(t)
	for _, disableNFTables := range []bool{false, true} {
		for _, ipv6 := range []bool{false, true} {
			backend := "nft"
			if disableNFTables {
				backend = "iptables"
			}
			suffix := "s"
			if ipv6 {
				suffix += "6"
			}
			t.Run(backend+"/ipv6="+map[bool]string{false: "false", true: "true"}[ipv6], func(t *testing.T) {
				fixture := r24StartAutoRedirect(t, "system", suffix, ActionFlow, DNSModeDisabled, disableNFTables, 0)
				network := "udp4"
				address := netip.MustParseAddrPort("203.0.113.24:26453")
				if ipv6 {
					network = "udp6"
					address = netip.MustParseAddrPort("[2001:db8:24::24]:26453")
				}
				client, err := net.ListenUDP(network, nil)
				if err != nil {
					t.Fatalf("listen UDP: %v", err)
				}
				defer client.Close()
				_ = client.SetDeadline(time.Now().Add(5 * time.Second))
				payload := []byte("r24-system-udp-" + backend)
				if _, err = client.WriteToUDPAddrPort(payload, address); err != nil {
					t.Fatalf("write UDP: %v", err)
				}
				response := make([]byte, 256)
				n, source, err := client.ReadFromUDPAddrPort(response)
				if err != nil {
					t.Fatalf("read System UDP echo: %v", err)
				}
				if string(response[:n]) != string(payload) || source != address {
					t.Fatalf("System UDP echo = %q from %v, want %q from %v", response[:n], source, payload, address)
				}
				if fixture.handler.udpAccepted.Load() == 0 {
					t.Fatal("System UDP NAT did not hand the flow to the handler")
				}
				if fixture.handler.judges.Load() == 0 {
					t.Fatal("NFQUEUE judge was not called")
				}
			})
		}
	}
}

func TestR24LiveTCPFlowGoStack(t *testing.T) {
	requireNetnsTest(t)
	for _, disableNFTables := range []bool{false, true} {
		for _, ipv6 := range []bool{false, true} {
			backend := "nft"
			if disableNFTables {
				backend = "iptables"
			}
			suffix := "t"
			network := "tcp4"
			address := "203.0.113.24:25443"
			if ipv6 {
				suffix += "6"
				network = "tcp6"
				address = "[2001:db8:24::24]:25443"
			}
			t.Run(backend+"/ipv6="+map[bool]string{false: "false", true: "true"}[ipv6], func(t *testing.T) {
				fixture := r24StartGoAutoRedirect(t, suffix, ActionFlow, DNSModeDisabled, disableNFTables, 0)
				r24EchoTCP(t, network, address, []byte("r24-tcp-flow-"+backend))
				if fixture.handler.tcpAccepted.Load() != 1 {
					t.Fatalf("Go stack handler accepted %d connections, want 1", fixture.handler.tcpAccepted.Load())
				}
				if fixture.handler.judges.Load() == 0 {
					t.Fatal("NFQUEUE judge was not called")
				}
			})
		}
	}
}

func TestR24LiveUDPFlowGoStack(t *testing.T) {
	requireNetnsTest(t)
	for _, disableNFTables := range []bool{false, true} {
		for _, ipv6 := range []bool{false, true} {
			backend := "nft"
			if disableNFTables {
				backend = "iptables"
			}
			suffix := "u"
			if ipv6 {
				suffix += "6"
			}
			t.Run(backend+"/ipv6="+map[bool]string{false: "false", true: "true"}[ipv6], func(t *testing.T) {
				fixture := r24StartGoAutoRedirect(t, suffix, ActionFlow, DNSModeDisabled, disableNFTables, 0)
				network := "udp4"
				address := netip.MustParseAddrPort("203.0.113.24:25453")
				if ipv6 {
					network = "udp6"
					address = netip.MustParseAddrPort("[2001:db8:24::24]:25453")
				}
				client, err := net.ListenUDP(network, nil)
				if err != nil {
					t.Fatalf("listen UDP: %v", err)
				}
				defer client.Close()
				_ = client.SetDeadline(time.Now().Add(5 * time.Second))
				payload := []byte("r24-udp-flow-" + backend)
				if _, err = client.WriteToUDPAddrPort(payload, address); err != nil {
					t.Fatalf("write UDP: %v", err)
				}
				response := make([]byte, 256)
				n, source, err := client.ReadFromUDPAddrPort(response)
				if err != nil {
					t.Fatalf("read UDP echo: %v", err)
				}
				if string(response[:n]) != string(payload) || source != address {
					t.Fatalf("UDP echo = %q from %v, want %q from %v", response[:n], source, payload, address)
				}
				if fixture.handler.udpAccepted.Load() == 0 {
					t.Fatal("Go stack did not hand the UDP flow to the handler")
				}
				if fixture.handler.judges.Load() == 0 {
					t.Fatal("NFQUEUE judge was not called")
				}
			})
		}
	}
}

func TestR24LiveDNSUDPHijack(t *testing.T) {
	requireNetnsTest(t)
	for _, disableNFTables := range []bool{false, true} {
		for _, ipv6 := range []bool{false, true} {
			backend := "nft"
			if disableNFTables {
				backend = "iptables"
			}
			suffix := "d"
			if ipv6 {
				suffix += "6"
			}
			t.Run(backend+"/ipv6="+map[bool]string{false: "false", true: "true"}[ipv6], func(t *testing.T) {
				fixture := r24StartGoAutoRedirect(t, suffix, ActionHijackDNS, DNSModeHijack, disableNFTables, 0)
				network := "udp4"
				address := netip.MustParseAddrPort("203.0.113.24:53")
				if ipv6 {
					network = "udp6"
					address = netip.MustParseAddrPort("[2001:db8:24::24]:53")
				}
				client, err := net.ListenUDP(network, nil)
				if err != nil {
					t.Fatalf("listen UDP: %v", err)
				}
				defer client.Close()
				_ = client.SetDeadline(time.Now().Add(5 * time.Second))
				payload := []byte("r24-dns-udp-" + backend)
				if _, err = client.WriteToUDPAddrPort(payload, address); err != nil {
					t.Fatalf("write DNS query: %v", err)
				}
				response := make([]byte, 256)
				n, source, err := client.ReadFromUDPAddrPort(response)
				if err != nil {
					t.Fatalf("read DNS response: %v", err)
				}
				if string(response[:n]) != string(payload) || source != address {
					t.Fatalf("DNS response = %q from %v, want %q from %v", response[:n], source, payload, address)
				}
				if fixture.handler.dnsAccepted.Load() == 0 {
					t.Fatal("DNS query did not reach NewDNSPacket")
				}
			})
		}
	}
}

func TestR24LiveDNSTCPRedirect(t *testing.T) {
	requireNetnsTest(t)
	for _, disableNFTables := range []bool{false, true} {
		for _, ipv6 := range []bool{false, true} {
			backend := "nft"
			if disableNFTables {
				backend = "iptables"
			}
			suffix := "e"
			if ipv6 {
				suffix += "6"
			}
			t.Run(backend+"/ipv6="+map[bool]string{false: "false", true: "true"}[ipv6], func(t *testing.T) {
				fixture := r24StartGoAutoRedirect(t, suffix, ActionAccept, DNSModeHijack, disableNFTables, 0)
				address := "203.0.113.24:53"
				network := "tcp4"
				if ipv6 {
					address = "[2001:db8:24::24]:53"
					network = "tcp6"
				}
				r24EchoTCP(t, network, address, []byte("r24-dns-tcp-"+backend))
				if fixture.handler.tcpAccepted.Load() == 0 {
					t.Fatal("TCP DNS did not reach the stack or RedirectServer handler")
				}
			})
		}
	}
}

func TestR24LiveTCPRejectAndDropVerdicts(t *testing.T) {
	requireNetnsTest(t)
	for _, disableNFTables := range []bool{false, true} {
		backend := "nft"
		if disableNFTables {
			backend = "iptables"
		}
		t.Run(backend+"/reject", func(t *testing.T) {
			name := "r24rej" + map[bool]string{false: "n", true: "i"}[disableNFTables]
			netnsTestTun(t, name)
			netnsTestRun(t, "ip", "-4", "route", "add", "203.0.113.0/24", "dev", name)
			options := netnsTestOptions(name)
			options.DNSMode = DNSModeDisabled
			handler := &r24LiveHandler{defaultAction: ActionReject}
			r24StartRedirect(t, options, handler, disableNFTables, "r24rej")
			conn, err := net.DialTimeout("tcp4", "203.0.113.10:27443", 3*time.Second)
			if err == nil {
				_ = conn.Close()
				t.Fatal("ActionReject allowed a TCP connection")
			}
			var netError net.Error
			if errors.As(err, &netError) && netError.Timeout() {
				t.Fatalf("ActionReject timed out instead of returning a reset: %v", err)
			}
			if handler.tcpAccepted.Load() != 0 {
				t.Fatal("rejected TCP flow reached the handler")
			}
		})
		t.Run(backend+"/drop", func(t *testing.T) {
			name := "r24drp" + map[bool]string{false: "n", true: "i"}[disableNFTables]
			netnsTestTun(t, name)
			netnsTestRun(t, "ip", "-4", "route", "add", "203.0.113.0/24", "dev", name)
			options := netnsTestOptions(name)
			options.DNSMode = DNSModeDisabled
			handler := &r24LiveHandler{defaultAction: ActionDrop}
			r24StartRedirect(t, options, handler, disableNFTables, "r24drp")
			conn, err := net.DialTimeout("tcp4", "203.0.113.10:27443", 250*time.Millisecond)
			if err == nil {
				_ = conn.Close()
				t.Fatal("ActionDrop allowed a TCP connection")
			}
			var netError net.Error
			if !errors.As(err, &netError) || !netError.Timeout() {
				t.Fatalf("ActionDrop returned %v, want a timeout", err)
			}
			if handler.tcpAccepted.Load() != 0 {
				t.Fatal("dropped TCP flow reached the handler")
			}
		})
	}
}

// ActionBypass must leave the auto-redirect policy rules: the NFQUEUE writes the output mark and
// the packet is rerouted through the normal main table to a second Go/TUN peer rather than the
// redirect fixture's own stack.
func TestR24LiveTCPBypassToMainRoute(t *testing.T) {
	requireNetnsTest(t)
	for _, disableNFTables := range []bool{false, true} {
		backend := "nft"
		if disableNFTables {
			backend = "iptables"
		}
		t.Run(backend, func(t *testing.T) {
			peer := newKernelStackFixture(t, kernelStackConfig{
				mtu: 1500,
				prepare: func(_ *testing.T, options *Options) {
					options.Inet4Address = []netip.Prefix{netip.MustParsePrefix("192.0.2.1/29")}
				},
			})
			if output, err := kernelCommand("ip", "-4", "route", "replace", "192.0.2.0/29", "dev", peer.options.Name); err != nil {
				t.Fatalf("install main peer route: %s: %v", output, err)
			}
			const port = uint16(27453)
			accepted := make(chan kernelAccept, 1)
			peer.access.Lock()
			peer.tcp[port] = accepted
			peer.access.Unlock()
			var peerConn *GoConn
			t.Cleanup(func() {
				if peerConn != nil {
					_ = peerConn.Close()
				}
			})
			fixture := r24StartGoAutoRedirect(t, "b", ActionBypass, DNSModeDisabled, disableNFTables, 0)
			client, err := net.DialTimeout("tcp4", "192.0.2.2:27453", 3*time.Second)
			if err != nil {
				t.Fatalf("dial bypassed destination: %v", err)
			}
			defer client.Close()
			_ = client.SetDeadline(time.Now().Add(5 * time.Second))
			select {
			case result := <-accepted:
				if result.err != nil {
					t.Fatalf("peer Go handshake: %v", result.err)
				}
				peerConn = result.conn
				_ = peerConn.SetDeadline(time.Now().Add(5 * time.Second))
			case <-time.After(3 * time.Second):
				rules, _ := kernelCommand("ip", "-4", "rule", "show")
				routes, _ := kernelCommand("ip", "-4", "route", "show", "table", "all")
				t.Fatalf("bypassed TCP flow did not reach the main-route peer: judges=%d autoAccepted=%d peerAccepts=%d\nrules:\n%s\nroutes:\n%s",
					fixture.handler.judges.Load(), fixture.handler.tcpAccepted.Load(), len(peer.tcp), rules, routes)
			}
			payload := []byte("r24-bypass-" + backend)
			if _, err = client.Write(payload); err != nil {
				t.Fatalf("write bypassed flow: %v", err)
			}
			buffer := make([]byte, len(payload))
			if _, err = io.ReadFull(peerConn, buffer); err != nil {
				t.Fatalf("peer read bypassed flow: %v", err)
			}
			if string(buffer) != string(payload) {
				t.Fatalf("peer got %q, want %q", buffer, payload)
			}
			if _, err = peerConn.Write(buffer); err != nil {
				t.Fatalf("peer write: %v", err)
			}
			if _, err = io.ReadFull(client, buffer); err != nil {
				t.Fatalf("client read bypass reply: %v", err)
			}
			if string(buffer) != string(payload) {
				t.Fatalf("client got %q, want %q", buffer, payload)
			}
			if fixture.handler.tcpAccepted.Load() != 0 {
				t.Fatal("bypassed TCP flow was handed to the redirect fixture handler")
			}
		})
	}
}

type r24ResourceSnapshot struct {
	Goroutines            int    `json:"goroutines"`
	HeapAlloc             uint64 `json:"heap_alloc_bytes"`
	HeapInuse             uint64 `json:"heap_inuse_bytes"`
	HeapObjects           uint64 `json:"heap_objects"`
	FDs                   int    `json:"fds"`
	WheelTimers           int    `json:"go_engine_wheel_timers"`
	ReadBuffersHeld       int    `json:"go_engines_with_read_buffers_held"`
	ReadSlotsLive         int64  `json:"go_read_slots_live"`
	ReadSlotsMaterialized int64  `json:"go_read_slots_materialized"`
	ReadSlotsReleased     int64  `json:"go_read_slots_released"`
	FDDetails             string `json:"fd_details,omitempty"`
}

func r24Snapshot(fixture *r24GoFixture) r24ResourceSnapshot {
	var memory runtime.MemStats
	runtime.ReadMemStats(&memory)
	fds, _ := os.ReadDir("/proc/self/fd")
	var fdDetails []string
	for _, entry := range fds {
		target, _ := os.Readlink("/proc/self/fd/" + entry.Name())
		fdDetails = append(fdDetails, entry.Name()+"="+target)
	}
	sort.Strings(fdDetails)
	snapshot := r24ResourceSnapshot{
		Goroutines:            runtime.NumGoroutine(),
		HeapAlloc:             memory.HeapAlloc,
		HeapInuse:             memory.HeapInuse,
		HeapObjects:           memory.HeapObjects,
		FDs:                   len(fds),
		ReadSlotsLive:         goReadSlotHeld.Load(),
		ReadSlotsMaterialized: goReadSlotMaterialized.Load(),
		ReadSlotsReleased:     goReadSlotReleased.Load(),
		FDDetails:             strings.Join(fdDetails, ","),
	}
	if fixture != nil {
		if goStack, loaded := fixture.stack.(*Go); loaded {
			for _, engine := range goStack.engines {
				snapshot.WheelTimers += engine.wheel.scheduled
				if engine.readBuffersHeld {
					snapshot.ReadBuffersHeld++
				}
			}
		}
	}
	return snapshot
}

func r24Peak(current, sample r24ResourceSnapshot) r24ResourceSnapshot {
	current.Goroutines = max(current.Goroutines, sample.Goroutines)
	current.HeapAlloc = max(current.HeapAlloc, sample.HeapAlloc)
	current.HeapInuse = max(current.HeapInuse, sample.HeapInuse)
	current.HeapObjects = max(current.HeapObjects, sample.HeapObjects)
	current.FDs = max(current.FDs, sample.FDs)
	current.WheelTimers = max(current.WheelTimers, sample.WheelTimers)
	current.ReadBuffersHeld = max(current.ReadBuffersHeld, sample.ReadBuffersHeld)
	current.ReadSlotsLive = max(current.ReadSlotsLive, sample.ReadSlotsLive)
	current.ReadSlotsMaterialized = max(current.ReadSlotsMaterialized, sample.ReadSlotsMaterialized)
	current.ReadSlotsReleased = max(current.ReadSlotsReleased, sample.ReadSlotsReleased)
	return current
}

func r24EnvInt(name string, fallback int) int {
	value := os.Getenv(name)
	if value == "" {
		return fallback
	}
	parsed, err := strconv.Atoi(value)
	if err != nil {
		return fallback
	}
	return parsed
}

func r24WriteMetrics(t *testing.T, name string, value any) {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("marshal %s metrics: %v", name, err)
	}
	t.Logf("R24_METRICS %s %s", name, encoded)
	if path := os.Getenv("R24_METRICS_OUT"); path != "" {
		if err = os.WriteFile(path+"."+name+".json", encoded, 0o644); err != nil {
			t.Fatalf("write %s metrics: %v", name, err)
		}
	}
}

type r24StressReport struct {
	Backend             string              `json:"backend"`
	Baseline            r24ResourceSnapshot `json:"baseline"`
	Peak                r24ResourceSnapshot `json:"peak"`
	Post                r24ResourceSnapshot `json:"post"`
	ShortFlows          int                 `json:"short_flows"`
	ShortWorkers        int                 `json:"short_workers"`
	ShortElapsedMs      int64               `json:"short_elapsed_ms"`
	ShortFlowsPerSecond float64             `json:"short_flows_per_second"`
	ShortErrors         int                 `json:"short_errors"`
	ShortP50Ms          float64             `json:"short_p50_ms"`
	ShortP95Ms          float64             `json:"short_p95_ms"`
	ShortP99Ms          float64             `json:"short_p99_ms"`
	ShortMaxMs          float64             `json:"short_max_ms"`
	LongFlows           int                 `json:"long_flows"`
	LongBytes           int64               `json:"long_bytes"`
	AcceptedTCP         int64               `json:"accepted_tcp"`
	JudgedFlows         int64               `json:"judged_flows"`
}

func TestR24StressShortAndLongFlows(t *testing.T) {
	requireNetnsTest(t)
	if os.Getenv("SING_TUN_R24_STRESS") != "1" {
		t.Skip("set SING_TUN_R24_STRESS=1 to run the long data-plane stress")
	}
	shortTotal := r24EnvInt("R24_SHORT_FLOWS", 20000)
	shortWorkers := r24EnvInt("R24_SHORT_WORKERS", 32)
	longFlows := r24EnvInt("R24_LONG_FLOWS", 4)
	longChunkSize := r24EnvInt("R24_LONG_CHUNK", 32*1024)
	if shortTotal <= 0 || shortWorkers <= 0 || longFlows <= 0 || longChunkSize <= 0 {
		t.Fatal("stress counts must be positive")
	}
	backend := os.Getenv("R24_STRESS_BACKEND")
	if backend == "" {
		backend = "nft"
	}
	fixture := r24StartGoAutoRedirect(t, "p", ActionAccept, DNSModeDisabled, backend == "iptables", 0)
	const longFlowPort = 26000
	fixture.handler.setAction(longFlowPort, ActionFlow)
	// Let the startup read-pool window settle so "post" is compared with the idle steady state.
	time.Sleep(goReadBufferIdle + 200*time.Millisecond)
	runtime.GC()
	runtime.GC()
	time.Sleep(150 * time.Millisecond)
	baseline := r24Snapshot(fixture)
	r24WriteMetrics(t, "stress_baseline", baseline)

	monitorStop := make(chan struct{})
	monitorDone := make(chan struct{})
	peak := baseline
	go func() {
		defer close(monitorDone)
		ticker := time.NewTicker(25 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-monitorStop:
				return
			case <-ticker.C:
				peak = r24Peak(peak, r24Snapshot(fixture))
			}
		}
	}()

	var longWait sync.WaitGroup
	var longBytes atomic.Int64
	longStop := make(chan struct{})
	longConns := make([]net.Conn, 0, longFlows)
	for index := range longFlows {
		conn, err := net.DialTimeout("tcp4", fmt.Sprintf("203.0.113.24:%d", longFlowPort), 5*time.Second)
		if err != nil {
			t.Fatalf("dial long flow %d: %v", index, err)
		}
		_ = conn.SetDeadline(time.Now().Add(2 * time.Minute))
		longConns = append(longConns, conn)
		ready := make(chan error, 1)
		longWait.Add(1)
		go func(conn net.Conn, index int) {
			defer longWait.Done()
			payload := make([]byte, longChunkSize)
			for i := range payload {
				payload[i] = byte(index + i)
			}
			reply := make([]byte, len(payload))
			_, writeErr := conn.Write(payload)
			if writeErr == nil {
				_, writeErr = io.ReadFull(conn, reply)
			}
			if writeErr == nil && string(reply) != string(payload) {
				writeErr = errors.New("long flow echo mismatch")
			}
			ready <- writeErr
			if writeErr != nil {
				return
			}
			longBytes.Add(int64(len(payload)))
			for {
				select {
				case <-longStop:
					return
				default:
				}
				if _, writeErr = conn.Write(payload); writeErr != nil {
					return
				}
				if _, writeErr = io.ReadFull(conn, reply); writeErr != nil {
					return
				}
				longBytes.Add(int64(len(payload)))
			}
		}(conn, index)
		if err = <-ready; err != nil {
			t.Fatalf("long flow %d first echo: %v", index, err)
		}
	}

	jobs := make(chan int, shortTotal)
	for index := range shortTotal {
		jobs <- index
	}
	close(jobs)
	latencies := make([]time.Duration, shortTotal)
	shortErrors := make(chan error, shortWorkers)
	dialer := net.Dialer{Timeout: 3 * time.Second}
	dialer.Control = func(_, _ string, raw syscall.RawConn) error {
		var lingerErr error
		_ = raw.Control(func(fd uintptr) {
			lingerErr = unix.SetsockoptLinger(int(fd), unix.SOL_SOCKET, unix.SO_LINGER, &unix.Linger{Onoff: 1, Linger: 0})
		})
		return lingerErr
	}
	var shortWait sync.WaitGroup
	started := time.Now()
	for range shortWorkers {
		shortWait.Add(1)
		go func() {
			defer shortWait.Done()
			reply := make([]byte, 32)
			for index := range jobs {
				start := time.Now()
				payload := []byte(fmt.Sprintf("r24-short-%08d", index))
				// Give every short flow a distinct destination port so a reset client port
				// cannot immediately reuse another live flow's conntrack tuple.
				destination := fmt.Sprintf("203.0.113.24:%d", 30000+index)
				conn, err := dialer.Dial("tcp4", destination)
				if err == nil {
					_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
					if _, err = conn.Write(payload); err == nil {
						_, err = io.ReadFull(conn, reply[:len(payload)])
						if err == nil && string(reply[:len(payload)]) != string(payload) {
							err = errors.New("short flow echo mismatch")
						}
					}
					_ = conn.Close()
				}
				latencies[index] = time.Since(start)
				if err != nil {
					shortErrors <- fmt.Errorf("short flow %d: %w", index, err)
					return
				}
			}
		}()
	}
	shortWait.Wait()
	shortElapsed := time.Since(started)
	close(monitorStop)
	<-monitorDone
	close(shortErrors)
	var firstShortError error
	for err := range shortErrors {
		if firstShortError == nil {
			firstShortError = err
		}
	}
	close(longStop)
	for _, conn := range longConns {
		_ = conn.Close()
	}
	longWait.Wait()
	if firstShortError != nil {
		t.Fatalf("%v", firstShortError)
	}

	// Let the engine's read-window timer and the connection goroutines settle. Two GCs ensure a
	// heap comparison measures retained, reachable state rather than pending garbage. Poll because
	// finalizers and wheel expirations are asynchronous.
	time.Sleep(2*goReadBufferIdle + 200*time.Millisecond)
	var post r24ResourceSnapshot
	settleDeadline := time.Now().Add(8 * time.Second)
	for {
		runtime.GC()
		runtime.GC()
		// Let runtime finalizers and netpoll wakeups finish closing connection descriptors
		// before reading the process fd table.
		time.Sleep(150 * time.Millisecond)
		post = r24Snapshot(fixture)
		if post.Goroutines <= baseline.Goroutines+3 &&
			post.FDs <= baseline.FDs+3 &&
			post.ReadSlotsLive <= baseline.ReadSlotsLive+8 &&
			post.ReadBuffersHeld <= baseline.ReadBuffersHeld &&
			post.WheelTimers <= baseline.WheelTimers+1 {
			break
		}
		if time.Now().After(settleDeadline) {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	r24WriteMetrics(t, "stress_post", post)
	r24WriteMetrics(t, "stress_peak", peak)

	sort.Slice(latencies, func(i, j int) bool { return latencies[i] < latencies[j] })
	percentile := func(fraction float64) float64 {
		index := int(float64(len(latencies)-1) * fraction)
		return float64(latencies[index]) / float64(time.Millisecond)
	}
	report := r24StressReport{
		Backend:             backend,
		Baseline:            baseline,
		Peak:                peak,
		Post:                post,
		ShortFlows:          shortTotal,
		ShortWorkers:        shortWorkers,
		ShortElapsedMs:      shortElapsed.Milliseconds(),
		ShortFlowsPerSecond: float64(shortTotal) / shortElapsed.Seconds(),
		ShortP50Ms:          percentile(0.50),
		ShortP95Ms:          percentile(0.95),
		ShortP99Ms:          percentile(0.99),
		ShortMaxMs:          float64(latencies[len(latencies)-1]) / float64(time.Millisecond),
		LongFlows:           longFlows,
		LongBytes:           longBytes.Load(),
		AcceptedTCP:         fixture.handler.tcpAccepted.Load(),
		JudgedFlows:         fixture.handler.judges.Load(),
	}
	r24WriteMetrics(t, "stress_report", report)
	if report.AcceptedTCP != int64(shortTotal+longFlows) {
		t.Fatalf("handler accepted %d TCP flows, want %d", report.AcceptedTCP, shortTotal+longFlows)
	}
	if report.LongBytes <= 0 || report.JudgedFlows < int64(shortTotal) {
		t.Fatalf("stress did not exercise both paths: longBytes=%d judged=%d", report.LongBytes, report.JudgedFlows)
	}
	if post.Goroutines > baseline.Goroutines+3 {
		t.Fatalf("goroutines did not settle: baseline=%d peak=%d post=%d", baseline.Goroutines, peak.Goroutines, post.Goroutines)
	}
	if post.FDs > baseline.FDs+3 {
		t.Fatalf("fds did not settle: baseline=%d peak=%d post=%d", baseline.FDs, peak.FDs, post.FDs)
	}
	if post.ReadSlotsLive > baseline.ReadSlotsLive+8 {
		t.Fatalf("read slots did not settle: baseline=%d peak=%d post=%d", baseline.ReadSlotsLive, peak.ReadSlotsLive, post.ReadSlotsLive)
	}
	if post.ReadBuffersHeld > baseline.ReadBuffersHeld {
		t.Fatalf("read window still held after settle: baseline=%d post=%d", baseline.ReadBuffersHeld, post.ReadBuffersHeld)
	}
	if post.WheelTimers > baseline.WheelTimers+1 {
		t.Fatalf("engine wheel timer did not settle: baseline=%d peak=%d post=%d", baseline.WheelTimers, peak.WheelTimers, post.WheelTimers)
	}
	if post.HeapAlloc > baseline.HeapAlloc+(8<<20) {
		t.Fatalf("heap did not settle: baseline=%d peak=%d post=%d", baseline.HeapAlloc, peak.HeapAlloc, post.HeapAlloc)
	}
}

func TestR24StressMemoryTunEngineCycles(t *testing.T) {
	if os.Getenv("SING_TUN_R24_STRESS") != "1" {
		t.Skip("set SING_TUN_R24_STRESS=1 to run the MemoryTun cycle stress")
	}
	cycles := r24EnvInt("R24_MEMORY_CYCLES", 200)
	runtime.GC()
	runtime.GC()
	baseline := r24Snapshot(nil)
	peak := baseline
	for cycle := range cycles {
		device := NewMemoryTun(MemoryTunOptions{MTU: 1500})
		handler := &r24LiveHandler{defaultAction: ActionDrop}
		stack, err := NewStack("go", StackOptions{
			Context:         context.Background(),
			Tun:             device,
			TunOptions:      Options{MTU: 1500},
			Handler:         handler,
			Logger:          logger.NOP(),
			UDPTimeout:      time.Second,
			ICMPTimeout:     time.Second,
			InterfaceFinder: control.NewDefaultInterfaceFinder(),
		})
		if err != nil {
			t.Fatalf("cycle %d: create stack: %v", cycle, err)
		}
		if err = stack.Start(); err != nil {
			t.Fatalf("cycle %d: start stack: %v", cycle, err)
		}
		packets := make([][]byte, 64)
		for index := range packets {
			payload := []byte(fmt.Sprintf("cycle-%d-%d", cycle, index))
			packet := make([]byte, 28+len(payload))
			goEncodeUDPPacket(packet, 4, netip.MustParseAddrPort("198.18.0.2:12345"), netip.MustParseAddrPort("203.0.113.1:443"), payload, uint16(index+1))
			packets[index] = packet
		}
		_, _ = device.WritePackets(packets)
		judgeDeadline := time.Now().Add(500 * time.Millisecond)
		for handler.judges.Load() == 0 && time.Now().Before(judgeDeadline) {
			time.Sleep(time.Millisecond)
		}
		if cycle%10 == 0 {
			peak = r24Peak(peak, r24Snapshot(nil))
		}
		if handler.judges.Load() == 0 {
			_ = stack.Close()
			_ = device.Close()
			t.Fatalf("cycle %d: engine did not dispatch the injected UDP burst", cycle)
		}
		if err = stack.Close(); err != nil {
			t.Fatalf("cycle %d: close stack: %v", cycle, err)
		}
		if err = device.Close(); err != nil {
			t.Fatalf("cycle %d: close MemoryTun: %v", cycle, err)
		}
	}
	time.Sleep(goReadBufferIdle + 200*time.Millisecond)
	runtime.GC()
	runtime.GC()
	time.Sleep(200 * time.Millisecond)
	post := r24Snapshot(nil)
	report := map[string]any{
		"cycles":   cycles,
		"baseline": baseline,
		"peak":     peak,
		"post":     post,
	}
	r24WriteMetrics(t, "memory_cycles", report)
	if post.Goroutines > baseline.Goroutines+3 {
		t.Fatalf("MemoryTun cycles leaked goroutines: baseline=%d peak=%d post=%d", baseline.Goroutines, peak.Goroutines, post.Goroutines)
	}
	if post.FDs > baseline.FDs+3 {
		t.Fatalf("MemoryTun cycles leaked fds: baseline=%d peak=%d post=%d", baseline.FDs, peak.FDs, post.FDs)
	}
	if post.ReadSlotsLive > baseline.ReadSlotsLive+8 {
		t.Fatalf("MemoryTun cycles retained read slots: baseline=%d peak=%d post=%d", baseline.ReadSlotsLive, peak.ReadSlotsLive, post.ReadSlotsLive)
	}
	if post.HeapAlloc > baseline.HeapAlloc+(8<<20) {
		t.Fatalf("MemoryTun cycles retained heap: baseline=%d peak=%d post=%d", baseline.HeapAlloc, peak.HeapAlloc, post.HeapAlloc)
	}
}

// Repeatedly builds and tears down the real WSL stack with AutoRedirect (Queue + Go Engine +
// TUN + firewall rules), sending live traffic each round. This is the lifecycle stress that the
// short/long throughput run does not cover: every round must release the queue, rules and
// goroutines before the next round can bind them again.
func TestR24StressLiveLifecycleCycles(t *testing.T) {
	requireNetnsTest(t)
	if os.Getenv("SING_TUN_R24_STRESS") != "1" {
		t.Skip("set SING_TUN_R24_STRESS=1 to run the lifecycle cycle stress")
	}
	nftCycles := r24EnvInt("R24_LIFECYCLE_NFT", 20)
	iptCycles := r24EnvInt("R24_LIFECYCLE_IPT", 5)
	runtime.GC()
	runtime.GC()
	baseline := r24Snapshot(nil)
	peak := baseline
	type lifecycleRound struct {
		Backend      string  `json:"backend"`
		Cycle        int     `json:"cycle"`
		Milliseconds float64 `json:"milliseconds"`
	}
	rounds := make([]lifecycleRound, 0, nftCycles+iptCycles)
	for cycle := range nftCycles + iptCycles {
		disableNFTables := cycle >= nftCycles
		backend := "nft"
		if disableNFTables {
			backend = "iptables"
		}
		started := time.Now()
		sequence := r24FixtureSequence.Add(1)
		suffix := "c"
		if disableNFTables {
			suffix = "i"
		}
		name := fmt.Sprintf("r24g%s%03d", suffix, sequence)
		options := Options{
			Name:                                  name,
			MTU:                                   1500,
			AutoRoute:                             true,
			AutoRedirectMarkMode:                  true,
			Inet4Address:                          []netip.Prefix{netip.MustParsePrefix(fmt.Sprintf("198.18.25.%d/30", (sequence%60)*4+1))},
			Inet6Address:                          []netip.Prefix{netip.MustParsePrefix(fmt.Sprintf("fd73:25:%x::1/120", sequence))},
			DNSMode:                               DNSModeDisabled,
			IPRoute2RuleIndex:                     9000,
			IPRoute2AutoRedirectFallbackRuleIndex: DefaultIPRoute2AutoRedirectFallbackRuleIndex,
			Logger:                                logger.NOP(),
		}
		device, err := New(options)
		if err != nil {
			t.Fatalf("cycle %d: create TUN: %v", cycle, err)
		}
		handler := &r24LiveHandler{defaultAction: ActionAccept}
		redirectValue, err := NewAutoRedirect(AutoRedirectOptions{
			TunOptions:      &options,
			Context:         context.Background(),
			Handler:         handler,
			Logger:          logger.NOP(),
			InterfaceFinder: control.NewDefaultInterfaceFinder(),
			TableName:       "r24live",
			DisableNFTables: disableNFTables,
		})
		if err != nil {
			_ = device.Close()
			t.Fatalf("cycle %d: create redirect: %v", cycle, err)
		}
		redirect := redirectValue.(*autoRedirect)
		stack, err := NewStack("go", StackOptions{
			Context:         context.Background(),
			Tun:             device,
			TunOptions:      options,
			Handler:         handler,
			Logger:          logger.NOP(),
			UDPTimeout:      time.Minute,
			ICMPTimeout:     time.Minute,
			InterfaceFinder: control.NewDefaultInterfaceFinder(),
		})
		if err != nil {
			_ = device.Close()
			t.Fatalf("cycle %d: create stack: %v", cycle, err)
		}
		closeStack := func() {
			_ = redirect.Close()
			_ = stack.Close()
			_ = device.Close()
		}
		if err = stack.Start(); err != nil {
			closeStack()
			t.Fatalf("cycle %d: start stack: %v", cycle, err)
		}
		if err = device.Start(); err != nil {
			closeStack()
			t.Fatalf("cycle %d: start TUN: %v", cycle, err)
		}
		if err = redirect.Start(); err != nil {
			closeStack()
			t.Fatalf("cycle %d: start redirect: %v", cycle, err)
		}
		peak = r24Peak(peak, r24Snapshot(&r24GoFixture{stack: stack}))
		r24EchoTCP(t, "tcp4", "203.0.113.24:25443", []byte(fmt.Sprintf("r24-cycle-%d-%s", cycle, backend)))
		if err = redirect.Close(); err != nil {
			closeStack()
			t.Fatalf("cycle %d: close redirect: %v", cycle, err)
		}
		if disableNFTables {
			saved := netnsTestRun(t, "iptables-save")
			if strings.Contains(saved, "r24live-") {
				closeStack()
				t.Fatalf("cycle %d: iptables chains survived Close:\n%s", cycle, saved)
			}
		} else {
			ruleset := netnsTestNFT(t)
			if strings.Contains(ruleset, "table inet r24live") {
				closeStack()
				t.Fatalf("cycle %d: nftables table survived Close:\n%s", cycle, ruleset)
			}
		}
		if err = stack.Close(); err != nil {
			_ = device.Close()
			t.Fatalf("cycle %d: close stack: %v", cycle, err)
		}
		if err = device.Close(); err != nil {
			t.Fatalf("cycle %d: close TUN: %v", cycle, err)
		}
		rounds = append(rounds, lifecycleRound{Backend: backend, Cycle: cycle, Milliseconds: float64(time.Since(started)) / float64(time.Millisecond)})
	}
	time.Sleep(goReadBufferIdle + 300*time.Millisecond)
	var post r24ResourceSnapshot
	deadline := time.Now().Add(8 * time.Second)
	for {
		runtime.GC()
		runtime.GC()
		time.Sleep(150 * time.Millisecond)
		post = r24Snapshot(nil)
		if post.Goroutines <= baseline.Goroutines+3 && post.FDs <= baseline.FDs+3 && post.ReadSlotsLive <= baseline.ReadSlotsLive+8 {
			break
		}
		if time.Now().After(deadline) {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	r24WriteMetrics(t, "lifecycle_cycles", map[string]any{
		"rounds": rounds, "baseline": baseline, "peak": peak, "post": post,
	})
	if post.Goroutines > baseline.Goroutines+3 {
		t.Fatalf("live lifecycle cycles leaked goroutines: baseline=%d peak=%d post=%d", baseline.Goroutines, peak.Goroutines, post.Goroutines)
	}
	if post.FDs > baseline.FDs+3 {
		t.Fatalf("live lifecycle cycles leaked fds: baseline=%d peak=%d post=%d", baseline.FDs, peak.FDs, post.FDs)
	}
	if post.ReadSlotsLive > baseline.ReadSlotsLive+8 {
		t.Fatalf("live lifecycle cycles retained read slots: baseline=%d peak=%d post=%d", baseline.ReadSlotsLive, peak.ReadSlotsLive, post.ReadSlotsLive)
	}
	if post.HeapAlloc > baseline.HeapAlloc+(8<<20) {
		t.Fatalf("live lifecycle cycles retained heap: baseline=%d peak=%d post=%d", baseline.HeapAlloc, peak.HeapAlloc, post.HeapAlloc)
	}
}

// Two live instances with distinct table names, NFQUEUEs and marks must install side by side;
// closing the first must leave the second's rules and data path intact. Live traffic is sent only
// after the first instance is closed, so this checks identity-preserving ownership rather than
// claiming two independent policies on one host namespace are safe to overlap for every flow.
func TestR24MultiInstanceDistinctIdentityLifecycle(t *testing.T) {
	requireNetnsTest(t)
	for _, disableNFTables := range []bool{false, true} {
		backend := "nft"
		if disableNFTables {
			backend = "iptables"
		}
		t.Run(backend, func(t *testing.T) {
			const (
				tunA = "r24ma"
				tunB = "r24mb"
			)
			netnsTestTun(t, tunA)
			netnsTestTun(t, tunB)
			optionsA := netnsTestOptions(tunA)
			optionsA.DNSMode = DNSModeDisabled
			optionsA.AutoRedirectNFQueue = 100
			optionsA.AutoRedirectInputMark = 0x01000000
			optionsA.AutoRedirectOutputMark = 0x02000000
			optionsA.AutoRedirectResetMark = 0x04000000
			optionsA.AutoRedirectTProxyMark = 0x06000000
			optionsB := netnsTestOptions(tunB)
			optionsB.DNSMode = DNSModeDisabled
			optionsB.AutoRedirectNFQueue = 101
			optionsB.AutoRedirectInputMark = 0x08000000
			optionsB.AutoRedirectOutputMark = 0x10000000
			optionsB.AutoRedirectResetMark = 0x20000000
			optionsB.AutoRedirectTProxyMark = 0x18000000
			handlerA := &r24LiveHandler{defaultAction: ActionAccept}
			handlerB := &r24LiveHandler{defaultAction: ActionAccept}
			redirectA := r24StartRedirect(t, optionsA, handlerA, disableNFTables, "r24a")
			redirectB := r24StartRedirect(t, optionsB, handlerB, disableNFTables, "r24b")
			if !disableNFTables {
				ruleset := netnsTestNFT(t)
				if !strings.Contains(ruleset, "table inet r24a") || !strings.Contains(ruleset, "table inet r24b") {
					t.Fatalf("both nftables identities are not live:\n%s", ruleset)
				}
			} else {
				saved := netnsTestRun(t, "iptables-save")
				if !strings.Contains(saved, "r24a-prerouting") || !strings.Contains(saved, "r24b-prerouting") {
					t.Fatalf("both iptables identities are not live:\n%s", saved)
				}
			}
			if err := redirectA.Close(); err != nil {
				t.Fatalf("close instance A: %v", err)
			}
			if !disableNFTables {
				ruleset := netnsTestNFT(t)
				if strings.Contains(ruleset, "table inet r24a") || !strings.Contains(ruleset, "table inet r24b") {
					t.Fatalf("closing instance A damaged instance B's nftables state:\n%s", ruleset)
				}
			} else {
				saved := netnsTestRun(t, "iptables-save")
				if strings.Contains(saved, "r24a-") || !strings.Contains(saved, "r24b-prerouting") {
					t.Fatalf("closing instance A damaged instance B's iptables state:\n%s", saved)
				}
			}
			netnsTestRun(t, "ip", "-4", "route", "add", "203.0.113.0/24", "dev", tunB)
			r24EchoTCP(t, "tcp4", "203.0.113.10:28080", []byte("r24-second-instance"))
			if handlerA.tcpAccepted.Load() != 0 || handlerB.tcpAccepted.Load() != 1 {
				t.Fatalf("handler accept counts after closing A: A=%d B=%d, want 0/1", handlerA.tcpAccepted.Load(), handlerB.tcpAccepted.Load())
			}
			if err := redirectB.Close(); err != nil {
				t.Fatalf("close instance B: %v", err)
			}
			if !disableNFTables {
				if ruleset := netnsTestNFT(t); strings.Contains(ruleset, "table inet r24b") {
					t.Fatalf("instance B table survived Close:\n%s", ruleset)
				}
			} else if saved := netnsTestRun(t, "iptables-save"); strings.Contains(saved, "r24b-") {
				t.Fatalf("instance B chains survived Close:\n%s", saved)
			}
		})
	}
}

// Concurrent Start and Close of independent instances with disjoint tables, queues and marks.
// The OS commands/netlink transactions run in parallel; no instance may clean another's rules.
func TestR24ConcurrentIndependentInstanceStartClose(t *testing.T) {
	requireNetnsTest(t)
	const instances = 6
	redirects := make([]*autoRedirect, instances)
	handlers := make([]*r24LiveHandler, instances)
	for index := range instances {
		name := fmt.Sprintf("r24co%d", index)
		netnsTestTun(t, name)
		options := netnsTestOptions(name)
		options.DNSMode = DNSModeDisabled
		options.AutoRedirectNFQueue = uint16(110 + index)
		options.AutoRedirectInputMark = 0x20000000 + uint32(index)*0x01000000
		options.AutoRedirectOutputMark = 0x10000000 + uint32(index)*0x01000000
		options.AutoRedirectResetMark = 0x30000000 + uint32(index)*0x01000000
		options.AutoRedirectTProxyMark = 0x08000000 + uint32(index)*0x01000000
		handlers[index] = &r24LiveHandler{defaultAction: ActionAccept}
		value, err := NewAutoRedirect(AutoRedirectOptions{
			TunOptions:      options,
			Context:         context.Background(),
			Handler:         handlers[index],
			Logger:          logger.NOP(),
			InterfaceFinder: control.NewDefaultInterfaceFinder(),
			TableName:       fmt.Sprintf("r24co%d", index),
			DisableNFTables: index >= 4,
		})
		if err != nil {
			t.Fatalf("create instance %d: %v", index, err)
		}
		redirects[index] = value.(*autoRedirect)
	}
	startErrors := make(chan error, instances)
	var starting sync.WaitGroup
	for index := range instances {
		starting.Add(1)
		go func(index int) {
			defer starting.Done()
			startErrors <- redirects[index].Start()
		}(index)
	}
	starting.Wait()
	close(startErrors)
	for err := range startErrors {
		if err != nil {
			for _, redirect := range redirects {
				_ = redirect.Close()
			}
			t.Fatalf("concurrent Start failed: %v", err)
		}
	}
	ruleset := netnsTestNFT(t)
	for index := range 4 {
		if !strings.Contains(ruleset, fmt.Sprintf("table inet r24co%d", index)) {
			t.Fatalf("nft instance %d absent after concurrent Start:\n%s", index, ruleset)
		}
	}
	saved := netnsTestRun(t, "iptables-save")
	for index := 4; index < instances; index++ {
		if !strings.Contains(saved, fmt.Sprintf("r24co%d-prerouting", index)) {
			t.Fatalf("iptables instance %d absent after concurrent Start:\n%s", index, saved)
		}
	}
	closeErrors := make(chan error, instances)
	var closing sync.WaitGroup
	for index := range instances {
		closing.Add(1)
		go func(index int) {
			defer closing.Done()
			closeErrors <- redirects[index].Close()
		}(index)
	}
	closing.Wait()
	close(closeErrors)
	for err := range closeErrors {
		if err != nil {
			t.Fatalf("concurrent Close failed: %v", err)
		}
	}
	ruleset = netnsTestNFT(t)
	if strings.Contains(ruleset, "table inet r24co") {
		t.Fatalf("nft rules survived concurrent Close:\n%s", ruleset)
	}
	saved = netnsTestRun(t, "iptables-save")
	if strings.Contains(saved, "r24co") {
		t.Fatalf("iptables chains survived concurrent Close:\n%s", saved)
	}
}

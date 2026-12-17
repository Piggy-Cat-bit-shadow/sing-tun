package tun

import (
	"context"
	"fmt"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-tun/gtcpip/header"
)

// The system stack's TCP NAT used to release a mapping only when the data timeout elapsed, so a
// closed connection kept a port (and its reverse path) for up to two hours, and a late packet could
// arrive on it. These tests pin the closing state: FIN/FIN or RST moves the session to a short
// closing timeout, and a new SYN on the same four-tuple gets a fresh mapping instead of the dead one.

func newTCPNatWithTimeout(t *testing.T, timeout time.Duration) *TCPNat {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	nat := NewNat(ctx, timeout)
	t.Cleanup(cancel)
	return nat
}

func tcpNatTestAddrs() (netip.AddrPort, netip.AddrPort) {
	return netip.MustParseAddrPort("10.0.0.2:40000"), netip.MustParseAddrPort("93.184.216.34:443")
}

func ageTCPSession(nat *TCPNat, port uint16, age time.Duration) {
	nat.portAccess.RLock()
	session := nat.portMap[port]
	nat.portAccess.RUnlock()
	if session == nil {
		return
	}
	session.Lock()
	session.LastActive = time.Now().Add(-age)
	session.Unlock()
}

func tcpSessionClosed(nat *TCPNat, port uint16) bool {
	nat.portAccess.RLock()
	session := nat.portMap[port]
	nat.portAccess.RUnlock()
	if session == nil {
		return false
	}
	session.Lock()
	defer session.Unlock()
	return session.closed
}

func TestTCPNatClosedSessionExpiresWithoutWaitingForTheDataTimeout(t *testing.T) {
	source, destination := tcpNatTestAddrs()
	nat := newTCPNatWithTimeout(t, time.Hour)

	port := nat.Lookup(source, destination, header.TCPFlagSyn)
	if port == 0 {
		t.Fatal("no NAT port allocated for a new session")
	}

	// One FIN is half a close: the reverse direction can still be carrying data.
	nat.Lookup(source, destination, header.TCPFlagFin)
	ageTCPSession(nat, port, tcpClosingTimeout+time.Second)
	nat.checkTimeout()
	if tcpSessionClosed(nat, port) {
		// Closed means both directions said goodbye; a single FIN must not have set it.
		t.Fatal("a single FIN marked the session closed")
	}
	if nat.LookupBack(port, 0) == nil {
		t.Fatal("a half-closed session was expired after the closing timeout")
	}

	// The reverse FIN completes the close.
	nat.LookupBack(port, header.TCPFlagFin)
	if !tcpSessionClosed(nat, port) {
		t.Fatal("FIN in both directions did not mark the session closed")
	}
	ageTCPSession(nat, port, tcpClosingTimeout+time.Second)
	nat.checkTimeout()
	if nat.LookupBack(port, 0) != nil {
		t.Fatal("a closed session survived the closing timeout because the data timeout is longer")
	}

	// A new connection on the same four-tuple must get a new mapping, not the closed one.
	reused := nat.Lookup(source, destination, header.TCPFlagSyn)
	if reused == 0 {
		t.Fatal("no NAT port allocated after the closed mapping was released")
	}
	if reused == port {
		t.Fatalf("the closed NAT port %d was handed to a new connection", port)
	}
}

func TestTCPNatRstClosesSession(t *testing.T) {
	source, destination := tcpNatTestAddrs()
	nat := newTCPNatWithTimeout(t, time.Hour)
	port := nat.Lookup(source, destination, header.TCPFlagSyn)
	nat.LookupBack(port, header.TCPFlagRst)
	if !tcpSessionClosed(nat, port) {
		t.Fatal("RST did not mark the session closed")
	}
	ageTCPSession(nat, port, tcpClosingTimeout+time.Second)
	nat.checkTimeout()
	if nat.LookupBack(port, 0) != nil {
		t.Fatal("an RST-closed session survived the closing timeout")
	}
}

func TestTCPNatLateSynDoesNotReviveAClosedSession(t *testing.T) {
	source, destination := tcpNatTestAddrs()
	nat := newTCPNatWithTimeout(t, time.Hour)
	port := nat.Lookup(source, destination, header.TCPFlagSyn)
	nat.Lookup(source, destination, header.TCPFlagFin)
	nat.LookupBack(port, header.TCPFlagFin)
	if !tcpSessionClosed(nat, port) {
		t.Fatal("the session is not closed")
	}

	nat.portAccess.RLock()
	closedSession := nat.portMap[port]
	nat.portAccess.RUnlock()

	// The retransmitted SYN arrives before the sweeper has run: it must allocate a fresh mapping
	// and drop the closed one from the port space, not reactivate it.
	reused := nat.Lookup(source, destination, header.TCPFlagSyn)
	if reused == port {
		t.Fatal("the late SYN reused the closed NAT port")
	}
	nat.portAccess.RLock()
	replacement := nat.portMap[reused]
	_, oldStillMapped := nat.portMap[port]
	nat.portAccess.RUnlock()
	if oldStillMapped {
		t.Fatal("the closed mapping stayed in the port space after a new SYN reused the four-tuple")
	}
	if replacement == nil || replacement == closedSession {
		t.Fatal("the late SYN did not install a new session")
	}
	if tcpSessionClosed(nat, reused) {
		t.Fatal("the replacement session inherited the closed state")
	}

	// A late data packet on the old port must not resurrect it either.
	if nat.LookupBack(port, header.TCPFlagAck) != nil {
		t.Fatal("a late data packet found the released mapping")
	}
}

func TestTCPNatSweepDoesNotResurrectOrDoubleRelease(t *testing.T) {
	source, destination := tcpNatTestAddrs()
	nat := newTCPNatWithTimeout(t, time.Hour)

	ports := make([]uint16, 32)
	for index := range ports {
		ports[index] = nat.Lookup(source, netip.AddrPortFrom(destination.Addr(), uint16(40000+index)), header.TCPFlagSyn)
	}
	for index, port := range ports[:16] {
		nat.Lookup(source, netip.AddrPortFrom(destination.Addr(), uint16(40000+index)), header.TCPFlagFin)
		nat.LookupBack(port, header.TCPFlagFin)
		ageTCPSession(nat, port, tcpClosingTimeout+time.Second)
	}

	var wait sync.WaitGroup
	wait.Add(3)
	go func() {
		defer wait.Done()
		for range 200 {
			nat.checkTimeout()
		}
	}()
	go func() {
		defer wait.Done()
		for index := range 200 {
			port := ports[index%len(ports)]
			nat.LookupBack(port, header.TCPFlagAck)
		}
	}()
	go func() {
		defer wait.Done()
		for index := range 200 {
			nat.Lookup(source, netip.AddrPortFrom(destination.Addr(), uint16(50000+index)), header.TCPFlagSyn)
		}
	}()
	wait.Wait()

	// Every remaining mapping must be indexed both ways exactly once; a double delete or a
	// resurrection shows up as a count mismatch.
	nat.portAccess.RLock()
	portCount := len(nat.portMap)
	portSnapshot := make(map[uint16]tcpNatKey, portCount)
	for port, session := range nat.portMap {
		session.Lock()
		portSnapshot[port] = tcpNatKey{Source: session.Source, Destination: session.Destination}
		session.Unlock()
	}
	nat.portAccess.RUnlock()
	nat.addrAccess.RLock()
	addrCount := len(nat.addrMap)
	for key, port := range nat.addrMap {
		if mapped, loaded := portSnapshot[port]; !loaded || mapped != key {
			nat.addrAccess.RUnlock()
			t.Fatalf("addrMap[%v] = %d has no matching session", key, port)
		}
	}
	nat.addrAccess.RUnlock()
	if portCount != addrCount {
		t.Fatalf("portMap has %d entries but addrMap has %d", portCount, addrCount)
	}
}

// TestTCPNatRebuildsItsMapAfterASessionBurstExpires pins the upstream fix (SagerNet/sing-tun
// 593170afb231): deleting every entry leaves the Go map's buckets allocated, so a NAT that once held
// thousands of sessions kept that memory for the life of the process. The fix tracks the peak and
// rebuilds both maps once they have drained to a quarter of it, while live sessions may remain.
//
// The observable is the map identity: with the old code the same map objects remain (emptied but
// still holding their buckets), with the fix they are replaced. A first Lookup after the shrink has
// to allocate into the new map, so the behaviour is checked too, not only the pointer.
func TestTCPNatRebuildsItsMapAfterASessionBurstExpires(t *testing.T) {
	// 300 is above the upstream threshold (tcpNatShrinkThreshold = 256). The old tree has no
	// threshold at all, which is why the literal is used here: the test has to compile against both
	// trees so the red run measures the missing reclaim, not a missing identifier.
	const sessions = 300
	nat := newTCPNatWithTimeout(t, 20*time.Millisecond)
	destination := netip.MustParseAddrPort("93.184.216.34:443")
	for index := range sessions {
		source := netip.AddrPortFrom(netip.MustParseAddr("10.0.0.2"), uint16(40000+index))
		if port := nat.Lookup(source, destination, header.TCPFlagSyn); port == 0 {
			t.Fatalf("session %d was not given a NAT port", index)
		}
	}
	nat.portAccess.RLock()
	portMapBefore := fmt.Sprintf("%p", nat.portMap)
	peakEntries := len(nat.portMap)
	nat.portAccess.RUnlock()
	nat.addrAccess.RLock()
	addrMapBefore := fmt.Sprintf("%p", nat.addrMap)
	nat.addrAccess.RUnlock()
	if peakEntries != sessions {
		t.Fatalf("the burst left %d sessions, want %d", peakEntries, sessions)
	}

	deadline := time.Now().Add(5 * time.Second)
	for {
		nat.portAccess.RLock()
		portEntries := len(nat.portMap)
		nat.portAccess.RUnlock()
		nat.addrAccess.RLock()
		addrEntries := len(nat.addrMap)
		nat.addrAccess.RUnlock()
		if portEntries == 0 && addrEntries == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the sweep left %d sessions and %d addresses after %v", portEntries, addrEntries, 5*time.Second)
		}
		time.Sleep(10 * time.Millisecond)
	}

	nat.portAccess.RLock()
	portMapAfter := fmt.Sprintf("%p", nat.portMap)
	nat.portAccess.RUnlock()
	nat.addrAccess.RLock()
	addrMapAfter := fmt.Sprintf("%p", nat.addrMap)
	nat.addrAccess.RUnlock()
	if portMapAfter == portMapBefore || addrMapAfter == addrMapBefore {
		t.Fatalf("the empty NAT kept its map objects (port %s -> %s, addr %s -> %s): the buckets of a %d-session burst are still resident",
			portMapBefore, portMapAfter, addrMapBefore, addrMapAfter, sessions)
	}

	// The rebuilt map has to work: a new four-tuple gets a port, and the reverse lookup finds it.
	source := netip.MustParseAddrPort("10.0.0.3:40000")
	port := nat.Lookup(source, destination, header.TCPFlagSyn)
	if port == 0 {
		t.Fatal("the rebuilt NAT did not allocate a port for a new session")
	}
	if nat.LookupBack(port, header.TCPFlagAck) == nil {
		t.Fatal("the rebuilt NAT lost the new session's reverse path")
	}
}

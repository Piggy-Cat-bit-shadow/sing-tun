package tun

import (
	"context"
	"net/netip"
	"sync"
	"time"

	"github.com/sagernet/sing-tun/gtcpip/header"
)

type TCPNat struct {
	timeout    time.Duration
	portIndex  uint16
	portAccess sync.RWMutex
	addrAccess sync.RWMutex
	addrMap    map[tcpNatKey]uint16
	portMap    map[uint16]*TCPSession
	peakSize   int
	stop       chan struct{}
	done       chan struct{}
	closeOnce  sync.Once
}

type tcpNatKey struct {
	Source      netip.AddrPort
	Destination netip.AddrPort
}

type TCPSession struct {
	sync.Mutex
	Source      netip.AddrPort
	Destination netip.AddrPort
	LastActive  time.Time
	finForward  bool
	finReverse  bool
	closed      bool
}

func NewNat(ctx context.Context, timeout time.Duration) *TCPNat {
	natMap := &TCPNat{
		timeout:   timeout,
		portIndex: 10000,
		addrMap:   make(map[tcpNatKey]uint16),
		portMap:   make(map[uint16]*TCPSession),
		stop:      make(chan struct{}),
		done:      make(chan struct{}),
	}
	go natMap.loopCheckTimeout(ctx)
	return natMap
}

// Close stops the idle sweep. The stack owns one TCP NAT per family and closes both with its
// listeners, so tearing a generation down does not leave the sweep ticker sleeping on a context
// its owner may keep alive for the lifetime of the process. Close is idempotent and nil-safe.
func (n *TCPNat) Close() error {
	if n == nil || n.stop == nil {
		return nil
	}
	n.closeOnce.Do(func() { close(n.stop) })
	if n.done != nil {
		<-n.done
	}
	return nil
}

func (n *TCPNat) loopCheckTimeout(ctx context.Context) {
	if n.done != nil {
		defer close(n.done)
	}
	ticker := time.NewTicker(min(n.timeout, flowSweepInterval))
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			n.checkTimeout()
		case <-n.stop:
			return
		case <-ctx.Done():
			return
		}
	}
}

func (n *TCPNat) checkTimeout() {
	now := time.Now()
	type expiredSession struct {
		port    uint16
		session *TCPSession
	}
	var expired []expiredSession
	n.portAccess.RLock()
	for natPort, session := range n.portMap {
		session.Lock()
		timedOut := n.expiredLocked(session, now)
		session.Unlock()
		if timedOut {
			expired = append(expired, expiredSession{port: natPort, session: session})
		}
	}
	n.portAccess.RUnlock()
	if len(expired) == 0 {
		return
	}
	n.addrAccess.Lock()
	n.portAccess.Lock()
	for _, e := range expired {
		e.session.Lock()
		if n.portMap[e.port] == e.session && n.expiredLocked(e.session, now) {
			delete(n.addrMap, tcpNatKey{Source: e.session.Source, Destination: e.session.Destination})
			delete(n.portMap, e.port)
		}
		e.session.Unlock()
	}
	if n.peakSize > mapShrinkThreshold && len(n.portMap) <= n.peakSize/mapShrinkRatio {
		addrMap := make(map[tcpNatKey]uint16, len(n.addrMap))
		for key, port := range n.addrMap {
			addrMap[key] = port
		}
		portMap := make(map[uint16]*TCPSession, len(n.portMap))
		for port, session := range n.portMap {
			portMap[port] = session
		}
		n.addrMap = addrMap
		n.portMap = portMap
		n.peakSize = len(portMap)
	}
	n.portAccess.Unlock()
	n.addrAccess.Unlock()
}

func (n *TCPNat) expiredLocked(session *TCPSession, now time.Time) bool {
	if session.closed {
		return now.Sub(session.LastActive) > tcpClosingTimeout
	}
	return now.Sub(session.LastActive) > n.timeout
}

func (n *TCPNat) LookupBack(port uint16, flags header.TCPFlags) *TCPSession {
	n.portAccess.RLock()
	session := n.portMap[port]
	if session != nil {
		session.observe(flags, true)
	}
	n.portAccess.RUnlock()
	return session
}

func (s *TCPSession) observe(flags header.TCPFlags, reverse bool) bool {
	s.Lock()
	defer s.Unlock()
	if s.closed && !reverse && flags&header.TCPFlagSyn != 0 && flags&header.TCPFlagAck == 0 {
		return false
	}
	if flags&header.TCPFlagRst != 0 {
		s.closed = true
	} else if flags&header.TCPFlagFin != 0 {
		if reverse {
			s.finReverse = true
		} else {
			s.finForward = true
		}
		s.closed = s.finForward && s.finReverse
	} else if time.Since(s.LastActive) <= time.Second {
		return true
	}
	s.LastActive = time.Now()
	return true
}

func (n *TCPNat) Lookup(source netip.AddrPort, destination netip.AddrPort, flags header.TCPFlags) uint16 {
	key := tcpNatKey{Source: source, Destination: destination}
	// addrMap and portMap are two halves of one mapping. The sweeper deletes both and the next
	// Lookup may then hand the old port to a different flow, so the address lookup and the session
	// lookup that decides whether the mapping is still valid must be one critical section. Earlier
	// the fast path released addrAccess before taking portAccess; a sweep and port reuse in that
	// window let the old flow's packet be rewritten onto the new flow's session.
	n.addrAccess.RLock()
	port, loaded := n.addrMap[key]
	if loaded && n.observeSession(port, flags) {
		n.addrAccess.RUnlock()
		return port
	}
	n.addrAccess.RUnlock()
	n.addrAccess.Lock()
	defer n.addrAccess.Unlock()
	port, loaded = n.addrMap[key]
	if loaded && n.observeSession(port, flags) {
		return port
	}
	n.portAccess.Lock()
	defer n.portAccess.Unlock()
	nextPort, ok := n.allocatePortLocked()
	if !ok {
		return 0
	}
	if loaded {
		delete(n.portMap, port)
	}
	n.portMap[nextPort] = &TCPSession{
		Source:      source,
		Destination: destination,
		LastActive:  time.Now(),
	}
	n.addrMap[key] = nextPort
	if len(n.portMap) > n.peakSize {
		n.peakSize = len(n.portMap)
	}
	return nextPort
}

// observeSession reports whether the session currently stored at port accepts flags. The caller
// holds addrAccess (read or write) for the whole call. Without it the sweeper could delete the
// mapping and another Lookup could install a replacement session at this port between the addrMap
// read that produced port and this lookup, associating the old flow with the new session.
func (n *TCPNat) observeSession(port uint16, flags header.TCPFlags) bool {
	n.portAccess.RLock()
	session := n.portMap[port]
	var accepted bool
	if session != nil {
		accepted = session.observe(flags, false)
	}
	n.portAccess.RUnlock()
	return accepted
}

func (n *TCPNat) allocatePortLocked() (uint16, bool) {
	for range 65535 - 10000 + 1 {
		nextPort := n.portIndex
		if nextPort == 0 {
			nextPort = 10000
			n.portIndex = 10001
		} else {
			n.portIndex++
		}
		if _, occupied := n.portMap[nextPort]; !occupied {
			return nextPort, true
		}
	}
	return 0, false
}

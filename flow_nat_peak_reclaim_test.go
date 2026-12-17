package tun

import (
	"fmt"
	"net/netip"
	"sort"
	"testing"
	"time"

	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/logger"
)

// These tests cover the peak-triggered table rebuilds added by upstream 72d5a0b and 9b1f375.
// A map keeps the bucket array it grew to after its entries are deleted, so draining to a quarter
// of the high-water mark rebuilds the map. Rebuilding must not lose a live flow, selector or
// mapping, and it must not happen during every delete once the peak is near the threshold.

func TestPortNATShardReclaimsFlowMapAfterPeak(t *testing.T) {
	nat := acquirePortNAT(&rangePort{count: 1})
	t.Cleanup(func() { releasePortNAT(nat) })
	// Keep every synthetic key in one shard so the test can inspect one peak deterministically.
	nat.shardMask = 0
	shard := &nat.shards[0]

	const peak = mapShrinkThreshold + mapShrinkRatio*16
	const keep = peak / mapShrinkRatio
	destination := netip.MustParseAddrPort("93.184.216.34:53")
	keys := make([]flowKey, 0, peak)
	flows := make([]*forwardFlow, 0, peak)
	for index := range peak {
		key := flowKey{
			protocol:    uint8(header.UDPProtocolNumber),
			source:      netip.AddrPortFrom(netip.MustParseAddr("10.0.0.1"), uint16(10000+index)),
			destination: destination,
		}
		flow := &forwardFlow{}
		if !nat.insertIfAbsent(key, flow) {
			t.Fatalf("insertion %d was refused", index)
		}
		keys = append(keys, key)
		flows = append(flows, flow)
	}
	if len(shard.flows) != peak || shard.peak != peak {
		t.Fatalf("after the burst: entries=%d peak=%d, want %d", len(shard.flows), shard.peak, peak)
	}
	before := fmt.Sprintf("%p", shard.flows)

	// The last delete above the quarter watermark must not rebuild the map.
	for index := range peak - keep - 1 {
		nat.delete(keys[index], flows[index])
	}
	if got := len(shard.flows); got != keep+1 {
		t.Fatalf("entries before the watermark = %d, want %d", got, keep+1)
	}
	if fmt.Sprintf("%p", shard.flows) != before {
		t.Fatal("the flow map was rebuilt before it reached a quarter of its peak")
	}

	// This delete reaches exactly peak/mapShrinkRatio and must hand the bucket array back.
	nat.delete(keys[peak-keep-1], flows[peak-keep-1])
	if got := len(shard.flows); got != keep {
		t.Fatalf("entries after reaching the watermark = %d, want %d", got, keep)
	}
	if fmt.Sprintf("%p", shard.flows) == before {
		t.Fatal("the drained flow map was not rebuilt at a quarter of its peak")
	}
	if shard.peak != keep {
		t.Fatalf("peak after rebuild = %d, want %d", shard.peak, keep)
	}
	for index := peak - keep; index < peak; index++ {
		got, loaded := shard.flows[keys[index]]
		if !loaded || got != flows[index] {
			t.Fatalf("live flow %d was lost or replaced by the rebuild", index)
		}
	}
}

func TestPortNATReclaimsSelectorAndMappingMapsAfterPeak(t *testing.T) {
	const peak = mapShrinkThreshold + mapShrinkRatio*16
	const keep = peak / mapShrinkRatio
	port := &rangePort{count: uint16(peak)}
	nat := acquirePortNAT(port)
	t.Cleanup(func() { releasePortNAT(nat) })
	dispatcher := NewForwardDispatcher(nil, nil, logger.NOP(), UDPNatOptions{}, 0)
	portAddress := netip.MustParseAddr("192.0.2.1")
	server := netip.MustParseAddrPort("93.184.216.34:53")
	flows := make([]*forwardFlow, 0, peak)
	for index := range peak {
		client := netip.AddrPortFrom(netip.MustParseAddr("10.0.0.2"), uint16(40000+index))
		reservation, loaded := nat.reserve(dispatcher, uint8(header.UDPProtocolNumber), portAddress, client, server, "")
		if !loaded {
			t.Fatalf("reservation %d was refused", index)
		}
		flow := &forwardFlow{nat: nat}
		nat.publish(flow, reservation)
		flows = append(flows, flow)
	}

	nat.access.RLock()
	if len(nat.selectors) != peak || nat.selectorsPeak != peak {
		nat.access.RUnlock()
		t.Fatalf("after the burst: selectors=%d peak=%d, want %d", len(nat.selectors), nat.selectorsPeak, peak)
	}
	if len(nat.mappings) != peak || nat.mappingsPeak != peak {
		nat.access.RUnlock()
		t.Fatalf("after the burst: mappings=%d peak=%d, want %d", len(nat.mappings), nat.mappingsPeak, peak)
	}
	selectorsBefore := fmt.Sprintf("%p", nat.selectors)
	mappingsBefore := fmt.Sprintf("%p", nat.mappings)
	nat.access.RUnlock()

	for index := range peak - keep - 1 {
		nat.release(flows[index])
	}
	nat.access.RLock()
	if fmt.Sprintf("%p", nat.selectors) != selectorsBefore || fmt.Sprintf("%p", nat.mappings) != mappingsBefore {
		nat.access.RUnlock()
		t.Fatal("a NAT table was rebuilt before it reached a quarter of its peak")
	}
	nat.access.RUnlock()

	// This release reaches keep entries in both tables and must rebuild them.
	nat.release(flows[peak-keep-1])
	nat.access.RLock()
	if len(nat.selectors) != keep || nat.selectorsPeak != keep {
		nat.access.RUnlock()
		t.Fatalf("at the watermark: selectors=%d peak=%d, want %d", len(nat.selectors), nat.selectorsPeak, keep)
	}
	if len(nat.mappings) != keep || nat.mappingsPeak != keep {
		nat.access.RUnlock()
		t.Fatalf("at the watermark: mappings=%d peak=%d, want %d", len(nat.mappings), nat.mappingsPeak, keep)
	}
	if fmt.Sprintf("%p", nat.selectors) == selectorsBefore {
		nat.access.RUnlock()
		t.Fatal("the drained selector map was not rebuilt")
	}
	if fmt.Sprintf("%p", nat.mappings) == mappingsBefore {
		nat.access.RUnlock()
		t.Fatal("the drained mapping map was not rebuilt")
	}
	for index := peak - keep; index < peak; index++ {
		flow := flows[index]
		entry := nat.selectors[flow.selectorKey]
		if entry == nil || entry.references != 1 || entry.mapping != flow.mapping {
			nat.access.RUnlock()
			t.Fatalf("live selector for flow %d was lost or changed by the rebuild", index)
		}
		if existing := nat.mappings[flow.mapping.key]; existing != flow.mapping {
			nat.access.RUnlock()
			t.Fatalf("live mapping for flow %d was lost or changed by the rebuild", index)
		}
	}
	nat.access.RUnlock()
	for index := peak - keep; index < peak; index++ {
		if got := nat.lookup(flows[index].reverseKey); got != flows[index] {
			t.Fatalf("live reverse flow %d was lost by the rebuild", index)
		}
	}
}

func TestTCPNatRebuildsBothMapsWhileLiveSessionsRemain(t *testing.T) {
	const sessions = mapShrinkThreshold + mapShrinkRatio*16
	const keep = sessions / mapShrinkRatio
	nat := newTCPNatWithTimeout(t, time.Hour)
	destination := netip.MustParseAddrPort("93.184.216.34:443")
	for index := range sessions {
		source := netip.AddrPortFrom(netip.MustParseAddr("10.0.0.2"), uint16(40000+index))
		if port := nat.Lookup(source, destination, header.TCPFlagSyn); port == 0 {
			t.Fatalf("session %d was not given a NAT port", index)
		}
	}

	nat.portAccess.RLock()
	portMapBefore := fmt.Sprintf("%p", nat.portMap)
	ports := make([]uint16, 0, len(nat.portMap))
	for port := range nat.portMap {
		ports = append(ports, port)
	}
	nat.portAccess.RUnlock()
	sort.Slice(ports, func(i, j int) bool { return ports[i] < ports[j] })
	if len(ports) != sessions {
		t.Fatalf("the burst left %d sessions, want %d", len(ports), sessions)
	}
	nat.addrAccess.RLock()
	addrMapBefore := fmt.Sprintf("%p", nat.addrMap)
	if len(nat.addrMap) != sessions {
		nat.addrAccess.RUnlock()
		t.Fatalf("the burst left %d addresses, want %d", len(nat.addrMap), sessions)
	}
	nat.addrAccess.RUnlock()

	// Expire more than three quarters of the sessions, leaving live entries in both maps.
	expired := ports[:sessions-keep]
	old := time.Now().Add(-2 * time.Hour)
	for _, port := range expired {
		nat.portAccess.RLock()
		session := nat.portMap[port]
		nat.portAccess.RUnlock()
		session.Lock()
		session.LastActive = old
		session.Unlock()
	}
	nat.checkTimeout()

	nat.portAccess.RLock()
	portMapAfter := fmt.Sprintf("%p", nat.portMap)
	remainingPorts := len(nat.portMap)
	peakSize := nat.peakSize
	nat.portAccess.RUnlock()
	nat.addrAccess.RLock()
	addrMapAfter := fmt.Sprintf("%p", nat.addrMap)
	remainingAddresses := len(nat.addrMap)
	nat.addrAccess.RUnlock()
	if remainingPorts != keep || remainingAddresses != keep {
		t.Fatalf("the sweep left %d sessions and %d addresses, want %d of each", remainingPorts, remainingAddresses, keep)
	}
	if portMapAfter == portMapBefore || addrMapAfter == addrMapBefore {
		t.Fatalf("the partly drained NAT kept its map objects (port %s -> %s, addr %s -> %s)",
			portMapBefore, portMapAfter, addrMapBefore, addrMapAfter)
	}
	if peakSize != keep {
		t.Fatalf("peak after rebuild = %d, want %d", peakSize, keep)
	}
	for _, port := range expired {
		if got := nat.LookupBack(port, header.TCPFlagAck); got != nil {
			t.Fatalf("expired port %d still resolves after the rebuild", port)
		}
	}
	for _, port := range ports[sessions-keep:] {
		if got := nat.LookupBack(port, header.TCPFlagAck); got == nil {
			t.Fatalf("live port %d was lost by the rebuild", port)
		}
	}
}

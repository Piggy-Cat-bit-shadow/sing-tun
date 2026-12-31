package tun

import (
	"context"
	"encoding/binary"
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// heldQueueHandler lets the session exist and holds its consumer until release, so the
// real getOrCreate/enqueue path can be filled deterministically to its configured cap.
type heldQueueHandler struct {
	release   chan struct{}
	started   atomic.Int64
	delivered atomic.Int64
	conns     chan *UDPNatConn
	access    sync.Mutex
	order     []uint32
}

func newHeldQueueHandler() *heldQueueHandler {
	return &heldQueueHandler{release: make(chan struct{}), conns: make(chan *UDPNatConn, 4096)}
}

func (h *heldQueueHandler) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	session, _ := conn.(*UDPNatConn)
	h.conns <- session
	h.started.Add(1)
	go func() {
		defer func() {
			if onClose != nil {
				onClose(nil)
			}
		}()
		<-h.release
		buffer := buf.NewSize(64 * 1024)
		defer buffer.Release()
		for {
			_, err := conn.ReadPacket(buffer)
			if err != nil {
				return
			}
			if buffer.Len() >= 4 {
				payload := append([]byte(nil), buffer.Bytes()...)
				h.access.Lock()
				h.order = append(h.order, binary.BigEndian.Uint32(payload[:4]))
				h.access.Unlock()
			}
			h.delivered.Add(1)
			buffer.Reset()
		}
	}()
}

// autoReadHandler consumes immediately and records session pointers; used for race and
// sparse-session resource tests where ordering is not the assertion.
type autoReadHandler struct {
	started   atomic.Int64
	delivered atomic.Int64
	conns     chan *UDPNatConn
	wg        sync.WaitGroup
}

func newAutoReadHandler() *autoReadHandler {
	return &autoReadHandler{conns: make(chan *UDPNatConn, 4096)}
}

func (h *autoReadHandler) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	session, _ := conn.(*UDPNatConn)
	h.conns <- session
	h.started.Add(1)
	h.wg.Add(1)
	go func() {
		defer h.wg.Done()
		defer func() {
			if onClose != nil {
				onClose(nil)
			}
		}()
		buffer := buf.NewSize(64 * 1024)
		defer buffer.Release()
		for {
			_, err := conn.ReadPacket(buffer)
			if err != nil {
				return
			}
			h.delivered.Add(1)
			buffer.Reset()
		}
	}()
}

func newCapacityTestNAT(t *testing.T, packetCapacity int, perSessionBytes, sharedBytes int, maxSize uint32, handler N.UDPConnectionHandlerEx) *UDPNat {
	t.Helper()
	if maxSize == 0 {
		maxSize = 64
	}
	upstream := &natStressUpstream{}
	nat := NewUDPNat(UDPNatOptions{
		Handler: handler,
		Prepare: func(source M.Socksaddr, destination M.Socksaddr, userData any) (bool, context.Context, N.PacketWriter, N.CloseHandlerFunc) {
			return true, context.Background(), upstream, func(error) {}
		},
		Timeout:             time.Minute,
		Mapping:             NATMappingEndpointIndependent,
		Filtering:           NATFilteringEndpointIndependent,
		MaxSize:             maxSize,
		MaxBytesPerSession:  perSessionBytes,
		MaxBytes:            sharedBytes,
		PacketQueueCapacity: packetCapacity,
	})
	if err := nat.Start(); err != nil {
		t.Fatalf("start the NAT: %v", err)
	}
	t.Cleanup(func() { _ = nat.Close() })
	return nat
}

func sendOrderedSizedPacket(nat *UDPNat, sourcePort uint16, seq uint32, size int) {
	payload := make([]byte, size)
	binary.BigEndian.PutUint32(payload[:4], seq)
	source := M.SocksaddrFrom(netip.MustParseAddr("192.0.2.10"), sourcePort)
	nat.NewPacket([][]byte{payload}, source, M.ParseSocksaddr("203.0.113.21:443"), nil)
}

func waitCapacity(t *testing.T, what string, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !condition() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestNewGoPropagatesUDPNatPacketQueueCapacity(t *testing.T) {
	for _, configured := range []int{0, 128, 512} {
		stack, err := NewGo(StackOptions{
			Context:                   context.Background(),
			UDPTimeout:                time.Minute,
			UDPNATMax:                 64,
			UDPNatPacketQueueCapacity: configured,
		})
		if err != nil {
			t.Fatalf("construct Go stack with capacity %d: %v", configured, err)
		}
		if got := stack.udpNATOptions.PacketQueueCapacity; got != configured {
			t.Fatalf("NewGo propagated capacity %d, want %d", got, configured)
		}
		nat := NewUDPNat(stack.udpNATOptions)
		want := configured
		if want == 0 {
			want = DefaultUDPNatPacketQueueCapacity
		}
		if got := nat.packetQueueCapacity; got != want {
			t.Fatalf("resolved Go stack capacity %d, want %d", got, want)
		}
	}
}

func TestUDPNatPacketQueueCapacity512BoundaryAndOrdering(t *testing.T) {
	handler := newHeldQueueHandler()
	nat := newCapacityTestNAT(t, 512, 0, 0, 64, handler)
	droppedPacketsBefore := UDPNatDroppedPackets()
	droppedBytesBefore := UDPNatDroppedBytes()
	for i := 0; i < 512; i++ {
		sendOrderedSizedPacket(nat, 45001, uint32(i), 16)
	}
	waitCapacity(t, "the held session to exist", func() bool { return handler.started.Load() == 1 })
	session := <-handler.conns
	if session == nil {
		t.Fatal("getOrCreate did not construct a UDPNatConn")
	}
	if nat.packetQueueCapacity != 512 || cap(session.packetChan) != 512 {
		t.Fatalf("configured capacity not applied: service=%d channel=%d", nat.packetQueueCapacity, cap(session.packetChan))
	}
	if got := len(session.packetChan); got != 512 {
		t.Fatalf("queued %d packets, want 512", got)
	}
	if got := nat.QueuedBytes(); got != 512*16 {
		t.Fatalf("queued bytes %d, want %d", got, 512*16)
	}
	sendOrderedSizedPacket(nat, 45001, 512, 16)
	if got := UDPNatDroppedPackets() - droppedPacketsBefore; got != 1 {
		t.Fatalf("queue-full dropped packets = %d, want 1", got)
	}
	if got := UDPNatDroppedBytes() - droppedBytesBefore; got != 16 {
		t.Fatalf("queue-full dropped bytes = %d, want 16", got)
	}
	if got := len(session.packetChan); got != 512 {
		t.Fatalf("a full queue changed length to %d, want 512", got)
	}
	if got := nat.QueuedBytes(); got != 512*16 {
		t.Fatalf("queue-full drop changed reserved bytes to %d", got)
	}
	close(handler.release)
	waitCapacity(t, "the 512 queued packets to drain in order", func() bool {
		return handler.delivered.Load() == 512 && nat.QueuedBytes() == 0 && len(session.packetChan) == 0
	})
	handler.access.Lock()
	order := append([]uint32(nil), handler.order...)
	handler.access.Unlock()
	if len(order) != 512 {
		t.Fatalf("delivered order length %d, want 512", len(order))
	}
	for i, seq := range order {
		if seq != uint32(i) {
			t.Fatalf("delivery order[%d] = %d, want %d", i, seq, i)
		}
	}
	if gotP, gotB := UDPNatDroppedPackets()-droppedPacketsBefore, UDPNatDroppedBytes()-droppedBytesBefore; gotP != 1 || gotB != 16 {
		t.Fatalf("drain changed drop conservation: packets=%d bytes=%d, want 1/16", gotP, gotB)
	}
}

func TestUDPNatPacketQueueCapacityDefault64AndExplicit128(t *testing.T) {
	for _, test := range []struct {
		name     string
		capacity int
		want     int
	}{{"zero-default", 0, DefaultUDPNatPacketQueueCapacity}, {"explicit-64", 64, 64}, {"explicit-128", 128, 128}} {
		t.Run(test.name, func(t *testing.T) {
			handler := newHeldQueueHandler()
			nat := newCapacityTestNAT(t, test.capacity, 0, 0, 64, handler)
			if nat.packetQueueCapacity != test.want {
				t.Fatalf("service capacity %d, want %d", nat.packetQueueCapacity, test.want)
			}
			beforeP, beforeB := UDPNatDroppedPackets(), UDPNatDroppedBytes()
			for i := 0; i < test.want; i++ {
				sendOrderedSizedPacket(nat, 45001, uint32(i), 24)
			}
			waitCapacity(t, "held session", func() bool { return handler.started.Load() == 1 })
			session := <-handler.conns
			if cap(session.packetChan) != test.want || len(session.packetChan) != test.want {
				t.Fatalf("channel cap/len = %d/%d, want %d/%d", cap(session.packetChan), len(session.packetChan), test.want, test.want)
			}
			sendOrderedSizedPacket(nat, 45001, uint32(test.want), 24)
			if got := UDPNatDroppedPackets() - beforeP; got != 1 {
				t.Fatalf("full-channel drops = %d, want 1", got)
			}
			if got := UDPNatDroppedBytes() - beforeB; got != 24 {
				t.Fatalf("full-channel drop bytes = %d, want 24", got)
			}
			close(handler.release)
			waitCapacity(t, "configured queue to drain", func() bool {
				return handler.delivered.Load() == int64(test.want) && nat.QueuedBytes() == 0
			})
		})
	}
}

func TestUDPNatPacketQueueCapacity512ByteCapsStillApply(t *testing.T) {
	t.Run("per-session-byte-cap", func(t *testing.T) {
		handler := newHeldQueueHandler()
		nat := newCapacityTestNAT(t, 512, 2000, 1<<20, 64, handler)
		beforeP, beforeB := UDPNatDroppedPackets(), UDPNatDroppedBytes()
		sendOrderedSizedPacket(nat, 45001, 0, 1000)
		sendOrderedSizedPacket(nat, 45001, 1, 1000)
		waitCapacity(t, "byte-capped session", func() bool { return handler.started.Load() == 1 })
		session := <-handler.conns
		sendOrderedSizedPacket(nat, 45001, 2, 1000)
		if cap(session.packetChan) != 512 || len(session.packetChan) != 2 {
			t.Fatalf("byte-capped queue cap/len = %d/%d, want 512/2", cap(session.packetChan), len(session.packetChan))
		}
		if gotP, gotB := UDPNatDroppedPackets()-beforeP, UDPNatDroppedBytes()-beforeB; gotP != 1 || gotB != 1000 {
			t.Fatalf("per-session byte-cap drops = %d/%d, want 1/1000", gotP, gotB)
		}
		if got := nat.QueuedBytes(); got != 2000 {
			t.Fatalf("queued bytes = %d, want 2000", got)
		}
		close(handler.release)
		waitCapacity(t, "per-session byte-capped queue to drain", func() bool {
			return handler.delivered.Load() == 2 && nat.QueuedBytes() == 0
		})
	})

	t.Run("shared-byte-cap-across-sessions", func(t *testing.T) {
		handler := newHeldQueueHandler()
		nat := newCapacityTestNAT(t, 512, 1<<20, 1000, 64, handler)
		beforeP, beforeB := UDPNatDroppedPackets(), UDPNatDroppedBytes()
		sendOrderedSizedPacket(nat, 45001, 0, 1000)
		waitCapacity(t, "first held session", func() bool { return handler.started.Load() == 1 })
		first := <-handler.conns
		sendOrderedSizedPacket(nat, 45001, 1, 1000)
		sendOrderedSizedPacket(nat, 45002, 0, 1000)
		waitCapacity(t, "second held session", func() bool { return handler.started.Load() == 2 })
		second := <-handler.conns
		if cap(first.packetChan) != 512 || cap(second.packetChan) != 512 {
			t.Fatalf("configured channels lost under shared cap: %d/%d", cap(first.packetChan), cap(second.packetChan))
		}
		if len(first.packetChan) != 1 || len(second.packetChan) != 0 {
			t.Fatalf("shared-cap queue lengths = %d/%d, want 1/0", len(first.packetChan), len(second.packetChan))
		}
		if gotP, gotB := UDPNatDroppedPackets()-beforeP, UDPNatDroppedBytes()-beforeB; gotP != 2 || gotB != 2000 {
			t.Fatalf("shared byte-cap drops = %d/%d, want 2/2000", gotP, gotB)
		}
		if got := nat.QueuedBytes(); got != 1000 {
			t.Fatalf("shared queued bytes = %d, want 1000", got)
		}
		close(handler.release)
		waitCapacity(t, "shared byte-capped queue to drain", func() bool {
			return handler.delivered.Load() == 1 && nat.QueuedBytes() == 0
		})
	})
}

func TestUDPNatPacketQueueCapacity512ConcurrentEnqueueReadCloseEvict(t *testing.T) {
	handler := newAutoReadHandler()
	nat := newCapacityTestNAT(t, 512, 0, 0, 4, handler)
	doneWriters := make(chan struct{})
	go func() {
		for {
			select {
			case session := <-handler.conns:
				_ = session.Close()
			case <-doneWriters:
				return
			}
		}
	}()
	var writers sync.WaitGroup
	for worker := 0; worker < 8; worker++ {
		writers.Add(1)
		go func(base uint32) {
			defer writers.Done()
			for i := 0; i < 250; i++ {
				sendOrderedSizedPacket(nat, uint16(46000+base+uint32(i%5)), base+uint32(i), 32+(i%4)*64)
				if i%13 == 0 {
					runtime.Gosched()
				}
			}
		}(uint32(worker * 1000))
	}
	writers.Wait()
	close(doneWriters)
	_ = nat.Close()
	waitCapacity(t, "configured-capacity race test cleanup", func() bool {
		return nat.cache.Len() == 0 && nat.QueuedBytes() == 0
	})
	waitCapacity(t, "auto-read handler goroutines to exit", func() bool {
		done := make(chan struct{})
		go func() { handler.wg.Wait(); close(done) }()
		select {
		case <-done:
			return true
		case <-time.After(20 * time.Millisecond):
			return false
		}
	})
}

func TestUDPNatPacketQueueCapacity512CloseReleasesQueued(t *testing.T) {
	handler := newHeldQueueHandler()
	nat := newCapacityTestNAT(t, 512, 0, 0, 64, handler)
	beforeP, beforeB := UDPNatDroppedPackets(), UDPNatDroppedBytes()
	const queuedPackets = 128
	const packetSize = 32
	for i := 0; i < queuedPackets; i++ {
		sendOrderedSizedPacket(nat, 45001, uint32(i), packetSize)
	}
	waitCapacity(t, "the session with queued data", func() bool { return handler.started.Load() == 1 })
	session := <-handler.conns
	if cap(session.packetChan) != 512 || len(session.packetChan) != queuedPackets {
		t.Fatalf("pre-close queue cap/len = %d/%d, want 512/%d", cap(session.packetChan), len(session.packetChan), queuedPackets)
	}
	if got := nat.QueuedBytes(); got != queuedPackets*packetSize {
		t.Fatalf("pre-close queued bytes = %d, want %d", got, queuedPackets*packetSize)
	}
	if err := nat.Close(); err != nil {
		t.Fatalf("close configured-capacity NAT: %v", err)
	}
	if got := nat.QueuedBytes(); got != 0 {
		t.Fatalf("queued bytes after close = %d, want 0", got)
	}
	if got := len(session.packetChan); got != 0 {
		t.Fatalf("queued channel length after close = %d, want 0", got)
	}
	if gotP, gotB := UDPNatDroppedPackets()-beforeP, UDPNatDroppedBytes()-beforeB; gotP != queuedPackets || gotB != queuedPackets*packetSize {
		t.Fatalf("close-accounted drops = %d/%d, want %d/%d", gotP, gotB, queuedPackets, queuedPackets*packetSize)
	}
	if err := nat.Close(); err != nil {
		t.Fatalf("second close: %v", err)
	}
	if gotP, gotB := UDPNatDroppedPackets()-beforeP, UDPNatDroppedBytes()-beforeB; gotP != queuedPackets || gotB != queuedPackets*packetSize {
		t.Fatalf("second close double-accounted drops: %d/%d", gotP, gotB)
	}
	close(handler.release)
}

func TestUDPNatPacketQueueCapacitySparseSessionMemoryAndClose(t *testing.T) {
	const sessionCount = 1500
	measure := func(capacity int) (slots int, liveHeapDelta int64, afterCloseHeapDelta int64, cacheAfter int, queuedAfterClose int) {
		handler := newAutoReadHandler()
		runtime.GC()
		var before runtime.MemStats
		runtime.ReadMemStats(&before)
		nat := newCapacityTestNAT(t, capacity, 0, 0, sessionCount+16, handler)
		for i := 0; i < sessionCount; i++ {
			sendOrderedSizedPacket(nat, uint16(40000+i), uint32(i), 16)
		}
		waitCapacity(t, "all sparse sessions to be created", func() bool { return handler.started.Load() == sessionCount })
		sessions := make([]*UDPNatConn, 0, sessionCount)
		for i := 0; i < sessionCount; i++ {
			sessions = append(sessions, <-handler.conns)
		}
		for _, session := range sessions {
			slots += cap(session.packetChan)
		}
		runtime.GC()
		var live runtime.MemStats
		runtime.ReadMemStats(&live)
		liveHeapDelta = int64(live.HeapAlloc) - int64(before.HeapAlloc)
		_ = nat.Close()
		cacheAfter = nat.cache.Len()
		queuedAfterClose = nat.QueuedBytes()
		done := make(chan struct{})
		go func() { handler.wg.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("sparse-session handler goroutines did not exit")
		}
		runtime.GC()
		var after runtime.MemStats
		runtime.ReadMemStats(&after)
		afterCloseHeapDelta = int64(after.HeapAlloc) - int64(before.HeapAlloc)
		return
	}
	slots64, heap64, closed64, cache64, queued64 := measure(64)
	slots512, heap512, closed512, cache512, queued512 := measure(512)
	if slots64 != sessionCount*64 || slots512 != sessionCount*512 {
		t.Fatalf("sparse channel slots = %d/%d, want %d/%d", slots64, slots512, sessionCount*64, sessionCount*512)
	}
	if heap512 <= heap64 {
		t.Fatalf("configured 512-slot sessions did not show extra live heap: heap64=%d heap512=%d", heap64, heap512)
	}
	if cache64 != 0 || cache512 != 0 || queued64 != 0 || queued512 != 0 {
		t.Fatalf("close retained sparse sessions/bytes: cache %d/%d queued %d/%d", cache64, cache512, queued64, queued512)
	}
	if closed512 >= heap512 || closed64 >= heap64 {
		t.Fatalf("close did not return sparse heap: cap64 live/closed=%d/%d cap512 live/closed=%d/%d", heap64, closed64, heap512, closed512)
	}
	t.Logf("sparse sessions=%d channelSlots64=%d cap512=%d liveHeapDelta64=%d cap512=%d afterClose64=%d cap512=%d", sessionCount, slots64, slots512, heap64, heap512, closed64, closed512)
}

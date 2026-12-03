package tun

// T05 (可读等待与缓冲): the same workload, measured against the two read-wait strategies.
//
// The mechanism under test lives in GoConn.waitReadBufferLocked. The lane changed it from
// allocating the waiter's buf.Buffer BEFORE parking the reader - which let the engine hand the
// arriving payload straight into that buffer (the posted-target path in goEngine.deliverInOrder:
// one copy, no slab, but one live buffer per parked reader for as long as it waits) - to Hako's
// "wait readable, then allocate": park with a zero-length target, let the engine write the payload
// into the receive slab chain, and only allocate the buffer once data has actually arrived. The
// cost is one extra copy (slab -> buffer) on every wake; the gain is that an idle connection holds
// no read buffer at all.
//
// These tests drive a real Go stack over the in-memory device, so they need no TUN device and no
// privileges, and they compare three arms on one workload:
//
//   - readWaitControl: a pinned copy of the pre-change implementation (allocate, then park with the
//     buffer). It stays the control arm so the measurement keeps detecting the difference after the
//     production code has moved, and so a regression that quietly reintroduces the parked buffer is
//     attributed to the mechanism rather than to the harness.
//   - readWaitAfterReadable: the candidate, written exactly as it is in production, plus the
//     observations (parked buffer bytes, chain bytes at wake, copied-out bytes) production does not
//     carry.
//   - readWaitProduction: whatever GoConn.WaitReadBuffer does today; after T05 it must behave like
//     the candidate, which is what TestReadWaitHeldBytes asserts on this arm.
//
// The pinned copy is deliberately not refactored onto the production method: a control that
// follows the code under test measures nothing.

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"runtime"
	"runtime/metrics"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-tun/gtcpip/checksum"
	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const (
	readWaitMTU      = 1500
	readWaitMSS      = 1000
	readWaitServer   = "172.19.0.1:23456"
	readWaitClientIP = "172.19.0.2"
)

// ---------------------------------------------------------------------------------------------
// A userspace TCP peer over the in-memory device.
// ---------------------------------------------------------------------------------------------

type readWaitPeer struct {
	stack    *Go
	device   *MemoryTun
	outbound chan []byte
	accepted chan *GoConn
}

type readWaitHandler struct {
	accepted chan *GoConn
}

func (readWaitHandler) JudgeFlow(uint8, netip.AddrPort, netip.AddrPort, []byte) FlowVerdict {
	return FlowVerdict{Action: ActionAccept}
}

func (readWaitHandler) NewDNSPacket([]byte, M.Socksaddr, M.Socksaddr, N.PacketWriter) {}

func (h readWaitHandler) NewConnectionEx(_ context.Context, conn net.Conn, _ M.Socksaddr, _ M.Socksaddr, _ N.CloseHandlerFunc) {
	goConn, isGoConn := conn.(*GoConn)
	if !isGoConn {
		return
	}
	if err := goConn.HandshakeSuccess(); err != nil {
		return
	}
	h.accepted <- goConn
}

func (readWaitHandler) NewPacketConnectionEx(_ context.Context, conn N.PacketConn, _ M.Socksaddr, _ M.Socksaddr, _ N.CloseHandlerFunc) {
	_ = conn.Close()
}

func newReadWaitPeer(t *testing.T) *readWaitPeer {
	t.Helper()
	peer := &readWaitPeer{
		outbound: make(chan []byte, 16384),
		accepted: make(chan *GoConn, 128),
	}
	device := NewMemoryTun(MemoryTunOptions{MTU: readWaitMTU, Outbound: func(packets []*buf.Buffer) {
		for _, packet := range packets {
			select {
			case peer.outbound <- append([]byte(nil), packet.Bytes()...):
			default:
			}
		}
		buf.ReleaseMulti(packets)
	}})
	peer.device = device
	stack, err := NewGo(StackOptions{
		Context: context.Background(),
		Tun:     device,
		TunOptions: Options{
			Name:                      "read-wait",
			MTU:                       readWaitMTU,
			Inet4Address:              []netip.Prefix{netip.MustParsePrefix("172.19.0.1/30")},
			EXP_ExternalConfiguration: true,
			Logger:                    logger.NOP(),
		},
		Handler:     readWaitHandler{accepted: peer.accepted},
		Logger:      logger.NOP(),
		UDPTimeout:  time.Minute,
		ICMPTimeout: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = stack.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stack.Close() })
	peer.stack = stack
	return peer
}

// readWaitFlow is one established connection plus the peer-side sequence bookkeeping the test
// needs to keep speaking valid TCP.
type readWaitFlow struct {
	conn      *GoConn
	client    netip.AddrPort
	server    netip.AddrPort
	clientSeq uint32
}

func (p *readWaitPeer) establish(t *testing.T, clientPort uint16) *readWaitFlow {
	t.Helper()
	flow := &readWaitFlow{
		client: netip.AddrPortFrom(netip.MustParseAddr(readWaitClientIP), clientPort),
		server: netip.MustParseAddrPort(readWaitServer),
	}
	p.writePacket(t, readWaitTCPPacket(t, flow.client, flow.server, 1000, 0, header.TCPFlagSyn, 65535, nil))
	synAck := p.waitSynAck(t, 3*time.Second)
	p.writePacket(t, readWaitTCPPacket(t, flow.client, flow.server, 1001, synAck.SequenceNumber()+1, header.TCPFlagAck, 65535, nil))
	select {
	case conn := <-p.accepted:
		flow.conn = conn
	case <-time.After(3 * time.Second):
		t.Fatal("the handshake never reached the application")
	}
	flow.clientSeq = 1001
	return flow
}

func readWaitTCPPacket(t *testing.T, source netip.AddrPort, destination netip.AddrPort, seq uint32, ackNum uint32, flags header.TCPFlags, window uint16, payload []byte) []byte {
	t.Helper()
	packet := make([]byte, header.IPv4MinimumSize+header.TCPMinimumSize+len(payload))
	ipHeader := header.IPv4(packet)
	ipHeader.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(packet)),
		ID:          1,
		TTL:         64,
		Protocol:    uint8(header.TCPProtocolNumber),
		SrcAddr:     source.Addr(),
		DstAddr:     destination.Addr(),
	})
	ipHeader.SetChecksum(0)
	ipHeader.SetChecksum(^ipHeader.CalculateChecksum())
	tcpHeader := header.TCP(packet[header.IPv4MinimumSize:])
	tcpHeader.Encode(&header.TCPFields{
		SrcPort:    source.Port(),
		DstPort:    destination.Port(),
		SeqNum:     seq,
		AckNum:     ackNum,
		DataOffset: header.TCPMinimumSize,
		Flags:      flags,
		WindowSize: window,
	})
	copy(tcpHeader[header.TCPMinimumSize:], payload)
	pseudo := header.PseudoHeaderChecksum(header.TCPProtocolNumber, ipHeader.SourceAddressSlice(), ipHeader.DestinationAddressSlice(), uint16(len(tcpHeader)))
	tcpHeader.SetChecksum(0)
	tcpHeader.SetChecksum(^checksum.Checksum(tcpHeader, pseudo))
	return packet
}

func (p *readWaitPeer) writePacket(t *testing.T, packet []byte) {
	t.Helper()
	accepted, err := p.device.WritePackets([][]byte{packet})
	if err != nil || accepted != 1 {
		t.Fatalf("peer packet was not accepted: %d %v", accepted, err)
	}
}

func (p *readWaitPeer) waitSynAck(t *testing.T, timeout time.Duration) header.TCP {
	t.Helper()
	deadline := time.After(timeout)
	for {
		select {
		case packet := <-p.outbound:
			if len(packet) < header.IPv4MinimumSize {
				continue
			}
			ihl := int(header.IPv4(packet).HeaderLength())
			if len(packet) < ihl+header.TCPMinimumSize {
				continue
			}
			tcpHeader := header.TCP(packet[ihl:])
			if tcpHeader.Flags()&(header.TCPFlagSyn|header.TCPFlagAck) == header.TCPFlagSyn|header.TCPFlagAck {
				return tcpHeader
			}
		case <-deadline:
			t.Fatal("no SYN-ACK from the stack")
			return nil
		}
	}
}

// segmentPacket builds (but does not inject) one data segment, so a latency measurement can time
// the injection and the wake without charging the packet's construction to either arm.
func (f *readWaitFlow) segmentPacket(t *testing.T, payload []byte) []byte {
	t.Helper()
	packet := readWaitTCPPacket(t, f.client, f.server, f.clientSeq, f.conn.sendISN+1, header.TCPFlagAck|header.TCPFlagPsh, 65535, payload)
	f.clientSeq += uint32(len(payload))
	return packet
}

// sendSegment injects one data segment.
func (f *readWaitFlow) sendSegment(t *testing.T, peer *readWaitPeer, payload []byte) {
	t.Helper()
	peer.writePacket(t, f.segmentPacket(t, payload))
}

func (f *readWaitFlow) sendFin(t *testing.T, peer *readWaitPeer) {
	t.Helper()
	peer.writePacket(t, readWaitTCPPacket(t, f.client, f.server, f.clientSeq, f.conn.sendISN+1, header.TCPFlagAck|header.TCPFlagFin, 65535, nil))
	f.clientSeq++
}

func (p *readWaitPeer) drainOutbound() {
	for {
		select {
		case <-p.outbound:
		default:
			return
		}
	}
}

// spinUntil polls a predicate without sleeping on the first attempts: the Windows hosts this runs
// on quantise time.Sleep to about a millisecond, which would dominate a wake-latency measurement
// that is trying to observe microseconds.
func spinUntil(predicate func() bool, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	spins := 0
	for !predicate() {
		if time.Now().After(deadline) {
			return false
		}
		if spins < 20000 {
			spins++
			runtime.Gosched()
			continue
		}
		time.Sleep(50 * time.Microsecond)
	}
	return true
}

// waitParked waits until the connection's reader is parked inside the wait machinery. Only
// GoConn.parkReader sets this, so a parked reader here also proves the caller reached the
// connection's own read waiter rather than a syscall waiter or a pool loop.
func waitParked(t *testing.T, conn *GoConn, timeout time.Duration) {
	t.Helper()
	if !spinUntil(conn.readerParked.Load, timeout) {
		t.Fatal("the reader never parked")
	}
}

func waitAllParked(t *testing.T, flows []*readWaitFlow, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		all := true
		for _, flow := range flows {
			if !flow.conn.readerParked.Load() {
				all = false
				break
			}
		}
		if all {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("not every reader reached the parked state")
		}
		runtime.Gosched()
		time.Sleep(50 * time.Microsecond)
	}
}

// waitDrained waits until the connection has no unconsumed receive bytes, so the next read is
// guaranteed to park.
func waitDrained(t *testing.T, conn *GoConn, timeout time.Duration) {
	t.Helper()
	if !spinUntil(func() bool { return conn.receiveAvailable.Load() == conn.consumedTail.Load() }, timeout) {
		t.Fatal("the connection still holds unconsumed receive bytes")
	}
}

// ---------------------------------------------------------------------------------------------
// The three read strategies.
// ---------------------------------------------------------------------------------------------

type readWaitMode uint8

const (
	// readWaitControl is the pre-change implementation: allocate the waiter's buffer, then park
	// with it so the engine can deliver the payload directly into it.
	readWaitControl readWaitMode = iota
	// readWaitAfterReadable is the candidate and, after T05, what production does: park with a
	// zero-length target, then allocate the buffer once the payload is already in the receive chain.
	readWaitAfterReadable
	// readWaitProduction calls whatever GoConn.WaitReadBuffer does today.
	readWaitProduction
)

func (m readWaitMode) String() string {
	switch m {
	case readWaitControl:
		return "control-allocate-then-park"
	case readWaitAfterReadable:
		return "candidate-wait-readable"
	default:
		return "production"
	}
}

// readWaitObservation records what one read strategy did. It is filled by the reader goroutine
// and read by the test after the call returns, so no field is shared concurrently.
type readWaitObservation struct {
	// parkedBufferBytes is what the strategy allocated before parking; zero means the parked
	// reader held no buffer at all.
	parkedBufferBytes int
	// chainHeldAtWake is receiveChain.held sampled immediately after the wake, before the
	// copy-out. Non-zero proves the payload arrived through the slab chain (one extra copy).
	chainHeldAtWake int
	// availableAtWake is how many bytes the wake delivered.
	availableAtWake int
	// copyOutBytes is how many bytes the strategy itself copied out of the chain.
	copyOutBytes int
}

// emptyReadTarget is the zero-length delivery target the candidate parks with. The engine's
// posted-target path copies into it (nothing fits), so the payload lands in the slab chain.
var emptyReadTarget [0]byte

func readWaitWith(conn *GoConn, mode readWaitMode, obs *readWaitObservation) (*buf.Buffer, error) {
	switch mode {
	case readWaitControl:
		return conn.readWaitControl(obs)
	case readWaitAfterReadable:
		return conn.readWaitAfterReadable(obs)
	default:
		return conn.WaitReadBuffer()
	}
}

// readWaitControl is a pinned copy of the implementation T05 measured as the baseline. Do not
// "simplify" it onto WaitReadBuffer: the control arm has to stay still while production moves.
func (c *GoConn) readWaitControl(obs *readWaitObservation) (*buf.Buffer, error) {
	err := c.awaitHandshake(context.Background(), c.readDeadline.Wait())
	if err != nil {
		return nil, err
	}
	c.readAccess.Lock()
	buffer, err := c.readWaitControlLocked(obs)
	c.readAccess.Unlock()
	c.engine.reapAfterExit()
	return buffer, err
}

func (c *GoConn) readWaitControlLocked(obs *readWaitObservation) (*buf.Buffer, error) {
	if !c.readable() {
		return nil, c.receiveResult()
	}
	for {
		select {
		case <-c.readDeadline.Wait():
			return nil, os.ErrDeadlineExceeded
		default:
		}
		available := c.receiveAvailable.Load()
		consumed := c.consumedTail.Load()
		if available > consumed {
			buffer := c.readWaitOptions.NewBuffer()
			n := c.copyReceived(buffer.FreeBytes(), consumed, available)
			buffer.Truncate(n)
			c.advanceConsumed(n)
			c.readWaitOptions.PostReturn(buffer)
			return buffer, nil
		}
		result := c.receiveResult()
		if result != nil {
			return nil, result
		}
		c.receiveTarget.buffer = c.readWaitOptions.NewBuffer()
		if obs != nil {
			obs.parkedBufferBytes = c.receiveTarget.buffer.Cap()
		}
		delivered, parkErr := c.parkReader()
		if delivered {
			buffer := c.receiveTarget.buffer
			c.receiveTarget.buffer = nil
			buffer.Truncate(c.receiveTarget.filled)
			c.advanceConsumed(c.receiveTarget.filled)
			c.readWaitOptions.PostReturn(buffer)
			return buffer, nil
		}
		c.receiveTarget.buffer.Release()
		c.receiveTarget.buffer = nil
		if parkErr != nil {
			return nil, parkErr
		}
	}
}

// readWaitAfterReadable is the candidate: wait for readability without a buffer, then allocate.
func (c *GoConn) readWaitAfterReadable(obs *readWaitObservation) (*buf.Buffer, error) {
	err := c.awaitHandshake(context.Background(), c.readDeadline.Wait())
	if err != nil {
		return nil, err
	}
	c.readAccess.Lock()
	buffer, err := c.readWaitAfterReadableLocked(obs)
	c.readAccess.Unlock()
	c.engine.reapAfterExit()
	return buffer, err
}

func (c *GoConn) readWaitAfterReadableLocked(obs *readWaitObservation) (*buf.Buffer, error) {
	if !c.readable() {
		return nil, c.receiveResult()
	}
	for {
		select {
		case <-c.readDeadline.Wait():
			return nil, os.ErrDeadlineExceeded
		default:
		}
		available := c.receiveAvailable.Load()
		consumed := c.consumedTail.Load()
		if available > consumed {
			buffer := c.readWaitOptions.NewBuffer()
			n := c.copyReceived(buffer.FreeBytes(), consumed, available)
			buffer.Truncate(n)
			c.advanceConsumed(n)
			c.readWaitOptions.PostReturn(buffer)
			if obs != nil && obs.chainHeldAtWake > 0 {
				obs.copyOutBytes += n
			}
			return buffer, nil
		}
		result := c.receiveResult()
		if result != nil {
			return nil, result
		}
		c.receiveTarget.buffer = nil
		c.receiveTarget.direct = emptyReadTarget[:]
		delivered, parkErr := c.parkReader()
		c.receiveTarget.direct = nil
		if delivered {
			if obs != nil {
				// receiveChain.held counts slabs, not bytes.
				obs.chainHeldAtWake = int(c.receiveChain.held.Load()) * goSlabSize
				obs.availableAtWake = int(c.receiveAvailable.Load() - c.consumedTail.Load())
			}
			continue
		}
		if parkErr != nil {
			return nil, parkErr
		}
	}
}

// ---------------------------------------------------------------------------------------------
// Held bytes: the per-reader cost of remaining parked.
// ---------------------------------------------------------------------------------------------

type readWaitHeapSample struct {
	// objects is live heap in the objects class only: it excludes goroutine stacks, which is
	// what lets one parked reader's buffer be read out of the total.
	objects uint64
	live    uint64
	stacks  uint64
}

func sampleReadWaitHeap() readWaitHeapSample {
	for i := 0; i < 3; i++ {
		runtime.GC()
	}
	samples := []metrics.Sample{
		{Name: "/memory/classes/heap/objects:bytes"},
		{Name: "/gc/heap/live:bytes"},
		{Name: "/memory/classes/heap/stacks:bytes"},
	}
	metrics.Read(samples)
	return readWaitHeapSample{
		objects: samples[0].Value.Uint64(),
		live:    samples[1].Value.Uint64(),
		stacks:  samples[2].Value.Uint64(),
	}
}

// TestReadWaitHeldBytes is the held-byte half of the T05 comparison: the same number of
// established connections, the same (absent) traffic, one parked reader each, and the process's
// own live heap measured before and after the readers park.
//
// The control arm is what makes this a measurement rather than an assertion about today's code:
// if the harness stopped detecting the difference between the two strategies, the control arm
// would stop showing one buffer per reader.
func TestReadWaitHeldBytes(t *testing.T) {
	if testing.Short() {
		t.Skip("holds sixty-four flows per arm; not a -short test")
	}
	const readers = 64
	measured := make(map[readWaitMode]int64, 3)
	parkedBuffers := make(map[readWaitMode]int, 3)
	for _, mode := range []readWaitMode{readWaitControl, readWaitAfterReadable, readWaitProduction} {
		perReader, parkedBytes := measureReadWaitHeldBytes(t, mode, readers)
		measured[mode] = perReader
		parkedBuffers[mode] = parkedBytes
	}
	t.Logf("MEASURED held bytes table readers=%d buffer-geometry=%d B race=%t: control=%d B/reader candidate=%d B/reader production=%d B/reader; parked-buffer control=%d B candidate=%d B production=%d B",
		readers, buf.BufferSize, readWaitRaceEnabled,
		measured[readWaitControl], measured[readWaitAfterReadable], measured[readWaitProduction],
		parkedBuffers[readWaitControl], parkedBuffers[readWaitAfterReadable], parkedBuffers[readWaitProduction])

	if readWaitRaceEnabled {
		// Instrumented frames inflate every object in the class, so the absolute budget cannot be
		// used; the RELATIVE difference is still the property under test and still survives.
		control := measured[readWaitControl]
		for _, mode := range []readWaitMode{readWaitAfterReadable, readWaitProduction} {
			if control > 0 && measured[mode]*2 > control {
				t.Fatalf("%s keeps %d B/reader against the control's %d B/reader under -race: the parked buffer is still held", mode, measured[mode], control)
			}
		}
		return
	}
	minimum := int64(buf.BufferSize) * 3 / 4
	if measured[readWaitControl] < minimum {
		t.Fatalf("the control arm only shows %d B of live heap per parked reader (%d B buffer geometry): the measurement is not seeing the parked buffer", measured[readWaitControl], buf.BufferSize)
	}
	for _, mode := range []readWaitMode{readWaitAfterReadable, readWaitProduction} {
		if measured[mode] > 4<<10 {
			t.Fatalf("%s keeps %d B of live heap per parked reader: an idle connection still holds a read buffer", mode, measured[mode])
		}
	}
}

// measureReadWaitHeldBytes parks one reader per connection with the given strategy and returns
// the live-heap delta per reader (objects class only, so goroutine stacks do not enter it).
func measureReadWaitHeldBytes(t *testing.T, mode readWaitMode, readers int) (perReader int64, parkedBufferBytes int) {
	t.Helper()
	peer := newReadWaitPeer(t)
	flows := make([]*readWaitFlow, readers)
	for index := range flows {
		flows[index] = peer.establish(t, uint16(41000+index))
	}
	peer.drainOutbound()
	baseline := sampleReadWaitHeap()

	results := make(chan readWaitObservation, readers)
	var workers sync.WaitGroup
	for _, flow := range flows {
		workers.Add(1)
		go func(conn *GoConn) {
			defer workers.Done()
			obs := &readWaitObservation{}
			buffer, err := readWaitWith(conn, mode, obs)
			if err == nil {
				buffer.Release()
			}
			results <- *obs
		}(flow.conn)
	}
	waitAllParked(t, flows, 10*time.Second)
	parked := sampleReadWaitHeap()

	perReader = (int64(parked.objects) - int64(baseline.objects)) / int64(readers)
	t.Logf("MEASURED held bytes mode=%s readers=%d heap-objects-delta/reader=%d B live-heap-delta/reader=%d B stacks/reader=%d B (buffer geometry %d B, race=%t)",
		mode, readers, perReader,
		(int64(parked.live)-int64(baseline.live))/int64(readers),
		(int64(parked.stacks)-int64(baseline.stacks))/int64(readers),
		buf.BufferSize, readWaitRaceEnabled)

	// Release the readers so the process is back to its shape before the next arm.
	for _, flow := range flows {
		_ = flow.conn.Close()
	}
	workers.Wait()
	close(results)
	for obs := range results {
		if obs.parkedBufferBytes > parkedBufferBytes {
			parkedBufferBytes = obs.parkedBufferBytes
		}
	}
	return perReader, parkedBufferBytes
}

// ---------------------------------------------------------------------------------------------
// First-read latency after an idle wait.
// ---------------------------------------------------------------------------------------------

type readWaitResult struct {
	at     time.Time
	buffer *buf.Buffer
	err    error
}

func latencyStats(samples []time.Duration) (p50, p90, p99, mean time.Duration) {
	sorted := append([]time.Duration(nil), samples...)
	for i := 1; i < len(sorted); i++ {
		for j := i; j > 0 && sorted[j] < sorted[j-1]; j-- {
			sorted[j], sorted[j-1] = sorted[j-1], sorted[j]
		}
	}
	at := func(fraction float64) time.Duration {
		if len(sorted) == 0 {
			return 0
		}
		index := int(float64(len(sorted)-1) * fraction)
		return sorted[index]
	}
	var total time.Duration
	for _, sample := range sorted {
		total += sample
	}
	if len(sorted) == 0 {
		return 0, 0, 0, 0
	}
	return at(0.5), at(0.9), at(0.99), total / time.Duration(len(sorted))
}

// readWaitClockIsCoarse reports whether time.Now() on this host is too coarse to measure a
// microsecond-scale wake. Windows hosts in this fleet quantise both time.Now and time.Sleep to
// about a millisecond, so the per-sample latency arm is measured on Linux (WSL) instead; the
// structural and held-byte arms run everywhere.
func readWaitClockIsCoarse() bool {
	nonZero := 0
	for i := 0; i < 2000; i++ {
		start := time.Now()
		if time.Since(start) != 0 {
			nonZero++
		}
	}
	return nonZero < 100
}

// TestReadWaitFirstReadLatency measures the wake-to-data latency on the workload the mechanism
// exists for: a reader parked with nothing to read, then one segment arrives. Each arm has its
// own connection and the measurement order rotates, so neither machine drift nor a shared
// connection's read lock can favour one arm.
func TestReadWaitFirstReadLatency(t *testing.T) {
	coarseClock := readWaitClockIsCoarse()
	const iterations = 90
	peer := newReadWaitPeer(t)

	type modeState struct {
		trigger chan struct{}
		results chan readWaitResult
		obs     chan readWaitObservation
		flow    *readWaitFlow
		mode    readWaitMode
	}
	states := make([]*modeState, 3)
	for index := range states {
		states[index] = &modeState{
			trigger: make(chan struct{}),
			results: make(chan readWaitResult, 1),
			obs:     make(chan readWaitObservation, 1),
			flow:    peer.establish(t, uint16(42000+index)),
			mode:    readWaitMode(index),
		}
		state := states[index]
		go func() {
			for range state.trigger {
				obs := &readWaitObservation{}
				buffer, err := readWaitWith(state.flow.conn, state.mode, obs)
				state.results <- readWaitResult{at: time.Now(), buffer: buffer, err: err}
				state.obs <- *obs
			}
		}()
	}
	samples := make([][]time.Duration, len(states))
	chainHeld := make([]int, len(states))
	wakeBytes := make([]int, len(states))
	parkedBuffer := make([]int, len(states))
	defer func() {
		for _, state := range states {
			close(state.trigger)
		}
		for _, state := range states {
			_ = state.flow.conn.Close()
		}
	}()

	counter := 0
	for iteration := 0; iteration < iterations; iteration++ {
		for step := 0; step < len(states); step++ {
			state := states[(iteration+step)%len(states)]
			waitDrained(t, state.flow.conn, 3*time.Second)
			state.trigger <- struct{}{}
			waitParked(t, state.flow.conn, 3*time.Second)
			payload := continuityPayload(readWaitMSS, uint32(counter))
			packet := state.flow.segmentPacket(t, payload)
			start := time.Now()
			peer.writePacket(t, packet)
			result := <-state.results
			elapsed := result.at.Sub(start)
			observation := <-state.obs
			counter++
			if result.err != nil {
				t.Fatalf("iteration %d (%s): read failed: %v", iteration, state.mode, result.err)
			}
			got := result.buffer.Bytes()
			if len(got) != len(payload) {
				t.Fatalf("iteration %d (%s): read %d bytes, want %d", iteration, state.mode, len(got), len(payload))
			}
			for index := range payload {
				if got[index] != payload[index] {
					t.Fatalf("iteration %d (%s): byte %d differs", iteration, state.mode, index)
				}
			}
			result.buffer.Release()
			if elapsed < 0 {
				t.Fatalf("iteration %d (%s): the reader returned before the packet was injected", iteration, state.mode)
			}
			samples[state.mode] = append(samples[state.mode], elapsed)
			if observation.chainHeldAtWake > chainHeld[state.mode] {
				chainHeld[state.mode] = observation.chainHeldAtWake
			}
			if observation.availableAtWake > wakeBytes[state.mode] {
				wakeBytes[state.mode] = observation.availableAtWake
			}
			if observation.parkedBufferBytes > parkedBuffer[state.mode] {
				parkedBuffer[state.mode] = observation.parkedBufferBytes
			}
		}
	}

	medians := make(map[readWaitMode]time.Duration, len(states))
	for _, state := range states {
		p50, p90, p99, mean := latencyStats(samples[state.mode])
		medians[state.mode] = mean
		var zero int
		for _, sample := range samples[state.mode] {
			if sample == 0 {
				zero++
			}
		}
		t.Logf("MEASURED first-read latency mode=%s n=%d clock-coarse=%t p50=%v p90=%v p99=%v mean=%v zero-samples=%d parked-buffer=%d B chain-held-at-wake=%d B wake-bytes=%d B",
			state.mode, len(samples[state.mode]), coarseClock, p50, p90, p99, mean, zero, parkedBuffer[state.mode], chainHeld[state.mode], wakeBytes[state.mode])
	}
	if coarseClock {
		t.Skip("this host's monotonic clock cannot resolve a microsecond-scale wake; the latency arm is measured on Linux (WSL)")
	}
	if readWaitRaceEnabled {
		// The instrumented build makes the candidate's one extra copy and its allocation
		// bookkeeping an order of magnitude more expensive than they are in the shipping build,
		// so the latency comparison is measured without -race; -race still covers correctness
		// and the held-byte difference above.
		t.Skip("latency comparison is measured on the normal build; -race inflates the copy this trade adds")
	}
	// The candidate must pay for its extra copy, and it must stay small next to any network RTT.
	if delta := medians[readWaitAfterReadable] - medians[readWaitControl]; delta > 20*time.Microsecond {
		t.Fatalf("the candidate adds %v to the mean first-read latency; that is no longer a rounding error", delta)
	}
	if delta := medians[readWaitProduction] - medians[readWaitControl]; delta > 20*time.Microsecond {
		t.Fatalf("production adds %v to the mean first-read latency against the direct-delivery control", delta)
	}
}

// TestReadWaitCopyStructure pins WHERE the payload went, which is what the copy count is made of.
// The candidate's payload arrives in the receive chain (one copy into a slab) and is then copied
// out into the buffer (a second copy); direct delivery never allocates a slab at all.
func TestReadWaitCopyStructure(t *testing.T) {
	for _, mode := range []readWaitMode{readWaitControl, readWaitAfterReadable, readWaitProduction} {
		t.Run(mode.String(), func(t *testing.T) {
			peer := newReadWaitPeer(t)
			flow := peer.establish(t, 42100)
			payload := continuityPayload(readWaitMSS, 11)
			result := make(chan readWaitResult, 1)
			observation := make(chan readWaitObservation, 1)
			go func() {
				obs := &readWaitObservation{}
				buffer, err := readWaitWith(flow.conn, mode, obs)
				result <- readWaitResult{buffer: buffer, err: err}
				observation <- *obs
			}()
			waitParked(t, flow.conn, 3*time.Second)
			flow.sendSegment(t, peer, payload)
			read := <-result
			obs := <-observation
			if read.err != nil {
				t.Fatalf("read failed: %v", read.err)
			}
			if got := read.buffer.Bytes(); len(got) != len(payload) {
				t.Fatalf("read %d bytes, want %d", len(got), len(payload))
			}
			slabBytes := int(flow.conn.receiveChain.held.Load()) * goSlabSize
			poolInUse := int(flow.conn.engine.slabPool.inUse.Load())
			t.Logf("MEASURED copy structure mode=%s payload=%d B chain-held-at-wake=%d B copy-out=%d B parked-buffer=%d B slab-pool-in-use-at-return=%d B receive-chain-held-at-return=%d B",
				mode, len(payload), obs.chainHeldAtWake, obs.copyOutBytes, obs.parkedBufferBytes, poolInUse*goSlabSize, slabBytes)
			read.buffer.Release()
			switch mode {
			case readWaitControl:
				// Direct delivery: the buffer was parked before the payload existed, so the payload
				// cannot have gone through the chain on its way there.
				if obs.parkedBufferBytes == 0 {
					t.Fatal("the control arm did not park with a buffer")
				}
			case readWaitAfterReadable:
				// The candidate parks with no buffer and delivers through the chain.
				if obs.parkedBufferBytes != 0 {
					t.Fatalf("the candidate parked with a %d B buffer", obs.parkedBufferBytes)
				}
				if obs.chainHeldAtWake < len(payload) {
					t.Fatalf("the candidate's payload did not arrive through the receive chain (chain held %d B for %d B of payload): the extra copy the design trades for the idle buffer is not happening", obs.chainHeldAtWake, len(payload))
				}
				if obs.copyOutBytes != len(payload) {
					t.Fatalf("the candidate copied out %d B for a %d B payload", obs.copyOutBytes, len(payload))
				}
				// Consuming the payload must return the slab to the pool. The release is posted to
				// the engine as a window update, so this waits for the engine to run it.
				deadline := time.Now().Add(3 * time.Second)
				for flow.conn.receiveChain.held.Load() != 0 {
					if time.Now().After(deadline) {
						t.Fatalf("the receive slab was never released after the payload was consumed (%d slabs still held)", flow.conn.receiveChain.held.Load())
					}
					time.Sleep(time.Millisecond)
				}
				t.Logf("MEASURED copy structure mode=%s slab released back to the pool after consumption", mode)
			}
		})
	}
}

// ---------------------------------------------------------------------------------------------
// Correctness: the states that must survive the change.
// ---------------------------------------------------------------------------------------------

// forEachReadMode runs the body for each non-control arm: the candidate and, after T05, the
// production implementation. Both must satisfy every state below.
func forEachReadMode(t *testing.T, body func(t *testing.T, mode readWaitMode)) {
	t.Helper()
	for _, mode := range []readWaitMode{readWaitAfterReadable, readWaitProduction} {
		t.Run(mode.String(), func(t *testing.T) {
			body(t, mode)
		})
	}
}

// TestReadWaitDeadlineWhileParked: a read deadline that expires while the reader waits with no
// buffer must return os.ErrDeadlineExceeded, and the connection must still deliver the next read.
func TestReadWaitDeadlineWhileParked(t *testing.T) {
	forEachReadMode(t, func(t *testing.T, mode readWaitMode) {
		peer := newReadWaitPeer(t)
		flow := peer.establish(t, 42200)
		result := make(chan readWaitResult, 1)
		go func() {
			buffer, err := readWaitWith(flow.conn, mode, nil)
			result <- readWaitResult{buffer: buffer, err: err}
		}()
		waitParked(t, flow.conn, 3*time.Second)
		if err := flow.conn.SetReadDeadline(time.Now().Add(40 * time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		select {
		case read := <-result:
			if !errors.Is(read.err, os.ErrDeadlineExceeded) {
				t.Fatalf("deadline read returned %v, want os.ErrDeadlineExceeded", read.err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("the parked reader did not observe its deadline")
		}
		if err := flow.conn.SetReadDeadline(time.Time{}); err != nil {
			t.Fatal(err)
		}
		// The connection must still be usable: the deadline did not consume the flow.
		payload := continuityPayload(64, 3)
		next := make(chan readWaitResult, 1)
		go func() {
			buffer, err := readWaitWith(flow.conn, mode, nil)
			next <- readWaitResult{buffer: buffer, err: err}
		}()
		waitDrained(t, flow.conn, time.Second)
		flow.sendSegment(t, peer, payload)
		select {
		case read := <-next:
			if read.err != nil {
				t.Fatalf("read after the deadline failed: %v", read.err)
			}
			if string(read.buffer.Bytes()) != string(payload) {
				t.Fatal("read after the deadline returned the wrong bytes")
			}
			read.buffer.Release()
		case <-time.After(3 * time.Second):
			t.Fatal("the connection did not deliver a segment after the deadline expired")
		}
	})
}

// TestReadWaitCloseWhileParked: closing the connection under a parked reader must unblock it with
// an error, and it must not hang.
func TestReadWaitCloseWhileParked(t *testing.T) {
	forEachReadMode(t, func(t *testing.T, mode readWaitMode) {
		peer := newReadWaitPeer(t)
		flow := peer.establish(t, 42300)
		result := make(chan readWaitResult, 1)
		go func() {
			buffer, err := readWaitWith(flow.conn, mode, nil)
			result <- readWaitResult{buffer: buffer, err: err}
		}()
		waitParked(t, flow.conn, 3*time.Second)
		_ = flow.conn.Close()
		select {
		case read := <-result:
			if read.err == nil {
				t.Fatal("a read parked across Close returned no error")
			}
			if read.buffer != nil {
				read.buffer.Release()
			}
		case <-time.After(3 * time.Second):
			t.Fatal("Close did not unblock the parked reader")
		}
	})
}

// TestReadWaitEOFWhileParked: a peer FIN with nothing buffered must surface as io.EOF.
func TestReadWaitEOFWhileParked(t *testing.T) {
	forEachReadMode(t, func(t *testing.T, mode readWaitMode) {
		peer := newReadWaitPeer(t)
		flow := peer.establish(t, 42400)
		result := make(chan readWaitResult, 1)
		go func() {
			buffer, err := readWaitWith(flow.conn, mode, nil)
			result <- readWaitResult{buffer: buffer, err: err}
		}()
		waitParked(t, flow.conn, 3*time.Second)
		flow.sendFin(t, peer)
		select {
		case read := <-result:
			if !errors.Is(read.err, io.EOF) {
				t.Fatalf("a FIN under a parked reader returned %v, want io.EOF", read.err)
			}
			if read.buffer != nil {
				read.buffer.Release()
			}
		case <-time.After(3 * time.Second):
			t.Fatal("the FIN did not unblock the parked reader")
		}
	})
}

// TestReadWaitDataThenEOF: data and FIN in one segment must deliver the bytes first and EOF on
// the next read, whether the reader was parked or the data was already buffered.
func TestReadWaitDataThenEOF(t *testing.T) {
	forEachReadMode(t, func(t *testing.T, mode readWaitMode) {
		for _, parked := range []bool{true, false} {
			name := "buffered"
			if parked {
				name = "parked"
			}
			t.Run(name, func(t *testing.T) {
				peer := newReadWaitPeer(t)
				flow := peer.establish(t, 42500)
				payload := continuityPayload(300, 5)
				var result chan readWaitResult
				if parked {
					result = make(chan readWaitResult, 1)
					go func() {
						buffer, err := readWaitWith(flow.conn, mode, nil)
						result <- readWaitResult{buffer: buffer, err: err}
					}()
					waitParked(t, flow.conn, 3*time.Second)
				}
				peer.writePacket(t, readWaitTCPPacket(t, flow.client, flow.server, flow.clientSeq, flow.conn.sendISN+1, header.TCPFlagAck|header.TCPFlagPsh|header.TCPFlagFin, 65535, payload))
				flow.clientSeq += uint32(len(payload)) + 1
				var read readWaitResult
				if parked {
					read = <-result
				} else {
					buffer, err := readWaitWith(flow.conn, mode, nil)
					read = readWaitResult{buffer: buffer, err: err}
				}
				if read.err != nil {
					t.Fatalf("the data+FIN read failed: %v", read.err)
				}
				if string(read.buffer.Bytes()) != string(payload) {
					t.Fatalf("the data+FIN read returned %d bytes, want %d", read.buffer.Len(), len(payload))
				}
				read.buffer.Release()
				buffer, err := readWaitWith(flow.conn, mode, nil)
				if !errors.Is(err, io.EOF) {
					t.Fatalf("the read after data+FIN returned %v, want io.EOF", err)
				}
				if buffer != nil {
					buffer.Release()
				}
			})
		}
	})
}

// TestReadWaitHalfCloseAfterEOF: after the peer's FIN (read side closed), the write side must
// still work: the stack sends the payload to the peer.
func TestReadWaitHalfCloseAfterEOF(t *testing.T) {
	forEachReadMode(t, func(t *testing.T, mode readWaitMode) {
		peer := newReadWaitPeer(t)
		flow := peer.establish(t, 42600)
		result := make(chan readWaitResult, 1)
		go func() {
			buffer, err := readWaitWith(flow.conn, mode, nil)
			result <- readWaitResult{buffer: buffer, err: err}
		}()
		waitParked(t, flow.conn, 3*time.Second)
		flow.sendFin(t, peer)
		if read := <-result; !errors.Is(read.err, io.EOF) {
			t.Fatalf("FIN under a parked reader returned %v, want io.EOF", read.err)
		}
		peer.drainOutbound()
		payload := []byte("half-close write payload")
		writeDone := make(chan error, 1)
		go func() {
			_, err := flow.conn.Write(payload)
			writeDone <- err
		}()
		deadline := time.After(3 * time.Second)
		for {
			select {
			case err := <-writeDone:
				if err != nil {
					t.Fatalf("write after EOF failed: %v", err)
				}
				goto written
			case <-deadline:
				t.Fatal("write after EOF never completed")
			}
		}
	written:
		// The stack must have emitted the payload (possibly retransmitted): look for it.
		found := false
		overall := time.After(3 * time.Second)
		for !found {
			select {
			case packet := <-peer.outbound:
				if len(packet) < header.IPv4MinimumSize {
					continue
				}
				ihl := int(header.IPv4(packet).HeaderLength())
				if len(packet) <= ihl+header.TCPMinimumSize {
					continue
				}
				body := packet[ihl+header.TCPMinimumSize:]
				if len(body) >= len(payload) && string(body[:len(payload)]) == string(payload) {
					found = true
				}
			case <-overall:
				t.Fatal("the stack never sent the payload written after EOF")
			}
		}
	})
}

// TestReadWaitThroughput: the normal hot path. A paced peer streams 2 MiB while the application
// drains it, for both the direct-delivery control and the candidate; neither may lose a byte, and
// the candidate may not collapse throughput.
func TestReadWaitThroughput(t *testing.T) {
	const total = 2 << 20
	rates := make(map[readWaitMode]float64, 2)
	for _, mode := range []readWaitMode{readWaitControl, readWaitAfterReadable} {
		t.Run(mode.String(), func(t *testing.T) {
			peer := newReadWaitPeer(t)
			flow := peer.establish(t, 42700)
			received := make([]byte, 0, total)
			expected := make([]byte, 0, total)
			start := time.Now()
			sent := 0
			for len(received) < total {
				for sent-len(received) < 32<<10 && sent < total {
					size := min(readWaitMSS, total-sent)
					payload := continuityPayload(size, uint32(sent))
					flow.sendSegment(t, peer, payload)
					expected = append(expected, payload...)
					sent += size
				}
				buffer, err := readWaitWith(flow.conn, mode, nil)
				if err != nil {
					t.Fatalf("read after %d bytes failed: %v", len(received), err)
				}
				received = append(received, buffer.Bytes()...)
				buffer.Release()
				if time.Since(start) > 60*time.Second {
					t.Fatalf("throughput run stalled at %d of %d bytes", len(received), total)
				}
			}
			elapsed := time.Since(start)
			if len(received) != len(expected) {
				t.Fatalf("received %d bytes, sent %d", len(received), len(expected))
			}
			for index := range received {
				if received[index] != expected[index] {
					t.Fatalf("byte %d differs: the copy path corrupted the stream", index)
				}
			}
			rate := float64(total) / elapsed.Seconds() / (1 << 20)
			rates[mode] = rate
			t.Logf("MEASURED throughput mode=%s bytes=%d elapsed=%v rate=%.1f MiB/s", mode, total, elapsed, rate)
		})
	}
	// The harness is a single-threaded packet pump, so this is a floor rather than a benchmark:
	// an implementation that doubled the per-byte CPU cost would still pass, one that serialised
	// on the wait would not.
	if control := rates[readWaitControl]; control > 0 && rates[readWaitAfterReadable] < control/4 {
		t.Fatalf("the candidate collapsed throughput to %.1f MiB/s against %.1f MiB/s", rates[readWaitAfterReadable], control)
	}
}

// ---------------------------------------------------------------------------------------------
// Consumer reachability: the production copy engine parks on this connection's own waiter.
// ---------------------------------------------------------------------------------------------

type readWaitSink struct {
	mutex    sync.Mutex
	received []byte
}

func (s *readWaitSink) Write(p []byte) (int, error) {
	s.mutex.Lock()
	s.received = append(s.received, p...)
	s.mutex.Unlock()
	return len(p), nil
}

func (s *readWaitSink) bytes() []byte {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	return append([]byte(nil), s.received...)
}

// TestReadWaitCopyEngineParksOnConnWaiter proves the reachability the T05 conclusion depends on:
// JiejieBox's data path calls bufio.CopyWithIncreateBuffer (route/conn.go:connectionCopy) with the
// TUN connection as the source, and that copy engine resolves the source to GoConn's own
// ReadWaiter - no syscall waiter, no pool loop. A parked reader here is only ever set by
// GoConn.parkReader.
func TestReadWaitCopyEngineParksOnConnWaiter(t *testing.T) {
	peer := newReadWaitPeer(t)
	flow := peer.establish(t, 42800)
	sink := &readWaitSink{}
	copied := make(chan error, 1)
	go func() {
		_, err := bufio.CopyWithIncreateBuffer(sink, flow.conn, bufio.DefaultIncreaseBufferAfter, bufio.DefaultBatchSize)
		copied <- err
	}()
	waitParked(t, flow.conn, 3*time.Second)
	payload := continuityPayload(readWaitMSS, 17)
	flow.sendSegment(t, peer, payload)
	deadline := time.Now().Add(3 * time.Second)
	for len(sink.bytes()) < len(payload) {
		if time.Now().After(deadline) {
			t.Fatalf("the copy engine received %d of %d bytes", len(sink.bytes()), len(payload))
		}
		time.Sleep(time.Millisecond)
	}
	if got := sink.bytes(); string(got[:len(payload)]) != string(payload) {
		t.Fatal("the copy engine received the wrong bytes")
	}
	// Closing the connection ends the copy loop.
	_ = flow.conn.Close()
	select {
	case <-copied:
	case <-time.After(5 * time.Second):
		t.Fatal("the copy engine did not return after the connection closed")
	}
	t.Logf("MEASURED copy engine: parked in GoConn's waiter with the TUN connection as source, then moved %d B", len(payload))
}

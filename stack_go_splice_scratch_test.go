//go:build (linux && !android) || (darwin && !ios) || windows

package tun

// Splice hands the engine's scratch vectors (e.spliceSegments, e.spliceIovecs) to
// writeVector/readVector. Both hold pointers into the slab chain: the segments are slices of the
// chain's slabs and the iovecs point at those slices. The chain releases a slab as soon as the
// data above it is consumed, and the pool then hands the same 32 KiB block to the next flow or
// unmaps it when memory is tight. The scratch outlives the call - it lives on the engine - so
// every vector I/O must clear it once the syscall returns, in both directions and on every
// outcome (complete write, short write, EAGAIN, EOF).
//
// These tests drive the production paths: GoConn.Splice, the engage message the engine loop
// handles, the writable/readable socket events, spliceFlushUpload and spliceReadPeer, over a real
// loopback TCP pair. The vectors are real iovecs and the payload really moves through the kernel.
// The assertions are the ownership properties: the scratch holds no pointer after the call, the
// chain returns its slabs, and no scratch entry points into a slab the pool has handed out again.

import (
	"bytes"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const spliceTestTimeout = 10 * time.Second

// spliceTestPlatformIO stands in for the TUN queue. Splice only needs the socket registration
// entries from it, so everything else stays on the embedded nil interface and would panic if a
// test reached it - which is exactly the signal that the test left the splice path.
type spliceTestPlatformIO struct {
	goPlatformIO
	access   sync.Mutex
	sockets  map[*goSocket]uint32
	interest map[*goSocket]uint8
	flushes  int
}

func newSpliceTestPlatformIO() *spliceTestPlatformIO {
	return &spliceTestPlatformIO{
		sockets:  make(map[*goSocket]uint32),
		interest: make(map[*goSocket]uint8),
	}
}

func (p *spliceTestPlatformIO) supportsSockets() bool {
	return true
}

func (p *spliceTestPlatformIO) registerSocket(socket *goSocket, token uint32, interest uint8) error {
	p.access.Lock()
	defer p.access.Unlock()
	if _, loaded := p.sockets[socket]; loaded {
		return errors.New("socket registered twice")
	}
	p.sockets[socket] = token
	p.interest[socket] = interest
	return nil
}

func (p *spliceTestPlatformIO) updateSocket(socket *goSocket, interest uint8) error {
	p.access.Lock()
	defer p.access.Unlock()
	if _, loaded := p.sockets[socket]; !loaded {
		return errors.New("socket updated before it was registered")
	}
	p.interest[socket] = interest
	return nil
}

func (p *spliceTestPlatformIO) unregisterSocket(socket *goSocket) {
	p.access.Lock()
	defer p.access.Unlock()
	delete(p.sockets, socket)
	delete(p.interest, socket)
}

func (p *spliceTestPlatformIO) flush() {
	p.access.Lock()
	p.flushes++
	p.access.Unlock()
}

func (p *spliceTestPlatformIO) registered() int {
	p.access.Lock()
	defer p.access.Unlock()
	return len(p.sockets)
}

func (p *spliceTestPlatformIO) socketInterest(socket *goSocket) (uint8, bool) {
	p.access.Lock()
	defer p.access.Unlock()
	interest, loaded := p.interest[socket]
	return interest, loaded
}

// spliceTestOwner is the kernel-socket owner the product hands to GoConn.Splice: it forwards
// Attach/Detach to the splice and owns the *net.TCPConn whose descriptor the splice takes over.
type spliceTestOwner struct {
	*net.TCPConn
	access sync.Mutex
	owner  io.Closer
	closed bool
}

func (o *spliceTestOwner) Attach(owner io.Closer) (io.Closer, bool) {
	o.access.Lock()
	defer o.access.Unlock()
	if o.closed || o.owner != nil {
		return nil, false
	}
	o.owner = owner
	return o.TCPConn, true
}

func (o *spliceTestOwner) Detach() {
	o.access.Lock()
	o.owner = nil
	closed := o.closed
	o.access.Unlock()
	if closed {
		o.TCPConn.Close()
	}
}

func (o *spliceTestOwner) Close() error {
	o.access.Lock()
	o.closed = true
	owner := o.owner
	o.access.Unlock()
	if owner != nil {
		return owner.Close()
	}
	return o.TCPConn.Close()
}

type spliceFixture struct {
	t        *testing.T
	engine   *goEngine
	platform *spliceTestPlatformIO
	conn     *GoConn
	owner    *spliceTestOwner
	client   *net.TCPConn
	peer     *net.TCPConn
	upload   atomic.Int64
	download atomic.Int64
	closeErr chan error
	engaged  bool
}

func newSpliceFixture(t *testing.T, peerReadBuffer int) *spliceFixture {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client, err := net.Dial("tcp4", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	accepted, err := listener.Accept()
	if err != nil {
		client.Close()
		t.Fatal(err)
	}
	peer := accepted.(*net.TCPConn)
	if peerReadBuffer > 0 {
		if err = peer.SetReadBuffer(peerReadBuffer); err != nil {
			t.Fatal(err)
		}
	}
	if err = peer.SetDeadline(time.Now().Add(spliceTestTimeout)); err != nil {
		t.Fatal(err)
	}
	fixture := &spliceFixture{
		t:        t,
		platform: newSpliceTestPlatformIO(),
		client:   client.(*net.TCPConn),
		peer:     peer,
		closeErr: make(chan error, 4),
	}
	fixture.engine = &goEngine{
		platformIO:     fixture.platform,
		spliceSegments: make([][]byte, 0, 8),
		spliceIovecs:   make([]goIOVector, 0, 8),
		slabPool:       newGoSlabPool(nil, 8),
	}
	fixture.conn = new(GoConn)
	fixture.conn.initialize(fixture.engine, flowKey{}, M.Socksaddr{}, M.Socksaddr{})
	fixture.conn.phase = goPhaseEstablished
	fixture.conn.receiveCapacity = 1 << 20
	fixture.conn.sentEdge = 1 << 40
	fixture.owner = &spliceTestOwner{TCPConn: fixture.client}
	t.Cleanup(fixture.close)
	return fixture
}

func (f *spliceFixture) close() {
	f.engine.spliceSegments = nil
	f.engine.spliceIovecs = nil
	if f.conn.splice != nil {
		f.conn.splice = nil
	}
	f.conn.receiveChain.releaseAll()
	f.conn.transmitStore.chain.releaseAll()
	f.engine.slabPool.close()
	f.client.Close()
	f.peer.Close()
}

// engage runs the real GoConn.Splice entry point and the engage message handler the engine loop
// would run next, so a test that reaches an engaged splice has taken the production fast path.
func (f *spliceFixture) engage() {
	f.t.Helper()
	spliced := f.conn.Splice(f.owner, SpliceOptions{
		ReadCounters:  []N.CountFunc{func(n int64) { f.upload.Add(n) }},
		WriteCounters: []N.CountFunc{func(n int64) { f.download.Add(n) }},
		OnClose:       func(err error) { f.closeErr <- err },
	})
	if !spliced {
		f.t.Fatal("GoConn.Splice refused the connection: the fast path was not hit")
	}
	f.engine.handleSpliceEngage(f.conn)
	if f.conn.splice == nil {
		f.t.Fatal("the engage message did not install the splice")
	}
	if registered := f.platform.registered(); registered != 1 {
		f.t.Fatalf("%d sockets registered after the engage, want 1", registered)
	}
	f.engaged = true
}

func (f *spliceFixture) deliver(payload []byte) {
	f.t.Helper()
	f.engine.spliceDeliver(f.conn, payload)
}

func (f *spliceFixture) writeWritable() {
	f.t.Helper()
	f.engine.handleStreamEvent(f.conn, goSocketEvent{writable: true})
}

func (f *spliceFixture) writeReadable() {
	f.t.Helper()
	f.engine.handleStreamEvent(f.conn, goSocketEvent{readable: true})
}

// drainUpload reads exactly length bytes from the peer. Whenever the splice is blocked it runs the
// writable event first, which is what the engine loop does when the socket accepts the rest. Reads
// carry the test deadline so a stalled transfer fails instead of hanging.
func (f *spliceFixture) drainUpload(length int) []byte {
	f.t.Helper()
	received := make([]byte, 0, length)
	block := make([]byte, 32<<10)
	for len(received) < length {
		if f.conn.splice != nil && f.conn.splice.blocked {
			f.writeWritable()
		}
		if err := f.peer.SetReadDeadline(time.Now().Add(spliceTestTimeout)); err != nil {
			f.t.Fatal(err)
		}
		n, err := f.peer.Read(block)
		if n > 0 {
			received = append(received, block[:n]...)
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			f.t.Fatalf("the peer read %d of %d bytes: %v", len(received), length, err)
		}
	}
	if err := f.peer.SetReadDeadline(time.Now().Add(spliceTestTimeout)); err != nil {
		f.t.Fatal(err)
	}
	return received
}

func (f *spliceFixture) peerAtEOF() bool {
	f.t.Helper()
	if err := f.peer.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		f.t.Fatal(err)
	}
	buffer := make([]byte, 1)
	n, err := f.peer.Read(buffer)
	if n > 0 {
		f.t.Fatalf("the peer read %d unexpected byte(s) after the half close", n)
	}
	if errors.Is(err, io.EOF) {
		return true
	}
	var networkError net.Error
	if err == nil || errors.As(err, &networkError) && networkError.Timeout() {
		return false
	}
	f.t.Fatalf("the peer read after the half close: %v", err)
	return false
}

// spliceScratchPointers lists every pointer the engine's splice scratch holds, over the whole
// capacity: appendRuns reuses the backing array, so the entries past the slice length matter as
// much as the live ones - they are what a shorter vector leaves behind.
func spliceScratchPointers(engine *goEngine) []uintptr {
	var held []uintptr
	for _, segment := range engine.spliceSegments[:cap(engine.spliceSegments)] {
		if segment != nil {
			held = append(held, uintptr(unsafe.Pointer(unsafe.SliceData(segment))))
		}
	}
	for _, vector := range engine.spliceIovecs[:cap(engine.spliceIovecs)] {
		if base := goIovecBase(vector); base != nil {
			held = append(held, uintptr(unsafe.Pointer(base)))
		}
	}
	return held
}

func (f *spliceFixture) requireScratchClean(when string) {
	f.t.Helper()
	if held := spliceScratchPointers(f.engine); len(held) != 0 {
		f.t.Fatalf("after %s the splice scratch still holds %d pointer(s) into slabs, first %#x; "+
			"the slab it points into can be released and handed to another flow", when, len(held), held[0])
	}
}

func (f *spliceFixture) requireSlabsReturned(when string) {
	f.t.Helper()
	if held := f.conn.receiveChain.held.Load(); held != 0 {
		f.t.Fatalf("the receive chain still holds %d slab(s) after %s", held, when)
	}
	if held := f.conn.transmitStore.chain.held.Load(); held != 0 {
		f.t.Fatalf("the transmit chain still holds %d slab(s) after %s", held, when)
	}
	if inUse := f.engine.slabPool.inUse.Load(); inUse != 0 {
		f.t.Fatalf("the slab pool still counts %d slab(s) in use after %s", inUse, when)
	}
}

func spliceTestPayload(size int) []byte {
	payload := make([]byte, size)
	for index := range payload {
		payload[index] = byte(index*7 + index>>9)
	}
	return payload
}

// TestSpliceUploadFastPathClearsScratch covers the normal case: one upload spanning several
// slabs, written through the real socket vector call, leaves no reference behind.
func TestSpliceUploadFastPathClearsScratch(t *testing.T) {
	fixture := newSpliceFixture(t, 0)
	fixture.engage()
	payload := spliceTestPayload(goSlabSize + goSlabSize/2)
	fixture.deliver(payload)
	fixture.engine.spliceFlushUpload(fixture.conn)
	if fixture.conn.splice.blocked {
		t.Fatal("the upload blocked: the socket buffers are too small for this test")
	}
	if got := fixture.drainUpload(len(payload)); !bytes.Equal(got, payload) {
		t.Fatalf("the peer read %d bytes, want the %d uploaded", len(got), len(payload))
	}
	if counted := fixture.upload.Load(); counted != int64(len(payload)) {
		t.Fatalf("the upload counter is %d, want %d", counted, len(payload))
	}
	fixture.requireScratchClean("a complete upload")
	fixture.requireSlabsReturned("a complete upload")
}

// TestSpliceUploadShortWriteClearsScratch covers a short write: the socket accepts part of the
// vector, the splice blocks, and the scratch is still cleared after that partial call. The retry
// after the writable event clears it again.
func TestSpliceUploadShortWriteClearsScratch(t *testing.T) {
	fixture := newSpliceFixture(t, 4<<10)
	if err := fixture.client.SetWriteBuffer(4 << 10); err != nil {
		t.Fatal(err)
	}
	fixture.engage()
	payload := spliceTestPayload(256 << 10)
	fixture.deliver(payload)
	fixture.engine.spliceFlushUpload(fixture.conn)
	if !fixture.conn.splice.blocked {
		t.Skip("the loopback socket accepted the whole vector: this host cannot produce a short write")
	}
	partial := fixture.upload.Load()
	if partial <= 0 || partial >= int64(len(payload)) {
		t.Fatalf("the short write released %d of %d bytes", partial, len(payload))
	}
	fixture.requireScratchClean("a short write")
	if got := fixture.drainUpload(len(payload)); !bytes.Equal(got, payload) {
		t.Fatalf("the peer read %d bytes, want the %d uploaded", len(got), len(payload))
	}
	if counted := fixture.upload.Load(); counted != int64(len(payload)) {
		t.Fatalf("the upload counter is %d after the retry, want %d", counted, len(payload))
	}
	fixture.requireScratchClean("a retried short write")
	fixture.requireSlabsReturned("a retried short write")
}

// TestSpliceWritableEventResumesBlockedUpload covers the engine loop's resume: a blocked splice is
// flushed again when the socket is writable, and that flush clears the scratch it built.
func TestSpliceWritableEventResumesBlockedUpload(t *testing.T) {
	fixture := newSpliceFixture(t, 0)
	fixture.engage()
	payload := spliceTestPayload(200 << 10)
	fixture.deliver(payload)
	// A blocked splice is the state a flush that only made partial progress leaves behind.
	fixture.conn.splice.blocked = true
	fixture.writeWritable()
	if fixture.conn.splice == nil {
		t.Fatal("the writable event detached the splice")
	}
	if fixture.conn.splice.blocked {
		t.Fatal("the writable event did not clear the block")
	}
	if got := fixture.drainUpload(len(payload)); !bytes.Equal(got, payload) {
		t.Fatalf("the peer read %d bytes, want the %d uploaded", len(got), len(payload))
	}
	if counted := fixture.upload.Load(); counted != int64(len(payload)) {
		t.Fatalf("the upload counter is %d, want %d", counted, len(payload))
	}
	fixture.requireScratchClean("a resumed upload")
	fixture.requireSlabsReturned("a resumed upload")
}

// TestSpliceUploadHalfCloseClearsScratch keeps the half close: once the TUN side sent its FIN and
// everything was written, the splice shuts the peer direction down and still clears the scratch.
func TestSpliceUploadHalfCloseClearsScratch(t *testing.T) {
	fixture := newSpliceFixture(t, 0)
	fixture.engage()
	payload := spliceTestPayload(goSlabSize / 2)
	fixture.deliver(payload)
	fixture.engine.spliceFlushUpload(fixture.conn)
	fixture.conn.finReceived = true
	fixture.engine.spliceFlushUpload(fixture.conn)
	if !fixture.conn.splice.uploadClosed {
		t.Fatal("the splice did not shut its write side down after the FIN")
	}
	if got := fixture.drainUpload(len(payload)); !bytes.Equal(got, payload) {
		t.Fatalf("the peer read %d bytes, want the %d uploaded", len(got), len(payload))
	}
	if !fixture.peerAtEOF() {
		t.Fatal("the peer did not see the half close of the spliced socket")
	}
	fixture.requireScratchClean("a half closed upload")
	fixture.requireSlabsReturned("a half closed upload")
}

// TestSpliceDownloadClearsScratch covers the download direction with data: the vector points into
// the transmit chain, the read fills those slabs, and the scratch is cleared afterwards.
func TestSpliceDownloadClearsScratch(t *testing.T) {
	fixture := newSpliceFixture(t, 0)
	fixture.engage()
	payload := spliceTestPayload(goSlabSize + goSlabSize/3)
	if _, err := fixture.peer.Write(payload); err != nil {
		t.Fatal(err)
	}
	// A blocked TUN transmit is a real engine state; it keeps the download path from running the
	// TCP transmitter, which needs a whole stack, without changing the vector I/O under test.
	fixture.conn.blockedValid = true
	fixture.writeReadable()
	fixture.conn.blockedValid = false
	if buffered := fixture.conn.bufferedTail.Load(); buffered != uint64(len(payload)) {
		t.Fatalf("the transmit store buffered %d bytes, want %d", buffered, len(payload))
	}
	back := make([]byte, len(payload))
	fixture.conn.transmitStore.chain.readAt(0, back)
	if !bytes.Equal(back, payload) {
		t.Fatal("the vector read did not land in the transmit chain's slabs")
	}
	if counted := fixture.download.Load(); counted != int64(len(payload)) {
		t.Fatalf("the download counter is %d, want %d", counted, len(payload))
	}
	fixture.requireScratchClean("a complete download")
}

// TestSpliceDownloadWouldBlockClearsScratch covers the retryable error: readVector returns EAGAIN
// and the scratch it built for the attempt must not survive, even though no byte moved.
func TestSpliceDownloadWouldBlockClearsScratch(t *testing.T) {
	fixture := newSpliceFixture(t, 0)
	fixture.engage()
	fixture.writeReadable()
	if fixture.conn.splice == nil {
		t.Fatal("the idle read detached the splice")
	}
	if fixture.conn.splice.downloadClosed {
		t.Fatal("an empty non-blocking read closed the download direction")
	}
	if buffered := fixture.conn.bufferedTail.Load(); buffered != 0 {
		t.Fatalf("the transmit store buffered %d bytes on a would-block read", buffered)
	}
	if counted := fixture.download.Load(); counted != 0 {
		t.Fatalf("the download counter is %d after a would-block read", counted)
	}
	fixture.requireScratchClean("a would-block download")
	fixture.requireSlabsReturned("a would-block download")
}

// TestSpliceShorterVectorReuseClearsStaleTail covers the shorter vector: a three-slab vector is
// followed by a one-slab vector on the same engine, and the entries the shorter vector does not
// overwrite must not keep pointing into the slabs of the first one.
func TestSpliceShorterVectorReuseClearsStaleTail(t *testing.T) {
	fixture := newSpliceFixture(t, 0)
	fixture.engage()
	wide := spliceTestPayload(3*goSlabSize - goSlabSize/2)
	fixture.deliver(wide)
	if segments := len(fixture.engine.spliceSegments); segments != 0 {
		t.Fatalf("the scratch already holds %d segment(s) before the first upload", segments)
	}
	fixture.engine.spliceFlushUpload(fixture.conn)
	fixture.requireScratchClean("a three-slab upload")
	if got := fixture.drainUpload(len(wide)); !bytes.Equal(got, wide) {
		t.Fatalf("the peer read %d bytes, want the %d uploaded", len(got), len(wide))
	}
	narrow := spliceTestPayload(1024)
	fixture.deliver(narrow)
	fixture.engine.spliceFlushUpload(fixture.conn)
	fixture.requireScratchClean("a one-slab upload after a three-slab upload")
	if got := fixture.drainUpload(len(narrow)); !bytes.Equal(got, narrow) {
		t.Fatalf("the peer read %d bytes, want the %d uploaded", len(got), len(narrow))
	}
	if counted := fixture.upload.Load(); counted != int64(len(wide)+len(narrow)) {
		t.Fatalf("the upload counter is %d, want %d", counted, len(wide)+len(narrow))
	}
	fixture.requireSlabsReturned("the reused vector")
}

// TestSpliceDetachClearsScratch covers the close: detaching publishes the close to the owner,
// unregisters the socket, frees the token and leaves no reference in the scratch.
func TestSpliceDetachClearsScratch(t *testing.T) {
	fixture := newSpliceFixture(t, 0)
	fixture.engage()
	payload := spliceTestPayload(goSlabSize)
	fixture.deliver(payload)
	fixture.engine.spliceFlushUpload(fixture.conn)
	token := fixture.conn.splice.token
	fixture.engine.spliceDetach(fixture.conn, nil)
	if fixture.conn.splice != nil {
		t.Fatal("the connection still holds the splice after the detach")
	}
	if registered := fixture.platform.registered(); registered != 0 {
		t.Fatalf("%d socket(s) still registered after the detach", registered)
	}
	if freed := len(fixture.engine.spliceFree); freed != 1 || fixture.engine.spliceFree[0] != token>>goSpliceTokenShift {
		t.Fatalf("the token was not returned to the free list: %v", fixture.engine.spliceFree)
	}
	select {
	case err := <-fixture.closeErr:
		if err != nil {
			t.Fatalf("the detach published %v, want a clean close", err)
		}
	case <-time.After(time.Second):
		t.Fatal("the detach did not publish its close to the owner")
	}
	if _, err := fixture.client.Read(make([]byte, 1)); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("the spliced socket survived the detach: %v", err)
	}
	fixture.requireScratchClean("a splice detach")
	fixture.requireSlabsReturned("a splice detach")
}

// TestSpliceScratchDoesNotPointIntoReleasedSlab is the property that motivates all of the above:
// the chain released the slab the vector borrowed, so the pool owns that memory again and can hand
// it to another flow or unmap it. A scratch entry that survived would silently alias the new owner.
func TestSpliceScratchDoesNotPointIntoReleasedSlab(t *testing.T) {
	fixture := newSpliceFixture(t, 0)
	fixture.engage()
	payload := spliceTestPayload(goSlabSize / 2)
	fixture.deliver(payload)
	type slabSpan struct {
		base uintptr
		end  uintptr
	}
	var borrowed []slabSpan
	for _, slab := range fixture.conn.receiveChain.loadSlots() {
		if slab == nil {
			continue
		}
		base := uintptr(unsafe.Pointer(slab))
		borrowed = append(borrowed, slabSpan{base: base, end: base + goSlabSize})
	}
	if len(borrowed) == 0 {
		t.Fatal("the upload took no slab from the pool")
	}
	fixture.engine.spliceFlushUpload(fixture.conn)
	if got := fixture.drainUpload(len(payload)); !bytes.Equal(got, payload) {
		t.Fatalf("the peer read %d bytes, want the %d uploaded", len(got), len(payload))
	}
	fixture.requireSlabsReturned("the upload that released its slab")
	for _, pointer := range spliceScratchPointers(fixture.engine) {
		for _, span := range borrowed {
			if pointer >= span.base && pointer < span.end {
				t.Fatalf("the splice scratch still points at %#x, inside the slab [%#x, %#x) the chain released "+
					"back to the pool; the pool can hand that memory to another flow or unmap it, so the next write "+
					"there corrupts a finished transfer", pointer, span.base, span.end)
			}
		}
	}
}



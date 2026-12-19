package tun

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"

	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/buf"
)

const (
	memoryTunDefaultBatchSize = 128
	memoryTunMaxPacketSize    = 65535
)

type MemoryTunOptions struct {
	MTU       int
	Headroom  int
	RearSpace int
	BatchSize int
	// MaxQueuedBytes caps the bytes the device has queued across its inbound ring and
	// every outbound queue (the packet counts alone allow 4 x batch x 64 KiB, which is
	// tens of MiB for one device). Zero selects DefaultMemoryTunMaxQueuedBytes.
	MaxQueuedBytes int
	// Capabilities is what the device can do with a frame beyond carrying it: whether it wants a
	// device header in front of every packet, and whether it computes checksums or accepts several
	// segments in one frame. The Go engine asks the platform IO for exactly these three facts, so a
	// memory device that declares them is a device the engine can hand offloaded frames to. The zero
	// value is the historical device: no header, no offload.
	Capabilities MemoryTunCapabilities
	Outbound     func(packets []*buf.Buffer)
	Route        func(packet []byte) *OutboundQueue
	// RouteByDestination selects the outbound queue for a destination address.
	RouteByDestination func(destination netip.Addr) *OutboundQueue
	// IsLocalAddress reports whether an address belongs to this device.
	IsLocalAddress func(address netip.Addr) bool
	// OnAttach runs once, when a stack first attaches to the device. A bridge uses it to start
	// consuming its transport only when the device can accept frames: before a stack attaches,
	// MemoryTun drops writes (there is no reader yet), so a bridge that read earlier would
	// throw the first packets away instead of leaving them in the transport's buffer.
	OnAttach func()
	// OnClose runs once, at the end of Close, after the rings are drained and the outbound
	// queue is stopped. A bridge uses it to close its transport and wait for its goroutines, so
	// "the device is closed" and "the handed-over descriptor is released" are the same event.
	OnClose func()
}

// DefaultMemoryTunMaxQueuedBytes is the device-wide queued-byte budget: the packet-count
// rings stay as they are (they bound latency and the ring structure), this bounds the
// memory those packets represent. 8 MiB is a few thousand MTU-sized packets, far above a
// normal burst and far below what the packet counts alone permit.
const DefaultMemoryTunMaxQueuedBytes = 8 << 20

// memoryTunMaxDeviceHeader is the largest device header a memory device may declare. A virtio-net
// header is 10 or 12 bytes; the bound exists so a caller cannot turn every frame into a copy.
const memoryTunMaxDeviceHeader = 64

// MemoryTunCapabilities is what a memory device can do with a frame.
//
// The three fields are exactly the three questions the Go engine asks a platform IO before it
// builds a frame (transmitPrefix, transmitChecksumOffload, transmitSegmentOffload), so declaring
// them here is what lets a memory device - a bridge, a test device, a userspace virtio shim - be
// driven by the same offload paths a kernel TUN is.
type MemoryTunCapabilities struct {
	// DeviceHeader is how many bytes the device puts in front of every IP packet, in both
	// directions: outbound frames carry them as a zeroed header the device fills, and inbound
	// frames must carry them so the stack can skip them. Zero means the frame starts at the IP
	// header, which is every device that existed before this field.
	DeviceHeader int
	// ChecksumOffload reports that the device computes the transport checksum, so the stack must
	// not spend the CPU on it.
	ChecksumOffload bool
	// SegmentOffload reports that the device accepts several TCP segments in one frame (GSO).
	SegmentOffload bool
}

// Capabilities reports what this device declared. A declared header outside 0..64 is normalised to
// zero by the constructor rather than rejected: NewMemoryTun has no error to return, and a device
// that asks for an unusable header must not be handed frames it cannot frame.
func (c MemoryTunCapabilities) normalized() MemoryTunCapabilities {
	if c.DeviceHeader < 0 || c.DeviceHeader > memoryTunMaxDeviceHeader {
		c.DeviceHeader = 0
	}
	// An offload claim is only meaningful when the frame can carry the facts that describe it: with no
	// room for a header, the device would be told "this frame is offloaded" and given no way to know
	// how. The claim is dropped rather than reported and left unexpressible.
	if c.DeviceHeader < memoryTunVirtioHeaderLen {
		c.ChecksumOffload = false
		c.SegmentOffload = false
	}
	return c
}

// memoryTunVirtioHeaderLen is the virtio-net header this device header follows when it is long
// enough: flags, gso type, header length, gso size, checksum start and checksum offset, little
// endian. It exists so a device that declares a header receives the segmentation and checksum facts
// on the frame itself, which is the only way a bytes-only callback can learn them.
const memoryTunVirtioHeaderLen = 10

const (
	memoryTunVirtioFlagNeedsCsum = 0x01
	memoryTunVirtioGsoUDP        = 5
)

// encodeDeviceHeader writes the device header for one frame and leaves the frame's window where it
// was, so the caller's bytes are unchanged and the header only becomes visible at the hand-off.
func (t *MemoryTun) encodeDeviceHeader(packet *buf.Buffer, meta ForwardFrameMeta) {
	width := t.capabilities.DeviceHeader
	if width == 0 {
		return
	}
	payload := packet.Bytes()
	region := packet.ExtendHeader(width)
	clear(region)
	if width >= memoryTunVirtioHeaderLen {
		if meta.needsChecksum {
			region[0] = memoryTunVirtioFlagNeedsCsum
		}
		region[1] = meta.gsoType
		headerLength := meta.checksumStart
		if meta.gsoType != 0 && int(meta.checksumStart) < len(payload) {
			if meta.gsoType == memoryTunVirtioGsoUDP {
				headerLength += 8
			} else {
				headerLength += uint16(header.TCP(payload[meta.checksumStart:]).DataOffset())
			}
		}
		binary.LittleEndian.PutUint16(region[2:], headerLength)
		binary.LittleEndian.PutUint16(region[4:], meta.gsoSize)
		binary.LittleEndian.PutUint16(region[6:], meta.checksumStart)
		binary.LittleEndian.PutUint16(region[8:], meta.checksumOffset)
	}
	packet.Resize(packet.Start()+width, len(payload))
}

// Capabilities reports what this device declared, after normalisation.
func (t *MemoryTun) Capabilities() MemoryTunCapabilities {
	return t.capabilities
}

// packetWriteHook is a test seam for the room-check/reservation window: tests set it to
// take a competing reservation between the check and the CAS, which is the interleaving the
// blocking write must tolerate.
var packetWriteHook func()

// errFrameExceedsByteBudget is the defined result for a blocking write whose single frame
// can never fit the device byte budget: parking would never make room, so the writer is
// told instead.
var errFrameExceedsByteBudget = errors.New("tun: frame exceeds the device byte budget")

type MemoryTun struct {
	mtu              atomic.Int32
	headroom         int
	rearSpace        int
	batchSize        int
	route            func(packet []byte) *OutboundQueue
	routeDestination func(destination netip.Addr) *OutboundQueue
	isLocalAddress   func(address netip.Addr) bool
	fragmentID       atomic.Uint32
	capabilities     MemoryTunCapabilities
	maxQueuedBytes   int64
	queuedBytes      atomic.Int64
	attached         atomic.Bool
	closed           atomic.Bool
	inboundAccess    sync.Mutex
	inbound          goPacketRing
	inboundWritable  *sync.Cond
	inboundHeadroom  atomic.Int32
	inboundRearSpace atomic.Int32
	outbound         *OutboundQueue
	// queues is the device registry of every outbound queue (the default one and the
	// caller-owned ones): the byte budget is shared, so any release may have to wake a
	// waiter parked in a DIFFERENT queue.
	queuesAccess    sync.Mutex
	queues          map[*OutboundQueue]struct{}
	writableAccess  sync.Mutex
	writable        []*OutboundQueue
	writablePending atomic.Bool
	engineWake      goSignal
	closeSignal     chan struct{}
	onAttach        func()
	onClose         func()
	attachOnce      sync.Once
}

func NewMemoryTun(options MemoryTunOptions) *MemoryTun {
	batchSize := options.BatchSize
	if batchSize <= 0 {
		batchSize = memoryTunDefaultBatchSize
	}
	memoryTun := &MemoryTun{
		headroom:         options.Headroom,
		rearSpace:        options.RearSpace,
		batchSize:        batchSize,
		route:            options.Route,
		routeDestination: options.RouteByDestination,
		isLocalAddress:   options.IsLocalAddress,
		capabilities:     options.Capabilities.normalized(),
		inbound:          newGoPacketRing(4 * batchSize),
		engineWake:       make(goSignal, 1),
		closeSignal:      make(chan struct{}),
		onAttach:         options.OnAttach,
		onClose:          options.OnClose,
	}
	outboundHandler := options.Outbound
	if outboundHandler == nil {
		outboundHandler = buf.ReleaseMulti
	}
	memoryTun.inboundWritable = sync.NewCond(&memoryTun.inboundAccess)
	memoryTun.queues = make(map[*OutboundQueue]struct{})
	maxQueuedBytes := options.MaxQueuedBytes
	if maxQueuedBytes <= 0 {
		maxQueuedBytes = DefaultMemoryTunMaxQueuedBytes
	}
	memoryTun.maxQueuedBytes = int64(maxQueuedBytes)
	memoryTun.outbound = memoryTun.NewOutboundQueue(outboundHandler)
	memoryTun.mtu.Store(int32(options.MTU))
	return memoryTun
}

func (t *MemoryTun) Name() (string, error) {
	return "memory", nil
}

func (t *MemoryTun) Start() error {
	return nil
}

func (t *MemoryTun) UpdateOptions(tunOptions Options) error {
	return nil
}

func (t *MemoryTun) MTU() int {
	return int(t.mtu.Load())
}

func (t *MemoryTun) PathMTU(destination netip.Addr) uint32 {
	return uint32(t.outboundQueueForDestination(destination).mtu())
}

// outboundQueueForDestination resolves the queue a destination's traffic would use. A
// destination-routing callback answers directly. When only the packet-based Route callback is
// installed (the WireGuard peer router is the production case), PathMTU has no packet to offer it,
// so it builds a minimal header-shaped probe with that destination and lets the callback choose
// the peer. This is what keeps the path query and the actual write selecting the same per-peer
// queue instead of silently falling back to the default queue's MTU.
func (t *MemoryTun) outboundQueueForDestination(destination netip.Addr) *OutboundQueue {
	if !destination.IsValid() {
		return t.outbound
	}
	if t.routeDestination != nil {
		if queue := t.routeDestination(destination); queue != nil {
			return queue
		}
	}
	if t.route != nil {
		if probe := memoryTunDestinationProbe(destination); probe != nil {
			if queue := t.route(probe); queue != nil {
				return queue
			}
		}
		return t.outbound
	}
	return t.outbound
}

func memoryTunDestinationProbe(destination netip.Addr) []byte {
	probeAddress := destination.Unmap()
	if probeAddress.Is4() {
		packet := make([]byte, header.IPv4MinimumSize)
		packet[0] = 0x45
		binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)))
		packet[8] = 64
		packet[9] = uint8(header.UDPProtocolNumber)
		address := probeAddress.As4()
		copy(packet[12:16], address[:])
		copy(packet[16:20], address[:])
		return packet
	}
	if probeAddress.Is6() {
		packet := make([]byte, header.IPv6MinimumSize)
		packet[0] = 0x60
		packet[6] = uint8(header.UDPProtocolNumber)
		packet[7] = 64
		address := probeAddress.As16()
		copy(packet[8:24], address[:])
		copy(packet[24:40], address[:])
		return packet
	}
	return nil
}

func (t *MemoryTun) outboundQueue(packet []byte, destination netip.Addr) *OutboundQueue {
	queue := (*OutboundQueue)(nil)
	if t.route != nil && packet != nil {
		queue = t.route(packet)
	} else if t.routeDestination != nil {
		if !destination.IsValid() && packet != nil {
			if header.IPVersion(packet) == header.IPv4Version {
				destination = header.IPv4(packet).DestinationAddr()
			} else {
				destination = header.IPv6(packet).DestinationAddr()
			}
		}
		if destination.IsValid() {
			queue = t.routeDestination(destination)
		}
	}
	if queue == nil {
		return t.outbound
	}
	return queue
}

func (t *MemoryTun) UpdateMTU(mtu int) {
	t.mtu.Store(int32(mtu))
}

// attach marks the device as published to a stack and runs OnAttach the first time. The stack's
// platform IO calls it from start; tests may call it directly. Attaching again after a detach
// keeps the hook one-shot: the owner of the hook (a bridge) is not restartable by definition.
func (t *MemoryTun) attach() {
	t.attached.Store(true)
	t.attachOnce.Do(func() {
		if t.onAttach != nil {
			t.onAttach()
		}
	})
}

func (t *MemoryTun) Read(p []byte) (int, error) {
	return 0, os.ErrInvalid
}

func (t *MemoryTun) Write(p []byte) (int, error) {
	packets := [1][]byte{p}
	_, err := t.WritePackets(packets[:])
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

func (t *MemoryTun) WritePackets(packets [][]byte) (int, error) {
	return t.writePackets(packets, "", false)
}

func (t *MemoryTun) WritePacketsWithUser(packets [][]byte, user string) (int, error) {
	return t.writePackets(packets, user, false)
}

func (t *MemoryTun) WaitWritePackets(packets [][]byte) error {
	return t.WaitWritePacketsWithUser(packets, "")
}

func (t *MemoryTun) WaitWritePacketsWithUser(packets [][]byte, user string) error {
	_, err := t.writePackets(packets, user, true)
	return err
}

func (t *MemoryTun) writePackets(packets [][]byte, user string, wait bool) (int, error) {
	t.inboundAccess.Lock()
	if t.closed.Load() {
		t.inboundAccess.Unlock()
		return 0, os.ErrClosed
	}
	if !t.attached.Load() {
		t.inboundAccess.Unlock()
		return 0, nil
	}
	var headroom, rearSpace int
	accepted := 0
	notify := false
	for _, packet := range packets {
		if len(packet) == 0 || len(packet) > memoryTunMaxPacketSize {
			continue
		}
		var frameBytes int64
		if wait {
			// Park while either the packet ring or the device byte budget has no room,
			// and RESERVE inside the loop: the room check and the CAS are not atomic with
			// each other, so another queue can take the room in between. Skipping the
			// frame there would lose a blocking write silently; the loop simply parks and
			// retries instead.
			for {
				if t.closed.Load() {
					t.inboundAccess.Unlock()
					return accepted, os.ErrClosed
				}
				if !t.attached.Load() {
					t.inboundAccess.Unlock()
					return accepted, nil
				}
				headroom = int(t.inboundHeadroom.Load())
				rearSpace = int(t.inboundRearSpace.Load())
				frameBytes = int64(t.capabilities.DeviceHeader + headroom + len(packet) + rearSpace)
				if frameBytes > t.maxQueuedBytes {
					// No release can ever fit this frame: parking would wait forever.
					t.inboundAccess.Unlock()
					return accepted, errFrameExceedsByteBudget
				}
				if !t.inbound.full() && t.hasQueuedByteRoom(frameBytes) {
					if packetWriteHook != nil {
						packetWriteHook()
					}
					if t.reserveQueuedBytes(frameBytes) {
						break
					}
				}
				if notify {
					notify = false
					t.engineWake.notify()
				}
				t.inboundWritable.Wait()
			}
		} else {
			if t.inbound.full() {
				continue
			}
			headroom = int(t.inboundHeadroom.Load())
			rearSpace = int(t.inboundRearSpace.Load())
			frameBytes = int64(t.capabilities.DeviceHeader + headroom + len(packet) + rearSpace)
			if packetWriteHook != nil {
				packetWriteHook()
			}
			if !t.reserveQueuedBytes(frameBytes) {
				continue
			}
		}
		if t.inbound.empty() {
			notify = true
		}
		buffer := buf.NewSize(int(frameBytes))
		buffer.Resize(headroom, 0)
		buffer.Write(packet)
		t.inbound.pushWithUser(buffer, nil, 0, user)
		accepted++
	}
	t.inboundAccess.Unlock()
	if notify {
		t.engineWake.notify()
	}
	return accepted, nil
}

func (t *MemoryTun) Close() error {
	if t.closed.Swap(true) {
		return nil
	}
	t.inboundAccess.Lock()
	for !t.inbound.empty() {
		frame, _, _ := t.inbound.pop()
		t.releaseQueuedBytesLocked(int64(frame.Cap()))
		frame.Release()
	}
	t.inboundWritable.Broadcast()
	t.inboundAccess.Unlock()
	// The default queue is the device's own: closing it releases its rings. Caller-owned
	// queues are closed by their owners; until they are, their datagrams still exist and
	// the device total must keep saying so instead of pretending the memory was returned.
	t.outbound.Close()
	close(t.closeSignal)
	// The device is fully closed here: the rings are drained, the outbound queue is stopped and
	// the close signal is published. A hook that closes a transport and waits for its goroutines
	// is therefore safe to run, and it is what makes descriptor ownership deterministic.
	if t.onClose != nil {
		t.onClose()
	}
	return nil
}

func (t *MemoryTun) queueWritable(queue *OutboundQueue) {
	t.writableAccess.Lock()
	if queue.writableQueued {
		t.writableAccess.Unlock()
		return
	}
	queue.writableQueued = true
	t.writable = append(t.writable, queue)
	t.writablePending.Store(true)
	t.writableAccess.Unlock()
	t.engineWake.notify()
}

func (t *MemoryTun) takeWritable(spare []*OutboundQueue) []*OutboundQueue {
	if !t.writablePending.Swap(false) {
		return spare
	}
	t.writableAccess.Lock()
	queues := t.writable
	t.writable = spare
	for _, queue := range queues {
		queue.writableQueued = false
	}
	t.writableAccess.Unlock()
	return queues
}

// reserveQueuedBytes adds n to the device-wide queue budget, or reports false when the
// budget would be exceeded. The CAS loop makes the cap a hard bound on the writer path
// without taking the ring lock for the accounting.
func (t *MemoryTun) reserveQueuedBytes(n int64) bool {
	if n <= 0 {
		return true
	}
	for {
		current := t.queuedBytes.Load()
		if current+n > t.maxQueuedBytes {
			return false
		}
		if t.queuedBytes.CompareAndSwap(current, current+n) {
			return true
		}
	}
}

// hasQueuedByteRoom reports whether n more bytes fit without reserving them.
func (t *MemoryTun) hasQueuedByteRoom(n int64) bool {
	if n <= 0 {
		return true
	}
	return t.queuedBytes.Load()+n <= t.maxQueuedBytes
}

// releaseQueuedBytes returns n to the device-wide budget and wakes the writers parked on
// it. The notification is what connects an OUTBOUND queue's release to an INBOUND waiter:
// both draw from the same device budget, and a waiter that only ever hears about its own
// ring's space would sleep until Close.
func (t *MemoryTun) releaseQueuedBytes(n int64) {
	if n <= 0 {
		return
	}
	t.releaseQueuedBytesLocked(n)
	t.notifyByteWaiters()
	// The same release may unblock a data writer parked in ANY outbound queue: the budget
	// is one device-wide number, so the wake cannot be scoped to the releasing queue.
	t.notifyOutboundByteWaiters()
}

// releaseQueuedBytesLocked returns n to the device-wide budget without notifying. Callers
// that already hold inboundAccess (the read path, the Close drain) broadcast themselves.
func (t *MemoryTun) releaseQueuedBytesLocked(n int64) {
	if n <= 0 {
		return
	}
	for {
		current := t.queuedBytes.Load()
		next := max(current-n, 0)
		if t.queuedBytes.CompareAndSwap(current, next) {
			return
		}
	}
}

// notifyOutboundByteWaiters hands a byte-blocked outbound queue to the engine. Every
// registered queue is considered, because the released bytes belong to the device and any
// queue may have been the one waiting for them. The size check uses the queue's recorded
// blocked frame: a partial release that cannot fit a blocked frame must leave the queue
// armed (the next release re-checks) instead of waking it into another refusal.
// Callers must not hold the inbound lock or the queue lock (see readBurst).
func (t *MemoryTun) notifyOutboundByteWaiters() {
	t.queuesAccess.Lock()
	queues := make([]*OutboundQueue, 0, len(t.queues))
	for queue := range t.queues {
		queues = append(queues, queue)
	}
	t.queuesAccess.Unlock()
	for _, queue := range queues {
		if queue.closed.Load() {
			continue
		}
		needed := queue.minWaitNeed()
		if needed <= 0 {
			// No connection currently waits on this queue's byte budget: there is nobody to
			// wake, and a one-byte fallback would only produce empty wakeups.
			continue
		}
		if !t.hasQueuedByteRoom(needed) {
			continue
		}
		// transmitInterest is atomic precisely so this cross-queue notification does not
		// take another queue's access lock (release paths hold their own queue's lock).
		if queue.transmitInterest.CompareAndSwap(true, false) {
			t.queueWritable(queue)
		}
	}
}

// notifyByteWaiters wakes writers parked on the device byte budget. The broadcast happens
// under inboundAccess, the same mutex the waiters check their condition under, so a
// release cannot land between a waiter's check and its Wait.
func (t *MemoryTun) notifyByteWaiters() {
	t.inboundAccess.Lock()
	t.inboundWritable.Broadcast()
	t.inboundAccess.Unlock()
}

// QueuedBytes reports the bytes this device currently has queued (inbound ring plus all
// outbound queues).
func (t *MemoryTun) QueuedBytes() int {
	return int(t.queuedBytes.Load())
}

// MaxQueuedBytes reports the device-wide byte cap.
func (t *MemoryTun) MaxQueuedBytes() int {
	return int(t.maxQueuedBytes)
}

func (t *MemoryTun) newOutboundPacket(length int) *buf.Buffer {
	// The device header is reserved here and filled at the hand-off, after fragmentation: a fragment
	// is a slice of the IP packet and must not inherit the header, so the header cannot be part of
	// the bytes the queue holds.
	packet := buf.NewSize(t.capabilities.DeviceHeader + t.headroom + length + t.rearSpace)
	packet.Resize(t.capabilities.DeviceHeader+t.headroom, 0)
	return packet
}

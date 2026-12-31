package tun

import (
	"context"
	"io"
	"net"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/canceler"
	"github.com/sagernet/sing/common/control"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/pipe"
	"github.com/sagernet/sing/common/x/list"
	"github.com/sagernet/sing/contrab/freelru"
	"github.com/sagernet/sing/contrab/maphash"
)

type NATMapping uint8

const (
	NATMappingEndpointIndependent NATMapping = iota
	NATMappingAddressDependent
	NATMappingAddressAndPortDependent
)

type NATFiltering uint8

const (
	NATFilteringEndpointIndependent NATFiltering = iota
	NATFilteringAddressDependent
	NATFilteringAddressAndPortDependent
)

type UDPNatPrepareFunc func(source M.Socksaddr, destination M.Socksaddr, userData any) (bool, context.Context, N.PacketWriter, N.CloseHandlerFunc)

type UDPNatOptions struct {
	Handler   N.UDPConnectionHandlerEx
	Prepare   UDPNatPrepareFunc
	Timeout   time.Duration
	Shared    bool
	Mapping   NATMapping
	Filtering NATFiltering
	MaxSize   uint32

	// MaxBytesPerSession caps the payload bytes queued for ONE session. The existing
	// per-session queue cap is a packet COUNT (64), which at the 64 KiB maximum datagram
	// is 4 MiB of memory per session - the byte cap is the real bound. Zero selects
	// DefaultUDPNatMaxBytesPerSession.
	MaxBytesPerSession int
	// MaxBytes caps the payload bytes queued across ALL sessions of this NAT. A session
	// count alone (MaxSize) times a per-session byte cap would allow a phone-sized
	// aggregate. Zero selects DefaultUDPNatMaxBytes.
	MaxBytes int
	// PacketQueueCapacity is the number of datagram slots in each session's queue.
	// It is an internal transport capability, not a user configuration value.
	// Each slot is one queued packet pointer; queued payload bytes remain bounded by
	// MaxBytesPerSession and MaxBytes, and enqueue remains nonblocking. Zero selects
	// DefaultUDPNatPacketQueueCapacity (64).
	PacketQueueCapacity int

	InterfaceFinder control.InterfaceFinder
}

// UDP NAT queue policy. These are policy values, not protocol constants: they trade a
// burst of queued datagrams (a slow consumer, a handler that has not started reading)
// against the memory a phone may hold for the NAT. The per-session value is 16 maximal
// IPv4 datagrams or ~170 typical 1.5 KiB ones; the shared value fits a few hundred
// sessions with a packet or two queued each.
const (
	DefaultUDPNatMaxBytesPerSession  = 256 << 10
	DefaultUDPNatMaxBytes            = 8 << 20
	DefaultUDPNatPacketQueueCapacity = 64
)

type udpNatSessionKey struct {
	user            string
	sourceAddr      netip.Addr
	destinationAddr netip.Addr
	sourcePort      uint16
	destinationPort uint16
	interfaceIndex  uint32
}

type udpNatFilterKey struct {
	sessionID uint64
	peer      netip.AddrPort
}

type udpNatEgressEntry struct {
	prefix         netip.Prefix
	interfaceIndex uint32
}

const udpNatEgressLinearThreshold = 8

type udpNatEgressBuckets struct {
	inet4 [256][]udpNatEgressEntry
	inet6 [256][]udpNatEgressEntry
}

type udpNatEgressTable struct {
	entries []udpNatEgressEntry
	buckets *udpNatEgressBuckets
}

type UDPNat struct {
	handler             N.UDPConnectionHandlerEx
	prepare             UDPNatPrepareFunc
	timeout             time.Duration
	mapping             NATMapping
	filtering           NATFiltering
	cache               *freelru.Cache[udpNatSessionKey, *UDPNatConn]
	filterCache         *freelru.Cache[udpNatFilterKey, *UDPNatConn]
	nextFilterSessionID atomic.Uint64
	interfaceFinder     control.InterfaceFinder
	interfaceElement    *list.Element[control.InterfaceUpdateCallback]
	egress              atomic.Pointer[udpNatEgressTable]
	classAccess         sync.Mutex
	classConns          map[uint32]map[*UDPNatConn]struct{}
	cleanup             *udpNatCleanupQueue
	// maxQueuedBytes is the per-NAT shared cap; queuedBytes is what the sessions hold.
	// The reservation is a CAS loop so the cap is a hard bound without a lock on the
	// packet path.
	maxQueuedBytes      int64
	maxBytesPerSession  int
	packetQueueCapacity int
	maxSize             int
	queuedBytes         atomic.Int64
	sessionsCreated     atomic.Uint64
	state               atomic.Uint32
	lifecycleAccess     sync.Mutex
	closeOnce           sync.Once
	cleanupDone         chan struct{}
	cleanupWait         sync.WaitGroup
}

func NewUDPNat(options UDPNatOptions) *UDPNat {
	if options.Timeout == 0 {
		panic("invalid timeout")
	}
	maxSize := options.MaxSize
	if maxSize == 0 {
		if runtime.GOOS == "ios" {
			maxSize = 4096
		} else {
			maxSize = 16384
		}
	}
	hasher := maphash.NewHasher[udpNatSessionKey]()
	cache := common.Must1(freelru.New[udpNatSessionKey, *UDPNatConn](maxSize, hasher.Hash32, options.Shared))
	var filterCache *freelru.Cache[udpNatFilterKey, *UDPNatConn]
	if NATMapping(options.Filtering) > options.Mapping {
		filterHasher := maphash.NewHasher[udpNatFilterKey]()
		filterCache = common.Must1(freelru.New[udpNatFilterKey, *UDPNatConn](maxSize, filterHasher.Hash32, options.Shared))
	}
	service := &UDPNat{
		handler:         options.Handler,
		prepare:         options.Prepare,
		timeout:         options.Timeout,
		mapping:         options.Mapping,
		filtering:       options.Filtering,
		cache:           cache,
		filterCache:     filterCache,
		interfaceFinder: options.InterfaceFinder,
		classConns:      make(map[uint32]map[*UDPNatConn]struct{}),
		cleanupDone:     make(chan struct{}),
	}
	maxQueuedBytes := options.MaxBytes
	if maxQueuedBytes <= 0 {
		maxQueuedBytes = DefaultUDPNatMaxBytes
	}
	service.maxQueuedBytes = int64(maxQueuedBytes)
	service.maxSize = int(maxSize)
	service.maxBytesPerSession = options.MaxBytesPerSession
	if service.maxBytesPerSession <= 0 {
		service.maxBytesPerSession = DefaultUDPNatMaxBytesPerSession
	}
	service.packetQueueCapacity = options.PacketQueueCapacity
	if service.packetQueueCapacity <= 0 {
		service.packetQueueCapacity = DefaultUDPNatPacketQueueCapacity
	}
	service.cleanup = newUDPNatCleanupQueue(service)
	cache.SetLifetime(options.Timeout)
	cache.SetHealthCheck(func(_ udpNatSessionKey, conn *UDPNatConn) bool {
		select {
		case <-conn.doneChan:
			return false
		default:
			return true
		}
	})
	cache.SetOnEvict(func(_ udpNatSessionKey, conn *UDPNatConn) {
		conn.closeFromCache()
	})
	if filterCache != nil {
		filterCache.SetOnEvict(func(key udpNatFilterKey, conn *UDPNatConn) {
			conn.removeFilterPeer(key.peer)
		})
	}
	return service
}

func (s *UDPNat) Close() error {
	s.closeOnce.Do(func() {
		s.lifecycleAccess.Lock()
		previousState := s.state.Swap(udpNatStateClosed)
		if previousState == udpNatStateStarted {
			close(s.cleanupDone)
		}
		s.lifecycleAccess.Unlock()
		if previousState == udpNatStateStarted {
			s.cleanupWait.Wait()
		}
		if s.interfaceElement != nil {
			s.interfaceFinder.UnregisterInterfaceUpdateCallback(s.interfaceElement)
			s.interfaceElement = nil
		}
		s.cache.Purge()
		if s.filterCache != nil {
			s.filterCache.Purge()
		}
		s.cleanup.clear()
	})
	return nil
}

func (s *UDPNat) reloadInterfaces() {
	s.updateInterfaces(s.interfaceFinder.Interfaces())
}

func (s *UDPNat) updateInterfaces(interfaces []control.Interface) {
	var entries []udpNatEgressEntry
	for _, networkInterface := range interfaces {
		if networkInterface.Flags&net.FlagUp == 0 ||
			networkInterface.Flags&net.FlagLoopback != 0 ||
			networkInterface.Flags&net.FlagPointToPoint != 0 ||
			networkInterface.Flags&net.FlagBroadcast == 0 {
			continue
		}
		for _, prefix := range networkInterface.Addresses {
			if !prefix.Addr().IsGlobalUnicast() {
				continue
			}
			entries = append(entries, udpNatEgressEntry{prefix.Masked(), uint32(networkInterface.Index)})
		}
	}
	s.egress.Store(newUDPNatEgressTable(entries))
	var closeConns []*UDPNatConn
	s.classAccess.Lock()
	for interfaceIndex, conns := range s.classConns {
		if !slices.ContainsFunc(entries, func(entry udpNatEgressEntry) bool {
			return entry.interfaceIndex == interfaceIndex
		}) {
			for conn := range conns {
				closeConns = append(closeConns, conn)
			}
			delete(s.classConns, interfaceIndex)
		}
	}
	s.classAccess.Unlock()
	for _, conn := range closeConns {
		conn.Close()
	}
}

func (s *UDPNat) classify(destination M.Socksaddr) uint32 {
	table := s.egress.Load()
	if table == nil || !destination.IsIP() {
		return 0
	}
	return table.lookup(destination.Addr.Unmap())
}

func newUDPNatEgressTable(entries []udpNatEgressEntry) *udpNatEgressTable {
	entries = slices.Clone(entries)
	slices.SortStableFunc(entries, func(a, b udpNatEgressEntry) int {
		return b.prefix.Bits() - a.prefix.Bits()
	})
	table := &udpNatEgressTable{entries: entries}
	if len(entries) <= udpNatEgressLinearThreshold {
		return table
	}
	buckets := new(udpNatEgressBuckets)
	for _, entry := range entries {
		address := entry.prefix.Addr().Unmap()
		bits := entry.prefix.Bits()
		var target *[256][]udpNatEgressEntry
		var firstByte byte
		if address.Is4() {
			target = &buckets.inet4
			firstByte = address.As4()[0]
		} else {
			target = &buckets.inet6
			firstByte = address.As16()[0]
		}
		if bits >= 8 {
			target[firstByte] = append(target[firstByte], entry)
			continue
		}
		var mask byte
		if bits > 0 {
			mask = ^byte(0) << (8 - bits)
		}
		firstByte &= mask
		for index := 0; index < 1<<(8-bits); index++ {
			bucketIndex := firstByte + byte(index)
			target[bucketIndex] = append(target[bucketIndex], entry)
		}
	}
	table.buckets = buckets
	return table
}

func (t *udpNatEgressTable) lookup(address netip.Addr) uint32 {
	entries := t.entries
	if t.buckets != nil {
		if address.Is4() {
			entries = t.buckets.inet4[address.As4()[0]]
		} else {
			entries = t.buckets.inet6[address.As16()[0]]
		}
	}
	for _, entry := range entries {
		if entry.prefix.Contains(address) {
			return entry.interfaceIndex
		}
	}
	return 0
}

func (s *UDPNat) registerClass(conn *UDPNatConn) {
	s.classAccess.Lock()
	conns := s.classConns[conn.interfaceIndex]
	if conns == nil {
		conns = make(map[*UDPNatConn]struct{})
		s.classConns[conn.interfaceIndex] = conns
	}
	conns[conn] = struct{}{}
	s.classAccess.Unlock()
}

func (s *UDPNat) unregisterClass(conn *UDPNatConn) {
	s.classAccess.Lock()
	conns := s.classConns[conn.interfaceIndex]
	if conns != nil {
		delete(conns, conn)
		if len(conns) == 0 {
			delete(s.classConns, conn.interfaceIndex)
		}
	}
	s.classAccess.Unlock()
}

func (s *UDPNat) NewPacket(bufferSlices [][]byte, source M.Socksaddr, destination M.Socksaddr, userData any) {
	s.newPacket(s.sessionKey(source, destination), bufferSlices, source, destination, userData, "")
}

func (s *UDPNat) newPacket(key udpNatSessionKey, bufferSlices [][]byte, source M.Socksaddr, destination M.Socksaddr, userData any, user string) {
	key.user = user
	conn, ok := s.getOrCreate(key, source, destination, userData, nil)
	if !ok {
		return
	}
	readWaitOptions := conn.loadReadWaitOptions()
	var dataLen int
	for _, bufferSlice := range bufferSlices {
		dataLen += len(bufferSlice)
	}
	buffer := readWaitOptions.NewBufferSize(dataLen)
	for _, bufferSlice := range bufferSlices {
		buffer.Write(bufferSlice)
	}
	readWaitOptions.PostReturn(buffer)
	conn.enqueue(buffer, destination)
}

func (s *UDPNat) sessionKey(source M.Socksaddr, destination M.Socksaddr) udpNatSessionKey {
	key := udpNatSessionKey{
		sourceAddr: source.Addr.Unmap(),
		sourcePort: source.Port,
	}
	switch s.mapping {
	case NATMappingEndpointIndependent:
		key.interfaceIndex = s.classify(destination)
	case NATMappingAddressDependent:
		key.destinationAddr = destination.Addr.Unmap()
	case NATMappingAddressAndPortDependent:
		key.destinationAddr = destination.Addr.Unmap()
		key.destinationPort = destination.Port
	}
	return key
}

func (s *UDPNat) getOrCreate(key udpNatSessionKey, source M.Socksaddr, destination M.Socksaddr, userData any, initialize func(*UDPNatConn)) (*UDPNatConn, bool) {
	if s.state.Load() != udpNatStateStarted {
		return nil, false
	}
	var (
		newContext context.Context
		newOnClose N.CloseHandlerFunc
	)
	conn, loaded, ok := s.cache.GetAndRefreshOrAdd(key, func() (*UDPNatConn, bool) {
		ok, ctx, writer, onClose := s.prepare(source, destination, userData)
		if !ok {
			return nil, false
		}
		newConn := &UDPNatConn{
			service:        s,
			key:            key,
			writer:         writer,
			localAddr:      source,
			packetChan:     make(chan *N.PacketBuffer, s.packetQueueCapacity),
			maxQueuedBytes: int64(s.maxBytesPerSession),
			doneChan:       make(chan struct{}),
			readDeadline:   pipe.MakeDeadline(),
			writeDeadline:  pipe.MakeDeadline(),
		}
		newConn.cleanupEntry = &udpNatCleanupEntry{
			conn:  newConn,
			index: -1,
		}
		if s.filtering != NATFilteringEndpointIndependent {
			if destination.IsIP() {
				newConn.filterPeer = s.filterPeer(destination)
				newConn.filterPeerValid = true
			}
			if s.filterCache != nil {
				filterSessionID := s.nextFilterSessionID.Add(1)
				if filterSessionID == 0 {
					filterSessionID = s.nextFilterSessionID.Add(1)
				}
				newConn.filterSessionID = filterSessionID
			}
		}
		interfaceIndex := key.interfaceIndex
		if s.mapping != NATMappingEndpointIndependent {
			interfaceIndex = s.classify(destination)
		}
		if interfaceIndex != 0 {
			newConn.interfaceIndex = interfaceIndex
			s.registerClass(newConn)
		}
		// The handler runs the outbound creation for this entry. Deriving its context from the
		// entry means an evicted entry cancels a dial nobody is waiting for any more.
		newContext, newConn.cancelContext = context.WithCancel(ctx)
		newOnClose = onClose
		s.sessionsCreated.Add(1)
		return newConn, true
	})
	if !ok {
		return nil, false
	}
	if s.state.Load() != udpNatStateStarted {
		conn.Close()
		s.cache.Peek(key)
		return nil, false
	}
	if !loaded {
		s.cleanup.addOrUpdate(conn.cleanupEntry, time.Now().Add(s.timeout))
		if initialize != nil {
			initialize(conn)
		}
		if conn.isClosed() {
			if newOnClose != nil {
				newOnClose(io.ErrClosedPipe)
			}
			return nil, false
		}
		go s.handler.NewPacketConnectionEx(newContext, conn, source, destination, newOnClose)
	}
	conn.addFilterPeer(destination)
	return conn, true
}

// udpNatDroppedPackets counts datagrams discarded because a session's queue was full or the
// session was closed. It is incremented only on the drop path, so it adds no work to a healthy
// flow, and it is the only way to tell "the tunnel went idle" apart from "the queue shed load".
var udpNatDroppedPackets atomic.Uint64

// UDPNatDroppedPackets reports how many datagrams UDP NAT has dropped since process start.
func UDPNatDroppedPackets() uint64 {
	return udpNatDroppedPackets.Load()
}

// udpNatDroppedBytes is the payload-byte companion of udpNatDroppedPackets: the queue
// caps are byte budgets, so "how much was shed" is a byte question. Together with
// UDPNat.QueuedBytes and the handler's reads it gives the conservation identity
//
//	accepted == delivered + droppedBytes + queuedBytes
//
// which is what makes a drop attributable instead of merely visible.
var udpNatDroppedBytes atomic.Uint64

// UDPNatDroppedBytes reports the payload bytes discarded by the UDP NAT queues since
// process start (queue full, session closed, teardown).
func UDPNatDroppedBytes() uint64 {
	return udpNatDroppedBytes.Load()
}

// reserveCounter adds n to counter if the result stays within limit. The CAS loop makes
// the cap a hard bound without a lock on the packet path; a failed reservation adds
// nothing.
func reserveCounter(counter *atomic.Int64, limit, n int64) bool {
	for {
		current := counter.Load()
		if current+n > limit {
			return false
		}
		if counter.CompareAndSwap(current, current+n) {
			return true
		}
	}
}

// releaseCounter returns n to counter, never below zero (a release without a matching
// reservation is a bookkeeping defect, not a reason to go negative).
func releaseCounter(counter *atomic.Int64, n int64) {
	for {
		current := counter.Load()
		next := max(current-n, 0)
		if counter.CompareAndSwap(current, next) {
			return
		}
	}
}

// tryQueueBytes reserves payload bytes against the session cap and then the NAT-wide
// shared cap. The session reservation is returned if the shared one refuses, so a
// refused datagram leaves no charge behind.
func (c *UDPNatConn) tryQueueBytes(n int64) bool {
	if n <= 0 {
		return true
	}
	sessionLimited := c.maxQueuedBytes > 0
	if sessionLimited && !reserveCounter(&c.queuedBytes, c.maxQueuedBytes, n) {
		return false
	}
	if c.service != nil && c.service.maxQueuedBytes > 0 {
		if !reserveCounter(&c.service.queuedBytes, c.service.maxQueuedBytes, n) {
			if sessionLimited {
				releaseCounter(&c.queuedBytes, n)
			}
			return false
		}
	}
	return true
}

// releaseQueuedBytes returns payload bytes to both counters after a datagram leaves the
// queue (read or discarded).
func (c *UDPNatConn) releaseQueuedBytes(n int64) {
	if n <= 0 {
		return
	}
	if c.maxQueuedBytes > 0 {
		releaseCounter(&c.queuedBytes, n)
	}
	if c.service != nil && c.service.maxQueuedBytes > 0 {
		releaseCounter(&c.service.queuedBytes, n)
	}
}

// QueuedBytes reports the payload bytes this session currently has queued.
func (c *UDPNatConn) QueuedBytes() int {
	return int(c.queuedBytes.Load())
}

// MaxQueuedBytes reports this session's byte cap.
func (c *UDPNatConn) MaxQueuedBytes() int {
	return int(c.maxQueuedBytes)
}

// QueuedBytes reports the payload bytes ALL sessions of this NAT currently have queued.
func (s *UDPNat) QueuedBytes() int {
	return int(s.queuedBytes.Load())
}

// MaxQueuedBytes reports the NAT-wide shared byte cap.
func (s *UDPNat) MaxQueuedBytes() int {
	return int(s.maxQueuedBytes)
}

func (c *UDPNatConn) enqueue(buffer *buf.Buffer, destination M.Socksaddr) {
	c.packetAccess.RLock()
	select {
	case <-c.doneChan:
		udpNatDroppedPackets.Add(1)
		udpNatDroppedBytes.Add(uint64(buffer.Len()))
		buffer.Release()
		c.packetAccess.RUnlock()
		return
	default:
	}
	length := int64(buffer.Len())
	// Both byte caps are reserved BEFORE the packet exists, so a refused datagram never
	// allocates a packet buffer and the queue cannot exceed the budgets through a race.
	if !c.tryQueueBytes(length) {
		udpNatDroppedPackets.Add(1)
		udpNatDroppedBytes.Add(uint64(length))
		buffer.Release()
		c.packetAccess.RUnlock()
		return
	}
	packet := N.NewPacketBuffer()
	*packet = N.PacketBuffer{
		Buffer:      buffer,
		Destination: destination,
	}
	select {
	case c.packetChan <- packet:
	default:
		udpNatDroppedPackets.Add(1)
		udpNatDroppedBytes.Add(uint64(length))
		c.releaseQueuedBytes(length)
		packet.Buffer.Release()
		N.PutPacketBuffer(packet)
	}
	c.packetAccess.RUnlock()
}

func (s *UDPNat) NewPacketBatch(buffers []*buf.Buffer, sources []M.Socksaddr, destination M.Socksaddr, userData any) {
	if len(buffers) != len(sources) {
		buf.ReleaseMulti(buffers)
		return
	}
	for index, buffer := range buffers {
		conn, ok := s.getOrCreate(s.sessionKey(sources[index], destination), sources[index], destination, userData, nil)
		if !ok {
			buffer.Release()
			continue
		}
		readWaitOptions := conn.loadReadWaitOptions()
		conn.enqueue(readWaitOptions.Copy(buffer), destination)
	}
}

func (s *UDPNat) filterPeer(destination M.Socksaddr) netip.AddrPort {
	if s.filtering == NATFilteringAddressDependent {
		return netip.AddrPortFrom(destination.Addr.Unmap(), 0)
	}
	return netip.AddrPortFrom(destination.Addr.Unmap(), destination.Port)
}

func (s *UDPNat) Purge() {
	if s.filterCache != nil {
		s.filterCache.Purge()
	}
	s.cache.Purge()
}

func (s *UDPNat) PurgeExpired() {
	s.cache.PurgeExpired()
}

var (
	_ canceler.PacketConn          = (*UDPNatConn)(nil)
	_ N.PacketBatchReadWaitCreator = (*UDPNatConn)(nil)
	_ N.PacketBatchWriteCreator    = (*UDPNatConn)(nil)
)

type UDPNatConn struct {
	service        *UDPNat
	key            udpNatSessionKey
	interfaceIndex uint32
	writer         N.PacketWriter
	localAddr      M.Socksaddr
	packetChan     chan *N.PacketBuffer
	// queuedBytes is the payload this session has queued, bounded by maxQueuedBytes.
	// It is a CAS counter rather than a field under packetAccess because the read path
	// (ReadPacket) and the close drain do not hold that lock through the channel hand-off.
	queuedBytes    atomic.Int64
	maxQueuedBytes int64
	packetAccess   sync.RWMutex
	closeOnce      sync.Once
	// cancelContext ends the per-entry lifetime: the handler's NewPacketConnectionEx runs on a
	// context derived from this entry, so closing the entry cancels the dial it launched. The
	// entry is closed by the idle timer, an explicit Close, and by eviction from the cache;
	// before this existed the dial kept running after every one of them.
	cancelContext   context.CancelFunc
	doneChan        chan struct{}
	readDeadline    pipe.Deadline
	writeDeadline   pipe.Deadline
	readWaitOptions atomic.Pointer[N.ReadWaitOptions]
	readBatch       *udpNatReadBatch
	cleanupEntry    *udpNatCleanupEntry
	filterSessionID uint64
	filterPeer      netip.AddrPort
	filterPeerValid bool
	filterAccess    sync.Mutex
	filterPeers     map[netip.AddrPort]struct{}
}

type udpNatReadBatch struct {
	buffers      []*buf.Buffer
	destinations []M.Socksaddr
}

func (c *UDPNatConn) loadReadWaitOptions() N.ReadWaitOptions {
	options := c.readWaitOptions.Load()
	if options == nil {
		return N.ReadWaitOptions{}
	}
	return *options
}

func (c *UDPNatConn) addFilterPeer(destination M.Socksaddr) {
	if c.filterSessionID == 0 || !destination.IsIP() {
		return
	}
	key := udpNatFilterKey{
		sessionID: c.filterSessionID,
		peer:      c.service.filterPeer(destination),
	}
	if c.filterPeerValid && c.filterPeer == key.peer {
		return
	}
	if c.isClosed() || c.service.state.Load() != udpNatStateStarted {
		return
	}
	c.service.filterCache.Add(key, c)
	c.filterAccess.Lock()
	if c.isClosed() || c.service.state.Load() != udpNatStateStarted {
		c.filterAccess.Unlock()
		c.service.filterCache.Remove(key)
		return
	}
	if c.filterPeers == nil {
		c.filterPeers = make(map[netip.AddrPort]struct{})
	}
	c.filterPeers[key.peer] = struct{}{}
	c.filterAccess.Unlock()
	filterConn, loaded := c.service.filterCache.Peek(key)
	if !loaded || filterConn != c {
		c.removeFilterPeer(key.peer)
		return
	}
	if c.isClosed() || c.service.state.Load() != udpNatStateStarted {
		c.service.filterCache.Remove(key)
	}
}

func (c *UDPNatConn) removeFilterPeer(peer netip.AddrPort) {
	c.filterAccess.Lock()
	delete(c.filterPeers, peer)
	c.filterAccess.Unlock()
}

func (c *UDPNatConn) clearFilterPeers() {
	if c.filterSessionID == 0 {
		return
	}
	c.filterAccess.Lock()
	filterPeers := c.filterPeers
	c.filterPeers = nil
	c.filterAccess.Unlock()
	for peer := range filterPeers {
		c.service.filterCache.Remove(udpNatFilterKey{
			sessionID: c.filterSessionID,
			peer:      peer,
		})
	}
}

func (c *UDPNatConn) allowPeer(destination M.Socksaddr) bool {
	if c.service.filtering == NATFilteringEndpointIndependent || !destination.IsIP() {
		return true
	}
	peer := c.service.filterPeer(destination)
	if c.filterPeerValid && c.filterPeer == peer {
		return true
	}
	if c.filterSessionID == 0 {
		return false
	}
	filterConn, loaded := c.service.filterCache.Get(udpNatFilterKey{
		sessionID: c.filterSessionID,
		peer:      peer,
	})
	return loaded && filterConn == c
}

func (c *UDPNatConn) ReadPacket(buffer *buf.Buffer) (addr M.Socksaddr, err error) {
	select {
	case <-c.readDeadline.Wait():
		return M.Socksaddr{}, os.ErrDeadlineExceeded
	default:
	}
	select {
	case p := <-c.packetChan:
		if buffer.IsFull() {
			err = io.ErrShortBuffer
		} else {
			_, err = buffer.Write(p.Buffer.Bytes())
		}
		destination := p.Destination
		c.releaseQueuedBytes(int64(p.Buffer.Len()))
		p.Buffer.Release()
		N.PutPacketBuffer(p)
		return destination, err
	case <-c.doneChan:
		return M.Socksaddr{}, io.ErrClosedPipe
	case <-c.readDeadline.Wait():
		return M.Socksaddr{}, os.ErrDeadlineExceeded
	}
}

func (c *UDPNatConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	err := c.writeError()
	if err != nil {
		buffer.Release()
		return err
	}
	if !c.allowPeer(destination) {
		buffer.Release()
		return nil
	}
	err = c.writer.WritePacket(buffer, destination)
	if err == nil {
		c.refreshLifetime()
	}
	return err
}

// refreshLifetime moves this session's expiry forward.
//
// # Why the reply path refreshes too
//
// The lifetime used to be refreshed only on EGRESS, when an outbound datagram looked the session
// up. A UDP flow is not one-directional: a download, a video stream, a QUIC transfer that is
// receiving pushes almost nothing upstream for the length of the transfer, and its mapping expired
// mid-stream even though data was flowing down. The session is what owns the NAT entry, so any
// datagram it carries - in either direction - is evidence that it is still in use.
func (c *UDPNatConn) refreshLifetime() {
	if c.service.state.Load() != udpNatStateStarted {
		return
	}
	if c.isClosed() {
		return
	}
	c.service.cleanup.addOrUpdate(c.cleanupEntry, time.Now().Add(c.service.timeout))
}

func (c *UDPNatConn) CreatePacketBatchWriter() (N.PacketBatchWriter, bool) {
	if c.service.filtering != NATFilteringEndpointIndependent {
		return nil, false
	}
	writer, created := bufio.CreatePacketBatchWriter(c.writer)
	if !created {
		return nil, false
	}
	return &udpNatPacketBatchWriter{conn: c, writer: writer}, true
}

type udpNatPacketBatchWriter struct {
	conn   *UDPNatConn
	writer N.PacketBatchWriter
}

func (w *udpNatPacketBatchWriter) WritePacketBatch(buffers []*buf.Buffer, destinations []M.Socksaddr) error {
	err := w.conn.writeError()
	if err != nil {
		buf.ReleaseMulti(buffers)
		return err
	}
	err = w.writer.WritePacketBatch(buffers, destinations)
	if err == nil {
		// Same reason as the single-datagram path: a batch of replies is traffic on this session.
		w.conn.refreshLifetime()
	}
	return err
}

func (w *udpNatPacketBatchWriter) Upstream() any {
	return w.conn
}

func (c *UDPNatConn) writeError() error {
	if c.isClosed() {
		return os.ErrClosed
	}
	select {
	case <-c.writeDeadline.Wait():
		return os.ErrDeadlineExceeded
	default:
		return nil
	}
}

func (c *UDPNatConn) InitializeReadWaiter(options N.ReadWaitOptions) (needCopy bool) {
	c.readWaitOptions.Store(&options)
	return false
}

func (c *UDPNatConn) WaitReadPacket() (buffer *buf.Buffer, destination M.Socksaddr, err error) {
	return c.waitReadPacket(c.loadReadWaitOptions())
}

func (c *UDPNatConn) waitReadPacket(options N.ReadWaitOptions) (buffer *buf.Buffer, destination M.Socksaddr, err error) {
	select {
	case <-c.readDeadline.Wait():
		return nil, M.Socksaddr{}, os.ErrDeadlineExceeded
	default:
	}
	select {
	case packet := <-c.packetChan:
		// Every dequeuing path settles the queue's byte reservation exactly once. This
		// fast path used to only recycle the packet wrapper, leaving the charge behind:
		// the session then dropped the next datagram against a phantom reservation.
		c.releaseQueuedBytes(int64(packet.Buffer.Len()))
		buffer = options.Copy(packet.Buffer)
		destination = packet.Destination
		N.PutPacketBuffer(packet)
		return
	case <-c.doneChan:
		return nil, M.Socksaddr{}, io.ErrClosedPipe
	case <-c.readDeadline.Wait():
		return nil, M.Socksaddr{}, os.ErrDeadlineExceeded
	}
}

func (c *UDPNatConn) CreatePacketBatchReadWaiter() (N.PacketBatchReadWaiter, bool) {
	return c, true
}

func (c *UDPNatConn) WaitReadPackets() (buffers []*buf.Buffer, destinations []M.Socksaddr, err error) {
	batch := c.readBatch
	if batch != nil {
		clear(batch.buffers)
		clear(batch.destinations)
	}
	options := c.loadReadWaitOptions()
	buffer, destination, err := c.waitReadPacket(options)
	if err != nil {
		return nil, nil, err
	}
	batchSize := options.BatchSize
	if batchSize <= 0 {
		batchSize = 1
	}
	if batch == nil {
		batch = new(udpNatReadBatch)
		c.readBatch = batch
	}
	buffers = batch.buffers[:0]
	destinations = batch.destinations[:0]
	defer func() {
		batch.buffers = buffers
		batch.destinations = destinations
	}()
	buffers = append(buffers, buffer)
	destinations = append(destinations, destination)
	for len(buffers) < batchSize {
		select {
		case packet := <-c.packetChan:
			c.releaseQueuedBytes(int64(packet.Buffer.Len()))
			buffers = append(buffers, options.Copy(packet.Buffer))
			destinations = append(destinations, packet.Destination)
			N.PutPacketBuffer(packet)
		default:
			return
		}
	}
	return
}

func (c *UDPNatConn) Timeout() time.Duration {
	rawConn, lifetime, loaded := c.service.cache.PeekWithLifetime(c.key)
	if !loaded || rawConn != c {
		return 0
	}
	if lifetime.UnixMilli() == 0 {
		return 0
	}
	return time.Until(lifetime)
}

func (c *UDPNatConn) SetTimeout(timeout time.Duration) bool {
	updated := c.service.cache.UpdateLifetime(c.key, c, timeout)
	if !updated {
		return false
	}
	if timeout == 0 {
		c.service.cleanup.remove(c.cleanupEntry)
	} else {
		c.service.cleanup.addOrUpdate(c.cleanupEntry, time.Now().Add(timeout))
	}
	return true
}

func (c *UDPNatConn) Close() error {
	c.close()
	if c.service.state.Load() == udpNatStateStarted {
		c.service.cleanup.addOrUpdate(c.cleanupEntry, time.Now())
	}
	return nil
}

func (c *UDPNatConn) close() {
	c.closeOnce.Do(func() {
		c.packetAccess.Lock()
		close(c.doneChan)
		drained := false
		for !drained {
			select {
			case packet := <-c.packetChan:
				// A datagram this session accepted but will never deliver: it was
				// received from the TUN and is discarded by the close, so it belongs in
				// the drop counters exactly like a queue-full drop. Without this the
				// diagnostics' "received = delivered + dropped" identity has a silent
				// remainder whenever a session is torn down with packets still queued,
				// which is the shape a burst with eviction produces. The byte budget is
				// returned here too: a closed session must not keep charging the
				// NAT-wide reservation.
				udpNatDroppedPackets.Add(1)
				udpNatDroppedBytes.Add(uint64(packet.Buffer.Len()))
				c.releaseQueuedBytes(int64(packet.Buffer.Len()))
				packet.Buffer.Release()
				N.PutPacketBuffer(packet)
			default:
				drained = true
			}
		}
		c.packetAccess.Unlock()
		c.clearFilterPeers()
		if c.interfaceIndex != 0 {
			c.service.unregisterClass(c)
		}
		if c.cancelContext != nil {
			c.cancelContext()
		}
		common.Close(c.writer)
	})
}

func (c *UDPNatConn) closeFromCache() {
	c.close()
	c.service.cleanup.remove(c.cleanupEntry)
}

func (c *UDPNatConn) isClosed() bool {
	select {
	case <-c.doneChan:
		return true
	default:
		return false
	}
}

func (c *UDPNatConn) LocalAddr() net.Addr {
	return c.localAddr
}

func (c *UDPNatConn) RemoteAddr() net.Addr {
	return M.Socksaddr{}
}

func (c *UDPNatConn) SetDeadline(t time.Time) error {
	if c.isClosed() {
		return io.ErrClosedPipe
	}
	c.readDeadline.Set(t)
	c.writeDeadline.Set(t)
	return nil
}

func (c *UDPNatConn) SetReadDeadline(t time.Time) error {
	if c.isClosed() {
		return io.ErrClosedPipe
	}
	c.readDeadline.Set(t)
	return nil
}

func (c *UDPNatConn) SetWriteDeadline(t time.Time) error {
	if c.isClosed() {
		return io.ErrClosedPipe
	}
	c.writeDeadline.Set(t)
	return nil
}

func (c *UDPNatConn) Upstream() any {
	return c.writer
}

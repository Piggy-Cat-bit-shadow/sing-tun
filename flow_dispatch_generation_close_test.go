package tun

import (
	"bytes"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing/common/logger"
)

// A judgement blocked inside JudgeFlow when ResetNetwork and Flush happen must never install or
// deliver its held packets into the new generation, even though the same five-tuple returns.
func TestResetNetworkDropsInFlightJudgement(t *testing.T) {
	handler := &gatedJudgeHandler{
		gate: make(chan struct{}),
		slow: func(netip.AddrPort) bool { return true },
	}
	fixture := newJudgeTestStage(t, handler)
	stage := fixture.stage
	client := netip.MustParseAddrPort("10.0.0.1:40000")
	server := netip.MustParseAddrPort("93.184.216.34:443")

	if !stage.Dispatch(flowPacket(client, server, "before-reset")) {
		t.Fatal("the first packet was not accepted for judgement")
	}
	waitFor(t, func() bool { return handler.active.Load() == 1 }, "the slow judgement never started")
	// Park two more packets of the same flow behind the judgement; they are held copies that the
	// reset has to release together with the judgement.
	stage.Dispatch(flowPacket(client, server, "held-1"))
	stage.Dispatch(flowPacket(client, server, "held-2"))
	stage.access.Lock()
	if stage.held != 3 || len(stage.judging) != 1 {
		stage.access.Unlock()
		t.Fatalf("precondition: held=%d judging=%d, want 3 packets in one judgement", stage.held, len(stage.judging))
	}
	stage.access.Unlock()

	fixture.dispatcher.ResetNetwork()
	stage.Flush()
	stage.access.Lock()
	heldAfterReset := stage.held
	judgingAfterReset := len(stage.judging)
	judgedAfterReset := len(stage.judged)
	tableAfterReset := len(stage.table)
	stage.access.Unlock()
	if heldAfterReset != 0 || judgingAfterReset != 0 || judgedAfterReset != 0 || tableAfterReset != 0 {
		t.Fatalf("after ResetNetwork+Flush: held=%d judging=%d judged=%d table=%d, want all zero",
			heldAfterReset, judgingAfterReset, judgedAfterReset, tableAfterReset)
	}

	close(handler.gate)
	waitFor(t, func() bool { return handler.active.Load() == 0 }, "the old judgement did not return")
	select {
	case <-fixture.resumed:
		t.Fatal("the pre-reset judgement resumed after the reset")
	default:
	}
	if fixture.forwarded.Load() != 0 {
		t.Fatalf("the pre-reset judgement delivered %d packet(s)", fixture.forwarded.Load())
	}

	// The same tuple (same tuple and same user) is judged again in the new generation; only the
	// new decision installs and delivers.
	if !stage.Dispatch(flowPacket(client, server, "after-reset")) {
		t.Fatal("the same tuple was not accepted for a fresh judgement after reset")
	}
	select {
	case <-fixture.resumed:
	case <-time.After(2 * time.Second):
		t.Fatal("the same tuple never resumed in the new generation")
	}
	if fixture.forwarded.Load() != 1 {
		t.Fatalf("new generation delivered %d packets, want exactly the new one", fixture.forwarded.Load())
	}
	stage.access.Lock()
	tableAfterNew := len(stage.table)
	heldAfterNew := stage.held
	stage.access.Unlock()
	if tableAfterNew != 1 || heldAfterNew != 0 {
		t.Fatalf("new generation table=%d held=%d, want one installed flow", tableAfterNew, heldAfterNew)
	}
}

// A verdict that already completed and sits in the resume queue when the network resets must be
// dropped as well: the old code only cleared the installed flow table in Flush.
func TestResetNetworkDropsQueuedVerdictBeforeResume(t *testing.T) {
	handler := &gatedJudgeHandler{slow: func(netip.AddrPort) bool { return false }}
	dispatcher := NewForwardDispatcher(handler, nil, logger.NOP(), UDPNatOptions{}, 0)
	t.Cleanup(dispatcher.Close)
	resumed := make(chan struct{}, 4)
	stage := dispatcher.NewStage(nil, func() { resumed <- struct{}{} })
	client := netip.MustParseAddrPort("10.0.0.1:40000")
	server := netip.MustParseAddrPort("93.184.216.34:443")
	if !stage.Dispatch(flowPacket(client, server, "queued-verdict")) {
		t.Fatal("dispatch refused the packet")
	}
	select {
	case <-resumed:
	case <-time.After(2 * time.Second):
		t.Fatal("the verdict was never queued")
	}
	stage.access.Lock()
	if len(stage.judged) != 1 || stage.held != 1 {
		stage.access.Unlock()
		t.Fatalf("precondition: judged=%d held=%d, want one queued verdict holding one packet", len(stage.judged), stage.held)
	}
	stage.access.Unlock()

	dispatcher.ResetNetwork()
	stage.Flush()
	stage.access.Lock()
	judged, table, held := len(stage.judged), len(stage.table), stage.held
	stage.access.Unlock()
	if judged != 0 || table != 0 || held != 0 {
		t.Fatalf("after reset: judged=%d table=%d held=%d, want zero", judged, table, held)
	}
	forwarded := 0
	stage.ResumeJudged(func([]byte, ForwardFrameMeta) { forwarded++ })
	if forwarded != 0 {
		t.Fatalf("the old queued verdict delivered %d packet(s) after reset", forwarded)
	}
	stage.access.Lock()
	table = len(stage.table)
	stage.access.Unlock()
	if table != 0 {
		t.Fatalf("the old queued verdict installed %d table entry(s)", table)
	}

	// A new verdict on the same tuple in the new generation still installs and forwards normally.
	if !stage.Dispatch(flowPacket(client, server, "new-verdict")) {
		t.Fatal("dispatch refused the new generation's packet")
	}
	select {
	case <-resumed:
	case <-time.After(2 * time.Second):
		t.Fatal("the new generation's verdict was never queued")
	}
	stage.ResumeJudged(func([]byte, ForwardFrameMeta) { forwarded++ })
	if forwarded != 1 {
		t.Fatalf("new generation delivered %d packets, want 1", forwarded)
	}
	stage.access.Lock()
	table = len(stage.table)
	stage.access.Unlock()
	if table != 1 {
		t.Fatalf("new generation installed %d flows, want 1", table)
	}
}

type generationTestPort struct {
	access      sync.Mutex
	packets     [][]byte
	attachCount int
	detachCount int
}

func (p *generationTestPort) PortAddresses() (netip.Addr, netip.Addr) {
	return netip.MustParseAddr("172.19.0.1"), netip.MustParseAddr("fdfe:dcba:9876::1")
}
func (p *generationTestPort) PortMTU() uint32 { return 1500 }
func (p *generationTestPort) AttachReturn(Return) error {
	p.access.Lock()
	p.attachCount++
	p.access.Unlock()
	return nil
}
func (p *generationTestPort) DetachReturn(Return) error {
	p.access.Lock()
	p.detachCount++
	p.access.Unlock()
	return nil
}
func (p *generationTestPort) WritePackets(packets [][]byte) error {
	p.access.Lock()
	for _, packet := range packets {
		p.packets = append(p.packets, bytes.Clone(packet))
	}
	p.access.Unlock()
	return nil
}
func (p *generationTestPort) count() int {
	p.access.Lock()
	defer p.access.Unlock()
	return len(p.packets)
}
func (p *generationTestPort) lastPayload() []byte {
	p.access.Lock()
	defer p.access.Unlock()
	if len(p.packets) == 0 {
		return nil
	}
	return bytes.Clone(p.packets[len(p.packets)-1][28:])
}

type generationVerdictHandler struct {
	Handler
	port Port
}

func (h *generationVerdictHandler) JudgeFlow(network uint8, source netip.AddrPort, destination netip.AddrPort, firstPacket []byte) FlowVerdict {
	return FlowVerdict{Action: ActionFlow, Port: h.port, Destination: destination}
}

// Reset+Flush drops packets already staged for a port and replies waiting in the writeback batch.
// A new flow on the same tuple afterwards is installed and its packet is the only one written.
func TestResetNetworkDropsStagedPacketsAndWriteback(t *testing.T) {
	port := &generationTestPort{}
	writeback := &countingWriteback{}
	dispatcher := NewForwardDispatcher(&generationVerdictHandler{port: port}, writeback, logger.NOP(), UDPNatOptions{}, 0)
	t.Cleanup(dispatcher.Close)
	resumed := make(chan struct{}, 8)
	var stage *ForwardStage
	stage = dispatcher.NewStage(writeback, func() {
		stage.ResumeJudged(func([]byte, ForwardFrameMeta) {})
		resumed <- struct{}{}
	})
	client := netip.MustParseAddrPort("10.0.0.1:40000")
	server := netip.MustParseAddrPort("93.184.216.34:443")
	if !stage.Dispatch(flowPacket(client, server, "first-generation")) {
		t.Fatal("dispatch refused the first packet")
	}
	select {
	case <-resumed:
	case <-time.After(2 * time.Second):
		t.Fatal("the first flow never resumed")
	}
	stage.access.Lock()
	if len(stage.table) != 1 || len(stage.ports) != 1 || len(stage.ports[0].packets) != 1 {
		stage.access.Unlock()
		t.Fatalf("precondition: table=%d ports=%d staged=%v", len(stage.table), len(stage.ports), stage.ports)
	}
	stage.writebackBatch = append(stage.writebackBatch, []byte{0x45, 1, 2, 3})
	stage.access.Unlock()

	dispatcher.ResetNetwork()
	stage.Flush()
	if got := port.count(); got != 0 {
		t.Fatalf("Flush after reset wrote %d old-generation staged packet(s)", got)
	}
	if writeback.calls != 0 || writeback.packets != 0 {
		t.Fatalf("Flush after reset wrote %d old-generation writeback packet(s)", writeback.packets)
	}
	stage.access.Lock()
	table, held, stagedBatch := len(stage.table), stage.held, len(stage.writebackBatch)
	var stagedRefs int
	for index := range stage.ports {
		stagedRefs += len(stage.ports[index].packets) + len(stage.ports[index].buffers)
	}
	stage.access.Unlock()
	if table != 0 || held != 0 || stagedRefs != 0 || stagedBatch != 0 {
		t.Fatalf("after reset: table=%d held=%d staged=%d writebackBatch=%d, want zero", table, held, stagedRefs, stagedBatch)
	}

	// The same tuple in the new generation gets a fresh flow and only its packet is written.
	if !stage.Dispatch(flowPacket(client, server, "second-generation")) {
		t.Fatal("dispatch refused the new generation's packet")
	}
	select {
	case <-resumed:
	case <-time.After(2 * time.Second):
		t.Fatal("the new generation's flow never resumed")
	}
	stage.Flush()
	if port.count() != 1 {
		t.Fatalf("new generation wrote %d port packets, want only its own one", port.count())
	}
	if !bytes.Equal(port.lastPayload(), []byte("second-generation")) {
		t.Fatalf("new generation wrote payload %q", port.lastPayload())
	}
	if writeback.calls != 0 {
		t.Fatalf("new generation unexpectedly wrote %d writeback packets", writeback.calls)
	}
}

type closeSharePort struct {
	access      sync.Mutex
	attachCount int
	detachCount int
}

func (p *closeSharePort) PortAddresses() (netip.Addr, netip.Addr) {
	return netip.MustParseAddr("172.19.0.1"), netip.MustParseAddr("fdfe:dcba:9876::1")
}
func (p *closeSharePort) PortMTU() uint32 { return 1500 }
func (p *closeSharePort) AttachReturn(Return) error {
	p.access.Lock()
	p.attachCount++
	p.access.Unlock()
	return nil
}
func (p *closeSharePort) DetachReturn(Return) error {
	p.access.Lock()
	p.detachCount++
	p.access.Unlock()
	return nil
}
func (p *closeSharePort) WritePackets([][]byte) error { return nil }

func portNATReferenceCount(nat *portNAT) int {
	portNATAccess.Lock()
	defer portNATAccess.Unlock()
	return nat.references
}

func portNATRegistered(port Port) bool {
	portNATAccess.Lock()
	defer portNATAccess.Unlock()
	_, loaded := portNATs[port]
	return loaded
}

// Closing one dispatcher twice must release its shared-port reference exactly once and leave the
// other dispatcher's port and NAT ownership alive.
func TestDispatcherCloseIsIdempotentWithSharedPort(t *testing.T) {
	port := &closeSharePort{}
	dispatcher1 := NewForwardDispatcher(nil, &countingWriteback{}, logger.NOP(), UDPNatOptions{}, 0)
	dispatcher2 := NewForwardDispatcher(nil, &countingWriteback{}, logger.NOP(), UDPNatOptions{}, 0)
	nat1 := dispatcher1.natFor(port)
	nat2 := dispatcher2.natFor(port)
	if nat1 == nil || nat2 == nil || nat1 != nat2 {
		t.Fatalf("shared port NATs: %p %p, want the same non-nil NAT", nat1, nat2)
	}
	if got := portNATReferenceCount(nat1); got != 2 {
		t.Fatalf("references for two dispatchers = %d, want 2", got)
	}
	t.Cleanup(func() {
		dispatcher1.Close()
		dispatcher2.Close()
	})

	dispatcher1.Close()
	dispatcher1.Close()
	if got := portNATReferenceCount(nat1); got != 1 {
		t.Fatalf("references after closing the first dispatcher twice = %d, want 1", got)
	}
	if !portNATRegistered(port) {
		t.Fatal("closing one of two dispatchers removed the shared port registration")
	}
	port.access.Lock()
	detachesAfterFirst := port.detachCount
	port.access.Unlock()
	if detachesAfterFirst != 1 {
		t.Fatalf("detaches after first dispatcher Close = %d, want 1", detachesAfterFirst)
	}
	// The surviving dispatcher still finds its own live NAT and can reserve a flow through it.
	if got := dispatcher2.natFor(port); got != nat2 {
		t.Fatal("the surviving dispatcher lost its port NAT after the first dispatcher closed")
	}
	if _, reserved := nat2.reserve(dispatcher2, 17, netip.MustParseAddr("172.19.0.1"), netip.MustParseAddrPort("10.0.0.2:40000"), netip.MustParseAddrPort("93.184.216.34:443"), ""); !reserved {
		t.Fatal("the surviving dispatcher's shared NAT could not reserve a flow")
	}
	if got := portNATReferenceCount(nat1); got != 1 {
		t.Fatalf("reserving through the survivor changed references to %d", got)
	}

	dispatcher2.Close()
	dispatcher2.Close()
	if got := portNATReferenceCount(nat2); got != 0 {
		t.Fatalf("references after both dispatchers closed = %d, want 0", got)
	}
	if portNATRegistered(port) {
		t.Fatal("the shared port registration remained after the last dispatcher closed")
	}
	port.access.Lock()
	detaches := port.detachCount
	port.access.Unlock()
	if detaches != 2 {
		t.Fatalf("detaches after both dispatchers closed = %d, want 2", detaches)
	}
}

func TestDispatcherConcurrentCloseReleasesSharedPortOnce(t *testing.T) {
	port := &closeSharePort{}
	dispatcher1 := NewForwardDispatcher(nil, &countingWriteback{}, logger.NOP(), UDPNatOptions{}, 0)
	dispatcher2 := NewForwardDispatcher(nil, &countingWriteback{}, logger.NOP(), UDPNatOptions{}, 0)
	nat := dispatcher1.natFor(port)
	if nat == nil || dispatcher2.natFor(port) != nat {
		t.Fatal("shared port NAT was not acquired twice")
	}
	t.Cleanup(func() {
		dispatcher1.Close()
		dispatcher2.Close()
	})
	var waitGroup sync.WaitGroup
	for range 16 {
		waitGroup.Add(1)
		go func() {
			defer waitGroup.Done()
			dispatcher1.Close()
		}()
	}
	waitGroup.Wait()
	if got := portNATReferenceCount(nat); got != 1 {
		t.Fatalf("references after 16 concurrent Closes = %d, want 1", got)
	}
	if !portNATRegistered(port) {
		t.Fatal("concurrent Close removed the surviving dispatcher's port registration")
	}
	port.access.Lock()
	detaches := port.detachCount
	port.access.Unlock()
	if detaches != 1 {
		t.Fatalf("concurrent Close detached %d times, want 1", detaches)
	}
	dispatcher2.Close()
}

// Closing a packet-buffer dispatcher twice must not release its staged owned buffers twice (the
// second Close used to walk the ports again). The existing single-close test is the baseline; this
// one pins idempotence at the same boundary.
func TestDispatcherDoubleCloseDoesNotReleaseStagedBuffersAgain(t *testing.T) {
	port := &packetBufferPortStub{headroom: 9}
	dispatcher := &ForwardDispatcher{epoch: time.Now(), logger: logger.NOP()}
	stage := dispatcher.NewStage(nil, nil)
	stage.stagePort(&portNAT{port: port}, []byte{0x45, 0, 0, 20})
	dispatcher.Close()
	dispatcher.Close()
	if stage.ports[0].buffers != nil {
		t.Fatal("second Close left staged buffers referenced")
	}
	if port.releases != 0 {
		t.Fatalf("Close handed/released staged buffers %d time(s) to/through the port", port.releases)
	}
}

// Flush passes its unlocked closed check and then loses the lock race to Close. Close clears the
// staged packets and writeback batch and detaches the port; the late Flush must not write either.
func TestFlushAfterCloseDoesNotWriteStagedPackets(t *testing.T) {
	writeback := &countingWriteback{}
	dispatcher := NewForwardDispatcher(nil, writeback, logger.NOP(), UDPNatOptions{}, 0)
	t.Cleanup(dispatcher.Close)
	stage := dispatcher.NewStage(writeback, nil)
	port := &borrowedPortStub{}
	nat := dispatcher.natFor(port)
	if nat == nil {
		t.Fatal("port unavailable")
	}
	stage.stagePort(nat, []byte{0x45, 0, 0, 20, 1, 2, 3, 4})
	stage.access.Lock()
	stage.writebackBatch = append(stage.writebackBatch, []byte{0x45, 5, 6, 7, 8})
	stage.access.Unlock()

	entered := make(chan struct{})
	release := make(chan struct{})
	var hookOnce sync.Once
	stage.flushEntryHook = func() {
		hookOnce.Do(func() { close(entered) })
		<-release
	}
	flushDone := make(chan struct{})
	go func() {
		stage.Flush()
		close(flushDone)
	}()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("Flush never reached the post-closed-check window")
	}
	// Close wins the window: Flush is parked before taking the stage lock.
	dispatcher.Close()
	close(release)
	select {
	case <-flushDone:
	case <-time.After(2 * time.Second):
		t.Fatal("Flush did not finish after Close")
	}
	if len(port.packets) != 0 {
		t.Fatalf("late Flush wrote %d staged packet(s) after Close returned", len(port.packets))
	}
	if writeback.calls != 0 || writeback.packets != 0 {
		t.Fatalf("late Flush wrote %d return packet(s) after Close returned", writeback.packets)
	}
	stage.access.Lock()
	var packetRefs int
	for index := range stage.ports {
		packetRefs += len(stage.ports[index].packets)
	}
	batch := len(stage.writebackBatch)
	stage.access.Unlock()
	if packetRefs != 0 || batch != 0 {
		t.Fatalf("Close/late Flush left packet refs=%d writebackBatch=%d", packetRefs, batch)
	}
}

var _ Port = (*generationTestPort)(nil)
var _ Port = (*closeSharePort)(nil)

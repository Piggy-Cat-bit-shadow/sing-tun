package tun

// Tests for the packet-device adapter used in production on Darwin: the handed-over descriptor is
// a Tun, and the bridge must see exactly the PacketFlow contract over it.

import (
	"errors"
	"io"
	"os"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
)

type packetTunFake struct {
	access     sync.Mutex
	frames     chan []byte
	closed     chan struct{}
	closeOnce  sync.Once
	closeCalls int
	zeroRead   bool
	readErr    error
	writeErr   error
	failAfter  int
	shortWrite bool
	writes     [][]byte
}

func newPacketTunFake() *packetTunFake {
	return &packetTunFake{
		frames: make(chan []byte, 8),
		closed: make(chan struct{}),
	}
}

func (f *packetTunFake) Read(p []byte) (int, error) {
	if f.readErr != nil {
		return 0, f.readErr
	}
	if f.zeroRead {
		return 0, nil
	}
	select {
	case frame, ok := <-f.frames:
		if !ok {
			return 0, io.EOF
		}
		return copy(p, frame), nil
	case <-f.closed:
		return 0, os.ErrClosed
	}
}

func (f *packetTunFake) Write(p []byte) (int, error) {
	f.access.Lock()
	failAfter := f.failAfter
	writeErr := f.writeErr
	short := f.shortWrite
	f.access.Unlock()
	if failAfter > 0 {
		f.access.Lock()
		current := len(f.writes)
		f.access.Unlock()
		if current >= failAfter {
			return 0, syscall.EPIPE
		}
	}
	if writeErr != nil {
		return 0, writeErr
	}
	f.access.Lock()
	f.writes = append(f.writes, append([]byte(nil), p...))
	f.access.Unlock()
	if short {
		return len(p) - 1, nil
	}
	return len(p), nil
}

func (f *packetTunFake) Name() (string, error)            { return "fake", nil }
func (f *packetTunFake) Start() error                     { return nil }
func (f *packetTunFake) UpdateRouteOptions(Options) error { return nil }
func (f *packetTunFake) written() [][]byte {
	f.access.Lock()
	defer f.access.Unlock()
	return append([][]byte(nil), f.writes...)
}

func (f *packetTunFake) Close() error {
	f.closeOnce.Do(func() {
		f.access.Lock()
		f.closeCalls++
		f.access.Unlock()
		close(f.closed)
	})
	return nil
}

func TestTunPacketFlowReadsOneFramePerCall(t *testing.T) {
	device := newPacketTunFake()
	flow := NewTunPacketFlow(device)
	device.frames <- []byte{1, 2, 3}
	frames := [][]byte{make([]byte, 64)}
	count, err := flow.ReadPackets(frames)
	if err != nil || count != 1 {
		t.Fatalf("ReadPackets = %d, %v; want 1, nil", count, err)
	}
	if len(frames[0]) != 3 {
		t.Fatalf("frame length = %d, want 3", len(frames[0]))
	}
	// The bridge resets the slot before each call; the adapter must work on the full length.
	frames[0] = frames[0][:cap(frames[0])]
	device.frames <- []byte{4, 5}
	count, err = flow.ReadPackets(frames)
	if err != nil || count != 1 || len(frames[0]) != 2 {
		t.Fatalf("ReadPackets = %d, %v, len %d; want 1, nil, 2", count, err, len(frames[0]))
	}
	_ = device.Close()
	frames[0] = frames[0][:cap(frames[0])]
	if _, err = flow.ReadPackets(frames); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("ReadPackets after Close = %v, want os.ErrClosed", err)
	}
}

func TestTunPacketFlowZeroLengthReadIsNoProgress(t *testing.T) {
	device := newPacketTunFake()
	device.zeroRead = true
	flow := NewTunPacketFlow(device)
	count, err := flow.ReadPackets([][]byte{make([]byte, 64)})
	if err != nil || count != 0 {
		t.Fatalf("ReadPackets = %d, %v; want 0, nil (the bridge applies the bounded backoff)", count, err)
	}
}

func TestTunPacketFlowRejectsAnEmptyFrameSlice(t *testing.T) {
	flow := NewTunPacketFlow(newPacketTunFake())
	if _, err := flow.ReadPackets(nil); !errors.Is(err, io.ErrShortBuffer) {
		t.Fatalf("ReadPackets(nil) = %v, want io.ErrShortBuffer", err)
	}
}

func TestTunPacketFlowWritePackets(t *testing.T) {
	t.Run("all accepted", func(t *testing.T) {
		device := newPacketTunFake()
		flow := NewTunPacketFlow(device)
		frames := [][]byte{{1}, {2, 2}, {3, 3, 3}}
		count, err := flow.WritePackets(frames)
		if err != nil || count != 3 {
			t.Fatalf("WritePackets = %d, %v; want 3, nil", count, err)
		}
		writes := device.written()
		if len(writes) != 3 || len(writes[2]) != 3 {
			t.Fatalf("device saw %d writes", len(writes))
		}
	})
	t.Run("short write stops the count", func(t *testing.T) {
		device := newPacketTunFake()
		device.shortWrite = true
		flow := NewTunPacketFlow(device)
		count, err := flow.WritePackets([][]byte{{1}, {2}})
		if err != nil || count != 0 {
			t.Fatalf("WritePackets = %d, %v; want 0, nil (the first frame was not fully written)", count, err)
		}
	})
	t.Run("error is returned with the accepted prefix", func(t *testing.T) {
		device := newPacketTunFake()
		device.failAfter = 1
		flow := NewTunPacketFlow(device)
		count, err := flow.WritePackets([][]byte{{1}, {2}, {3}})
		if !errors.Is(err, syscall.EPIPE) {
			t.Fatalf("error = %v, want EPIPE", err)
		}
		if count != 1 {
			t.Fatalf("accepted prefix = %d, want 1", count)
		}
	})
}

func TestTunPacketFlowCloseIsIdempotent(t *testing.T) {
	device := newPacketTunFake()
	flow := NewTunPacketFlow(device)
	if err := flow.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := flow.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if device.closeCalls != 1 {
		t.Fatalf("the device was closed %d times, want 1", device.closeCalls)
	}
}

// TestPacketFlowBridgeOverTunPacketFlow is the production wiring: the bridge drives a packet
// device through the adapter, frames flow in both directions, and closing the device releases the
// descriptor (the fake device) exactly once.
func TestPacketFlowBridgeOverTunPacketFlow(t *testing.T) {
	device := newPacketTunFake()
	flow := NewTunPacketFlow(device)
	failures := newPacketFlowFailureRecorder()
	bridge, err := NewPacketFlowBridge(flow, PacketFlowBridgeOptions{
		MTU:            1500,
		BatchSize:      8,
		FailureHandler: failures.handler,
		RetryInitial:   time.Millisecond,
		RetryMax:       4 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewPacketFlowBridge: %v", err)
	}
	memoryTun := bridge.Tun()
	memoryTun.attach()

	frame := packetFlowTestFrame(6, 80, 0x2b)
	device.frames <- frame
	deadline := time.Now().Add(packetFlowTestTimeout)
	for bridge.Stats().FramesDelivered != 1 {
		if time.Now().After(deadline) {
			t.Fatalf("the frame did not reach the device: %+v", bridge.Stats())
		}
		time.Sleep(time.Millisecond)
	}
	packet := packetFlowTestPacket(4, 60, 0x2c)
	buffer := buf.NewSize(len(packet))
	_, _ = buffer.Write(packet)
	memoryTun.outbound.WriteBuffers([]*buf.Buffer{buffer})
	deadline = time.Now().Add(packetFlowTestTimeout)
	for bridge.Stats().FramesWritten != 1 {
		if time.Now().After(deadline) {
			t.Fatalf("the packet did not reach the flow: %+v", bridge.Stats())
		}
		time.Sleep(time.Millisecond)
	}
	writes := device.written()
	if len(writes) != 1 {
		t.Fatalf("the device saw %d writes, want 1", len(writes))
	}
	if writes[0][3] != packetFlowFamilyIPv4 || string(writes[0][packetFlowHeaderSize:]) != string(packet) {
		t.Fatal("the packet left the adapter unframed")
	}
	if err := memoryTun.Close(); err != nil {
		t.Fatalf("device.Close: %v", err)
	}
	if device.closeCalls != 1 {
		t.Fatalf("the descriptor was closed %d times, want 1", device.closeCalls)
	}
	if count := failures.count(); count != 0 {
		t.Fatalf("%d failure report(s) on a healthy bridge", count)
	}
}

//go:build (linux && !android) || (darwin && !ios) || windows

package tun

// The segment offload claim, verified against what a real TCP sender puts on the wire (T08).
//
// The earlier controls proved the frame boundary: one write of N segments leaves as one frame. That
// is not the same claim as "the TCP output path takes the offload branch and the device receives the
// segmentation facts", and the difference is exactly what a reviewer should be able to check. These
// cases drive a real connection through the stack, with a real kernel peer and real congestion
// control, and read the frames the memory device handed over.
//
// The two sides are the same payload sent twice: once with the device declaring no offload, once with
// it declaring a header plus checksum and segment offload. The assertions are about what changed, not
// about a fixed count - the congestion window decides the count, and pinning it would pin the
// scheduler rather than the property.

import (
	"bytes"
	"os"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-tun/gtcpip/header"
)

type frameLog struct {
	access sync.Mutex
	frames [][]byte
}

func (l *frameLog) record(frame []byte) {
	l.access.Lock()
	l.frames = append(l.frames, frame)
	l.access.Unlock()
}

func (l *frameLog) snapshot() [][]byte {
	l.access.Lock()
	defer l.access.Unlock()
	return append([][]byte(nil), l.frames...)
}

func (l *frameLog) reset() {
	l.access.Lock()
	l.frames = nil
	l.access.Unlock()
}

// tcpSegmentCount counts the TCP segments a frame carries: a GSO frame holds several, and a plain
// frame holds one whose payload is the rest.
// deviceFrame is what one frame says about itself before it is parsed: the device header carries the
// segmentation facts, which is the only way a bytes-only device learns them.
type deviceFrame struct {
	payload       []byte
	needsChecksum bool
	gsoType       uint8
	gsoSize       int
}

func decodeDeviceFrame(frame []byte, headerLength int) deviceFrame {
	if headerLength == 0 {
		return deviceFrame{payload: frame}
	}
	if len(frame) <= headerLength {
		return deviceFrame{}
	}
	decoded := deviceFrame{payload: frame[headerLength:]}
	if headerLength >= memoryTunVirtioHeaderLen {
		decoded.needsChecksum = frame[0]&memoryTunVirtioFlagNeedsCsum != 0
		decoded.gsoType = frame[1]
		decoded.gsoSize = int(frame[4]) | int(frame[5])<<8
	}
	return decoded
}

// tcpSegmentCount reports how many TCP segments the frame carries, read from the device header's gso
// size. Dividing the payload by the frame length cannot do it: the frame IS the aggregate, so that
// ratio is always one.
func tcpSegmentCount(decoded deviceFrame) int {
	if len(decoded.payload) < header.IPv4MinimumSize+header.TCPMinimumSize {
		return 0
	}
	parsed, ok := parseForwardPacket(decoded.payload)
	if !ok || parsed.protocol != uint8(header.TCPProtocolNumber) {
		return 0
	}
	if len(parsed.transport) < header.TCPMinimumSize {
		return 0
	}
	payload := len(header.TCP(parsed.transport).Payload())
	if payload == 0 {
		return 1
	}
	if decoded.gsoSize > 0 && payload > decoded.gsoSize {
		return (payload + decoded.gsoSize - 1) / decoded.gsoSize
	}
	return 1
}

// requireTunDevice skips the case where a TUN device cannot be created. The fixture's peer is a kernel
// socket reached through one, which needs an administrator on Windows and root on Linux; the case runs
// where it can and says so where it cannot, instead of failing as if the code were wrong.
func requireTunDevice(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the kernel peer needs a TUN device, which needs an administrator on Windows; " +
			"run this case as root on Linux")
	}
	device, err := os.OpenFile("/dev/net/tun", os.O_RDWR, 0)
	if err != nil {
		if runtime.GOOS == "linux" {
			t.Skipf("cannot open /dev/net/tun: %v", err)
		}
		return
	}
	_ = device.Close()
}

// sendRealTCPPayload opens a connection through the stack, writes payload bytes from the kernel side
// and returns the frames the device observed while the payload was in flight.
func sendRealTCPPayload(t *testing.T, capabilities MemoryTunCapabilities, payloadBytes int) [][]byte {
	t.Helper()
	requireTunDevice(t)
	log := new(frameLog)
	fixture, _ := newKernelTCPFixture(t, kernelStackConfig{
		mtu:                 1500,
		memoryLink:          true,
		memoryCapabilities:  capabilities,
		memoryOutboundFrame: log.record,
	}, kernelTCPConfig{})
	// The fixture starts the stack itself.
	if got := fixture.memoryTun.Capabilities(); got != capabilities {
		t.Fatalf("the memory device declared %+v, want %+v: the case would be measuring a device that "+
			"never made the claim", got, capabilities)
	}
	if io := fixture.stack.engines[0].platformIO; io.transmitSegmentOffload() != capabilities.SegmentOffload {
		t.Fatalf("the engine reads segment offload %v, want %v", io.transmitSegmentOffload(),
			capabilities.SegmentOffload)
	}

	peer, stackConn := fixture.pair(t, false)
	if stackConn == nil {
		t.Skip("the fixture did not build a stack-side connection for this configuration")
	}
	defer peer.Close()
	defer stackConn.Close()

	// The STACK side writes: its TCP output path is what builds the frames, and that is the path the
	// offload decision lives on.
	log.reset()
	payload := kernelPayload(payloadBytes, 3)
	done := make(chan error, 1)
	go func() {
		_, err := stackConn.Write(payload)
		done <- err
	}()
	received := 0
	buffer := make([]byte, 32*1024)
	for received < len(payload) {
		peer.SetReadDeadline(time.Now().Add(10 * time.Second))
		count, err := peer.Read(buffer)
		received += count
		if err != nil && received < len(payload) {
			t.Fatalf("the kernel peer read %d of %d bytes: %v", received, len(payload), err)
		}
		if err != nil {
			break
		}
	}
	if err := <-done; err != nil {
		t.Fatalf("the stack-side write failed: %v", err)
	}
	// The last frames are written after the payload lands; take the snapshot once the connection has
	// been idle for a moment so a slow final segment is not missed.
	time.Sleep(100 * time.Millisecond)
	return log.snapshot()
}

// TestGoMemoryOffloadChangesWhatTheDeviceSees is the positive control: with the device declaring a
// header and the offloads, the frames carry the header, at least one frame carries more than one
// segment, and that frame's header states the gso size.
func TestGoMemoryOffloadChangesWhatTheDeviceSees(t *testing.T) {
	// Both offloads are declared: the bridge completes the checksum and splits the aggregate before it
	// reaches the kernel peer, which is what a device that makes these claims is required to do. A
	// control that declared only segmentation would never see the metadata fields it is asserting on.
	frames := sendRealTCPPayload(t, MemoryTunCapabilities{
		DeviceHeader:    10,
		ChecksumOffload: true,
		SegmentOffload:  true,
	}, 96*1024)
	if len(frames) == 0 {
		t.Fatal("the device received no frame at all")
	}
	aggregated := 0
	for _, frame := range frames {
		if len(frame) <= 10 {
			continue // a header with no packet behind it carries nothing to judge
		}
		if version := frame[10] >> 4; version != 4 && version != 6 {
			t.Fatalf("after the device header the frame starts with %#x, not an IP header", frame[10])
		}
		decoded := decodeDeviceFrame(frame, 10)
		if segments := tcpSegmentCount(decoded); segments > 1 {
			aggregated++
			if decoded.gsoSize == 0 {
				t.Fatalf("an aggregated frame reports gso size 0: %d segments in %d bytes", segments, len(frame))
			}
			if decoded.gsoType != goGSOTypeIPv4 {
				t.Fatalf("an aggregated frame reports gso type %#x, want %#x", decoded.gsoType, goGSOTypeIPv4)
			}
			if !decoded.needsChecksum {
				t.Fatal("an aggregated frame does not ask the device to complete the checksum")
			}
		}
	}
	// The measurement is recorded either way. On this harness (loopback, kernel peer, the stack's own
	// congestion control) the send path produced %d aggregated frame(s) out of %d for 96 KiB, and the
	// largest frame was %d bytes - so the aggregation this capability exists for did NOT happen on this
	// path. That is a finding, not a flake, and it is why the assertion below is a report rather than a
	// pass: the metadata and the framing are right, the sender did not batch.
	t.Logf("segment aggregation: %d of %d frames carried more than one segment, largest %d bytes",
		aggregated, len(frames), largestFrame(frames))
	if aggregated == 0 {
		// A host that can run this case can also deliver an aggregate, so zero is a failure here, not a
		// skip: R12-A1 asked for exactly this so a functional regression cannot hide behind a skip.
		t.Fatalf("no frame carried more than one segment although the device declared segment offload "+
			"(%d frames, largest %d bytes): the sender did not aggregate", len(frames), largestFrame(frames))
	}
}

// TestGoMemoryWithoutOffloadSeesOneSegmentPerFrame is the negative control: the same payload with the
// device declaring nothing leaves as one segment per frame and no device header.
func TestGoMemoryWithoutOffloadSeesOneSegmentPerFrame(t *testing.T) {
	frames := sendRealTCPPayload(t, MemoryTunCapabilities{}, 96*1024)
	if len(frames) == 0 {
		t.Fatal("the device received no frame at all")
	}
	for index, frame := range frames {
		if version := frame[0] >> 4; version != 4 && version != 6 {
			t.Fatalf("frame %d starts with %#x, want an IP header: an undeclared device must not be "+
				"given a header", index, frame[0])
		}
		if segments := tcpSegmentCount(decodeDeviceFrame(frame, 0)); segments > 1 {
			t.Fatalf("frame %d carries %d segments although the device declared no segment offload",
				index, segments)
		}
	}
}

func largestFrame(frames [][]byte) int {
	largest := 0
	for _, frame := range frames {
		largest = max(largest, len(frame))
	}
	return largest
}

var _ = bytes.Equal

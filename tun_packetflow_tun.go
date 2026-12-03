package tun

import (
	"io"
	"sync"
)

// TunPacketFlow adapts a packet-oriented Tun to the PacketFlow contract, so the bridge can drive
// a handed-over descriptor with the same code path a platform-native packet flow uses.
//
// The adapter is what production uses on Darwin: Options.FileDescriptor is handed to New (which
// applies the external-descriptor configuration rule, see configureHandedOver), and the
// resulting device is wrapped here. The read side returns one frame per call - a datagram
// descriptor delivers one packet per read, and the bridge's batch contract is about writes - and
// the write side maps a short Tun.Write to "this frame was not accepted", which the bridge
// retries under its bounded budget.
//
// Close closes the device, so the handed-over descriptor is released exactly when the bridge is
// closed.
type TunPacketFlow struct {
	device    Tun
	closeOnce sync.Once
	closeErr  error
}

// NewTunPacketFlow wraps device. The MTU is not read from the device because Tun does not expose
// it; the bridge needs it only to validate frame sizes, and it already has Options.MTU.
func NewTunPacketFlow(device Tun) *TunPacketFlow {
	return &TunPacketFlow{device: device}
}

// ReadPackets reads one frame into frames[0] and returns 1. It blocks until a frame is available.
func (f *TunPacketFlow) ReadPackets(frames [][]byte) (int, error) {
	if len(frames) == 0 {
		return 0, io.ErrShortBuffer
	}
	n, err := f.device.Read(frames[0])
	if n < 0 {
		n = 0
	}
	if n > len(frames[0]) {
		n = len(frames[0])
	}
	frames[0] = frames[0][:n]
	if err != nil {
		return 0, err
	}
	if n == 0 {
		// A zero-length read without an error is not a frame. The bridge treats "no progress"
		// with the same bounded backoff it applies to a read error, so it cannot spin.
		return 0, nil
	}
	return 1, nil
}

// WritePackets writes frames until one is refused. A short Tun.Write means the frame did not
// reach the peer, so the count stops before it and the bridge retries the remainder.
func (f *TunPacketFlow) WritePackets(frames [][]byte) (int, error) {
	for index, frame := range frames {
		written, err := f.device.Write(frame)
		if err != nil {
			return index, err
		}
		if written != len(frame) {
			return index, nil
		}
	}
	return len(frames), nil
}

// Close closes the underlying device once.
func (f *TunPacketFlow) Close() error {
	f.closeOnce.Do(func() {
		f.closeErr = f.device.Close()
	})
	return f.closeErr
}

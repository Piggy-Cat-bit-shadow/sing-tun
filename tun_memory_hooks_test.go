package tun

// The MemoryTun lifecycle hooks the PacketFlow bridge is built on. They exist so the bridge's
// transport lifetime is tied to the device's: it starts consuming when a stack attaches, and it
// releases the handed-over descriptor by the time Close returns.

import (
	"sync/atomic"
	"testing"
)

func TestMemoryTunAttachHookFiresOnce(t *testing.T) {
	var (
		attaches atomic.Int32
		device   *MemoryTun
	)
	device = NewMemoryTun(MemoryTunOptions{
		MTU:      1500,
		OnAttach: func() { attaches.Add(1) },
	})
	if attaches.Load() != 0 {
		t.Fatal("OnAttach ran before any attach")
	}
	device.attach()
	if attaches.Load() != 1 {
		t.Fatalf("OnAttach ran %d times on the first attach", attaches.Load())
	}
	// A stack detaches on close; if another stack attaches later the hook must still not repeat:
	// its owner (a bridge) is not restartable by definition.
	device.attached.Store(false)
	device.attach()
	if attaches.Load() != 1 {
		t.Fatalf("OnAttach ran %d times after a re-attach", attaches.Load())
	}
}

func TestMemoryTunCloseHookFiresOnceAtTheEnd(t *testing.T) {
	var (
		closes   atomic.Int32
		sawClose atomic.Bool
		device   *MemoryTun
	)
	device = NewMemoryTun(MemoryTunOptions{
		MTU: 1500,
		OnClose: func() {
			closes.Add(1)
			// The hook runs after the teardown: the closed bit and the close signal are already
			// published, which is what lets a bridge wait for its goroutines here.
			if device.closed.Load() {
				select {
				case <-device.closeSignal:
					sawClose.Store(true)
				default:
				}
			}
		},
	})
	if err := device.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if closes.Load() != 1 {
		t.Fatalf("OnClose ran %d times, want 1", closes.Load())
	}
	if !sawClose.Load() {
		t.Fatal("OnClose ran before the device published its teardown")
	}
	if err := device.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if closes.Load() != 1 {
		t.Fatalf("OnClose ran %d times after a redundant Close", closes.Load())
	}
}

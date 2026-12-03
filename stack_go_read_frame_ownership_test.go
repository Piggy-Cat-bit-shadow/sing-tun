package tun

// The Go engine reads a burst of frames into e.frames, processes them, and then hands the read
// slots back. The processed entries must not stay reachable: a goFrame holds the *buf.Buffer whose
// bytes live in a read slot / arena slab, and the engine keeps the slice across the next park, so
// a stale entry pins a released mapping (the GC cannot reclaim the slab and the water level never
// falls).
//
// processBurst clears the used prefix of the batch before the next read. This test drives the
// production entry point with a platform IO that returns fabricated frames; the packets are not
// valid IP, so processing stops at the parser and no stack state is needed. The assertion is the
// ownership property itself: after the batch returned, no frame still points at its buffer.

import (
	"testing"

	"github.com/sagernet/sing/common/buf"
	N "github.com/sagernet/sing/common/network"
)

type frameOwnershipPlatformIO struct {
	goPlatformIO
	packets [][]byte
}

func (p *frameOwnershipPlatformIO) readBurst(frames []goFrame, options N.ReadWaitOptions) (int, bool, error) {
	for index, packet := range p.packets {
		frames[index] = goFrame{buffer: buf.As(packet)}
	}
	return len(p.packets), true, nil
}

func (p *frameOwnershipPlatformIO) flush() {}

func TestGoEngineClearsTheProcessedReadFrames(t *testing.T) {
	engine := &goEngine{
		frames: make([]goFrame, goReadBatch),
	}
	readOptions := N.ReadWaitOptions{}
	engine.packetReadOptions.Store(&readOptions)
	platform := &frameOwnershipPlatformIO{
		packets: [][]byte{
			{0x00, 0x01, 0x02},
			{0x00},
			{0x00, 0x03},
		},
	}
	engine.platformIO = platform

	if err := engine.processBurst(); err != nil {
		t.Fatal(err)
	}
	for index := range platform.packets {
		if engine.frames[index].buffer != nil {
			t.Fatalf("frame %d still references its read buffer after the batch was handled; "+
				"the slab it points into cannot be reclaimed", index)
		}
	}
}

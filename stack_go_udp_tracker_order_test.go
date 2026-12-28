package tun

import (
	"sync/atomic"
	"testing"
)

type goUDPTrackerPublicationProbe struct {
	writer                *GoPacketConn
	publishedBeforeAttach atomic.Bool
	attached              atomic.Bool
}

func (t *goUDPTrackerPublicationProbe) AttachFlow(FlowHandle) {
	if t.writer.tracker.Load() != nil {
		t.publishedBeforeAttach.Store(true)
	}
	t.attached.Store(true)
}

func (*goUDPTrackerPublicationProbe) CountForward(int)          {}
func (*goUDPTrackerPublicationProbe) CountReverse(int)          {}
func (*goUDPTrackerPublicationProbe) FlowEstablished()          {}
func (*goUDPTrackerPublicationProbe) CloseFlow(FlowCloseReason) {}

func TestGoUDPTrackerPublishedAfterAttach(t *testing.T) {
	writer := &GoPacketConn{}
	tracker := &goUDPTrackerPublicationProbe{writer: writer}
	new(goEngine).attachUDPSession(&UDPNatConn{}, writer, &FlowVerdict{
		Action:     ActionFlow,
		NewTracker: func() FlowTracker { return tracker },
	})
	if tracker.publishedBeforeAttach.Load() {
		t.Fatal("UDP tracker was published before AttachFlow")
	}
	if !tracker.attached.Load() {
		t.Fatal("UDP tracker was not attached")
	}
	published := writer.tracker.Load()
	if published == nil || *published != FlowTracker(tracker) {
		t.Fatal("UDP tracker was not published after attach")
	}
}

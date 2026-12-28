//go:build (linux && !android) || (darwin && !ios) || windows

package tun

import (
	"strings"
	"testing"
	"time"
)

// NotifyClose after the connection already reached a terminal state must call back immediately
// instead of storing a handler nobody will drain.
func TestGoConnNotifyCloseAfterDeadOrUserClosed(t *testing.T) {
	for _, state := range []struct {
		name       string
		dead       bool
		userClosed bool
	}{
		{name: "dead", dead: true},
		{name: "userClosed", userClosed: true},
		{name: "both", dead: true, userClosed: true},
	} {
		t.Run(state.name, func(t *testing.T) {
			conn := &GoConn{dead: state.dead, userClosed: state.userClosed}
			called := make(chan struct{}, 1)
			conn.NotifyClose(func() { called <- struct{}{} })
			select {
			case <-called:
			case <-time.After(time.Second):
				t.Fatal("NotifyClose did not report the already-terminal connection")
			}
		})
	}
}

// handlers are drained once: a registered handler runs from wakeUser, and a later wake does not
// run it again.
func TestGoConnNotifyCloseDrainedOnceByWakeUser(t *testing.T) {
	conn := &GoConn{readSignal: make(goSignal, 1), writeSignal: make(goSignal, 1)}
	called := make(chan int, 2)
	conn.NotifyClose(func() { called <- 1 })
	conn.NotifyClose(func() { called <- 2 })
	conn.wakeUser()
	for i := 0; i < 2; i++ {
		select {
		case <-called:
		case <-time.After(time.Second):
			t.Fatal("wakeUser did not drain a close handler")
		}
	}
	conn.wakeUser()
	select {
	case <-called:
		t.Fatal("a close handler ran twice")
	case <-time.After(20 * time.Millisecond):
	}
}

// On the non-duplicating socket path a peer EOF after the download closed registers NotifyClose
// on the peer TCPConn; closing that socket must post the reset message that aborts the still-open
// upload half.
func TestSplicePeerSocketCloseAfterDownloadEOFKicksReset(t *testing.T) {
	if goSpliceDuplicatesSocket {
		t.Skip("duplicating path uses hangup interest instead of NotifyClose")
	}
	fixture := newSpliceFixture(t, 0)
	fixture.engage()
	_ = fixture.peer.Close()
	deadline := time.Now().Add(spliceTestTimeout)
	for fixture.conn.splice != nil && !fixture.conn.splice.downloadClosed {
		fixture.writeReadable()
		if time.Now().After(deadline) {
			t.Fatal("the peer EOF did not close the download side")
		}
		time.Sleep(time.Millisecond)
	}
	if fixture.conn.splice == nil {
		t.Fatal("the EOF alone removed the splice while upload was still open")
	}
	if fixture.conn.splice.uploadClosed {
		t.Fatal("the upload side was closed before the peer socket close")
	}
	if fixture.conn.splice.stopNotify == nil {
		t.Fatal("download EOF on the non-duplicating path did not register NotifyClose")
	}
	_ = fixture.client.Close()
	var reset *goMessage
	deadline = time.Now().Add(45 * time.Second)
	for reset == nil && time.Now().Before(deadline) {
		for message := fixture.engine.controlStack.head.Load(); message != nil; message = message.next {
			if message.kind == goMessageConnSpliceReset {
				reset = message
				break
			}
		}
		if reset == nil {
			time.Sleep(time.Millisecond)
		}
	}
	if reset == nil {
		t.Fatal("closing the peer socket after download EOF did not post SpliceReset")
	}
	// handleMessage(SpliceReset) aborts a splice with downloadClosed && !uploadClosed; the
	// fixture engine has no writable TUN device to send the reset through, so assert the
	// producer side (the reset message) here.
}

// The fixture has no writable device; the abort path's control frame write is a no-op for it.
func (p *spliceTestPlatformIO) writeFrame([][]byte, ForwardFrameMeta) error { return nil }
func (p *spliceTestPlatformIO) writePacket([]byte, ForwardFrameMeta) error  { return nil }
func (p *spliceTestPlatformIO) writeData([][]byte, ForwardFrameMeta, *GoConn, uint64) error {
	return nil
}

// A hangup event on a download-closed splice turns into an abort; the upload can no longer make
// progress once the peer socket is gone.
func TestSpliceHangupEventAtDownloadClosedAborts(t *testing.T) {
	if !goSpliceDuplicatesSocket {
		t.Skip("non-duplicating path uses NotifyClose instead of hangup interest")
	}
	fixture := newSpliceFixture(t, 0)
	fixture.engage()
	fixture.conn.splice.downloadClosed = true
	fixture.engine.spliceUpdateInterest(fixture.conn)
	if fixture.conn.splice.interest&goInterestHangup == 0 {
		t.Fatalf("download-closed duplicate socket interest = %#x, want hangup", fixture.conn.splice.interest)
	}
	if fixture.conn.splice.interest&goInterestRead != 0 {
		t.Fatalf("download-closed socket still asked for read interest: %#x", fixture.conn.splice.interest)
	}
	fixture.engine.handleStreamEvent(fixture.conn, goSocketEvent{hangup: true})
	if fixture.conn.splice != nil {
		t.Fatal("hangup did not abort the splice at download-closed/upload-open")
	}
}

// A shutdown error in the upload flush must abort instead of silently leaving the peer's write
// half open with uploadClosed already set.
func TestSpliceShutdownWriteErrorAborts(t *testing.T) {
	if !goSpliceDuplicatesSocket {
		t.Skip("the non-duplicating platform socket has no close hook to force the error")
	}
	fixture := newSpliceFixture(t, 0)
	fixture.engage()
	fixture.conn.splice.socket.close()
	fixture.conn.finReceived = true
	fixture.engine.spliceFlushUpload(fixture.conn)
	if fixture.conn.splice != nil {
		t.Fatal("a shutdown error left the splice alive")
	}
	fixture.conn.access.Lock()
	err := fixture.conn.err
	fixture.conn.access.Unlock()
	if err == nil || !strings.Contains(err.Error(), "shutdown peer write") {
		t.Fatalf("shutdown error was not propagated to the connection error: %v", err)
	}
}

//go:build linux

package tun

// The batched UDP socket path submits an array of iovecs built from the caller's packet slices.
// The iovecs and msghdrs are members of the engine, so leaving them filled after the syscall keeps
// every packet's backing array reachable until the next batch overwrites each slot - and a short
// final batch never overwrites the tail. receive/send therefore clear their batch before they
// return, on every path (including the error ones).
//
// Real loopback UDP sockets are used, so the test exercises the actual recvmmsg/sendmmsg path.

import (
	"net/netip"
	"testing"

	"golang.org/x/sys/unix"
)

func newLoopbackDatagramSocket(t *testing.T) (*goSocket, netip.AddrPort) {
	t.Helper()
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(fd) })
	err = unix.Bind(fd, &unix.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}})
	if err != nil {
		t.Fatal(err)
	}
	sockaddr, err := unix.Getsockname(fd)
	if err != nil {
		t.Fatal(err)
	}
	inet4 := sockaddr.(*unix.SockaddrInet4)
	return &goSocket{fd: fd, packetGSODisabled: true},
		netip.AddrPortFrom(netip.AddrFrom4(inet4.Addr), uint16(inet4.Port))
}

func assertBatchCleared(t *testing.T, batch *goPacketBatchIO, operation string) {
	t.Helper()
	for index := range batch.vectors {
		if batch.vectors[index].Base != nil {
			t.Fatalf("%s left vector %d pointing at the caller's packet after returning; "+
				"the backing array stays reachable until the next batch", operation, index)
		}
	}
	for index := range batch.headers {
		if batch.headers[index].header.Iov != nil || batch.headers[index].header.Name != nil {
			t.Fatalf("%s left msghdr %d populated after returning", operation, index)
		}
	}
}

func TestGoPacketBatchIOSendClearsItsVectors(t *testing.T) {
	receiver, destination := newLoopbackDatagramSocket(t)
	_ = receiver
	sender, _ := newLoopbackDatagramSocket(t)
	batch := &goPacketBatchIO{}
	packets := []goPacketMessage{
		{data: []byte("first"), destination: destination},
		{data: []byte("second"), destination: destination},
	}
	sent, errno := batch.send(sender, packets, false, unix.AF_INET)
	if errno != 0 || sent != len(packets) {
		t.Fatalf("send returned %d, %v", sent, errno)
	}
	assertBatchCleared(t, batch, "send")
}

func TestGoPacketBatchIOReceiveClearsItsVectors(t *testing.T) {
	receiver, destination := newLoopbackDatagramSocket(t)
	sender, _ := newLoopbackDatagramSocket(t)
	if errno := unix.Sendto(sender.fd, []byte("payload"), 0, &unix.SockaddrInet4{
		Addr: destination.Addr().As4(),
		Port: int(destination.Port()),
	}); errno != nil {
		t.Fatal(errno)
	}
	batch := &goPacketBatchIO{}
	packets := []goPacketMessage{
		{data: make([]byte, 64)},
		{data: make([]byte, 64)},
	}
	count, errno := batch.receive(receiver, packets, true)
	if errno != 0 || count != 1 {
		t.Fatalf("receive returned %d, %v", count, errno)
	}
	if string(packets[0].data[:len("payload")]) != "payload" {
		t.Fatalf("receive did not deliver the datagram: %q", packets[0].data[:len("payload")])
	}
	assertBatchCleared(t, batch, "receive")
}

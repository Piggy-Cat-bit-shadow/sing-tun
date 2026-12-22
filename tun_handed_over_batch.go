package tun

// handedOverBufferOps isolates the order-sensitive setsockopt sequence for a handed-over
// descriptor. It has no build tag so a host can test the ordering with a stateful fake; the
// Darwin wrapper supplies the real SO_RCVBUF/UTUN_OPT calls.
type handedOverBufferOps struct {
	getReceiveBuffer func() (int, error)
	setReceiveBuffer func(int) error
	setMaxPending    func(int) error
}

func handedOverPendingPackets(receiveBuffer, mtu, maxPending int) int {
	if receiveBuffer <= 0 {
		return 1
	}
	denominator := mtu + PacketOffset
	if denominator <= 0 {
		return 1
	}
	pending := receiveBuffer / 8 * 7 / denominator
	return max(min(pending, maxPending), 1)
}

// configureHandedOverBuffer probes the utun-specific pending-packets option BEFORE changing
// SO_RCVBUF. An AF_UNIX datagram socketpair used by the PacketFlow fallback does not implement
// that utun option: its first setsockopt now fails without ever inflating the socket receive
// buffer. A real utun accepts the probe, then gets the same final pending count derived from its
// confirmed (possibly kernel-clamped) raised receive buffer as before.
//
// If the final pending update unexpectedly fails after the buffer was raised, best-effort restore
// of the original confirmed value is attempted. The fallback path never reaches that branch
// because its first pending probe fails before setReceiveBuffer is called.
func configureHandedOverBuffer(ops handedOverBufferOps, mtu, target, minimum, defaultBuffer, maxPending int) error {
	original, originalErr := ops.getReceiveBuffer()
	current := original
	if originalErr != nil || current <= 0 {
		current = defaultBuffer
	}
	if err := ops.setMaxPending(handedOverPendingPackets(current, mtu, maxPending)); err != nil {
		return err
	}

	raised := false
	for size := target; size >= minimum; size /= 2 {
		if ops.setReceiveBuffer(size) == nil {
			raised = true
			break
		}
	}
	if !raised {
		// The pending option was already accepted against the confirmed/default buffer. This is
		// the exact value the old implementation used after every raise attempt failed.
		return nil
	}
	confirmed, err := ops.getReceiveBuffer()
	if err != nil || confirmed <= 0 {
		confirmed = defaultBuffer
	}
	if err = ops.setMaxPending(handedOverPendingPackets(confirmed, mtu, maxPending)); err != nil {
		// Only restore a value that was actually observed before the raise. A failed initial
		// probe has no previous value to write and must not issue a speculative SO_RCVBUF.
		if originalErr == nil && original > 0 {
			_ = ops.setReceiveBuffer(original)
		}
		return err
	}
	return nil
}

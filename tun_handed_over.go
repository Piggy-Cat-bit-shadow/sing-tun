package tun

import (
	"github.com/sagernet/sing/common/logger"
)

// handedOverConfig is the decision record for a descriptor the platform handed over.
//
// # Why the device layer has to remember its own decision
//
// A Darwin utun is configured twice. New applies the batch-sizing options when the descriptor
// arrives, and the Go engine's start path (enableMaxPendingPackets) applies them again on the
// descriptor it is about to read. Those options - SO_RCVBUF and
// UTUN_OPT_MAX_PENDING_PACKETS - are exactly the ones an external descriptor may refuse: an
// AF_UNIX/SOCK_DGRAM socketpair, which is what a PacketFlow bridge hands over, is a valid
// packet transport but has no utun control option, and older or more restricted utun
// implementations may refuse the pending-packet option too.
//
// Without this record the engine asks the same descriptor for the same refused option a
// second time and turns a degraded startup into a failed one: New falls back to a plain
// (non-blocking only) configuration, succeeds, and then start() fails the whole TUN with
// "go: set UTUN_OPT_MAX_PENDING_PACKETS". The record travels with the NativeTun, so "the next
// layer" in this module - the engine's start path - consults the same object that made the
// decision instead of re-deriving it from Options.
type handedOverConfig struct {
	// requested is what the caller asked for (Options.EXP_MultiPendingPackets).
	requested bool
	// granted is whether the descriptor accepted the batch-sizing half.
	granted bool
}

// pendingPacketsEnabled reports whether a later layer may (re-)apply the batch-sizing options.
// A descriptor that refused them at New must not be asked again, and a caller that never asked
// for them must not have them enabled behind its back.
func (c handedOverConfig) pendingPacketsEnabled() bool {
	return c.requested && c.granted
}

// configureHandedOver applies the external-descriptor configuration rule (T07, the
// MetaCubeX C1 shape):
//
//  1. try the requested configuration exactly once;
//  2. if it fails and batch sizing was requested, retry with batch sizing off. The plain
//     retry skips SO_RCVBUF and UTUN_OPT_MAX_PENDING_PACKETS entirely, so the refused option
//     is never asked a second time; it only re-applies the idempotent non-blocking flag;
//  3. if the fallback succeeds, record that batch sizing is unavailable, leave one warning,
//     and let startup succeed at plain configuration;
//  4. if the fallback fails too, report the FIRST error - the one that describes the real
//     descriptor - instead of the follow-up failure of the degraded attempt.
//
// The rule is one-shot: only the configuration that was requested is degraded, and the
// fallback never recurses.
func configureHandedOver(requested bool, withBatchSizing func() error, plain func() error, log logger.Logger) (handedOverConfig, error) {
	config := handedOverConfig{requested: requested}
	if !requested {
		return config, plain()
	}
	err := withBatchSizing()
	if err == nil {
		config.granted = true
		return config, nil
	}
	if plainErr := plain(); plainErr != nil {
		// Preserve the first error: it names the option that was refused, which is the
		// diagnostic the caller needs. The fallback error is a consequence, not a cause.
		return config, err
	}
	if log != nil {
		log.Warn("tun: ", err, "; reading the handed-over descriptor without batch sizing")
	}
	return config, nil
}

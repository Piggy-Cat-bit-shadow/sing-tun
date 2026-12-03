package tun

// The external-descriptor configuration rule (T07 / C1).
//
// These tests pin the policy, not the syscalls: a fake descriptor records exactly which option
// it was asked for, so "the fallback must not re-request the option the full attempt was
// refused" is an assertion about call counts, not about a particular errno. The Darwin-side
// integration (a real AF_UNIX socketpair going through New and the engine's start path) lives
// in tun_darwin_handed_over_test.go and only runs on Darwin.

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
)

type handedOverTestLogger struct {
	access   sync.Mutex
	warnings []string
}

func (l *handedOverTestLogger) Trace(args ...any) {}
func (l *handedOverTestLogger) Debug(args ...any) {}
func (l *handedOverTestLogger) Info(args ...any)  {}
func (l *handedOverTestLogger) Warn(args ...any) {
	l.access.Lock()
	l.warnings = append(l.warnings, fmt.Sprint(args...))
	l.access.Unlock()
}
func (l *handedOverTestLogger) Error(args ...any) {}
func (l *handedOverTestLogger) Fatal(args ...any) {}
func (l *handedOverTestLogger) Panic(args ...any) {}

func (l *handedOverTestLogger) warnCount() int {
	l.access.Lock()
	defer l.access.Unlock()
	return len(l.warnings)
}

// handedOverFakeDescriptor models the three things configure asks of a descriptor: the
// non-blocking flag (every attempt), and the two batch-sizing options (only the full attempt).
// batchSizingUnsupported makes the batch-sizing half fail exactly the way an AF_UNIX socketpair
// does on Darwin, while leaving the non-blocking flag working.
type handedOverFakeDescriptor struct {
	access                 sync.Mutex
	batchSizingUnsupported bool
	nonblockRefused        bool
	fullCalls              int
	plainCalls             int
	pendingCalls           int
	receiveBufferCalls     int
}

func (d *handedOverFakeDescriptor) full() error {
	d.access.Lock()
	defer d.access.Unlock()
	d.fullCalls++
	if d.nonblockRefused {
		return errors.New("setnonblock: bad file descriptor")
	}
	d.receiveBufferCalls++
	d.pendingCalls++
	if d.batchSizingUnsupported {
		return errors.New("setsockopt UTUN_OPT_MAX_PENDING_PACKETS: invalid argument")
	}
	return nil
}

func (d *handedOverFakeDescriptor) plain() error {
	d.access.Lock()
	defer d.access.Unlock()
	d.plainCalls++
	if d.nonblockRefused {
		return errors.New("setnonblock: bad file descriptor")
	}
	return nil
}

func (d *handedOverFakeDescriptor) counts() (full, plain, pending, receiveBuffer int) {
	d.access.Lock()
	defer d.access.Unlock()
	return d.fullCalls, d.plainCalls, d.pendingCalls, d.receiveBufferCalls
}

func TestConfigureHandedOverFullConfigurationSucceeds(t *testing.T) {
	descriptor := &handedOverFakeDescriptor{}
	log := &handedOverTestLogger{}
	config, err := configureHandedOver(true, descriptor.full, descriptor.plain, log)
	if err != nil {
		t.Fatalf("full configuration failed: %v", err)
	}
	if !config.pendingPacketsEnabled() {
		t.Fatal("a descriptor that accepted batch sizing must stay enabled")
	}
	full, plain, pending, receiveBuffer := descriptor.counts()
	if full != 1 || plain != 0 {
		t.Fatalf("attempts = full %d / plain %d, want 1 / 0", full, plain)
	}
	if pending != 1 || receiveBuffer != 1 {
		t.Fatalf("batch-sizing options asked %d (pending) / %d (receive buffer) times, want 1 / 1", pending, receiveBuffer)
	}
	if log.warnCount() != 0 {
		t.Fatalf("a successful configuration logged %d warnings", log.warnCount())
	}
}

// TestConfigureHandedOverDegradesWithoutReRequestingTheRefusedOption is the C1 core: the full
// attempt is refused, the plain fallback succeeds, and the refused option is asked exactly
// once in total.
func TestConfigureHandedOverDegradesWithoutReRequestingTheRefusedOption(t *testing.T) {
	descriptor := &handedOverFakeDescriptor{batchSizingUnsupported: true}
	log := &handedOverTestLogger{}
	config, err := configureHandedOver(true, descriptor.full, descriptor.plain, log)
	if err != nil {
		t.Fatalf("a descriptor that refuses batch sizing must still configure plainly: %v", err)
	}
	if config.pendingPacketsEnabled() {
		t.Fatal("a degraded descriptor must not re-enable batch sizing later")
	}
	full, plain, pending, receiveBuffer := descriptor.counts()
	if full != 1 || plain != 1 {
		t.Fatalf("attempts = full %d / plain %d, want exactly one of each", full, plain)
	}
	if pending != 1 || receiveBuffer != 1 {
		t.Fatalf("the refused options were asked %d / %d times, want 1 / 1 (the fallback must skip them)", pending, receiveBuffer)
	}
	if log.warnCount() != 1 {
		t.Fatalf("degradation logged %d warnings, want exactly 1", log.warnCount())
	}
	if warning := log.warnings[0]; warning == "" || !containsAll(warning, "UTUN_OPT_MAX_PENDING_PACKETS", "without batch sizing") {
		t.Fatalf("the degradation warning does not carry the first error and the decision: %q", warning)
	}
}

// TestConfigureHandedOverKeepsTheFirstError: when even the plain fallback fails, the error that
// reaches the caller is the one from the requested configuration, because that is the one that
// names the real problem.
func TestConfigureHandedOverKeepsTheFirstError(t *testing.T) {
	first := errors.New("setsockopt UTUN_OPT_MAX_PENDING_PACKETS: invalid argument")
	second := errors.New("setnonblock: bad file descriptor")
	config, err := configureHandedOver(true, func() error { return first }, func() error { return second }, nil)
	if !errors.Is(err, first) {
		t.Fatalf("error = %v, want the first failure %v", err, first)
	}
	if errors.Is(err, second) {
		t.Fatalf("error = %v, the fallback failure must not replace the first one", err)
	}
	if config.pendingPacketsEnabled() {
		t.Fatal("a failed configuration must not record batch sizing as granted")
	}
}

// TestConfigureHandedOverUnrequestedIgnoresBatchSizing: a caller that did not ask for the
// option must not have it applied, and must not see a degradation warning for a descriptor
// that was never asked.
func TestConfigureHandedOverUnrequestedIgnoresBatchSizing(t *testing.T) {
	descriptor := &handedOverFakeDescriptor{batchSizingUnsupported: true}
	log := &handedOverTestLogger{}
	config, err := configureHandedOver(false, descriptor.full, descriptor.plain, log)
	if err != nil {
		t.Fatalf("plain configuration failed: %v", err)
	}
	if config.pendingPacketsEnabled() {
		t.Fatal("batch sizing was enabled although the caller did not request it")
	}
	full, plain, pending, receiveBuffer := descriptor.counts()
	if full != 0 || plain != 1 {
		t.Fatalf("attempts = full %d / plain %d, want 0 / 1", full, plain)
	}
	if pending != 0 || receiveBuffer != 0 {
		t.Fatalf("unrequested batch-sizing options were asked %d / %d times, want 0 / 0", pending, receiveBuffer)
	}
	if log.warnCount() != 0 {
		t.Fatalf("an unrequested plain configuration logged %d warnings", log.warnCount())
	}
}

func TestConfigureHandedOverNilLogger(t *testing.T) {
	descriptor := &handedOverFakeDescriptor{batchSizingUnsupported: true}
	if _, err := configureHandedOver(true, descriptor.full, descriptor.plain, nil); err != nil {
		t.Fatalf("degradation with a nil logger failed: %v", err)
	}
}

func TestHandedOverConfigPendingPacketsEnabled(t *testing.T) {
	for _, testCase := range []struct {
		requested bool
		granted   bool
		enabled   bool
	}{
		{true, true, true},
		{true, false, false},
		{false, true, false},
		{false, false, false},
	} {
		config := handedOverConfig{requested: testCase.requested, granted: testCase.granted}
		if got := config.pendingPacketsEnabled(); got != testCase.enabled {
			t.Fatalf("requested=%v granted=%v: pendingPacketsEnabled() = %v, want %v", testCase.requested, testCase.granted, got, testCase.enabled)
		}
	}
}

func containsAll(value string, parts ...string) bool {
	for _, part := range parts {
		if !strings.Contains(value, part) {
			return false
		}
	}
	return true
}

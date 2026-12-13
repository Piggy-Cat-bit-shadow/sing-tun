//go:build windows

package tun

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-tun/internal/wintun"
)

// The read-pool fixtures used to share one adapter name shape (the process id plus a package
// counter) and installed their seams after the engine had started. Both made the phases
// order-dependent: a fixture could borrow an adapter another one was still draining, and the first
// window was measured before the filter existed. The helpers here give every fixture an identity
// that is reserved in this process, verified to be fresh on the device, and released only after the
// fixture's own cleanup has closed the device.

var poolAdapterNames sync.Map

// reservePoolAdapterName returns a name no other fixture in this process holds. The cleanup that
// releases it is registered before the fixture exists, so LIFO ordering runs it AFTER the device's
// own Close - a name is not available again while its adapter is still attached to a session.
func reservePoolAdapterName(t *testing.T) string {
	t.Helper()
	for attempt := 0; attempt < 8; attempt++ {
		var token [4]byte
		if _, err := rand.Read(token[:]); err != nil {
			t.Fatal(err)
		}
		name := fmt.Sprintf("dshtun%d-%s", os.Getpid(), hex.EncodeToString(token[:]))
		if _, loaded := poolAdapterNames.LoadOrStore(name, struct{}{}); loaded {
			continue
		}
		t.Cleanup(func() { poolAdapterNames.Delete(name) })
		return name
	}
	t.Fatal("could not reserve a unique adapter name")
	return ""
}

// poolSeam is the device-level seam installed before the engine starts. Every frame the phases
// measure is injected here; the host's own chatter is counted and dropped, so the test can say
// where its traffic came from.
type poolSeam struct {
	native   *NativeTun
	frames   chan []byte
	dropped  atomic.Int64
	injected atomic.Int64
}

func (s *poolSeam) inject(frame []byte) bool {
	if !s.native.injectFrame(frame) {
		return false
	}
	s.injected.Add(1)
	return true
}

// poolProbe observes pool sizing through the settlement hook instead of polling engine fields from
// the test goroutine: readBatchLimit is written by the engine goroutine, so a polled read is a data
// race that `-race` flags and that a scheduler pause can turn into a false observation.
//
// The hook is process-global, so it is installed once and fans out by engine. A per-fixture hook
// would make the last fixture created steal every settlement (and two fixtures must be observable at
// the same time for the crosstalk case).
type poolProbe struct {
	engine  *goEngine
	settles chan goReadWindowSettlement
}

var (
	poolProbeRegistry sync.Map // *goEngine -> *poolProbe
	poolProbeHookOnce sync.Once
)

func installPoolProbeHook() {
	poolProbeHookOnce.Do(func() {
		hook := func(settlement goReadWindowSettlement) {
			value, ok := poolProbeRegistry.Load(settlement.engine)
			if !ok {
				return
			}
			probe := value.(*poolProbe)
			select {
			case probe.settles <- settlement:
			default:
			}
		}
		goReadWindowSettleHook.Store(&hook)
	})
}

func (p *poolProbe) drain() {
	for {
		select {
		case <-p.settles:
		default:
			return
		}
	}
}

func (p *poolProbe) waitSettle(t *testing.T, what string, predicate func(goReadWindowSettlement) bool) goReadWindowSettlement {
	t.Helper()
	timeout := time.After(15 * time.Second)
	for {
		select {
		case settlement := <-p.settles:
			if predicate == nil || predicate(settlement) {
				return settlement
			}
		case <-timeout:
			t.Fatalf("no read-window settlement matched %q within 15s", what)
			return goReadWindowSettlement{}
		}
	}
}

// engineOf is the single engine a fixture's stack runs with (one queue unless the config asked for more).
func engineOf(fixture *kernelStackFixture) *goEngine {
	return fixture.stack.engines[0]
}

// waitForPool polls engine fields for the window-accounting cases that predate the settlement probe. New
// read-pool phases should use poolProbe.waitSettle instead: readBatchLimit is written by the engine goroutine,
// so polling it from the test goroutine is the data race this file exists to remove.
func waitForPool(t *testing.T, fixture *kernelStackFixture, predicate func(*goEngine) bool) bool {
	t.Helper()
	deadline := time.Now().Add(6 * goReadBufferIdle)
	for time.Now().Before(deadline) {
		if predicate(engineOf(fixture)) {
			return true
		}
		time.Sleep(10 * time.Millisecond)
	}
	return false
}

// newPoolFixture creates a native-device fixture that owns its adapter identity and has its seams in
// place before the device and the engine start.
func newPoolFixture(t *testing.T) (*kernelStackFixture, *poolSeam, *poolProbe) {
	t.Helper()
	return newPoolFixtureOptions(t, kernelStackConfig{mtu: 1500}, false)
}

func newPoolFixtureWith(t *testing.T, config kernelStackConfig) (*kernelStackFixture, *poolSeam, *poolProbe) {
	t.Helper()
	return newPoolFixtureOptions(t, config, false)
}

// newPoolFixtureIsolated drops every frame the device itself delivers, so the only frames that can reach
// the stack are the ones a test injects. The crosstalk case needs that: on a host with chatter, a count
// above the injected total is otherwise indistinguishable from another fixture's frames.
func newPoolFixtureIsolated(t *testing.T) (*kernelStackFixture, *poolSeam, *poolProbe) {
	t.Helper()
	return newPoolFixtureOptions(t, kernelStackConfig{mtu: 1500}, true)
}

func newPoolFixtureOptions(t *testing.T, config kernelStackConfig, dropDeviceFrames bool) (*kernelStackFixture, *poolSeam, *poolProbe) {
	t.Helper()
	name := reservePoolAdapterName(t)
	seam := &poolSeam{}
	config.prepare = func(t *testing.T, options *Options) {
		// A name that already has an adapter would be opened instead of created (Wintun adapters
		// outlive the process that made them), and the fixture would measure that adapter's frames.
		// Opening first proves the device this fixture gets is the one it made.
		existing, err := wintun.OpenAdapter(name)
		if err == nil {
			existing.Close()
			t.Fatalf("adapter %q already existed before the fixture created it", name)
		}
		options.Name = name
	}
	config.afterDevice = func(device Tun) {
		native, ok := device.(*NativeTun)
		if !ok {
			t.Fatalf("the fixture did not open a native device: %T", device)
		}
		seam.native = native
		seam.frames = make(chan []byte, 4096)
		native.readInjection = seam.frames
		native.readFilter = func(frame []byte) bool {
			seam.dropped.Add(1)
			if dropDeviceFrames {
				return false
			}
			return !isBackground(frame)
		}
	}
	fixture := newKernelStackFixture(t, config)
	got, err := fixture.device.Name()
	if err != nil {
		t.Fatal(err)
	}
	if got != name {
		t.Fatalf("the fixture reports adapter %q, want %q", got, name)
	}
	probe := &poolProbe{engine: engineOf(fixture), settles: make(chan goReadWindowSettlement, 64)}
	installPoolProbeHook()
	poolProbeRegistry.Store(probe.engine, probe)
	t.Cleanup(func() { poolProbeRegistry.Delete(probe.engine) })
	t.Logf("pool fixture identity: name=%s luid=%d", name, seam.native.adapter.LUID())
	return fixture, seam, probe
}

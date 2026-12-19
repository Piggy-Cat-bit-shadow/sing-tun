//go:build darwin

package tun

import (
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"

	"golang.org/x/sys/unix"
)

var errInjectedDarwinRoute = errors.New("injected Darwin route failure")

// This test documents the Darwin EEXIST atomic-replacement contract. It is included in the
// GOOS=darwin test-binary cross-compilation; no macOS runner was available in this lane.
func TestDarwinRouteEEXISTUsesAtomicChangeAndKeepsExistingOnFailure(t *testing.T) {
	oldLookup, oldExec, oldFlush := darwinInterfaceByName, darwinRouteExec, darwinFlushDNSCache
	t.Cleanup(func() {
		darwinInterfaceByName, darwinRouteExec, darwinFlushDNSCache = oldLookup, oldExec, oldFlush
	})
	darwinInterfaceByName = func(string) (*net.Interface, error) {
		return &net.Interface{Index: 7, Name: "utun0"}, nil
	}
	darwinFlushDNSCache = func() {}

	var (
		access     sync.Mutex
		commands   []int
		addCalls   int
		changeFail bool
	)
	reset := func(fail bool) {
		access.Lock()
		commands = nil
		addCalls = 0
		changeFail = fail
		access.Unlock()
	}
	darwinRouteExec = func(_ darwinRoute, command int) error {
		access.Lock()
		defer access.Unlock()
		commands = append(commands, command)
		switch command {
		case unix.RTM_ADD:
			addCalls++
			if addCalls == 1 {
				return unix.EEXIST
			}
		case unix.RTM_CHANGE:
			if changeFail {
				return errInjectedDarwinRoute
			}
		}
		return nil
	}
	options := Options{
		Name:         "utun0",
		MTU:          1500,
		AutoRoute:    true,
		Inet4Address: []netip.Prefix{netip.MustParsePrefix("10.0.0.1/30")},
	}
	native := &NativeTun{options: options}

	// The first ADD reports EEXIST. A rejected atomic CHANGE fails the update without deleting
	// the pre-existing route (no RTM_DELETE before the failed CHANGE).
	reset(true)
	err := native.updateRoutesFor(options, nil)
	if !errors.Is(err, errInjectedDarwinRoute) {
		t.Fatalf("updateRoutesFor error = %v, want the injected CHANGE failure", err)
	}
	access.Lock()
	if len(commands) < 2 || commands[0] != unix.RTM_ADD || commands[1] != unix.RTM_CHANGE {
		access.Unlock()
		t.Fatalf("EEXIST path commands = %v, want ADD then atomic CHANGE", commands)
	}
	for _, command := range commands {
		if command == unix.RTM_DELETE {
			access.Unlock()
			t.Fatal("EEXIST failure path deleted the existing route before the replacement succeeded")
		}
	}
	access.Unlock()

	// With CHANGE supported, the replacement succeeds without a delete/add pair.
	reset(false)
	if err = native.updateRoutesFor(options, nil); err != nil {
		t.Fatalf("updateRoutesFor with successful RTM_CHANGE: %v", err)
	}
	access.Lock()
	sawChange := false
	for _, command := range commands {
		if command == unix.RTM_CHANGE {
			sawChange = true
		}
		if command == unix.RTM_DELETE {
			access.Unlock()
			t.Fatal("EEXIST success path used delete+add instead of atomic CHANGE")
		}
	}
	access.Unlock()
	if !sawChange {
		t.Fatal("EEXIST success path never issued RTM_CHANGE")
	}
	if len(native.routes) == 0 {
		t.Fatal("successful route update recorded no routes")
	}
}

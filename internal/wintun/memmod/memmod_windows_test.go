//go:build windows

package memmod

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func readTestWintunDLL(t *testing.T, architecture string) []byte {
	t.Helper()
	directory := map[string]string{
		"386":   "x86",
		"amd64": "amd64",
		"arm64": "arm64",
	}[architecture]
	if directory == "" {
		t.Skipf("no bundled Wintun DLL for %s", architecture)
	}
	data, err := os.ReadFile(filepath.Join("..", directory, "wintun.dll"))
	if err != nil {
		t.Fatalf("read bundled Wintun DLL: %v", err)
	}
	return data
}

func testMainModuleBase(t *testing.T) uintptr {
	t.Helper()
	var module windows.Handle
	if err := windows.GetModuleHandleEx(0, nil, &module); err != nil {
		t.Fatalf("get main module handle: %v", err)
	}
	if module == 0 {
		t.Fatal("main module handle is zero")
	}
	return uintptr(module)
}

func callTestRtlPcToFileHeader(t *testing.T, pc uintptr) uintptr {
	t.Helper()
	if rtlPcToFileHeaderHook == 0 {
		t.Fatal("RtlPcToFileHeader hook address is zero")
	}
	var imageBase uintptr
	result, _, _ := syscall.SyscallN(rtlPcToFileHeaderHook, pc, uintptr(unsafe.Pointer(&imageBase)))
	if result != imageBase {
		t.Fatalf("hooked RtlPcToFileHeader(%#x) returned %#x but wrote base %#x", pc, result, imageBase)
	}
	return result
}

func TestLoadLibraryAndFreeWintun(t *testing.T) {
	data := readTestWintunDLL(t, runtime.GOARCH)
	mainBase := testMainModuleBase(t)
	module, err := LoadLibrary(data)
	if err != nil {
		t.Fatalf("LoadLibrary(Wintun): %v", err)
	}
	if module == nil {
		t.Fatal("LoadLibrary(Wintun) returned a nil module")
	}
	rangeNode := module.addressRange
	if module.BaseAddr() == 0 || rangeNode == nil || rangeNode.start != module.BaseAddr() || rangeNode.end <= rangeNode.start {
		t.Fatalf("loaded module has invalid base/range: base=%#x range=%+v", module.BaseAddr(), rangeNode)
	}
	if loadedAddressRanges.Load() != rangeNode {
		t.Fatal("loaded module range is not the published hook range head")
	}
	directory := module.headerDirectory(IMAGE_DIRECTORY_ENTRY_EXCEPTION)
	hasExceptionDirectory := directory.Size != 0 && directory.VirtualAddress != 0
	if hasExceptionDirectory && module.runtimeFuncs == nil {
		t.Fatal("Wintun exception table was not registered")
	}
	if !hasExceptionDirectory && module.runtimeFuncs != nil {
		t.Fatalf("Wintun registered exception table %p without a PE exception directory", module.runtimeFuncs)
	}

	proc, err := module.ProcAddressByName("WintunCreateAdapter")
	if err != nil {
		t.Fatalf("resolve WintunCreateAdapter: %v", err)
	}
	if proc < rangeNode.start || proc >= rangeNode.end {
		t.Fatalf("WintunCreateAdapter %#x is outside loaded range [%#x, %#x)", proc, rangeNode.start, rangeNode.end)
	}

	if got := callTestRtlPcToFileHeader(t, rangeNode.start); got != mainBase {
		t.Fatalf("hook at range start returned %#x, want main module %#x", got, mainBase)
	}
	if got := callTestRtlPcToFileHeader(t, rangeNode.end-1); got != mainBase {
		t.Fatalf("hook at last range byte returned %#x, want main module %#x", got, mainBase)
	}
	if got := callTestRtlPcToFileHeader(t, rangeNode.start-1); got == mainBase {
		t.Fatalf("hook matched byte before range start: %#x", got)
	}
	if got := callTestRtlPcToFileHeader(t, rangeNode.end); got == mainBase {
		t.Fatalf("hook matched exclusive range end %#x", got)
	}

	freedBase := module.BaseAddr()
	module.Free()
	if module.BaseAddr() != 0 || module.runtimeFuncs != nil || module.addressRange != nil {
		t.Fatalf("Free left live module state: base=%#x runtimeFuncs=%p range=%p", module.BaseAddr(), module.runtimeFuncs, module.addressRange)
	}
	if rangeNode.end != 0 {
		t.Fatalf("Free left hook range end %#x, want 0", rangeNode.end)
	}
	if got := callTestRtlPcToFileHeader(t, freedBase); got == mainBase {
		t.Fatalf("hook still matched freed module range: %#x", got)
	}
}

func TestRtlPcToFileHeaderHookRangeTraversal(t *testing.T) {
	data := readTestWintunDLL(t, runtime.GOARCH)
	mainBase := testMainModuleBase(t)
	module, err := LoadLibrary(data)
	if err != nil {
		t.Fatalf("LoadLibrary(Wintun): %v", err)
	}
	tail := module.addressRange
	if tail == nil || tail.end <= tail.start {
		module.Free()
		t.Fatal("loaded Wintun has no valid hook range")
	}

	size := tail.end - tail.start
	headStart := tail.end + 2*size
	headEnd := headStart + size
	head := &addressRange{start: headStart, end: headEnd}
	disabledStart := headEnd + size
	disabled := &addressRange{start: disabledStart, end: 0, next: tail}
	head.next = disabled
	previous := loadedAddressRanges.Swap(head)
	if previous != tail {
		loadedAddressRanges.Store(previous)
		module.Free()
		t.Fatalf("loaded range head = %p, want new module range %p", previous, tail)
	}
	defer func() {
		loadedAddressRanges.Store(previous)
		module.Free()
	}()

	for _, tc := range []struct {
		name string
		pc   uintptr
		want bool
	}{
		{name: "head start", pc: headStart, want: true},
		{name: "head end minus one", pc: headEnd - 1, want: true},
		{name: "head exclusive end", pc: headEnd, want: false},
		{name: "disabled range", pc: disabledStart, want: false},
		{name: "second live range through list", pc: tail.start, want: true},
		{name: "second live range last byte", pc: tail.end - 1, want: true},
	} {
		got := callTestRtlPcToFileHeader(t, tc.pc)
		matched := got == mainBase
		if matched != tc.want {
			t.Fatalf("%s: hook(%#x) returned %#x (matched main=%v, want %v)", tc.name, tc.pc, got, matched, tc.want)
		}
	}
}

func TestLoadLibraryRejectsForeignArchitectureWintun(t *testing.T) {
	if runtime.GOARCH != "amd64" {
		t.Skip("foreign-DLL fixture is the 32-bit Wintun binary")
	}
	before := loadedAddressRanges.Load()
	module, err := LoadLibrary(readTestWintunDLL(t, "386"))
	if err == nil {
		if module != nil {
			module.Free()
		}
		t.Fatal("LoadLibrary accepted the 32-bit Wintun DLL on amd64")
	}
	if !strings.Contains(err.Error(), "foreign platform") {
		t.Fatalf("foreign architecture error = %v, want foreign platform rejection", err)
	}
	if loadedAddressRanges.Load() != before {
		t.Fatal("rejected Wintun DLL changed the published hook range list")
	}
}

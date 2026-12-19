//go:build linux || windows || darwin

package tun

import (
	"errors"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/logger"
	"github.com/sagernet/sing/common/x/list"
)

func (m *networkUpdateMonitor) RegisterCallback(callback NetworkUpdateCallback) *list.Element[NetworkUpdateCallback] {
	m.access.Lock()
	defer m.access.Unlock()
	return m.callbacks.PushBack(callback)
}

func (m *networkUpdateMonitor) UnregisterCallback(element *list.Element[NetworkUpdateCallback]) {
	m.access.Lock()
	defer m.access.Unlock()
	m.callbacks.Remove(element)
}

func (m *networkUpdateMonitor) emit() {
	m.access.Lock()
	callbacks := m.callbacks.Array()
	m.access.Unlock()
	for _, callback := range callbacks {
		callback()
	}
}

type defaultInterfaceMonitor struct {
	interfaceFinder       control.InterfaceFinder
	overrideAndroidVPN    bool
	underNetworkExtension bool
	defaultInterface      atomic.Pointer[control.Interface]
	androidVPNEnabled     atomic.Bool
	noRoute               atomic.Bool
	networkMonitor        NetworkUpdateMonitor
	logger                logger.Logger
	checkAccess           sync.Mutex
	checkUpdateTimer      *time.Timer
	closed                bool
	element               *list.Element[NetworkUpdateCallback]
	access                sync.Mutex
	callbacks             list.List[DefaultInterfaceUpdateCallback]
	myInterfaces          []string
}

func NewDefaultInterfaceMonitor(networkMonitor NetworkUpdateMonitor, logger logger.Logger, options DefaultInterfaceMonitorOptions) (DefaultInterfaceMonitor, error) {
	return &defaultInterfaceMonitor{
		interfaceFinder:       options.InterfaceFinder,
		overrideAndroidVPN:    options.OverrideAndroidVPN,
		underNetworkExtension: options.UnderNetworkExtension,
		networkMonitor:        networkMonitor,
		logger:                logger,
	}, nil
}

func (m *defaultInterfaceMonitor) Start() error {
	m.access.Lock()
	if m.closed {
		m.access.Unlock()
		return os.ErrClosed
	}
	if m.element != nil {
		// Start is idempotent: registering the same callback twice made Close unregister only the
		// last element and left the first registration (and the callback's receiver) installed.
		m.access.Unlock()
		return nil
	}
	m.access.Unlock()
	element := m.networkMonitor.RegisterCallback(m.delayCheckUpdate)
	m.access.Lock()
	if m.closed || m.element != nil {
		closed := m.closed
		m.access.Unlock()
		m.networkMonitor.UnregisterCallback(element)
		if closed {
			return os.ErrClosed
		}
		return nil
	}
	m.element = element
	m.access.Unlock()
	m.postCheckUpdate()
	return nil
}

func (m *defaultInterfaceMonitor) delayCheckUpdate() {
	m.access.Lock()
	defer m.access.Unlock()
	if m.closed {
		return
	}
	if m.checkUpdateTimer == nil {
		m.checkUpdateTimer = time.AfterFunc(time.Second, m.postCheckUpdate)
	} else {
		m.checkUpdateTimer.Reset(time.Second)
	}
}

func (m *defaultInterfaceMonitor) postCheckUpdate() {
	m.access.Lock()
	closed := m.closed
	m.access.Unlock()
	if closed {
		return
	}
	m.checkAccess.Lock()
	defer m.checkAccess.Unlock()
	err := m.interfaceFinder.Update()
	if err != nil {
		m.logger.Error("update interface: ", err)
		m.delayCheckUpdate()
		return
	}
	err = m.checkUpdate()
	if errors.Is(err, ErrNoRoute) {
		changed, ok := m.publishNoRoute()
		if ok && changed {
			m.emit(nil, 0)
		}
	} else if err != nil {
		m.logger.Error("check interface: ", err)
		m.delayCheckUpdate()
	} else {
		m.clearNoRoute()
	}
}

func (m *defaultInterfaceMonitor) Close() error {
	m.access.Lock()
	m.closed = true
	if m.checkUpdateTimer != nil {
		m.checkUpdateTimer.Stop()
		m.checkUpdateTimer = nil
	}
	element := m.element
	m.element = nil
	m.access.Unlock()
	if element != nil {
		m.networkMonitor.UnregisterCallback(element)
	}
	return nil
}

func (m *defaultInterfaceMonitor) DefaultInterface() *control.Interface {
	return m.defaultInterface.Load()
}

func (m *defaultInterfaceMonitor) OverrideAndroidVPN() bool {
	return m.overrideAndroidVPN
}

func (m *defaultInterfaceMonitor) AndroidVPNEnabled() bool {
	return m.androidVPNEnabled.Load()
}

func (m *defaultInterfaceMonitor) RegisterCallback(callback DefaultInterfaceUpdateCallback) *list.Element[DefaultInterfaceUpdateCallback] {
	m.access.Lock()
	defer m.access.Unlock()
	return m.callbacks.PushBack(callback)
}

func (m *defaultInterfaceMonitor) UnregisterCallback(element *list.Element[DefaultInterfaceUpdateCallback]) {
	m.access.Lock()
	defer m.access.Unlock()
	m.callbacks.Remove(element)
}

// publishDefaultInterface publishes an interface update only while the monitor
// is open. The check and the write share the access lock, so a Close that lands
// during a slow interface refresh cannot be overwritten by the update that
// started before it. changed reports whether the published state differs from
// the previous one; ok is false when the monitor has been closed.
//
// A DNS-only change does NOT reach this function as a change. The interface
// monitor reports interfaces, and a resolver list is not one; comparing it here
// turned every resolver or search-domain update into an interface callback, and
// on the platforms where the network monitor watches the resolver list that was
// the whole of the wake-up. Each platform's DNS source observes its own
// configuration instead: dnsinfo/notify_check in sing-box's Darwin source, the
// registry watcher in its Windows source, the resolve1 PropertiesChanged signal
// in its systemd-resolved source. See B2-04 (sing-tun R4).
func (m *defaultInterfaceMonitor) publishDefaultInterface(newInterface *control.Interface) (changed bool, ok bool) {
	m.access.Lock()
	defer m.access.Unlock()
	if m.closed {
		return false, false
	}
	oldInterface := m.defaultInterface.Swap(newInterface)
	return InterfaceChanged(oldInterface, newInterface), true
}

func (m *defaultInterfaceMonitor) publishNoRoute() (changed bool, ok bool) {
	m.access.Lock()
	defer m.access.Unlock()
	if m.closed {
		return false, false
	}
	if m.noRoute.Load() {
		return false, true
	}
	m.noRoute.Store(true)
	m.defaultInterface.Store(nil)
	return true, true
}

func (m *defaultInterfaceMonitor) clearNoRoute() {
	m.access.Lock()
	defer m.access.Unlock()
	if m.closed {
		return
	}
	m.noRoute.Store(false)
}

func (m *defaultInterfaceMonitor) emit(defaultInterface *control.Interface, flags int) {
	m.access.Lock()
	if m.closed {
		m.access.Unlock()
		return
	}
	callbacks := m.callbacks.Array()
	m.access.Unlock()
	for _, callback := range callbacks {
		callback(defaultInterface, flags)
	}
}

func (m *defaultInterfaceMonitor) RegisterMyInterface(interfaceName string) {
	m.access.Lock()
	defer m.access.Unlock()
	if !slices.Contains(m.myInterfaces, interfaceName) {
		m.myInterfaces = append(m.myInterfaces, interfaceName)
	}
}

func (m *defaultInterfaceMonitor) MyInterfaces() []string {
	m.access.Lock()
	defer m.access.Unlock()
	return m.myInterfaces
}

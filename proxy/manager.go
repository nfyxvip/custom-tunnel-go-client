// 自定义加密隧道 - Go 客户端：系统代理管理器
// 跟踪系统代理当前是否由本客户端开启，供本地控制台（Web 界面）开关代理用。
// 启动时若配置 system_proxy=true，main 会调 Enable()；控制台的开/关按钮
// 调 Enable()/Disable()；退出时 main 调 Disable() 恢复旧值。
package proxy

import (
	"log"
	"sync"
)

// Manager 系统代理的状态机。
type Manager struct {
	mu      sync.Mutex
	enabled bool
	old     *SysProxyState // Enable() 时保存的旧值，Disable() 时恢复
	socks   string
	http    string
}

// NewManager 新建管理器。socks/http 为本机代理地址（SetSystemProxy 的参数）。
func NewManager(socksAddr, httpAddr string) *Manager {
	return &Manager{socks: socksAddr, http: httpAddr}
}

// IsSupported 系统代理是否受支持（仅 Windows）。
func (m *Manager) IsSupported() bool { return SystemProxySupported }

// IsEnabled 当前是否由本客户端开启了系统代理。
func (m *Manager) IsEnabled() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.enabled
}

// Enable 开启系统代理（已开启时什么都不做）。
// 非 Windows 上是空操作（返回 nil，不报错），与旧版 SetSystemProxy 的行为一致。
func (m *Manager) Enable() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.enabled {
		return nil
	}
	if !SystemProxySupported {
		log.Printf("system proxy is Windows-only; ignored on this OS")
		return nil
	}
	old, err := SetSystemProxy(m.socks, m.http)
	if err != nil {
		return err
	}
	m.old = old
	m.enabled = true
	log.Printf("system proxy enabled by console")
	return nil
}

// Disable 关闭系统代理并恢复 Enable() 前保存的旧值（未开启时什么都不做）。
func (m *Manager) Disable() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.enabled {
		return
	}
	RestoreSystemProxy(m.old)
	m.old = nil
	m.enabled = false
	log.Printf("system proxy disabled by console")
}

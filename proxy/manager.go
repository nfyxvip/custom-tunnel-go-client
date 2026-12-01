// 自定义加密隧道 - Go 客户端：系统代理管理器
// 跟踪系统代理当前是否由本客户端开启，供本地控制台（Web 界面）开关代理用。
// 启动时若配置 system_proxy=true，main 会调 Enable()；控制台的开/关按钮
// 调 Enable()/Disable()；退出时 main 调 Disable() 恢复旧值。
package proxy

import (
	"log"
	"os"
	"sync"
)

// Manager 系统代理的状态机。
type Manager struct {
	mu      sync.Mutex
	enabled bool
	old     *SysProxyState // Enable() 时保存的旧值，Disable() 时恢复
	socks   string
	http    string
	// statePath：系统代理状态文件路径（配置文件同目录的
	// .tunnel-sysproxy-state.json，见 sysproxy_state.go）。为空表示
	// 不落盘（兜底恢复关掉）。stateOwned 表示本进程成功写了状态文件，
	// Disable() 时只有 stateOwned 才删文件。
	statePath  string
	stateOwned bool
}

// NewManager 新建管理器。socks/http 为本机代理地址（SetSystemProxy 的参数）。
func NewManager(socksAddr, httpAddr string) *Manager {
	return &Manager{socks: socksAddr, http: httpAddr}
}

// SetStateFile 设置系统代理状态文件路径（兜底恢复用）。须在 Enable()
// 之前调用；传空字符串表示不落盘。
func (m *Manager) SetStateFile(path string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.statePath = path
}

// RecoverStaleState 启动时恢复：若状态文件残留且记录的 PID 已死，
// 用文件里的旧值恢复系统代理再删文件；PID 还活着（另一实例在跑）
// 则不动，只打警告。非 Windows 或未设状态文件时什么都不做。
// 须在 Enable() 之前调用。
func (m *Manager) RecoverStaleState() {
	if !SystemProxySupported || m.statePath == "" {
		return
	}
	recoverStaleSysProxyState(m.statePath)
}

// ClearStateFile 删状态文件（-unproxy 手动清理用）。
func (m *Manager) ClearStateFile() {
	if m.statePath == "" {
		return
	}
	RemoveSysProxyStateFile(m.statePath)
	m.mu.Lock()
	m.stateOwned = false
	m.mu.Unlock()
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
	// 落盘兜底：写状态文件（PID + 旧值）。写失败只警告，不影响已开启的代理——
	// 最坏情况是回到 v4.12 的行为（进程被强杀后靠下次 -unproxy 手动清）。
	// 若已有状态文件且记录的 PID 还活着（另一实例在跑），不抢占：
	// 只打警告、不写文件，避免覆盖另一实例的旧值。
	if m.statePath != "" {
		if st, err := readSysProxyState(m.statePath); err == nil && st.PID != 0 && st.PID != os.Getpid() {
			if isPIDAlive(st.PID) {
				// 另一实例还活着：不抢占，只打警告、不写文件，
				// 避免覆盖另一实例的旧值。
				log.Printf("warn: system proxy state file owned by live pid %d; not taking ownership", st.PID)
			} else {
				// 残留的旧文件、PID 已死：先按文件里的旧值恢复，
				// 再写本进程的状态文件（RecoverStaleState 在启动时
				// 已做过一次，这里是控制台按钮 Enable 时的同一兜底）。
				recoverStaleSysProxyState(m.statePath)
				m.writeStateLocked(old)
			}
		} else {
			m.writeStateLocked(old)
		}
	}
	log.Printf("system proxy enabled by console")
	return nil
}

// writeStateLocked 把 Enable() 保存的旧值写入状态文件（调用方须持 m.mu）。
// 写失败只警告，不影响已开启的代理——最坏情况是回到 v4.12 的行为
// （进程被强杀后靠下次启动恢复或 -unproxy 手动清）。
func (m *Manager) writeStateLocked(old *SysProxyState) {
	raw, err := marshalSysProxyState(old)
	if err != nil {
		log.Printf("warn: marshal system proxy state: %v", err)
		return
	}
	if err := writeSysProxyState(m.statePath, os.Getpid(), raw); err != nil {
		log.Printf("warn: write system proxy state file: %v", err)
		return
	}
	m.stateOwned = true
}

// Disable 关闭系统代理并恢复 Enable() 前保存的旧值（未开启时什么都不做）。
// 恢复的注册表已写回、但刷新通知失败时，不打“disabled”成功日志，
// 只打 ERROR（注册表是对的，运行中的客户端可能仍缓存旧代理）。
// 状态文件仍要删（旧值已写回注册表，留着文件下次启动会重复恢复）。
func (m *Manager) Disable() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.enabled {
		return
	}
	notifyErr := RestoreSystemProxy(m.old)
	m.old = nil
	m.enabled = false
	if m.statePath != "" && m.stateOwned {
		removeSysProxyStateIfOwned(m.statePath, os.Getpid())
		m.stateOwned = false
	}
	if notifyErr != nil {
		log.Printf("ERROR: system proxy registry restored but refresh notification failed: %v", notifyErr)
		return
	}
	log.Printf("system proxy disabled by console")
}

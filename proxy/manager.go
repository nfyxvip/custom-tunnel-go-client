// 自定义加密隧道 - Go 客户端：系统代理管理器
// 跟踪系统代理当前是否由本客户端开启，供本地控制台（Web 界面）开关代理用。
// 启动时若配置 system_proxy=true，main 会调 Enable()；控制台的开/关按钮
// 调 Enable()/Disable()；退出时 main 调 Disable() 恢复旧值。
package proxy

import (
	"errors"
	"fmt"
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
	// lockHeld 表示本进程持有了系统代理锁文件（中-21 双实例拦截，
	// 见 sysproxy_state.go 的 acquireSysProxyLock）。
	lockHeld bool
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
// 中-21：另一实例还活着并持有系统代理（锁文件/状态文件 PID 存活）
// 时直接返回错误拒绝，不再覆盖它的注册表与旧值。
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
	// 上次 Disable 注册表恢复失败留下的待恢复旧值：先重试恢复，
	// 成功才继续开启；仍失败就报错，绝不把当前注册表（仍指向
	// 本进程）当成新旧值覆盖状态文件。
	if m.old != nil {
		if err := restoreSystemProxy(m.old); err != nil && !errors.Is(err, errSysProxyNotifyOnly) {
			return fmt.Errorf("previous system proxy restore still failing, not enabling: %w", err)
		}
		m.old = nil
		if m.statePath != "" && m.stateOwned {
			removeSysProxyStateIfOwned(m.statePath, os.Getpid())
			m.stateOwned = false
		}
	}
	// 双实例锁：先取锁再动注册表。取锁失败（另一实例持有）直接拒绝。
	if m.statePath != "" && !m.lockHeld {
		if err := acquireSysProxyLock(m.statePath); err != nil {
			return err
		}
		m.lockHeld = true
	}
	// 状态文件第二道检查：锁文件被手动删掉、但状态文件还记着活着的
	// 另一实例时同样拒绝（旧版是继续 Enable、只是不写状态文件，
	// 注册表照样被覆盖、旧值互相踩）。
	if m.statePath != "" {
		if st, err := readSysProxyState(m.statePath); err == nil && st.PID != 0 && st.PID != os.Getpid() {
			if isPIDAlive(st.PID) {
				m.releaseLockLocked()
				return fmt.Errorf("system proxy state file is owned by live pid %d (another instance); refusing to enable — stop that instance first, or if it is gone run with -unproxy", st.PID)
			}
			// 残留的旧文件、PID 已死：先按文件里的旧值恢复，
			// 再开启并写本进程的状态文件（RecoverStaleState 在
			// 启动时已做过一次，这里是控制台按钮 Enable 时的同一兜底）。
			// 恢复失败（注册表写不回）时不继续 Enable：此时注册表
			// 状态不明，叠加新代理只会让旧值彻底丢掉。
			if !recoverStaleSysProxyState(m.statePath) {
				m.releaseLockLocked()
				return fmt.Errorf("recovering stale system proxy state failed; not enabling (see log above)")
			}
		}
	}
	old, err := SetSystemProxy(m.socks, m.http)
	if err != nil {
		m.releaseLockLocked()
		return err
	}
	m.old = old
	m.enabled = true
	// 落盘兜底：写状态文件（PID + 旧值）。写失败只警告，不影响已开启的代理——
	// 最坏情况是回到 v4.12 的行为（进程被强杀后靠下次 -unproxy 手动清）。
	if m.statePath != "" {
		m.writeStateLocked(old)
	}
	log.Printf("system proxy enabled")
	return nil
}

// releaseLockLocked 释放系统代理锁（调用方须持 m.mu）。
func (m *Manager) releaseLockLocked() {
	if m.lockHeld && m.statePath != "" {
		releaseSysProxyLock(m.statePath)
	}
	m.lockHeld = false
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
// 中-21 区分两类恢复失败：
//   - 注册表写回失败：状态文件保留（下次启动/看门狗重试）、锁也保留
//     （注册表仍指向本进程，另一实例不该这时接管），只打 ERROR，
//     绝不打“disabled”成功日志；本进程内重新 Enable 可再试恢复。
//   - 仅刷新通知失败（errSysProxyNotifyOnly）：注册表已是对的，
//     状态文件删掉、锁释放，只打 ERROR 提醒运行中客户端可能缓存旧代理。
//
// 返回恢复错误（nil 表示完全成功）：控制台据此如实上报，不再
// 恢复失败也回 ok:true（中-21 假阳性）。
func (m *Manager) Disable() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.enabled {
		return nil
	}
	err := restoreSystemProxy(m.old)
	m.enabled = false
	if err != nil && !errors.Is(err, errSysProxyNotifyOnly) {
		// m.old 保留：重新 Enable 前先重试恢复（见 Enable），
		// 否则新 Enable 会把“仍指向本进程的注册表”当旧值存下来，
		// 真正的旧值就丢了。
		log.Printf("ERROR: system proxy restore failed: %v; state file kept for recovery on next startup, run with -unproxy to clear manually", err)
		return err
	}
	m.old = nil
	if m.statePath != "" && m.stateOwned {
		removeSysProxyStateIfOwned(m.statePath, os.Getpid())
		m.stateOwned = false
	}
	m.releaseLockLocked()
	if err != nil {
		log.Printf("ERROR: system proxy registry restored but refresh notification failed: %v", err)
		return err
	}
	log.Printf("system proxy disabled")
	return nil
}

// 自定义加密隧道 - Go 客户端：系统代理状态落盘（兜底恢复）。
//
// 场景：关命令行窗口的正常路径由 Go 运行时把 CTRL_CLOSE_EVENT 转成
// SIGTERM、main goroutine 的 shutdown 恢复代理（v4.15 起不再注册自己的
// 控制台处理器，见 proxy/console_close_windows.go）；但有些关闭方式
// 任何处理器都救不了——任务管理器“结束任务”、taskkill /F、断电、
// 进程崩溃。进程被直接杀掉时，系统代理会留在指向已死监听的状态，
// 下次上网就断。看门狗（cmd/client 的 -watchdog 模式）在父进程死后
// 按状态文件恢复；下次启动时这里也会再恢复一次。
//
// 兜底：Enable() 成功后，把“本进程 PID + Enable 前保存的系统代理旧值”
// 原子写入配置文件同目录的 .tunnel-sysproxy-state.json；Disable() 成功
// 后删掉它。下次启动（或 Enable）时若发现残留的状态文件：
//   - 记录的 PID 还活着 → 另一个实例可能正在用系统代理，不动它，
//     只打一条警告。双实例同时开系统代理由状态文件旁的锁文件
//     （.tunnel-sysproxy-state.json.lock，中-21）拦截：第二个实例
//     Enable 时直接报错拒绝，不再覆盖第一个实例的注册表与旧值。
//   - 记录的 PID 已死（或 PID 被重用但已死——isPIDAlive 查的是
//     该 PID 当前是否存活，重用后若活着就按活着处理，宁可不恢复，
//     也不把别人的代理设置改掉）→ 用文件里的旧值恢复系统代理，
//     再删掉状态文件，然后正常 Enable。
//   - PID 活着但文件残留且是本进程自己的（重启后 PID 重用撞上，
//     极小概率）→ 按活着处理，不恢复。
//
// 状态文件里只有 PID 与系统代理旧值（ProxyEnable/ProxyServer/
// ProxyOverride），不含 PSK、密钥、token。文件权限 0600。
// 只在 Windows 上写（SystemProxySupported 为 false 的平台上
// Enable() 是空操作，不落盘）。
package proxy

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// sysproxyStateFileName 状态文件名（放配置文件同目录）。
const sysproxyStateFileName = ".tunnel-sysproxy-state.json"

// SysproxyStateFilePath 返回配置文件对应的状态文件路径。
func SysproxyStateFilePath(configPath string) string {
	return filepath.Join(filepath.Dir(configPath), sysproxyStateFileName)
}

// sysproxyStateFile 状态文件内容。Old 是 SysProxyState 的 JSON
// （marshalSysProxyState 产出，各平台实现见 sysproxy_windows.go /
// sysproxy_other.go），用 RawMessage 存，避免本文件依赖平台类型。
type sysproxyStateFile struct {
	Version int             `json:"version"`
	PID     int             `json:"pid"`
	Created int64           `json:"created_unix"`
	Old     json.RawMessage `json:"old"`
}

// writeSysProxyState 原子写状态文件：先写同目录临时文件再改名，
// 避免写一半被杀留下半截 JSON。权限 0600。
func writeSysProxyState(path string, pid int, oldRaw json.RawMessage) error {
	st := sysproxyStateFile{Version: 1, PID: pid, Created: time.Now().Unix(), Old: oldRaw}
	data, err := json.Marshal(st)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// readSysProxyState 读状态文件。文件不存在时返回 os.IsNotExist 的 error。
func readSysProxyState(path string) (*sysproxyStateFile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var st sysproxyStateFile
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, err
	}
	return &st, nil
}

// removeSysProxyStateIfOwned 只有文件里记录的 PID 是本进程时才删文件
// （避免一个实例删掉另一个实例的状态文件）。
func removeSysProxyStateIfOwned(path string, pid int) {
	st, err := readSysProxyState(path)
	if err != nil {
		return
	}
	if st.PID != pid {
		return
	}
	_ = os.Remove(path)
}

// RemoveSysProxyStateFile 删状态文件与锁文件（-unproxy 手动清理用；
// 不存在不报错）。
func RemoveSysProxyStateFile(path string) {
	_ = os.Remove(path)
	_ = os.Remove(sysProxyLockPath(path))
}

// restoreSystemProxy 是 RestoreSystemProxy 的接缝变量：恢复流程
// （保留/删除状态文件的判断）与平台无关，Linux 测试用假实现注入
// 注册表失败/通知失败，验证不再假阳性报成功（中-21）。
var restoreSystemProxy = RestoreSystemProxy

// ---- 双实例锁（中-21）----
//
// 锁文件 = 状态文件路径 + ".lock"，内容是持有者 PID，Enable 时以
// O_CREATE|O_EXCL 原子创建、Disable 时删除。已存在且 PID 还活着
// （且不是本进程）→ 拒绝 Enable；PID 已死（持有者被强杀）→ 删掉
// 残锁重试一次。不同配置目录的两个实例锁文件不同、仍拦不住，
// 那种用法本来就互相覆盖注册表，文档里提醒只跑一个实例。
// 非 Windows 上 Enable 是空操作、根本不会取锁；isPIDAlive 在
// 非 Windows 恒为 false，锁逻辑本身只在 Windows 上真正生效。

func sysProxyLockPath(statePath string) string { return statePath + ".lock" }

// acquireSysProxyLock 取系统代理锁。返回 error 表示被活着的另一
// 实例持有（或 IO 失败），调用方不得继续 Enable。
func acquireSysProxyLock(statePath string) error {
	return acquireSysProxyLockWith(statePath, os.Getpid(), isPIDAlive)
}

func acquireSysProxyLockWith(statePath string, selfPID int, alive func(int) bool) error {
	lockPath := sysProxyLockPath(statePath)
	for attempt := 0; attempt < 2; attempt++ {
		f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err == nil {
			_, werr := fmt.Fprintf(f, "%d\n", selfPID)
			cerr := f.Close()
			if werr != nil || cerr != nil {
				_ = os.Remove(lockPath)
				return fmt.Errorf("write system proxy lock file: %v", errors.Join(werr, cerr))
			}
			return nil
		}
		if !errors.Is(err, os.ErrExist) {
			return fmt.Errorf("create system proxy lock file: %w", err)
		}
		// 锁已存在：看持有者是否还活着。
		owner := readSysProxyLockPID(lockPath)
		if owner == selfPID {
			return nil // 本进程已持有（如 Disable 恢复失败后重新 Enable）
		}
		if owner > 0 && alive(owner) {
			return fmt.Errorf("system proxy is already owned by another running instance (pid %d); refusing to enable — stop that instance first, or if it is gone run with -unproxy to clear %s", owner, lockPath)
		}
		// 持有者已死或锁文件损坏：删残锁后重试（O_EXCL 保证两个
		// 同时抢锁的实例只有一个能创建成功，另一个会看到新锁并拒绝）。
		_ = os.Remove(lockPath)
	}
	return fmt.Errorf("system proxy lock %s is contended; refusing to enable", lockPath)
}

func readSysProxyLockPID(lockPath string) int {
	data, err := os.ReadFile(lockPath)
	if err != nil {
		return 0
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil {
		return 0
	}
	return pid
}

// releaseSysProxyLock 释放本进程持有的锁（PID 不符时不动别人的锁）。
func releaseSysProxyLock(statePath string) {
	lockPath := sysProxyLockPath(statePath)
	if readSysProxyLockPID(lockPath) == os.Getpid() {
		_ = os.Remove(lockPath)
	}
}

// recoverStaleSysProxyState 检查状态文件并在需要时恢复：
// 返回 true 表示文件已处理（恢复并删除，或无需处理）；
// 返回 false 表示文件残留但记录的 PID 还活着，调用方不应动它。
// 恢复逻辑见 recoverStaleSysProxyStateForPID（ownedPID=0 表示不限定
// PID，只要求记录的 PID 已死；看门狗用 RecoverStaleStateForPID 限定
// 成它看守的父进程 PID，避免动别的实例的文件）。
func recoverStaleSysProxyState(path string) bool {
	return recoverStaleSysProxyStateForPID(path, 0)
}

// RecoverStaleStateForPID 供看门狗（cmd/client 的 -watchdog 模式）用：
// 仅当状态文件里记录的 PID == pid 且该 PID 已死时，才按文件里的旧值
// 恢复系统代理并删文件；PID 不符或还活着时不动文件，返回 false。
// pid<=0 时与 recoverStaleSysProxyState 等价（不限定 PID）。
func RecoverStaleStateForPID(path string, pid int) bool {
	return recoverStaleSysProxyStateForPID(path, pid)
}

func recoverStaleSysProxyStateForPID(path string, ownedPID int) bool {
	st, err := readSysProxyState(path)
	if err != nil {
		if !os.IsNotExist(err) {
			log.Printf("warn: read system proxy state file: %v", err)
		}
		return true // 没有文件，或读不出：没什么可恢复的
	}
	if ownedPID != 0 && st.PID != ownedPID {
		// 不是看门狗看守的那个进程的文件：不动它（双实例时不帮倒忙）。
		return false
	}
	if st.PID == os.Getpid() {
		// 就是本进程自己的 PID（启动后 PID 重用撞上，极小概率）：
		// 按活着处理，不恢复、不删文件。
		return false
	}
	if isPIDAlive(st.PID) {
		log.Printf("warn: system proxy state file exists and pid %d is still running; another instance may own the system proxy, leaving it alone", st.PID)
		return false
	}
	old, err := unmarshalSysProxyState(st.Old)
	if err != nil {
		// 文件损坏、旧值不可恢复：删掉并明确报错（不是假装恢复成功）。
		// 留着它每次启动都报同样的错，还挡住新状态文件落盘。
		log.Printf("ERROR: parse system proxy state file %s: %v; old proxy values are unrecoverable, removing the corrupt file (run with -unproxy if the system proxy is still set)", path, err)
		_ = os.Remove(path)
		return true
	}
	log.Printf("recovering system proxy left by dead process (pid %d)...", st.PID)
	if err := restoreSystemProxy(old); err != nil {
		if errors.Is(err, errSysProxyNotifyOnly) {
			// 注册表已按文件里的旧值写回，通知失败只影响运行中
			// 客户端的刷新；文件删掉（旧值已写回，留着会重复恢复）。
			log.Printf("ERROR: stale proxy registry restored but refresh notification failed: %v", err)
			_ = os.Remove(path)
			return true
		}
		// 中-21：注册表恢复失败——保留状态文件，下次启动/看门狗
		// 重试，绝不删文件假装恢复成功。
		log.Printf("ERROR: recovering stale system proxy failed: %v; keeping state file %s for retry on next startup", err, path)
		return false
	}
	_ = os.Remove(path)
	return true
}

// 系统代理状态文件（兜底恢复）测试。
// 注意：状态文件只在 Windows 上写（SystemProxySupported 为 false 的
// 平台上 Enable() 是空操作、不落盘），但信封的读写、PID 归属判断、
// 残留恢复流程本身与平台无关，在 Linux 上也能测。真正的注册表恢复
// 只在 Windows 上发生，须由用户在 PC 上实测关窗口验证。
package proxy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestSysProxyStateFileRoundTrip：写 → 读，内容一致；写是原子的
// （临时文件不应残留）。
func TestSysProxyStateFileRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".tunnel-sysproxy-state.json")
	old := json.RawMessage(`{"had_enable":false,"enable":0,"had_server":true,"server":"http=127.0.0.1:10809","had_override":false,"override":""}`)
	if err := writeSysProxyState(path, 12345, old); err != nil {
		t.Fatalf("writeSysProxyState: %v", err)
	}
	if _, err := os.Stat(path + ".tmp"); !os.IsNotExist(err) {
		t.Fatal("temp file must not remain after atomic write")
	}
	st, err := readSysProxyState(path)
	if err != nil {
		t.Fatalf("readSysProxyState: %v", err)
	}
	if st.Version != 1 || st.PID != 12345 {
		t.Fatalf("state = %+v, want version 1 pid 12345", st)
	}
	if string(st.Old) != string(old) {
		t.Fatalf("old = %s, want %s", st.Old, old)
	}
	if st.Created <= 0 || st.Created > time.Now().Unix()+60 {
		t.Fatalf("created = %d, want a recent unix timestamp", st.Created)
	}
}

// TestRemoveSysProxyStateIfOwned：只有 PID 是本进程时才删文件，
// 另一个实例的文件绝不能删。
func TestRemoveSysProxyStateIfOwned(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".tunnel-sysproxy-state.json")
	old := json.RawMessage(`{}`)
	if err := writeSysProxyState(path, 999999, old); err != nil {
		t.Fatal(err)
	}
	removeSysProxyStateIfOwned(path, 111111)
	if _, err := os.Stat(path); os.IsNotExist(err) {
		t.Fatal("must not delete another instance's state file")
	}
	removeSysProxyStateIfOwned(path, 999999)
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("must delete own state file")
	}
}

// TestRecoverStaleSysProxyStateDeadPID：记录的 PID 已死 → 恢复（Linux
// 上 RestoreSystemProxy 是空操作）并删文件，返回 true。
func TestRecoverStaleSysProxyStateDeadPID(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".tunnel-sysproxy-state.json")
	if err := writeSysProxyState(path, 999999, json.RawMessage(`{}`)); err != nil {
		t.Fatal(err)
	}
	if !recoverStaleSysProxyState(path) {
		t.Fatal("dead pid must be recovered")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("stale state file must be removed after recovery")
	}
}

// TestRecoverStaleSysProxyStateLivePID：记录的 PID 还活着（本进程）→
// 不动文件，返回 false。
func TestRecoverStaleSysProxyStateLivePID(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".tunnel-sysproxy-state.json")
	if err := writeSysProxyState(path, os.Getpid(), json.RawMessage(`{}`)); err != nil {
		t.Fatal(err)
	}
	if recoverStaleSysProxyState(path) {
		t.Fatal("live pid must not be recovered")
	}
	if _, err := os.Stat(path); os.IsNotExist(err) {
		t.Fatal("live instance's state file must be kept")
	}
}

// TestRecoverStaleSysProxyStateNoFile：没有文件时不报错、不建文件。
func TestRecoverStaleSysProxyStateNoFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".tunnel-sysproxy-state.json")
	if !recoverStaleSysProxyState(path) {
		t.Fatal("missing file must be a no-op success")
	}
}

// （ConsoleCloseChan 在 v4.15 已删除：关窗口不再靠注册自己的控制台
// 处理器，见 proxy/console_close_windows.go——回调返回 TRUE 的那一刻
// Windows 就直接终止进程，清理根本没机会跑；现在由 Go 运行时把
// CTRL_CLOSE_EVENT 转成 SIGTERM，走 signal.Notify 那条路。）

// TestRecoverStaleStateForPIDWrongPID：文件里记录的 PID 不是看门狗
// 看守的父进程 PID → 不动文件，返回 false（双实例时不帮倒忙）。
func TestRecoverStaleStateForPIDWrongPID(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".tunnel-sysproxy-state.json")
	if err := writeSysProxyState(path, 999999, json.RawMessage(`{}`)); err != nil {
		t.Fatal(err)
	}
	if RecoverStaleStateForPID(path, 111111) {
		t.Fatal("wrong pid must not be recovered")
	}
	if _, err := os.Stat(path); os.IsNotExist(err) {
		t.Fatal("another instance's state file must be kept")
	}
}

// TestRecoverStaleStateForPIDDeadPID：文件里记录的 PID 就是看门狗
// 看守的父进程 PID 且已死 → 恢复并删文件，返回 true。
func TestRecoverStaleStateForPIDDeadPID(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".tunnel-sysproxy-state.json")
	if err := writeSysProxyState(path, 999999, json.RawMessage(`{}`)); err != nil {
		t.Fatal(err)
	}
	if !RecoverStaleStateForPID(path, 999999) {
		t.Fatal("dead watched pid must be recovered")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("stale state file must be removed after recovery")
	}
}

// TestManagerStateFileNoopNonWindows：非 Windows 上设了状态文件，
// Enable/Disable 仍是空操作，不落盘、不建文件。
func TestManagerStateFileNoopNonWindows(t *testing.T) {
	if SystemProxySupported {
		t.Skip("windows-only behaviour differs; tested on Windows")
	}
	dir := t.TempDir()
	m := NewManager("127.0.0.1:10808", "127.0.0.1:10809")
	m.SetStateFile(filepath.Join(dir, ".tunnel-sysproxy-state.json"))
	m.RecoverStaleState()
	if err := m.Enable(); err != nil {
		t.Fatalf("Enable: %v", err)
	}
	m.Disable()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("non-Windows must not write a state file, got %v", entries)
	}
}

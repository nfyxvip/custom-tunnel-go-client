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

// TestConsoleCloseChanNonWindows：非 Windows 上返回 nil channel，
// select 它永远阻塞（等同于“未收到关闭事件”）。
func TestConsoleCloseChanNonWindows(t *testing.T) {
	if SystemProxySupported {
		t.Skip("windows-only behaviour differs; tested on Windows")
	}
	ch := ConsoleCloseChan()
	if ch != nil {
		t.Fatal("non-Windows ConsoleCloseChan must return nil")
	}
	select {
	case <-ch:
		t.Fatal("nil channel must never fire")
	case <-time.After(10 * time.Millisecond):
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

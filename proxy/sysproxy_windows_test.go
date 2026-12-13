//go:build windows

// Windows 系统代理注册表逻辑测试（中-21）：用内存假注册表注入写失败，
// 验证 PAC 保存/清除/恢复、部分失败回滚、恢复错误不吞。
// 本文件只在 Windows 上编译运行；Linux 上靠 GOOS=windows go vet 保编译。
package proxy

import (
	"fmt"
	"testing"
)

// fakeProxyRegistry 内存版 proxyRegistry，可指定第几次写操作失败。
type fakeProxyRegistry struct {
	dwords  map[string]uint32
	strings map[string]string
	writes  int
	failAt  int // 第 failAt 次写（1 起）失败；0 表示不失败
}

func newFakeProxyRegistry() *fakeProxyRegistry {
	return &fakeProxyRegistry{dwords: map[string]uint32{}, strings: map[string]string{}}
}

func (f *fakeProxyRegistry) getDWord(name string) (uint32, bool) {
	v, ok := f.dwords[name]
	return v, ok
}

func (f *fakeProxyRegistry) getString(name string) (string, bool) {
	v, ok := f.strings[name]
	return v, ok
}

func (f *fakeProxyRegistry) write() error {
	f.writes++
	if f.failAt > 0 && f.writes == f.failAt {
		return fmt.Errorf("injected write failure #%d", f.writes)
	}
	return nil
}

func (f *fakeProxyRegistry) setDWord(name string, v uint32) error {
	if err := f.write(); err != nil {
		return err
	}
	f.dwords[name] = v
	return nil
}

func (f *fakeProxyRegistry) setString(name, v string) error {
	if err := f.write(); err != nil {
		return err
	}
	f.strings[name] = v
	return nil
}

func (f *fakeProxyRegistry) deleteValue(name string) error {
	if err := f.write(); err != nil {
		return err
	}
	delete(f.dwords, name)
	delete(f.strings, name)
	return nil
}

// seedUserProxy 模拟用户原有设置：开着别的代理 + PAC。
func seedUserProxy(f *fakeProxyRegistry) {
	f.dwords["ProxyEnable"] = 1
	f.strings["ProxyServer"] = "http=10.0.0.1:8080"
	f.strings["ProxyOverride"] = "*.corp.local"
	f.strings["AutoConfigURL"] = "http://pac.corp.local/proxy.pac"
}

func assertUserProxy(t *testing.T, f *fakeProxyRegistry) {
	t.Helper()
	if f.dwords["ProxyEnable"] != 1 || f.strings["ProxyServer"] != "http=10.0.0.1:8080" ||
		f.strings["ProxyOverride"] != "*.corp.local" ||
		f.strings["AutoConfigURL"] != "http://pac.corp.local/proxy.pac" {
		t.Fatalf("registry = dwords %v strings %v, want original user proxy + PAC", f.dwords, f.strings)
	}
}

// 中-21：Enable 清 PAC 并指向本客户端，恢复后 PAC 与旧值原样回来。
func TestApplyAndRestoreWithPAC(t *testing.T) {
	f := newFakeProxyRegistry()
	seedUserProxy(f)
	old, err := applySystemProxy(f, "http=127.0.0.1:10809;socks=127.0.0.1:10808")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := f.strings["AutoConfigURL"]; ok {
		t.Fatal("PAC must be cleared while system proxy is enabled")
	}
	if f.dwords["ProxyEnable"] != 1 || f.strings["ProxyServer"] != "http=127.0.0.1:10809;socks=127.0.0.1:10808" {
		t.Fatalf("registry after apply = %v %v", f.dwords, f.strings)
	}
	if err := writeProxySettings(f, old); err != nil {
		t.Fatal(err)
	}
	assertUserProxy(t, f)
}

// 中-21：apply 任一步写失败都回滚到旧值（不留半成品）。
func TestApplyRollbackOnPartialFailure(t *testing.T) {
	for failAt := 1; failAt <= 4; failAt++ {
		f := newFakeProxyRegistry()
		seedUserProxy(f)
		f.failAt = failAt
		if _, err := applySystemProxy(f, "http=127.0.0.1:10809"); err == nil {
			t.Fatalf("failAt=%d: apply must return error", failAt)
		}
		assertUserProxy(t, f)
	}
}

// 中-21：恢复写失败必须返回错误（旧实现吞掉报成功）。
func TestWriteProxySettingsReportsFailure(t *testing.T) {
	f := newFakeProxyRegistry()
	seedUserProxy(f)
	old := readProxySettingsFrom(f)
	f.failAt = f.writes + 2
	if err := writeProxySettings(f, old); err == nil {
		t.Fatal("writeProxySettings must report registry write failure")
	}
}

// 中-21：旧版本状态文件（pacHandled=false）恢复时不动 AutoConfigURL。
func TestRestoreOldStateFileKeepsPAC(t *testing.T) {
	f := newFakeProxyRegistry()
	f.strings["AutoConfigURL"] = "http://pac.corp.local/proxy.pac"
	old := &SysProxyState{hadEnable: true, enable: 0, saved: true} // pacHandled=false
	if err := writeProxySettings(f, old); err != nil {
		t.Fatal(err)
	}
	if f.strings["AutoConfigURL"] != "http://pac.corp.local/proxy.pac" {
		t.Fatal("restoring a pre-PAC state file must not delete AutoConfigURL")
	}
}

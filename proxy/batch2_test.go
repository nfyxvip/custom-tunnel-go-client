// Batch 2 审计修复测试：中-21（代理认证、双实例锁、恢复不假阳性、
// LocalProxyAddrs）与中-22（accept 退避、handler panic 恢复）。
package proxy

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tunnel-client/tunnel"
)

// proxyAuthTestConfig 带 proxy_auth 的测试配置（直连路由）。
func proxyAuthTestConfig(t *testing.T) *tunnel.Config {
	t.Helper()
	yaml := "servers:\n" +
		"  - name: node1\n" +
		"    host: 127.0.0.1\n" +
		"    port: 1\n" +
		"    psk_hex: " + testPSKHex + "\n" +
		"active_server: node1\n" +
		"socks_listen: 127.0.0.1:10808\n" +
		"http_listen: 127.0.0.1:10809\n" +
		"default_action: direct\n" +
		"dial_timeout_sec: 2\n" +
		"proxy_auth: \"alice:s3cret\"\n"
	p := filepath.Join(t.TempDir(), "client.yaml")
	if err := os.WriteFile(p, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := tunnel.LoadConfig(p)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

// 中-22：accept 错误指数退避、封顶、日志节流、成功清零。
func TestAcceptBackoff(t *testing.T) {
	var b acceptBackoff
	now := time.Now()
	want := []time.Duration{5, 10, 20, 40, 80, 160, 320, 640, 1000, 1000}
	for i, w := range want {
		sleep, logIt := b.onError(now)
		if sleep != w*time.Millisecond {
			t.Fatalf("error %d: sleep = %v, want %v", i, sleep, w*time.Millisecond)
		}
		// 退避档位变化时打日志；封顶后同一时刻的重复错误不刷屏。
		if i < len(want)-1 && !logIt {
			t.Fatalf("error %d: expected log on backoff change", i)
		}
		if i == len(want)-1 && logIt {
			t.Fatal("capped backoff must throttle logs")
		}
	}
	// 30 秒后提醒一条。
	if _, logIt := b.onError(now.Add(31 * time.Second)); !logIt {
		t.Fatal("expected periodic log after 30s of accept errors")
	}
	b.onSuccess()
	if sleep, _ := b.onError(now); sleep != acceptBackoffMin {
		t.Fatalf("after success sleep = %v, want reset to %v", sleep, acceptBackoffMin)
	}
}

// 中-22：监听器关闭时 accept 循环返回错误而不是空转刷日志。
func TestServeAcceptLoopClosedListener(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_ = ln.Close()
	done := make(chan error, 1)
	go func() { done <- serveAcceptLoop(ln, "test", func(net.Conn) {}) }()
	select {
	case err := <-done:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("serveAcceptLoop err = %v, want net.ErrClosed", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("serveAcceptLoop did not return on closed listener")
	}
}

// 中-22：handler panic 只关连接、不杀进程。
func TestServeConnRecoversPanic(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		serveConn("test", server, func(net.Conn) { panic("boom") })
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("serveConn did not return after handler panic")
	}
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := client.Read(make([]byte, 1)); err == nil {
		t.Fatal("connection must be closed after handler panic")
	}
}

// 中-21：SOCKS5 配置 proxy_auth 后要求用户名/密码。
func TestSOCKS5Auth(t *testing.T) {
	cfg := proxyAuthTestConfig(t)

	// 只提供无认证方法：回 0xFF 无可接受方法。
	client, server := net.Pipe()
	go handleSOCKS5(cfg, server)
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := client.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(client, reply); err != nil {
		t.Fatal(err)
	}
	if reply[0] != 0x05 || reply[1] != 0xFF {
		t.Fatalf("no-auth-method reply = %v, want [5 255]", reply)
	}
	client.Close()
	server.Close()

	auth := func(user, pass string) []byte {
		c, s := net.Pipe()
		go handleSOCKS5(cfg, s)
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := c.Write([]byte{0x05, 0x02, 0x00, 0x02}); err != nil {
			t.Fatal(err)
		}
		br := bufio.NewReader(c)
		r := make([]byte, 2)
		if _, err := io.ReadFull(br, r); err != nil {
			t.Fatal(err)
		}
		if r[0] != 0x05 || r[1] != 0x02 {
			t.Fatalf("method reply = %v, want [5 2]", r)
		}
		msg := []byte{0x01, byte(len(user))}
		msg = append(msg, user...)
		msg = append(msg, byte(len(pass)))
		msg = append(msg, pass...)
		if _, err := c.Write(msg); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(br, r); err != nil {
			t.Fatal(err)
		}
		c.Close()
		s.Close()
		return r
	}
	if r := auth("alice", "wrong"); r[0] != 0x01 || r[1] != 0x01 {
		t.Fatalf("wrong-password reply = %v, want [1 1]", r)
	}
	if r := auth("alice", "s3cret"); r[0] != 0x01 || r[1] != 0x00 {
		t.Fatalf("correct-password reply = %v, want [1 0]", r)
	}
}

// 中-21：HTTP 代理配置 proxy_auth 后无凭据回 407，带对凭据正常转发。
func TestHTTPProxyAuth(t *testing.T) {
	cfg := proxyAuthTestConfig(t)

	// 无凭据 CONNECT：407。
	client, server := net.Pipe()
	go handleHTTPProxy(cfg, server)
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(client, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	resp, _ := io.ReadAll(client)
	if !strings.Contains(string(resp), "407") || !strings.Contains(string(resp), "Proxy-Authenticate: Basic") {
		t.Fatalf("unauthenticated CONNECT response = %q, want 407 + Proxy-Authenticate", resp)
	}
	client.Close()
	server.Close()

	// 带对凭据的明文 GET：转发到上游且不带 Proxy-Authorization。
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	captured := make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		br := bufio.NewReader(c)
		var sb strings.Builder
		for {
			l, err := br.ReadString('\n')
			sb.WriteString(l)
			if err != nil || l == "\r\n" {
				break
			}
		}
		captured <- sb.String()
	}()
	client2, server2 := net.Pipe()
	defer client2.Close()
	defer server2.Close()
	go handleHTTPProxy(cfg, server2)
	_ = client2.SetDeadline(time.Now().Add(5 * time.Second))
	cred := base64.StdEncoding.EncodeToString([]byte("alice:s3cret"))
	req := "GET http://" + ln.Addr().String() + "/ HTTP/1.1\r\n" +
		"Host: 127.0.0.1\r\n" +
		"Proxy-Authorization: Basic " + cred + "\r\n" +
		"\r\n"
	if _, err := io.WriteString(client2, req); err != nil {
		t.Fatal(err)
	}
	select {
	case head := <-captured:
		if strings.Contains(head, "Proxy-Authorization") {
			t.Fatalf("upstream must not see Proxy-Authorization:\n%s", head)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("authenticated request was not forwarded")
	}
}

// 中-21：双实例锁——活持有者拒绝、死持有者可抢占、自己可重入。
func TestSysProxyLock(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), ".tunnel-sysproxy-state.json")
	alive := func(pid int) bool { return pid == 111 }
	if err := acquireSysProxyLockWith(statePath, 111, alive); err != nil {
		t.Fatalf("first acquire: %v", err)
	}
	if err := acquireSysProxyLockWith(statePath, 111, alive); err != nil {
		t.Fatalf("re-acquire by owner must succeed: %v", err)
	}
	if err := acquireSysProxyLockWith(statePath, 222, alive); err == nil {
		t.Fatal("second live instance must be refused")
	}
	// 持有者死后（alive 恒 false）可抢占残锁。
	dead := func(int) bool { return false }
	if err := acquireSysProxyLockWith(statePath, 222, dead); err != nil {
		t.Fatalf("stealing stale lock: %v", err)
	}
	if owner := readSysProxyLockPID(sysProxyLockPath(statePath)); owner != 222 {
		t.Fatalf("lock owner = %d, want 222", owner)
	}
}

// 中-21：恢复注册表失败时保留状态文件并返回 false（不假阳性）；
// 仅通知失败/成功时删文件返回 true。
func TestRecoverStaleStateKeepsFileOnRegistryFailure(t *testing.T) {
	orig := restoreSystemProxy
	t.Cleanup(func() { restoreSystemProxy = orig })
	statePath := filepath.Join(t.TempDir(), ".tunnel-sysproxy-state.json")
	write := func() {
		if err := writeSysProxyState(statePath, 999999, json.RawMessage(`{}`)); err != nil {
			t.Fatal(err)
		}
	}

	restoreSystemProxy = func(*SysProxyState) error { return fmt.Errorf("registry write failed") }
	write()
	if recoverStaleSysProxyState(statePath) {
		t.Fatal("registry-failed recovery must return false")
	}
	if _, err := os.Stat(statePath); err != nil {
		t.Fatalf("state file must be kept for retry: %v", err)
	}

	restoreSystemProxy = func(*SysProxyState) error {
		return fmt.Errorf("%w: notify", errSysProxyNotifyOnly)
	}
	if !recoverStaleSysProxyState(statePath) {
		t.Fatal("notify-only recovery must return true")
	}
	if _, err := os.Stat(statePath); !os.IsNotExist(err) {
		t.Fatal("state file must be removed after notify-only recovery")
	}

	restoreSystemProxy = func(*SysProxyState) error { return nil }
	write()
	if !recoverStaleSysProxyState(statePath) {
		t.Fatal("successful recovery must return true")
	}
	if _, err := os.Stat(statePath); !os.IsNotExist(err) {
		t.Fatal("state file must be removed after successful recovery")
	}
}

// 中-21：Disable 注册表恢复失败保留状态文件与锁；通知失败则清理。
func TestManagerDisableKeepsStateOnRegistryFailure(t *testing.T) {
	orig := restoreSystemProxy
	t.Cleanup(func() { restoreSystemProxy = orig })
	statePath := filepath.Join(t.TempDir(), ".tunnel-sysproxy-state.json")
	if err := writeSysProxyState(statePath, os.Getpid(), json.RawMessage(`{}`)); err != nil {
		t.Fatal(err)
	}
	if err := acquireSysProxyLock(statePath); err != nil {
		t.Fatal(err)
	}
	m := NewManager("127.0.0.1:10808", "127.0.0.1:10809")
	m.statePath = statePath
	m.stateOwned = true
	m.lockHeld = true
	m.enabled = true
	m.old = &SysProxyState{}

	restoreSystemProxy = func(*SysProxyState) error { return fmt.Errorf("registry write failed") }
	m.Disable()
	if m.IsEnabled() {
		t.Fatal("manager must be disabled after Disable")
	}
	if _, err := os.Stat(statePath); err != nil {
		t.Fatalf("state file must be kept on registry failure: %v", err)
	}
	if _, err := os.Stat(sysProxyLockPath(statePath)); err != nil {
		t.Fatalf("lock must be kept on registry failure: %v", err)
	}
	if m.old == nil {
		t.Fatal("old values must be kept for re-Enable retry")
	}

	restoreSystemProxy = func(*SysProxyState) error {
		return fmt.Errorf("%w: notify", errSysProxyNotifyOnly)
	}
	m.enabled = true
	m.Disable()
	if _, err := os.Stat(statePath); !os.IsNotExist(err) {
		t.Fatal("state file must be removed after notify-only failure")
	}
	if _, err := os.Stat(sysProxyLockPath(statePath)); !os.IsNotExist(err) {
		t.Fatal("lock must be released after notify-only failure")
	}
}

// 中-21：LocalProxyAddrs 全网监听换 127.0.0.1，具体地址原样保留。
func TestLocalProxyAddrs(t *testing.T) {
	cases := []struct{ in, want string }{
		{"0.0.0.0:10808", "127.0.0.1:10808"},
		{"[::]:10808", "127.0.0.1:10808"},
		{":10808", "127.0.0.1:10808"},
		{"127.0.0.1:10808", "127.0.0.1:10808"},
		{"192.168.1.5:10808", "192.168.1.5:10808"},
		{"[::1]:10808", "[::1]:10808"},
		{"", ""},
	}
	for _, c := range cases {
		if got, _ := LocalProxyAddrs(c.in, ""); got != c.want {
			t.Errorf("LocalProxyAddrs(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

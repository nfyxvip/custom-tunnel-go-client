// Manager 状态机测试（I-5）与 HTTP 明文转发头过滤测试（L-21）。
package proxy

import (
	"bufio"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// Manager 状态机：开关的状态流转。
func TestManagerStateMachine(t *testing.T) {
	m := NewManager("127.0.0.1:10808", "127.0.0.1:10809")
	if m.IsEnabled() {
		t.Fatal("fresh manager must be disabled")
	}
	// 未开启时 Disable 是空操作。
	m.Disable()
	if m.IsEnabled() {
		t.Fatal("Disable on a disabled manager must stay disabled")
	}
	// Enable/Disable 往返。
	if err := m.Enable(); err != nil {
		t.Fatalf("Enable: %v", err)
	}
	if !SystemProxySupported {
		// 非 Windows：Enable 是空操作（返回 nil，不报错），状态保持关闭。
		if m.IsEnabled() {
			t.Fatal("Enable on an unsupported OS must leave the manager disabled")
		}
	}
	m.Disable()
	if m.IsEnabled() {
		t.Fatal("manager must be disabled after Disable")
	}
	// 重复 Enable/Disable 不 panic、不报错，状态稳定。
	if err := m.Enable(); err != nil {
		t.Fatalf("second Enable: %v", err)
	}
	if err := m.Enable(); err != nil {
		t.Fatalf("third Enable: %v", err)
	}
	m.Disable()
	m.Disable()
	if m.IsEnabled() {
		t.Fatal("manager must be disabled after repeated Disable")
	}
}

// L-21：明文 HTTP 转发时过滤 Proxy-Authorization（与 proxy-connection 同等处理）。
func TestHTTPProxyFiltersProxyAuthorization(t *testing.T) {
	cfg := proxyTestConfig(t)
	// 上游：直连路由，捕获代理发来的请求头。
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

	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	go handleHTTPProxy(cfg, server)
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	req := "GET http://" + ln.Addr().String() + "/path?q=1 HTTP/1.1\r\n" +
		"Host: 127.0.0.1\r\n" +
		"Proxy-Authorization: Basic dXNlcjpwYXNz\r\n" +
		"Proxy-Connection: keep-alive\r\n" +
		"X-Keep-Me: yes\r\n" +
		"\r\n"
	if _, err := io.WriteString(client, req); err != nil {
		t.Fatal(err)
	}
	select {
	case head := <-captured:
		if strings.Contains(head, "Proxy-Authorization") {
			t.Fatalf("upstream must not see Proxy-Authorization, got:\n%s", head)
		}
		if strings.Contains(strings.ToLower(head), "proxy-connection:") {
			t.Fatalf("upstream must not see Proxy-Connection, got:\n%s", head)
		}
		if !strings.Contains(head, "X-Keep-Me: yes") {
			t.Fatalf("upstream must see other headers, got:\n%s", head)
		}
		if !strings.Contains(head, "GET /path?q=1 HTTP/1.1") {
			t.Fatalf("request line must be rewritten to origin-form, got:\n%s", head)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for upstream request")
	}
	// 代理侧转发完头部后进入 Relay：上游关闭后客户端应收到 EOF。
	_, _ = io.ReadAll(client)
}

// 控制台鉴权测试（审计 v3：CON-1）。
package console

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"tunnel-client/proxy"
	"tunnel-client/tunnel"
)

// 测试用 PSK（不是真实密钥）：固定的随机值，字节各不相同。
// 注意：全部字节相同的 64 hex 是弱 PSK，I-2 落地后 LoadConfig 会直接拒绝。
const testPSKHex = "715611a05de473bacbad8f5c1043a860718a01f05c238242dc2cb141b007db44"

func testConfig(t *testing.T) *tunnel.Config {
	t.Helper()
	yaml := "servers:\n" +
		"  - name: node1\n" +
		"    host: 127.0.0.1\n" +
		"    port: 1\n" +
		"    psk_hex: " + testPSKHex + "\n" +
		"    key_id: main\n" +
		"active_server: node1\n" +
		"socks_listen: 127.0.0.1:10808\n" +
		"http_listen: 127.0.0.1:10809\n" +
		"default_action: proxy\n"
	p := filepath.Join(t.TempDir(), "client.yaml")
	if err := os.WriteFile(p, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := tunnel.LoadConfigWithServer(p, "")
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

// CON-1：改状态的 POST 必须带正确的 X-Console-Token，且来源须为本控制台。
func TestConsoleTokenRequired(t *testing.T) {
	cfg := testConfig(t)
	s := New(cfg, &proxy.Manager{}, "127.0.0.1:10810", func() {})

	body := strings.NewReader(`{"name":"node1"}`)
	req := httptest.NewRequest(http.MethodPost, "/api/server", body)
	rec := httptest.NewRecorder()
	s.handleSwitchServer(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("no token: status = %d, want 403", rec.Code)
	}

	body = strings.NewReader(`{"name":"node1"}`)
	req = httptest.NewRequest(http.MethodPost, "/api/server", body)
	req.Header.Set("X-Console-Token", "wrong-token")
	rec = httptest.NewRecorder()
	s.handleSwitchServer(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("wrong token: status = %d, want 403", rec.Code)
	}

	body = strings.NewReader(`{"name":"node1"}`)
	req = httptest.NewRequest(http.MethodPost, "/api/server", body)
	req.Header.Set("X-Console-Token", s.token)
	req.Header.Set("Origin", "http://evil.example")
	rec = httptest.NewRecorder()
	s.handleSwitchServer(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("evil origin: status = %d, want 403", rec.Code)
	}

	// 正确 token、同源（无 Origin = 本地脚本）→ 通过鉴权，
	// 切到已是活动节点的 node1 返回 ok。
	body = strings.NewReader(`{"name":"node1"}`)
	req = httptest.NewRequest(http.MethodPost, "/api/server", body)
	req.Header.Set("X-Console-Token", s.token)
	req.Header.Set("Origin", "http://127.0.0.1:10810")
	rec = httptest.NewRecorder()
	s.handleSwitchServer(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("valid token: status = %d, want 200 (body %s)", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"ok":true`) {
		t.Fatalf("valid token: unexpected body %s", rec.Body.String())
	}
}

// CON-1：/api/status 也做来源校验，跨域 Origin 拒绝，同源/无 Origin 放行。
func TestConsoleStatusOrigin(t *testing.T) {
	cfg := testConfig(t)
	s := New(cfg, &proxy.Manager{}, "127.0.0.1:10810", func() {})

	req := httptest.NewRequest(http.MethodGet, "/api/status", nil)
	req.Header.Set("Origin", "http://evil.example")
	rec := httptest.NewRecorder()
	s.handleStatus(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("evil origin status: %d, want 403", rec.Code)
	}

	req = httptest.NewRequest(http.MethodGet, "/api/status", nil)
	req.Header.Set("Origin", "http://127.0.0.1:10810")
	req.Header.Set("X-Console-Token", s.token)
	rec = httptest.NewRecorder()
	s.handleStatus(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("same-origin status: %d, want 200", rec.Code)
	}

	// 无 token 的 GET 被拒（H-14）。
	req = httptest.NewRequest(http.MethodGet, "/api/status", nil)
	req.Header.Set("Origin", "http://127.0.0.1:10810")
	rec = httptest.NewRecorder()
	s.handleStatus(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("no-token status: %d, want 403", rec.Code)
	}

	// 无 Origin 又无 Referer + 有效 token 放行（v4.20：no-referrer
	// 下控制台同源 GET 的正常形态，token 才是鉴权防线）。
	req = httptest.NewRequest(http.MethodGet, "/api/status", nil)
	req.Header.Set("X-Console-Token", s.token)
	rec = httptest.NewRecorder()
	s.handleStatus(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("empty-headers status: %d, want 200", rec.Code)
	}
}

// CON-1：每个进程的 token 随机、互不相同。
func TestConsoleTokenUnique(t *testing.T) {
	cfg := testConfig(t)
	a := New(cfg, &proxy.Manager{}, "127.0.0.1:10810", func() {})
	b := New(cfg, &proxy.Manager{}, "127.0.0.1:10810", func() {})
	if a.token == b.token {
		t.Fatal("console tokens must be random per process")
	}
	if len(a.token) != 64 {
		t.Fatalf("token len = %d, want 64 hex chars", len(a.token))
	}
}

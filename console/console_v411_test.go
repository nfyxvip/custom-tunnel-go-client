// v4.11 回归测试（审计 2026-12-01）+ Batch 4 更新：
// H-4 控制台 token 不得经 GET / 取得、不得内嵌页面；Batch 4 起 token
// 改走 URL fragment（服务端看不到），GET / 只发无密钥的页面空壳，
// 鉴权全部在 /api/* 的 X-Console-Token 头上（见 console_test.go）。
package console

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"tunnel-client/proxy"
)

// Batch 4：GET / 无论带不带 token 都只返回不含 token 的页面空壳；
// ?token= 查询参数不再被服务端接受为凭据（页面里也不回显它）。
func TestConsoleIndexShellHasNoToken(t *testing.T) {
	cfg := testConfig(t)
	s := New(cfg, &proxy.Manager{}, "127.0.0.1:10810", func() {})

	for _, target := range []string{"/", "/?token=wrong", "/?token=" + s.token} {
		req := httptest.NewRequest(http.MethodGet, target, nil)
		rec := httptest.NewRecorder()
		s.handleIndex(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s: status = %d, want 200 shell", target, rec.Code)
		}
		if strings.Contains(rec.Body.String(), s.token) {
			t.Fatalf("GET %s: index page must not contain the token", target)
		}
		if !strings.Contains(rec.Body.String(), "隧道控制台") {
			t.Fatal("index page must still render the console")
		}
		if rec.Header().Get("Cache-Control") != "no-store" ||
			rec.Header().Get("Referrer-Policy") != "no-referrer" {
			t.Fatal("index page must carry no-store + no-referrer headers")
		}
		if !strings.Contains(rec.Body.String(), "location.hash") {
			t.Fatal("index page JS must read the token from the URL fragment")
		}
	}

	req := httptest.NewRequest(http.MethodGet, "/api/status", nil)
	req.Header.Set("Origin", "http://127.0.0.1:10810")
	rec := httptest.NewRecorder()
	s.handleStatus(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("no-token /api/status: status = %d, want 403", rec.Code)
	}
}

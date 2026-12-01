// v4.11 回归测试（审计 2026-12-01）：
// H-4 控制台 token 可经未鉴权的 GET / 直接取得——GET / 也须鉴权，
// 且响应里不再内嵌 token。
package console

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"tunnel-client/proxy"
)

// H-4：未带 token 的 GET / 必须 403，且响应里不含 token；
// 带正确 token（查询参数或请求头）才能拿到页面，且页面里也不含 token。
func TestConsoleIndexRequiresToken(t *testing.T) {
	cfg := testConfig(t)
	s := New(cfg, &proxy.Manager{}, "127.0.0.1:10810", func() {})

	// 无 token：403，且响应体里没有 token。
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	s.handleIndex(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("no token: status = %d, want 403", rec.Code)
	}
	if strings.Contains(rec.Body.String(), s.token) {
		t.Fatal("unauthenticated GET / must not leak the token")
	}

	// 错 token：403。
	req = httptest.NewRequest(http.MethodGet, "/?token=wrong-token", nil)
	rec = httptest.NewRecorder()
	s.handleIndex(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("wrong token: status = %d, want 403", rec.Code)
	}

	// 正确 token（查询参数）：200，且页面里不再内嵌 token。
	req = httptest.NewRequest(http.MethodGet, "/?token="+s.token, nil)
	rec = httptest.NewRecorder()
	s.handleIndex(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("valid token: status = %d, want 200", rec.Code)
	}
	if strings.Contains(rec.Body.String(), s.token) {
		t.Fatal("index page must not embed the token anymore")
	}
	if !strings.Contains(rec.Body.String(), "隧道控制台") {
		t.Fatal("index page must still render the console")
	}

	// 正确 token（请求头）：200。
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("X-Console-Token", s.token)
	rec = httptest.NewRecorder()
	s.handleIndex(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("valid header token: status = %d, want 200", rec.Code)
	}
}

// checkOrigin 测试（v4.2 修复）：浏览器对同源 GET 不发 Origin，只发
// 带 path 的 Referer（如 http://127.0.0.1:10810/）。v4.1 直接字符串
// 比对，等于把所有同源 GET（/api/status、/api/test）都拒了，控制台
// 在浏览器里状态刷不出来，报 "forbidden origin"。
//
// v4.20 修复 v4.19 回归：handleIndex 加 Referrer-Policy: no-referrer
// 后，同源 GET 的 Origin/Referer 双空，旧「双空拒绝」把控制台自己
// 拒了。来源头全空必须放行到 token 校验（token 才是鉴权防线）；
// 带了外站来源头仍拒绝。
package console

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"tunnel-client/proxy"
)

func TestCheckOrigin(t *testing.T) {
	cfg := testConfig(t)
	s := New(cfg, &proxy.Manager{}, "127.0.0.1:10810", func() {})

	cases := []struct {
		name   string
		header string
		value  string
		wantOK bool
	}{
		{"exact origin", "Origin", "http://127.0.0.1:10810", true},
		{"referer with trailing slash", "Referer", "http://127.0.0.1:10810/", true},
		{"referer with path", "Referer", "http://127.0.0.1:10810/some/path", true},
		{"referer with path and query", "Referer", "http://127.0.0.1:10810/api/status?x=1", true},
		{"localhost origin", "Origin", "http://localhost:10810", true},
		{"https same port", "Origin", "https://127.0.0.1:10810", true},
		{"empty headers (no-referrer same-origin GET)", "", "", true},
		{"sec-fetch same-origin, no origin/referer", "Sec-Fetch-Site", "same-origin", true},
		{"sec-fetch none, no origin/referer", "Sec-Fetch-Site", "none", true},
		{"sec-fetch cross-site", "Sec-Fetch-Site", "cross-site", false},
		{"sec-fetch same-site", "Sec-Fetch-Site", "same-site", false},
		{"evil origin", "Origin", "http://evil.example.com/", false},
		{"evil origin same-looking host", "Origin", "http://127.0.0.1:10810.evil.com/", false},
		{"wrong port referer", "Referer", "http://127.0.0.1:9999/", false},
		{"wrong port origin", "Origin", "http://127.0.0.1:9999", false},
		{"wrong host", "Origin", "http://192.168.1.1:10810", false},
		{"non-http scheme", "Origin", "ftp://127.0.0.1:10810/", false},
		{"unparsable origin", "Origin", "://", false},
		{"bare path origin", "Origin", "/api/status", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/api/status", nil)
			if c.header != "" {
				req.Header.Set(c.header, c.value)
			}
			if got := s.checkOrigin(req); got != c.wantOK {
				t.Fatalf("checkOrigin(%s=%q) = %v, want %v", c.header, c.value, got, c.wantOK)
			}
		})
	}
}

// TestStatusWithBrowserReferer：复现用户 v4.1 的故障——浏览器打开控制台
// 页面后，JS 用同源 GET 拉 /api/status，浏览器只发 Referer
// http://127.0.0.1:10810/，必须返回 200 JSON，而不是 403 "forbidden origin"。
func TestStatusWithBrowserReferer(t *testing.T) {
	cfg := testConfig(t)
	s := New(cfg, &proxy.Manager{}, "127.0.0.1:10810", func() {})

	req := httptest.NewRequest(http.MethodGet, "/api/status", nil)
	req.Header.Set("Referer", "http://127.0.0.1:10810/")
	req.Header.Set("X-Console-Token", s.token)
	rec := httptest.NewRecorder()
	s.handleStatus(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status with browser Referer: code = %d, want 200 (body %q)", rec.Code, rec.Body.String())
	}
	var body map[string]interface{}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("status body is not JSON: %v (body %q)", err, rec.Body.String())
	}

	// 跨域 Origin 仍要拒绝。
	req = httptest.NewRequest(http.MethodGet, "/api/status", nil)
	req.Header.Set("Origin", "http://evil.example.com/")
	req.Header.Set("X-Console-Token", s.token)
	rec = httptest.NewRecorder()
	s.handleStatus(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status with evil Origin: code = %d, want 403", rec.Code)
	}
}

// TestStatusNoReferrerBrowser：复现用户 v4.19 故障——页面带
// Referrer-Policy: no-referrer，浏览器同源 GET /api/status 只带
// X-Console-Token，Origin/Referer 双空，必须返回 200 JSON。
// token 错/缺失仍 403；外站 Origin 带对 token 也 403。
func TestStatusNoReferrerBrowser(t *testing.T) {
	cfg := testConfig(t)
	s := New(cfg, &proxy.Manager{}, "127.0.0.1:10810", func() {})

	cases := []struct {
		name    string
		headers map[string]string
		want    int
	}{
		{"token only, no origin/referer", map[string]string{"X-Console-Token": s.token}, http.StatusOK},
		{"token + sec-fetch same-origin", map[string]string{"X-Console-Token": s.token, "Sec-Fetch-Site": "same-origin"}, http.StatusOK},
		{"bad token, no origin/referer", map[string]string{"X-Console-Token": "wrong"}, http.StatusForbidden},
		{"missing token, no origin/referer", map[string]string{}, http.StatusForbidden},
		{"evil origin + valid token", map[string]string{"X-Console-Token": s.token, "Origin": "http://evil.example.com/"}, http.StatusForbidden},
		{"evil referer + valid token", map[string]string{"X-Console-Token": s.token, "Referer": "http://evil.example.com/"}, http.StatusForbidden},
		{"sec-fetch cross-site + valid token", map[string]string{"X-Console-Token": s.token, "Sec-Fetch-Site": "cross-site"}, http.StatusForbidden},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/api/status", nil)
			for k, v := range c.headers {
				req.Header.Set(k, v)
			}
			rec := httptest.NewRecorder()
			s.handleStatus(rec, req)
			if rec.Code != c.want {
				t.Fatalf("code = %d, want %d (body %q)", rec.Code, c.want, rec.Body.String())
			}
			if c.want == http.StatusOK {
				var body map[string]interface{}
				if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
					t.Fatalf("body is not JSON: %v (body %q)", err, rec.Body.String())
				}
			}
		})
	}
}

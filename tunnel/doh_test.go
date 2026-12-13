// DoH 测试（审计 v3：DOH-1 转义、DOH-2 缓存有界）。
package tunnel

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// DOH-1：查询 URL 里的域名必须转义；非法域名根本不发请求。
func TestDoHQueryEscapesDomain(t *testing.T) {
	var hits atomic.Int32
	var lastQuery atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		lastQuery.Store(r.URL.RawQuery)
		qtype := r.URL.Query().Get("type")
		typ := 1
		if qtype == "AAAA" {
			typ = 28
		}
		data := "93.184.216.34"
		if typ == 28 {
			data = "2606:2800:220:1:248:1893:25c8:1946"
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"Status":0,"Answer":[{"name":"example.com.","type":%d,"data":%q}]}`, typ, data)
	}))
	defer srv.Close()

	r := &geoIPResolver{endpoint: srv.URL, client: srv.Client(), timeout: 5 * time.Second, cache: make(map[string]dohCacheEntry)}
	ips, err := r.resolveIPs("example.com")
	if err != nil {
		t.Fatalf("resolveIPs(example.com): %v", err)
	}
	if len(ips) == 0 {
		t.Fatal("expected at least one IP")
	}
	if hits.Load() != 2 { // A + AAAA
		t.Fatalf("DoH hits = %d, want 2", hits.Load())
	}
	q := lastQuery.Load().(string)
	if q != "name=example.com&type=A" && q != "name=example.com&type=AAAA" {
		t.Fatalf("unexpected query string: %q", q)
	}

	before := hits.Load()
	for _, bad := range []string{"exa&mple.com", "example.com?type=A", "a b.com", "example.com#x", "-bad-.com", "a..b.com"} {
		if _, err := r.resolveIPs(bad); err == nil {
			t.Fatalf("resolveIPs(%q) must fail validation", bad)
		}
	}
	if hits.Load() != before {
		t.Fatalf("invalid domains must not trigger DoH queries (hits %d -> %d)", before, hits.Load())
	}
}

// DOH-2：缓存写入超过上限时淘汰，永不无限增长。
func TestDoHCacheBounded(t *testing.T) {
	r := &geoIPResolver{cache: make(map[string]dohCacheEntry)}
	now := time.Now()
	for i := 0; i < maxDoHCacheEntries+200; i++ {
		r.mu.Lock()
		r.storeLocked(fmt.Sprintf("d%d.example.com", i), dohCacheEntry{ips: nil, expires: now.Add(dohCacheTTL)}, now)
		r.mu.Unlock()
	}
	if len(r.cache) > maxDoHCacheEntries {
		t.Fatalf("cache size = %d, want <= %d", len(r.cache), maxDoHCacheEntries)
	}
}

// 中-12：同域名并发查询 singleflight 合并，只发一遍 A+AAAA。
func TestDoHSingleflight(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		time.Sleep(100 * time.Millisecond) // 拉长在飞窗口，确保并发重叠
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"Status":0,"Answer":[{"name":"example.com.","type":1,"data":"93.184.216.34"}]}`)
	}))
	defer srv.Close()
	r := &geoIPResolver{endpoint: srv.URL, client: srv.Client(), timeout: 5 * time.Second, cache: make(map[string]dohCacheEntry)}

	const n = 20
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		go func() {
			ips, err := r.resolveIPs("example.com")
			if err == nil && len(ips) == 0 {
				err = fmt.Errorf("empty ips")
			}
			errs <- err
		}()
	}
	for i := 0; i < n; i++ {
		if err := <-errs; err != nil {
			t.Fatalf("concurrent resolveIPs: %v", err)
		}
	}
	if got := hits.Load(); got != 2 {
		t.Fatalf("DoH hits = %d, want 2 (singleflight A+AAAA)", got)
	}
}

// 中-12：连续失败达阈值后熔断，冷却内不发请求；冷却结束试探成功后恢复。
func TestDoHCircuitBreaker(t *testing.T) {
	var hits atomic.Int32
	var fail atomic.Bool
	fail.Store(true)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if fail.Load() {
			http.Error(w, "boom", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"Status":0,"Answer":[{"name":"x.","type":1,"data":"1.2.3.4"}]}`)
	}))
	defer srv.Close()
	r := &geoIPResolver{endpoint: srv.URL, client: srv.Client(), timeout: 5 * time.Second,
		cache: make(map[string]dohCacheEntry), breakerThreshold: 3, breakerCooldown: 150 * time.Millisecond}

	// 3 个不同域名各失败一次（避开否定缓存），触发熔断。
	for i := 0; i < 3; i++ {
		if _, err := r.resolveIPs(fmt.Sprintf("fail%d.example.com", i)); err == nil {
			t.Fatal("failing DoH must return error")
		}
	}
	before := hits.Load()
	if _, err := r.resolveIPs("blocked.example.com"); err == nil {
		t.Fatal("breaker-open resolveIPs must return error (geoip no-match semantics)")
	}
	if hits.Load() != before {
		t.Fatalf("breaker open but DoH was queried (hits %d -> %d)", before, hits.Load())
	}
	// 冷却结束 + 服务恢复：试探成功，熔断解除。
	fail.Store(false)
	time.Sleep(200 * time.Millisecond)
	ips, err := r.resolveIPs("blocked.example.com")
	if err != nil || len(ips) == 0 {
		t.Fatalf("after cooldown resolveIPs = %v, %v; want success", ips, err)
	}
}

// 中-12：默认超时 800ms；慢 DoH 在超时后按失败返回，不拖住连接。
func TestDoHTimeout(t *testing.T) {
	if dohTimeout != 800*time.Millisecond {
		t.Fatalf("dohTimeout = %v, want 800ms", dohTimeout)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(2 * time.Second):
		}
	}))
	defer srv.Close()
	r := &geoIPResolver{endpoint: srv.URL, client: srv.Client(), timeout: dohTimeout, cache: make(map[string]dohCacheEntry)}
	start := time.Now()
	if _, err := r.resolveIPs("slow.example.com"); err == nil {
		t.Fatal("slow DoH must time out with error")
	}
	if elapsed := time.Since(start); elapsed > 1500*time.Millisecond {
		t.Fatalf("resolveIPs took %v, want ~800ms timeout", elapsed)
	}
}

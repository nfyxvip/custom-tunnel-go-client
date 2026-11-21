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

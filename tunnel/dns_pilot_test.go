package tunnel

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// P2: 主端点成功时备用端点零查询（不双披露）。
func TestDoHSequentialSingleProvider(t *testing.T) {
	var primaryHits, backupHits atomic.Int32
	mk := func(hits *atomic.Int32) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"Status":0,"Answer":[{"name":"example.com.","type":1,"data":"93.184.216.34"}]}`)
		}))
	}
	primary := mk(&primaryHits)
	defer primary.Close()
	backup := mk(&backupHits)
	defer backup.Close()
	r := &geoIPResolver{
		endpoint: primary.URL, endpoints: []string{primary.URL, backup.URL},
		client: primary.Client(), timeout: 5 * time.Second,
		cache: make(map[string]dohCacheEntry),
	}
	if _, err := r.resolveIPs("example.com"); err != nil {
		t.Fatal(err)
	}
	if backupHits.Load() != 0 {
		t.Fatalf("backup endpoint queried %d times, want 0 (single-provider disclosure)", backupHits.Load())
	}
}

// P2: 节点域名 DoH 解析缓存与失败回落。
func TestResolveNodeIPs(t *testing.T) {
	old := nodeDoHQuery
	defer func() { nodeDoHQuery = old }()
	nodeResolveMu.Lock()
	nodeResolveCache = make(map[string]nodeResolveEntry)
	nodeResolveMu.Unlock()

	var calls atomic.Int32
	nodeDoHQuery = func(host string) ([]net.IP, bool) {
		calls.Add(1)
		return []net.IP{net.ParseIP("203.0.113.7")}, true
	}
	cfg := &Config{}
	ips := resolveNodeIPs(cfg, "node.example.com")
	if len(ips) != 1 || ips[0].String() != "203.0.113.7" {
		t.Fatalf("ips=%v", ips)
	}
	_ = resolveNodeIPs(cfg, "node.example.com")
	if calls.Load() != 1 {
		t.Fatalf("cache miss: calls=%d want 1", calls.Load())
	}
	if got := resolveNodeIPs(cfg, "203.0.113.9"); got != nil {
		t.Fatalf("IP literal should skip DoH, got %v", got)
	}
	off := false
	if got := resolveNodeIPs(&Config{NodeDoHResolve: &off}, "other.example.com"); got != nil {
		t.Fatalf("disabled should skip DoH, got %v", got)
	}
	nodeDoHQuery = func(host string) ([]net.IP, bool) { return nil, false }
	if got := resolveNodeIPs(cfg, "fail.example.com"); got != nil {
		t.Fatalf("failure should fall back (nil), got %v", got)
	}
}

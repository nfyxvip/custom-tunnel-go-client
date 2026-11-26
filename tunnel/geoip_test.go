package tunnel

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestGeoIPDataLoaded(t *testing.T) {
	n4, n6 := GeoIPRangeCounts()
	if n4 == 0 || n6 == 0 {
		t.Fatalf("geoip data not loaded: v4=%d v6=%d", n4, n6)
	}
	t.Logf("CN ranges: v4=%d v6=%d", n4, n6)
}

func TestIsCNIP(t *testing.T) {
	cases := []struct {
		ip   string
		want bool
	}{
		// 中国 DNS / 云厂商
		{"223.5.5.5", true},        // 阿里 DNS
		{"114.114.114.114", true},  // 114 DNS
		{"223.6.6.6", true},        // 阿里 DNS
		{"180.76.76.76", true},     // 百度 DNS
		{"2400:3200::1", true},     // 阿里云 IPv6
		{"240e:960:8000::1", true}, // 天翼云 IPv6
		// 国外
		{"8.8.8.8", false},              // Google DNS
		{"1.1.1.1", false},              // Cloudflare DNS
		{"9.9.9.9", false},              // Quad9
		{"2606:4700:4700::1111", false}, // Cloudflare IPv6
		{"2001:4860:4860::8888", false}, // Google IPv6
		// 边界：不是合法 IP
		{"not-an-ip", false},
	}
	for _, c := range cases {
		if got := IsCNIP(net.ParseIP(c.ip)); got != c.want {
			t.Errorf("IsCNIP(%q) = %v, want %v", c.ip, got, c.want)
		}
	}
	// IPv4 映射的 IPv6 形式也应按 IPv4 查
	if !IsCNIP(net.ParseIP("::ffff:223.5.5.5")) {
		t.Errorf("IsCNIP(::ffff:223.5.5.5) = false, want true")
	}
}

func TestRouteGeoIP(t *testing.T) {
	cfg := &Config{
		Rules: []Rule{
			{Pattern: "geoip:CN", Action: "direct"},
		},
		DefaultAction: "proxy",
	}
	if got := cfg.Route("223.5.5.5"); got != "direct" {
		t.Errorf("Route 223.5.5.5 = %q, want direct", got)
	}
	if got := cfg.Route("114.114.114.114"); got != "direct" {
		t.Errorf("Route 114.114.114.114 = %q, want direct", got)
	}
	if got := cfg.Route("2400:3200::1"); got != "direct" {
		t.Errorf("Route 2400:3200::1 = %q, want direct", got)
	}
	if got := cfg.Route("8.8.8.8"); got != "proxy" {
		t.Errorf("Route 8.8.8.8 = %q, want proxy", got)
	}
	if got := cfg.Route("1.1.1.1"); got != "proxy" {
		t.Errorf("Route 1.1.1.1 = %q, want proxy", got)
	}
	// 没有 CN 以外国家的数据：geoip:US 永远不匹配，落到默认
	cfgUS := &Config{
		Rules:         []Rule{{Pattern: "geoip:US", Action: "direct"}},
		DefaultAction: "proxy",
	}
	if got := cfgUS.Route("8.8.8.8"); got != "proxy" {
		t.Errorf("Route geoip:US 8.8.8.8 = %q, want proxy (no US data)", got)
	}
	// 大小写不敏感
	cfgLower := &Config{
		Rules:         []Rule{{Pattern: "geoip:cn", Action: "direct"}},
		DefaultAction: "proxy",
	}
	if got := cfgLower.Route("223.5.5.5"); got != "direct" {
		t.Errorf("Route geoip:cn 223.5.5.5 = %q, want direct", got)
	}
}

// TestGeoIPDoHFailureFallsThrough：DoH 挂了时，域名目标的 geoip 规则
// 视为不匹配，落到默认动作，连接不被阻塞，且 Route 很快返回。
func TestGeoIPDoHFailureFallsThrough(t *testing.T) {
	cfg := &Config{
		Rules:         []Rule{{Pattern: "geoip:CN", Action: "direct"}},
		DefaultAction: "proxy",
	}
	cfg.geoip = newGeoIPResolver("https://10.255.255.1/dns-query") // 不可达
	cfg.geoip.timeout = 200 * time.Millisecond
	start := time.Now()
	got := cfg.Route("www.example.com")
	elapsed := time.Since(start)
	if got != "proxy" {
		t.Errorf("Route www.example.com with dead DoH = %q, want proxy (fall through)", got)
	}
	if elapsed > 2*time.Second {
		t.Errorf("Route with dead DoH took %v, want < 2s", elapsed)
	}
}

// TestDoHResolveAndCache：DoH JSON 解析 + 缓存（本地 httptest，不依赖外网）。
func TestDoHResolveAndCache(t *testing.T) {
	var hits atomic.Int32 // A 与 AAAA 并行查询，计数器必须原子（-race 曾报这里）
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/dns-json")
		if strings.Contains(r.URL.RawQuery, "type=AAAA") {
			fmt.Fprint(w, `{"Status":0,"Answer":[{"name":"example.com.","type":28,"data":"2400:3200::1"}]}`)
		} else {
			fmt.Fprint(w, `{"Status":0,"Answer":[{"name":"example.com.","type":1,"data":"223.5.5.5"}]}`)
		}
	}))
	defer srv.Close()

	res := newGeoIPResolver(srv.URL)
	ips, err := res.resolveIPs("example.com")
	if err != nil {
		t.Fatalf("resolveIPs: %v", err)
	}
	want := map[string]bool{"223.5.5.5": true, "2400:3200::1": true}
	if len(ips) != 2 {
		t.Fatalf("resolveIPs returned %d IPs, want 2: %v", len(ips), ips)
	}
	for _, ip := range ips {
		if !want[ip.String()] {
			t.Errorf("unexpected IP %s", ip)
		}
	}
	// 第二次应命中缓存，不再发请求
	if _, err := res.resolveIPs("example.com"); err != nil {
		t.Fatalf("second resolveIPs: %v", err)
	}
	if hits.Load() != 2 {
		t.Errorf("DoH requests = %d, want 2 (A+AAAA once, second call cached)", hits.Load())
	}
}

// TestLoadConfigGeoIPDoH：配置文件里的 geoip_doh 能读进来，缺省时用默认值。
func TestLoadConfigGeoIPDoH(t *testing.T) {
	dir := t.TempDir()
	yml := `
server_host: "cca1.655343.xyz"
server_port: 8443
psk_hex: "715611a05de473bacbad8f5c1043a860718a01f05c238242dc2cb141b007db44"
socks_listen: "127.0.0.1:10808"
http_listen: "127.0.0.1:10809"
verify_peer: true
rules:
  - pattern: "geoip:CN"
    action: "direct"
default_action: "proxy"
geoip_doh: "https://dns.google/dns-query"
`
	path := filepath.Join(dir, "client.yaml")
	if err := os.WriteFile(path, []byte(yml), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.GeoIPDoH != "https://dns.google/dns-query" {
		t.Errorf("GeoIPDoH = %q, want Google endpoint", cfg.GeoIPDoH)
	}
	if cfg.geoip == nil {
		t.Fatal("geoip resolver is nil after LoadConfig")
	}
	// IP 目标不需要 DoH，直接命中 geoip:CN
	if got := cfg.Route("223.5.5.5"); got != "direct" {
		t.Errorf("Route 223.5.5.5 = %q, want direct", got)
	}
	// 缺省 geoip_doh 时用 Cloudflare 默认值
	yml2 := strings.Replace(yml, "geoip_doh: \"https://dns.google/dns-query\"\n", "", 1)
	path2 := filepath.Join(dir, "client2.yaml")
	if err := os.WriteFile(path2, []byte(yml2), 0600); err != nil {
		t.Fatal(err)
	}
	cfg2, err := LoadConfig(path2)
	if err != nil {
		t.Fatalf("LoadConfig (no geoip_doh): %v", err)
	}
	if cfg2.GeoIPDoH != defaultGeoIPDoH {
		t.Errorf("GeoIPDoH default = %q, want %q", cfg2.GeoIPDoH, defaultGeoIPDoH)
	}
}

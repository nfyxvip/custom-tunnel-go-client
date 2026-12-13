// Batch A 测试（v4.21）：规则指定节点、死边缘负缓存、DoH 容错。
package tunnel

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func writeBatchAConfig(t *testing.T, yamlData string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "client.yaml")
	if err := os.WriteFile(path, []byte(yamlData), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

const batchAServersYAML = `servers:
  - name: "lax1"
    host: "lax.example.com"
    port: 8444
    psk_hex: "` + testPSKHex + `"
    key_id: "main"
  - name: "sgun"
    host: "sg.example.com"
    port: 8443
    psk_hex: "` + testPSKHex2 + `"
    key_id: "main"
active_server: "lax1"
socks_listen: "127.0.0.1:18080"
verify_peer: false
console_listen: "off"
`

// 规则指定节点：解析、决策、映射表；旧配置行为不变。
func TestBatchARuleServerDecision(t *testing.T) {
	path := writeBatchAConfig(t, batchAServersYAML+`rules:
  - pattern: "*.youtube.com"
    action: "proxy"
    server: "sgun"
  - pattern: "*.googlevideo.com"
    action: "proxy"
    node: "sgun"
  - pattern: "*.cn"
    action: "direct"
default_action: "proxy"
`)
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	defer cfg.ClosePool()

	dec := cfg.RouteDecision("www.youtube.com")
	if dec.Action != "proxy" || dec.Server != "sgun" || dec.Source != "rule" {
		t.Fatalf("youtube decision = %+v, want proxy via sgun (rule)", dec)
	}
	dec = cfg.RouteDecision("rr1---sn.googlevideo.com")
	if dec.Server != "sgun" {
		t.Fatalf("googlevideo decision = %+v, want sgun via node alias", dec)
	}
	dec = cfg.RouteDecision("example.com")
	if dec.Action != "proxy" || dec.Server != "" || dec.Source != "default" {
		t.Fatalf("default decision = %+v, want proxy via active", dec)
	}
	if got := cfg.Route("www.youtube.com"); got != "proxy" {
		t.Fatalf("Route compat = %q, want proxy", got)
	}
	mappings := cfg.RuleNodeMappings()
	if len(mappings) != 2 || mappings[0].Server != "sgun" {
		t.Fatalf("RuleNodeMappings = %+v, want 2 sgun rules", mappings)
	}
	// Batch A 默认值：负缓存 45s、DoH auto + 双端点。
	if cfg.NegCacheStats().TTLSec != 45 {
		t.Fatalf("neg cache TTL = %d, want 45", cfg.NegCacheStats().TTLSec)
	}
	st := cfg.DoHStatus()
	if st.Mode != "auto" || len(st.Endpoints) != 2 {
		t.Fatalf("DoH status = %+v, want auto with 2 endpoints", st)
	}
}

// 规则指定节点校验：不存在的节点、direct+server、server/node 不一致都报错。
func TestBatchARuleServerValidation(t *testing.T) {
	cases := map[string]string{
		"unknown server": `rules:
  - pattern: "*.youtube.com"
    action: "proxy"
    server: "nope"
`,
		"direct with server": `rules:
  - pattern: "*.youtube.com"
    action: "direct"
    server: "sgun"
`,
		"server node disagree": `rules:
  - pattern: "*.youtube.com"
    action: "proxy"
    server: "sgun"
    node: "lax1"
`,
		"bad doh mode":      "geoip_doh_mode: \"sometimes\"\n",
		"bad doh fallback":  "geoip_doh_fallbacks: [\"http://insecure.example/dns-query\"]\n",
		"bad neg cache ttl": "negative_cache_ttl_sec: 9999\n",
		"neg cache ttl neg": "negative_cache_ttl_sec: -1\n",
	}
	for name, extra := range cases {
		path := writeBatchAConfig(t, batchAServersYAML+extra)
		if _, err := LoadConfig(path); err == nil {
			t.Fatalf("%s: LoadConfig must fail", name)
		}
	}
}

// 旧配置兼容：无 server 字段、无 Batch A 新字段，全部走默认。
func TestBatchAOldConfigCompat(t *testing.T) {
	path := writeBatchAConfig(t, batchAServersYAML+`rules:
  - pattern: "*.cn"
    action: "direct"
  - pattern: "geoip:CN"
    action: "direct"
default_action: "proxy"
geoip_doh: "https://cloudflare-dns.com/dns-query"
`)
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	defer cfg.ClosePool()
	if dec := cfg.RouteDecision("example.org"); dec.Server != "" || dec.Action != "proxy" {
		t.Fatalf("old config decision = %+v", dec)
	}
	if len(cfg.RuleNodeMappings()) != 0 {
		t.Fatal("old config must have no rule-node mappings")
	}
	// geoip_doh 只写了主端点时自动补 Google 备用。
	if eps := cfg.DoHStatus().Endpoints; len(eps) != 2 || eps[1] != googleGeoIPDoH {
		t.Fatalf("endpoints = %v, want cloudflare+google", eps)
	}
}

// 负缓存：记录/命中/不续期/到期/清除/有界/关闭。
func TestBatchANegCache(t *testing.T) {
	cfg := &Config{poolMu: new(sync.Mutex), neg: newNegCache(time.Minute)}
	if cfg.NegCacheHit("dead.example.com", 443) {
		t.Fatal("empty cache must miss")
	}
	cfg.RecordNegCache("dead.example.com", 443, "target-connect-failed")
	if !cfg.NegCacheHit("dead.example.com", 443) {
		t.Fatal("recorded target must hit")
	}
	if cfg.NegCacheHit("dead.example.com", 80) {
		t.Fatal("different port must miss")
	}
	if cfg.NegCacheHit("other.example.com", 443) {
		t.Fatal("different host must miss")
	}
	// 命中不续期：把到期改到过去，命中检查应清掉并放行。
	cfg.neg.mu.Lock()
	cfg.neg.entries[negKey("dead.example.com", 443)] = time.Now().Add(-time.Second)
	cfg.neg.mu.Unlock()
	if cfg.NegCacheHit("dead.example.com", 443) {
		t.Fatal("expired entry must miss (no permanent blocking)")
	}
	// 成功清除。
	cfg.RecordNegCache("dead.example.com", 443, "x")
	cfg.ClearNegCache("dead.example.com", 443)
	if cfg.NegCacheHit("dead.example.com", 443) {
		t.Fatal("cleared entry must miss")
	}
	// 有界。
	for i := 0; i < maxNegCacheEntries+100; i++ {
		cfg.RecordNegCache(fmt.Sprintf("h%d.example.com", i), 443, "x")
	}
	if size := cfg.NegCacheStats().Size; size > maxNegCacheEntries {
		t.Fatalf("neg cache size = %d, want <= %d", size, maxNegCacheEntries)
	}
	// 关闭（TTL 0）：记录与命中都无效。
	off := &Config{poolMu: new(sync.Mutex), neg: newNegCache(0)}
	off.RecordNegCache("dead.example.com", 443, "x")
	if off.NegCacheHit("dead.example.com", 443) {
		t.Fatal("disabled neg cache must never hit")
	}
}

// 直连负缓存：连接被拒记录，第二次立即快速失败。
func TestBatchADirectNegCache(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close() // 端口无人监听 -> connection refused

	cfg := &Config{poolMu: new(sync.Mutex), neg: newNegCache(time.Minute)}
	if _, err := cfg.DialDirect("127.0.0.1", port, 2*time.Second); err == nil {
		t.Fatal("dial closed port must fail")
	}
	start := time.Now()
	_, err = cfg.DialDirect("127.0.0.1", port, 2*time.Second)
	if !errors.Is(err, ErrNegativeCached) {
		t.Fatalf("second dial err = %v, want ErrNegativeCached", err)
	}
	if time.Since(start) > 500*time.Millisecond {
		t.Fatal("negative-cached dial must fast-fail")
	}
	if cat := DialErrorCategory(err); cat != "negative-cached" {
		t.Fatalf("category = %q", cat)
	}
}

// DoH 备用端点竞速：主端点 500，备用端点成功。
func TestBatchADoHFallbackEndpoint(t *testing.T) {
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer bad.Close()
	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		typ := 1
		data := "1.2.3.4"
		if r.URL.Query().Get("type") == "AAAA" {
			typ, data = 28, "2001:db8::1"
		}
		fmt.Fprintf(w, `{"Status":0,"Answer":[{"name":"x.","type":%d,"data":%q}]}`, typ, data)
	}))
	defer good.Close()

	r := &geoIPResolver{
		endpoint: bad.URL, endpoints: []string{bad.URL, good.URL},
		client: http.DefaultClient, timeout: 2 * time.Second,
		cache: make(map[string]dohCacheEntry), mode: "direct",
	}
	ips, err := r.resolveIPs("example.com")
	if err != nil || len(ips) == 0 {
		t.Fatalf("resolveIPs via fallback = %v, %v", ips, err)
	}
}

// DoH 双路熔断独立：直连熔断后隧道路径仍可查（用真实服务端集成，
// 见 TestIntegrationDoHTunnelFallback）；这里验直连熔断计数与
// 隧道不可用时不误记。
func TestBatchADoHBreakerIndependent(t *testing.T) {
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer bad.Close()
	r := &geoIPResolver{
		endpoint: bad.URL, client: http.DefaultClient, timeout: time.Second,
		cache: make(map[string]dohCacheEntry), mode: "auto",
		breakerThreshold: 2, breakerCooldown: time.Minute,
	}
	for i := 0; i < 2; i++ {
		if _, err := r.resolveIPs(fmt.Sprintf("fail%d.example.com", i)); err == nil {
			t.Fatal("failing DoH must error")
		}
	}
	if !r.breakerOpen("direct") {
		t.Fatal("direct breaker must open after threshold failures")
	}
	if r.breakerOpen("tunnel") {
		t.Fatal("tunnel breaker must stay closed (independent, cfg nil = unavailable not failure)")
	}
}

// 集成：双节点规则路由 + 指定节点故障转移 + 负缓存。
// 需要 TUNNEL_SERVER_BIN（见 integration_test.go 头注释）。
func TestIntegrationRuleNodeRouting(t *testing.T) {
	portA := startRealServerPort(t, "")
	portB := startRealServerPort(t, "")
	echoHost, echoPort := startEchoServer(t)

	// 死节点端口（无人监听）。
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadPort := ln.Addr().(*net.TCPAddr).Port
	ln.Close()

	yamlData := fmt.Sprintf(`servers:
  - name: "lax1"
    host: "127.0.0.1"
    port: %s
    psk_hex: %q
    key_id: "main"
  - name: "sgun"
    host: "127.0.0.1"
    port: %s
    psk_hex: %q
    key_id: "main"
  - name: "dead"
    host: "127.0.0.1"
    port: %d
    psk_hex: %q
    key_id: "main"
active_server: "lax1"
socks_listen: "127.0.0.1:18080"
verify_peer: false
pool_size: 2
pool_min_size: 1
pool_max_size: 4
console_listen: "off"
dial_timeout_sec: 3
rules:
  - pattern: "*.googlevideo.com"
    action: "proxy"
    server: "sgun"
default_action: "proxy"
`, portA, testPSKHex, portB, testPSKHex, deadPort, testPSKHex)
	cfg, err := LoadConfig(writeBatchAConfig(t, yamlData))
	if err != nil {
		t.Fatal(err)
	}
	defer cfg.ClosePool()

	// 默认走当前节点 lax1。
	conn, err := DialStream(cfg, echoHost, echoPort)
	if err != nil {
		t.Fatal(err)
	}
	if got := NodeNameOf(conn); got != "lax1" {
		t.Fatalf("default node = %q, want lax1", got)
	}
	echoRoundTrip(t, conn, "via-lax1")

	// 规则指定 sgun：独立池，实际节点 sgun。
	conn, err = DialStreamVia(cfg, "sgun", echoHost, echoPort)
	if err != nil {
		t.Fatal(err)
	}
	if got := NodeNameOf(conn); got != "sgun" {
		t.Fatalf("rule node = %q, want sgun", got)
	}
	echoRoundTrip(t, conn, "via-sgun")

	// 指定节点 dead：故障转移到当前节点，连接仍成功。
	conn, err = DialStreamVia(cfg, "dead", echoHost, echoPort)
	if err != nil {
		t.Fatalf("failover dial: %v", err)
	}
	if got := NodeNameOf(conn); got == "dead" || got == "" {
		t.Fatalf("failover node = %q, want a live node", got)
	}
	echoRoundTrip(t, conn, "via-failover")
	if !cfg.nodeDown("dead") {
		t.Fatal("dead node must be marked down after dial failure")
	}
	// down 期间再次指定 dead：直接走当前节点，不等超时。
	start := time.Now()
	conn, err = DialStreamVia(cfg, "dead", echoHost, echoPort)
	if err != nil {
		t.Fatal(err)
	}
	if got := NodeNameOf(conn); got != "lax1" {
		t.Fatalf("down-period node = %q, want lax1", got)
	}
	echoRoundTrip(t, conn, "via-down-skip")
	if time.Since(start) > 5*time.Second {
		t.Fatal("down-period dial must not wait on dead node")
	}

	// 负缓存集成：目标端口无人监听 -> target-failed 记录，
	// 第二次立即 ErrNegativeCached。
	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedPort := ln2.Addr().(*net.TCPAddr).Port
	ln2.Close()
	if _, err := DialStream(cfg, "127.0.0.1", closedPort); !errors.Is(err, ErrTargetConnectFailed) {
		t.Fatalf("closed target err = %v, want ErrTargetConnectFailed", err)
	}
	start = time.Now()
	if _, err := DialStream(cfg, "127.0.0.1", closedPort); !errors.Is(err, ErrNegativeCached) {
		t.Fatalf("second closed target err = %v, want ErrNegativeCached", err)
	}
	if time.Since(start) > time.Second {
		t.Fatal("negative-cached stream dial must fast-fail")
	}
}

// 集成：直连 DoH 全灭时经隧道查 DoH（本地 TLS DoH 服务端，
// 服务端 allow_private_targets 允许拨 127.0.0.1）。
func TestIntegrationDoHTunnelFallback(t *testing.T) {
	cfg := startRealServer(t, "")
	dohSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("type") == "AAAA" {
			fmt.Fprint(w, `{"Status":0,"Answer":[]}`)
			return
		}
		fmt.Fprint(w, `{"Status":0,"Answer":[{"name":"x.","type":1,"data":"203.0.113.7"}]}`)
	}))
	defer dohSrv.Close()

	r := newGeoIPResolverWithOptions(dohSrv.URL+"/dns-query", []string{}, "auto", cfg)
	// 直连客户端注入必失败传输，模拟直连 DoH 被干扰。
	r.client = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("direct blocked")
	})}
	r.tunnelTLS = &tls.Config{InsecureSkipVerify: true} // 测试自签证书
	cfg.geoip = r

	ips, err := r.resolveIPs("example.com")
	if err != nil || len(ips) != 1 || ips[0].String() != "203.0.113.7" {
		t.Fatalf("tunnel DoH resolve = %v, %v; want [203.0.113.7]", ips, err)
	}
	if !strings.Contains(dohSrv.URL, "127.0.0.1") {
		t.Fatal("test setup: DoH server must be local")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

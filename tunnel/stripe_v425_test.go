package tunnel

// v4.25 预判大流条带化测试：内置域名表、bulk_domains 追加、
// 规则 bulk: true、持续速率触发、stripe_max_width 校验、
// 预判流小流量也立即条带化（真实服务端集成）。

import (
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestBulkDomainDefaults(t *testing.T) {
	cfg := &Config{}
	for _, h := range []string{
		"rr1---sn-abc.googlevideo.com", "www.youtube.com", "youtube.com",
		"api.fast.com", "fast.com", "ipv4-c001.nflxvideo.net",
		"assets.nflxext.com", "www.netflix.com",
	} {
		if !cfg.isBulkDomain(h) {
			t.Errorf("isBulkDomain(%q) = false, want true", h)
		}
		if cfg.classifyFlowAtOpen(h) != flowClassBulk {
			t.Errorf("classifyFlowAtOpen(%q) != bulk", h)
		}
	}
	for _, h := range []string{"example.com", "notyoutube.com", "youtube.com.evil.com", ""} {
		if cfg.isBulkDomain(h) {
			t.Errorf("isBulkDomain(%q) = true, want false", h)
		}
	}
}

func TestBulkDomainsAppendAndLegacyReplace(t *testing.T) {
	cfg := &Config{BulkDomains: []string{"dl.example.org"}}
	if !cfg.isBulkDomain("cdn.dl.example.org") || !cfg.isBulkDomain("www.youtube.com") {
		t.Fatal("bulk_domains should append to builtin list")
	}
	legacy := &Config{BulkHostSuffixes: []string{"only.example.com"}, BulkDomains: []string{"dl.example.org"}}
	if legacy.isBulkDomain("www.youtube.com") {
		t.Fatal("bulk_host_suffixes set should replace builtin list")
	}
	if !legacy.isBulkDomain("only.example.com") || !legacy.isBulkDomain("dl.example.org") {
		t.Fatal("legacy list + bulk_domains merge broken")
	}
	empty := &Config{BulkHostSuffixes: []string{}}
	if empty.isBulkDomain("www.youtube.com") {
		t.Fatal("empty bulk_host_suffixes should disable suffix prediction")
	}
}

func TestRuleBulkDecision(t *testing.T) {
	cfg := &Config{DefaultAction: "proxy", Rules: []Rule{
		{Pattern: "*.example.com", Action: "proxy", Server: "sgun", Bulk: true},
		{Pattern: "*.other.com", Action: "proxy"},
	}}
	dec := cfg.RouteDecision("dl.example.com")
	if !dec.Bulk || dec.Server != "sgun" {
		t.Fatalf("decision = %+v, want Bulk=true Server=sgun", dec)
	}
	if cfg.RouteDecision("www.other.com").Bulk {
		t.Fatal("rule without bulk should not mark bulk")
	}
	if cfg.classifyFlowAtOpenBulk("anything.invalid", true) != flowClassBulk {
		t.Fatal("ruleBulk should classify bulk regardless of domain")
	}
}

func TestSustainedBulkRate(t *testing.T) {
	fast := &Stream{openedAt: time.Now().Add(-200 * time.Millisecond)}
	if !fast.sustainedBulkRate(256 << 10) {
		t.Fatal("256KiB in 200ms should trigger sustained upgrade")
	}
	slow := &Stream{openedAt: time.Now().Add(-10 * time.Second)}
	if slow.sustainedBulkRate(256 << 10) {
		t.Fatal("256KiB in 10s trickle should not trigger")
	}
	small := &Stream{openedAt: time.Now()}
	if small.sustainedBulkRate(64 << 10) {
		t.Fatal("below 256KiB should not trigger")
	}
}

func TestStripeMaxWidthConfig(t *testing.T) {
	dir := t.TempDir()
	write := func(extra string) (*Config, error) {
		yaml := "servers:\n  - name: \"t\"\n    host: \"127.0.0.1\"\n    port: 8443\n    psk_hex: \"" + testPSKHex + "\"\n    key_id: \"main\"\nsocks_listen: \"127.0.0.1:18082\"\nconsole_listen: \"off\"\n" + extra
		path := filepath.Join(dir, "client.yaml")
		if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
			t.Fatal(err)
		}
		return LoadConfig(path)
	}
	cfg, err := write("")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.stripeWidth() != 4 || cfg.stripeMaxWidth() != 8 {
		t.Fatalf("defaults width=%d max=%d, want 4/8", cfg.stripeWidth(), cfg.stripeMaxWidth())
	}
	cfg, err = write("stripe_width: 2\nstripe_max_width: 6\nbulk_domains: [\"dl.example.org\"]\n")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.stripeWidth() != 2 || cfg.stripeMaxWidth() != 6 || !cfg.isBulkDomain("dl.example.org") {
		t.Fatal("explicit stripe/bulk_domains config not honored")
	}
	if _, err = write("stripe_max_width: 9\n"); err == nil {
		t.Fatal("stripe_max_width 9 should be rejected")
	}
	if _, err = write("bulk_domains: [\"bad domain\"]\n"); err == nil {
		t.Fatal("invalid bulk_domains entry should be rejected")
	}
}

// 预判大流（规则 bulk）小流量也立即条带化：只下 512KiB（慢滴，保证升级在流关闭前完成）
// （低于 1MiB 阈值与持续速率门槛的稳态判定），会话应已建立
// 且计数为 preemptive。
func TestIntegrationPreemptiveStripeSmallFlow(t *testing.T) {
	port := startRealServerPort(t, "")
	cfg := stripeTestConfig(t, port, "")
	host, tport, want := downloadTarget(t, 512<<10, 10*time.Millisecond)
	conn, err := DialStreamViaBulk(cfg, "", host, tport, true)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if sd, ok := conn.(interface{ SetDeadline(time.Time) error }); ok {
		_ = sd.SetDeadline(time.Now().Add(8 * time.Second))
	}
	got, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("read: %v (got %d)", err, len(got))
	}
	if hashHex(got) != hashHex(want) {
		t.Fatal("hash mismatch")
	}
	// 升级在后台 goroutine，短等计数落定。
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if cfg.FlowStats().StripePreemptive >= 1 {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("preemptive stripe not counted: %+v", cfg.FlowStats())
}

// 自适应扩宽/缩宽机制：预判流升级后 growBy 晚 JOIN 新成员、
// shrinkTo 摘除辅助成员，数据完整性不受影响。
func TestIntegrationStripeGrowShrink(t *testing.T) {
	port := startRealServerPort(t, "")
	cfg := stripeTestConfig(t, port, "")
	host, tport, want := downloadTarget(t, 4<<20, 5*time.Millisecond)
	conn, err := DialStreamViaBulk(cfg, "", host, tport, true)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	st, ok := conn.(*Stream)
	if !ok {
		t.Fatalf("conn type %T, want *Stream", conn)
	}
	// 等升级完成（成员 >=2）。
	var sess *stripeSession
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if sess = st.stripePtr.Load(); sess != nil {
			sess.mu.Lock()
			n := sess.aliveCountLocked()
			sess.mu.Unlock()
			if n >= 2 {
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	if sess == nil {
		t.Fatal("stripe session never appeared")
	}
	sess.mu.Lock()
	before := sess.aliveCountLocked()
	sess.mu.Unlock()
	sess.growBy(2, "test")
	sess.mu.Lock()
	grown := sess.aliveCountLocked()
	sess.mu.Unlock()
	if grown <= before {
		t.Fatalf("growBy: members %d -> %d, want increase", before, grown)
	}
	sess.shrinkTo(2)
	sess.mu.Lock()
	shrunk := sess.aliveCountLocked()
	sess.mu.Unlock()
	if shrunk != 2 {
		t.Fatalf("shrinkTo(2): members = %d", shrunk)
	}
	if sd, ok := conn.(interface{ SetDeadline(time.Time) error }); ok {
		_ = sd.SetDeadline(time.Now().Add(10 * time.Second))
	}
	got, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("read: %v (got %d)", err, len(got))
	}
	if hashHex(got) != hashHex(want) {
		t.Fatal("hash mismatch after grow/shrink")
	}
	if cfg.FlowStats().StripeWidthGrow < 1 || cfg.FlowStats().StripeWidthShrink < 1 {
		t.Fatalf("grow/shrink counters missing: %+v", cfg.FlowStats())
	}
}

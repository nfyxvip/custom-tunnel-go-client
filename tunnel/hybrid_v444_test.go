package tunnel

// v4.44 混合优化测试：
//   1. 非视频大流条带升级延迟门（2s+1MiB+并发大流<3），
//      视频/规则 bulk 立即；
//   2. 聚合降宽目标 2（plain 避成员已证实）；
//   4. recv 缓冲 16 帧（断言在 mux_degrade_retry_test）；
//   集成：fast 形态（TUN hint、IP 字面量）6 流全 plain
//   零条带会话摊开；单条通用下载延迟后条带；规则 bulk
//   单流立即条带（<2s）。

import (
	"io"
	"sync"
	"testing"
	"time"
)

func TestStripeDelayEligibleGate(t *testing.T) {
	cases := []struct {
		name      string
		immediate bool
		hybridOn  bool
		age       time.Duration
		total     int64
		active    int
		want      bool
		wantWait  bool
	}{
		{"video immediate", true, true, 0, 0, 6, true, false},
		{"hybrid off old behavior", false, false, 0, 0, 6, true, false},
		{"young fast flow", false, true, 500 * time.Millisecond, 4 << 20, 1, false, true},
		{"old but small", false, true, 10 * time.Second, 512 << 10, 1, false, false},
		{"sustained single download", false, true, 3 * time.Second, 2 << 20, 1, true, false},
		{"sustained dual", false, true, 3 * time.Second, 2 << 20, 2, true, false},
		{"aggregate concurrent", false, true, 3 * time.Second, 2 << 20, 3, false, false},
		{"exact boundary", false, true, stripeUpgradeDelay, stripeUpgradeMinBytes, 2, true, false},
	}
	for _, c := range cases {
		ok, wait := stripeDelayEligible(c.immediate, c.hybridOn, c.age, c.total, c.active)
		if ok != c.want {
			t.Errorf("%s: eligible=%v want %v", c.name, ok, c.want)
		}
		if (wait > 0) != c.wantWait {
			t.Errorf("%s: wait=%v wantWait=%v", c.name, wait, c.wantWait)
		}
	}
}

func TestStripeImmediateClassification(t *testing.T) {
	cases := []struct {
		host     string
		ruleBulk bool
		want     bool
	}{
		{"rr1---sn.googlevideo.com", false, true},
		{"www.youtube.com", false, true},
		{"youtube.com", false, true},
		{"api.fast.com", false, false},       // 测速：延迟
		{"cdn.nflxvideo.net", false, false},  // 非指定视频 CDN：延迟
		{"203.0.113.7", false, false},        // TUN hint IP：延迟
		{"203.0.113.7", true, true},          // 规则 bulk / 视频 hint
		{"download.example.com", true, true}, // 规则 bulk: true
		{"notyoutube.com", false, false},
		{"youtube.com.evil.example", false, false},
	}
	for _, c := range cases {
		s := &Stream{host: c.host, ruleBulk: c.ruleBulk}
		if got := s.stripeImmediate(); got != c.want {
			t.Errorf("host=%s ruleBulk=%v immediate=%v want %v", c.host, c.ruleBulk, got, c.want)
		}
	}
	if !VideoBulkHost("rr1---sn.googlevideo.com") || VideoBulkHost("api.fast.com") {
		t.Fatal("VideoBulkHost must cover googlevideo only, not fast.com")
	}
}

// fast 形态集成：TUN hint（IP 字面量 + bulk hint）6 流并发
// 下行——延迟门使条带会话为 0、聚合进入、plain 摊开、
// 数据完整。旧行为（v4.43）前 2 流立即条带宽 8/6。
func TestIntegrationHybridFastHintZeroStripe(t *testing.T) {
	port := startRealServerPort(t, "")
	cfg := tunShapeConfig(t, port, "")
	host, tport, want := downloadTarget(t, 6<<20, 25*time.Millisecond) // ~2.4s：流满延迟门时聚合须已挡住
	const flows = 6
	start := time.Now()
	conns := make([]io.ReadWriteCloser, flows)
	for i := 0; i < flows; i++ {
		conn, err := DialStreamViaBulkHint(cfg, "", host, tport, true, true)
		if err != nil {
			t.Fatalf("dial flow %d: %v", i, err)
		}
		conns[i] = conn
	}
	var wg sync.WaitGroup
	errs := make(chan error, flows)
	for _, conn := range conns {
		wg.Add(1)
		go func(conn io.ReadWriteCloser) {
			defer wg.Done()
			defer conn.Close()
			if sd, ok := conn.(interface{ SetDeadline(time.Time) error }); ok {
				_ = sd.SetDeadline(time.Now().Add(60 * time.Second))
			}
			got, err := io.ReadAll(conn)
			if err != nil {
				errs <- err
				return
			}
			if hashHex(got) != hashHex(want) {
				errs <- io.ErrUnexpectedEOF
			}
		}(conn)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("fast-hint download: %v", err)
	}
	elapsed := time.Since(start)
	st := cfg.FlowStats()
	if st.StripeSessions != 0 {
		t.Fatalf("stripe sessions = %d, want 0 (delay gate + aggregate); pools=%v", st.StripeSessions, st.HybridPools)
	}
	if st.HybridEnter < 1 {
		t.Fatalf("aggregate never entered: pools=%v", st.HybridPools)
	}
	if st.HybridStripeDelayed < 1 {
		t.Fatalf("stripe-delayed counter = %d, want >=1 (gate evidence)", st.HybridStripeDelayed)
	}
	mbps := float64(flows*len(want)) * 8 / elapsed.Seconds() / 1e6
	t.Logf("fast-hint 6-flow: %.1f Mbps in %v stripe_sessions=%d delayed=%d plain_held=%d pools=%v",
		mbps, elapsed.Round(time.Millisecond), st.StripeSessions, st.HybridStripeDelayed, st.HybridPlainHeld, st.HybridPools)
}

// 单条通用下载：延迟门满（2s+1MiB）后照常条带。
// drip 20ms/64KiB ≈ 3.2MiB/s，4MiB 约 1.25s 跑完太快，
// 用 8MiB 约 2.5s，升级发生在后段。
func TestIntegrationSingleDownloadStripesAfterDelay(t *testing.T) {
	port := startRealServerPort(t, "")
	cfg := tunShapeConfig(t, port, "")
	host, tport, want := downloadTarget(t, 8<<20, 20*time.Millisecond)
	start := time.Now()
	conn, err := DialStream(cfg, host, tport)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if sd, ok := conn.(interface{ SetDeadline(time.Time) error }); ok {
		_ = sd.SetDeadline(time.Now().Add(60 * time.Second))
	}
	got, err := io.ReadAll(conn)
	if err != nil {
		t.Fatal(err)
	}
	if hashHex(got) != hashHex(want) {
		t.Fatal("data mismatch")
	}
	st := cfg.FlowStats()
	if st.StripeSessions < 1 {
		t.Fatalf("single sustained download never striped after delay: %+v", st.HybridPools)
	}
	if st.StripePreemptive != 0 {
		t.Fatalf("generic download counted preemptive=%d, want 0", st.StripePreemptive)
	}
	t.Logf("single download striped after delay: %v stripe_sessions=%d delayed=%d",
		time.Since(start).Round(time.Millisecond), st.StripeSessions, st.HybridStripeDelayed)
}

// 规则 bulk 单流：立即条带（远早于 2s 延迟门）。
func TestIntegrationRuleBulkStripesImmediately(t *testing.T) {
	port := startRealServerPort(t, "")
	cfg := tunShapeConfig(t, port, "")
	host, tport, want := downloadTarget(t, 4<<20, 20*time.Millisecond)
	start := time.Now()
	conn, err := DialStreamViaBulk(cfg, "", host, tport, true)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	deadline := time.Now().Add(1500 * time.Millisecond)
	for cfg.FlowStats().StripeSessions < 1 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if cfg.FlowStats().StripeSessions < 1 {
		t.Fatal("rule-bulk flow did not stripe immediately (<1.5s)")
	}
	t.Logf("rule-bulk striped in %v", time.Since(start).Round(time.Millisecond))
	if sd, ok := conn.(interface{ SetDeadline(time.Time) error }); ok {
		_ = sd.SetDeadline(time.Now().Add(60 * time.Second))
	}
	got, err := io.ReadAll(conn)
	if err != nil {
		t.Fatal(err)
	}
	if hashHex(got) != hashHex(want) {
		t.Fatal("data mismatch")
	}
	if cfg.FlowStats().StripePreemptive < 1 {
		t.Fatal("rule-bulk stripe must count preemptive")
	}
}

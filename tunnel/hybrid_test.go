package tunnel

// v4.42 混合模式测试：判定迟滞/驻留、池计数、门控、配置开关
// 与真实服务端多流聚合 vs 单流条带集成。

import (
	"io"
	"sync"
	"testing"
	"time"
)

// 判定表：进入 >=3、迟滞带 2 保持、退出 <=1 且驻留满、归零立即退。
func TestHybridDecideHysteresis(t *testing.T) {
	now := time.Now()
	cases := []struct {
		name       string
		aggregate  bool
		activeBulk int
		sinceAgo   time.Duration
		wantAgg    bool
		wantChange bool
	}{
		{"single 0", false, 0, 0, false, false},
		{"single 1 video", false, 1, 0, false, false},
		{"single 2 band", false, 2, 0, false, false},
		{"enter 3", false, 3, 0, true, true},
		{"enter 8 speedtest", false, 8, 0, true, true},
		{"agg 8 stay", true, 8, time.Second, true, false},
		{"agg 3 stay", true, 3, time.Second, true, false},
		{"agg 2 band stay", true, 2, time.Hour, true, false},
		{"agg 1 dwell not met", true, 1, time.Second, true, false},
		{"agg 1 dwell met", true, 1, hybridMinDwell, false, true},
		{"agg 0 immediate exit", true, 0, time.Second, false, true},
	}
	for _, tc := range cases {
		agg, changed := hybridDecide(tc.aggregate, tc.activeBulk, now, now.Add(-tc.sinceAgo))
		if agg != tc.wantAgg || changed != tc.wantChange {
			t.Errorf("%s: hybridDecide=%v,%v want %v,%v", tc.name, agg, changed, tc.wantAgg, tc.wantChange)
		}
	}
}

// 配置开关：默认开、显式 false 关、显式 true 开。
func TestHybridConfigSwitch(t *testing.T) {
	if !(&Config{}).hybridEnabled() {
		t.Fatal("default should be enabled")
	}
	off := false
	if (&Config{HybridEnabled: &off}).hybridEnabled() {
		t.Fatal("hybrid_enabled: false should disable")
	}
	on := true
	if !(&Config{HybridEnabled: &on}).hybridEnabled() {
		t.Fatal("hybrid_enabled: true should enable")
	}
	var nilCfg *Config
	if !nilCfg.hybridEnabled() {
		t.Fatal("nil config defaults enabled (callers gate on cfg presence)")
	}
}

// 池计数：真实大流 plain/striped 拆分，辅助占位与交互流不计。
func TestHybridBulkFlowCounts(t *testing.T) {
	mk := func(streams ...*Stream) *MuxConn {
		mc := &MuxConn{streams: make(map[uint32]*Stream)}
		for i, s := range streams {
			s.mc = mc
			mc.streams[uint32(i+1)] = s
		}
		return mc
	}
	plain := &Stream{likelyBulk: true, done: make(chan struct{})}
	striped := &Stream{likelyBulk: true, done: make(chan struct{})}
	striped.stripePtr.Store(&stripeSession{})
	aux := &Stream{likelyBulk: true, stripeAux: true, done: make(chan struct{})}
	inter := &Stream{done: make(chan struct{})}
	confirmed := &Stream{done: make(chan struct{})}
	confirmed.bulk.Store(true)
	closedBulk := &Stream{likelyBulk: true, done: make(chan struct{})}
	closedBulk.closed.Store(true)
	p := &Pool{conns: []*MuxConn{mk(plain, aux, inter), mk(striped, confirmed, closedBulk)}}
	bulk, pl, st := p.bulkFlowCounts()
	if bulk != 3 || pl != 2 || st != 1 {
		t.Fatalf("counts bulk=%d plain=%d striped=%d, want 3/2/1", bulk, pl, st)
	}
}

// 门控：2 条大流放行条带，第 3 条起聚合走普通；关开关恒放行。
func TestHybridAllowStripeGate(t *testing.T) {
	cfg := &Config{}
	cfg.flow = &flowState{bulkHosts: make(map[string]time.Time)}
	mc := &MuxConn{streams: make(map[uint32]*Stream), cfg: cfg}
	p := &Pool{cfg: cfg, conns: []*MuxConn{mc}}
	addBulk := func(id uint32) *Stream {
		s := &Stream{mc: mc, id: id, likelyBulk: true, done: make(chan struct{})}
		mc.streams[id] = s
		return s
	}
	s1 := addBulk(1)
	if !p.hybridAllowStripe(s1) {
		t.Fatal("1 bulk flow should stripe (single-flow video)")
	}
	s2 := addBulk(2)
	if !p.hybridAllowStripe(s2) {
		t.Fatal("2 bulk flows should stripe (hysteresis band from single)")
	}
	s3 := addBulk(3)
	if p.hybridAllowStripe(s3) {
		t.Fatal("3 bulk flows should go plain mux (aggregate)")
	}
	if !p.hybridAggregate.Load() {
		t.Fatal("pool should be in aggregate mode")
	}
	// 迟滞：降到 2 条仍聚合（新流普通），不振荡。
	delete(mc.streams, 3)
	if p.hybridAllowStripe(s2) {
		t.Fatal("2 bulk flows in aggregate should stay plain (hysteresis)")
	}
	// 归零立即退出，紧接着的单流可条带。
	delete(mc.streams, 2)
	delete(mc.streams, 1)
	if p.hybridAggregateNow() {
		t.Fatal("0 bulk flows should exit aggregate immediately")
	}
	s4 := addBulk(4)
	if !p.hybridAllowStripe(s4) {
		t.Fatal("single flow after aggregate should stripe again")
	}
	// 关闭开关：3 条也放行（精确恢复旧行为）。
	off := false
	cfg.HybridEnabled = &off
	addBulk(5)
	addBulk(6)
	if !p.hybridAllowStripe(s4) {
		t.Fatal("hybrid disabled should always allow stripe")
	}
}

// 集成：4 条并发预判大流下载（fast.com 形态）——聚合模式
// 生效、至多 2 条条带、其余普通 mux，数据完整；单流对照
// 照旧条带。真实服务端二进制（TUNNEL_SERVER_BIN）驱动。
func TestIntegrationHybridMultiFlowPlain(t *testing.T) {
	port := startRealServerPort(t, "")
	cfg := stripeTestConfig(t, port, "")
	host, tport, want := downloadTarget(t, 4<<20, 5*time.Millisecond)

	const flows = 4
	conns := make([]io.ReadWriteCloser, 0, flows)
	for i := 0; i < flows; i++ {
		conn, err := DialStreamViaBulk(cfg, "", host, tport, true)
		if err != nil {
			t.Fatalf("dial flow %d: %v", i, err)
		}
		conns = append(conns, conn)
	}
	// 全部流已建（预判大流），聚合判定应已触发。
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cfg.FlowStats().HybridEnter >= 1 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	st := cfg.FlowStats()
	if !st.HybridEnabled || st.HybridEnter < 1 {
		t.Fatalf("hybrid aggregate never entered: %+v pools=%v", st, st.HybridPools)
	}
	var wg sync.WaitGroup
	errs := make(chan error, flows)
	for _, conn := range conns {
		wg.Add(1)
		go func(conn io.ReadWriteCloser) {
			defer wg.Done()
			defer conn.Close()
			if sd, ok := conn.(interface{ SetDeadline(time.Time) error }); ok {
				_ = sd.SetDeadline(time.Now().Add(30 * time.Second))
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
		t.Fatalf("multi-flow download: %v", err)
	}
	st = cfg.FlowStats()
	if st.StripeSessions > 2 {
		t.Fatalf("stripe sessions = %d, want <=2 (rest plain mux); pools=%v",
			st.StripeSessions, st.HybridPools)
	}
	if st.HybridPlainHeld < 1 {
		t.Fatalf("hybrid plain-held decisions = %d, want >=1", st.HybridPlainHeld)
	}
	t.Logf("hybrid multi-flow: stripe_sessions=%d plain_held=%d enter=%d pools=%v",
		st.StripeSessions, st.HybridPlainHeld, st.HybridEnter, st.HybridPools)
}

// 集成：hybrid_enabled: false 时多流照旧条带（回滚开关对照臂
// 真生效——与上一测试同形态，条带会话数应明显更多）。
func TestIntegrationHybridDisabledStripes(t *testing.T) {
	port := startRealServerPort(t, "")
	cfg := stripeTestConfig(t, port, "hybrid_enabled: false\n")
	if cfg.FlowStats().HybridEnabled {
		t.Fatal("hybrid_enabled: false not applied")
	}
	host, tport, want := downloadTarget(t, 4<<20, 5*time.Millisecond)
	const flows = 4
	var wg sync.WaitGroup
	errs := make(chan error, flows)
	for i := 0; i < flows; i++ {
		conn, err := DialStreamViaBulk(cfg, "", host, tport, true)
		if err != nil {
			t.Fatalf("dial flow %d: %v", i, err)
		}
		wg.Add(1)
		go func(conn io.ReadWriteCloser) {
			defer wg.Done()
			defer conn.Close()
			if sd, ok := conn.(interface{ SetDeadline(time.Time) error }); ok {
				_ = sd.SetDeadline(time.Now().Add(30 * time.Second))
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
		t.Fatalf("hybrid-off download: %v", err)
	}
	st := cfg.FlowStats()
	if st.HybridEnter != 0 || st.HybridPlainHeld != 0 {
		t.Fatalf("hybrid off but counters moved: enter=%d plain_held=%d",
			st.HybridEnter, st.HybridPlainHeld)
	}
	if st.StripeSessions < 3 {
		t.Fatalf("hybrid off stripe sessions = %d, want >=3 (old behavior)", st.StripeSessions)
	}
	t.Logf("hybrid off: stripe_sessions=%d", st.StripeSessions)
}

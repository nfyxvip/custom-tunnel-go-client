package tunnel

// 审计第三轮核实小缺口（v4.37）：adaptLoop cap 系数口径、
// 熔断旁路宽度、缺口 EMA 更新、上行 delivered 钳制正常路径。

import (
	"fmt"
	"net"
	"sync"
	"testing"
	"time"
)

// downCapEstimate 必须按传入 capGain 缩放（adaptLoop 传配置
// stripe_bbr_cap_gain，此前写死 1.5），并钳下限/窗口上限。
func TestDownCapEstimateUsesConfiguredGain(t *testing.T) {
	bw := 10e6 // 10MB/s
	rt := 100 * time.Millisecond
	win := int64(4 << 20)
	est10 := downCapEstimate(bw, rt, 1.0, win)
	est15 := downCapEstimate(bw, rt, 1.5, win)
	est25 := downCapEstimate(bw, rt, 2.5, win)
	if est10 != 1_000_000 || est15 != 1_500_000 || est25 != 2_500_000 {
		t.Fatalf("gain scaling: 1.0=%d 1.5=%d 2.5=%d", est10, est15, est25)
	}
	// 配置读取：显式值生效，越界/未填回默认 1.5。
	if g := (&Config{StripeBBRCapGain: 2.0}).stripeBBRCapGain(); g != 2.0 {
		t.Fatalf("configured gain=%v want 2.0", g)
	}
	if g := (&Config{}).stripeBBRCapGain(); g != bbrCapGain {
		t.Fatalf("default gain=%v want %v", g, bbrCapGain)
	}
	var nilCfg *Config
	if g := nilCfg.stripeBBRCapGain(); g != bbrCapGain {
		t.Fatalf("nil cfg gain=%v want %v", g, bbrCapGain)
	}
	// 下限与窗口上限钳制。
	if got := downCapEstimate(0, rt, 1.5, win); got != bbrMinCapBytes {
		t.Fatalf("floor=%d want %d", got, bbrMinCapBytes)
	}
	if got := downCapEstimate(1e9, rt, 2.5, win); got != win {
		t.Fatalf("window cap=%d want %d", got, win)
	}
}

// 熔断旁路会话宽度恒 2 且不扩宽（maxW=2），探针钳
// stripeProbeWidth，服务端 grant 上限再钳一层。
func TestStripeSlotWidthBypassIsTwo(t *testing.T) {
	cfg := &Config{} // 默认 width 4 / maxW 8
	if w, m := stripeSlotWidth(cfg, false, true, 8); w != 2 || m != 2 {
		t.Fatalf("bypass width=%d maxW=%d, want 2/2", w, m)
	}
	if w, m := stripeSlotWidth(cfg, false, true, 0); w != 2 || m != 2 {
		t.Fatalf("bypass (no server cap) width=%d maxW=%d, want 2/2", w, m)
	}
	// 旁路 + 探针同现（不应发生）仍取更窄的 2。
	if w, m := stripeSlotWidth(cfg, true, true, 8); w != 2 || m != 2 {
		t.Fatalf("probe+bypass width=%d maxW=%d, want 2/2", w, m)
	}
	if w, m := stripeSlotWidth(cfg, true, false, 8); w != stripeProbeWidth || m != stripeProbeWidth {
		t.Fatalf("probe width=%d maxW=%d, want %d/%d", w, m, stripeProbeWidth, stripeProbeWidth)
	}
	if w, m := stripeSlotWidth(cfg, false, false, 8); w != 4 || m != 8 {
		t.Fatalf("normal width=%d maxW=%d, want 4/8", w, m)
	}
	if w, m := stripeSlotWidth(cfg, false, false, 3); w != 3 || m != 3 {
		t.Fatalf("server-capped width=%d maxW=%d, want 3/3", w, m)
	}
}

// 缺口填补 EMA：首样本直接取 d，其后 (3*EMA+d)/4；
// gapSince 填补后清零，NACK 等待随 EMA 放大（上限内）。
func TestGapFillEMAUpdate(t *testing.T) {
	s := &Stream{recv: make(chan []byte, 64), done: make(chan struct{}),
		mc: &MuxConn{serverName: "test"}}
	sess := newStripeSession(s, "tok", 2, 8, 4<<20, 2<<20)
	defer sess.abortLocal()
	payload := make([]byte, 1000)

	// 缺口持续约 400ms 后队头到达：首样本 EMA≈400ms。
	sess.mu.Lock()
	sess.gapSince = time.Now().Add(-400 * time.Millisecond)
	sess.mu.Unlock()
	sess.downReceive(0, payload)
	sess.mu.Lock()
	ema1 := sess.gapFillEMA
	gapCleared := sess.gapSince.IsZero()
	sess.mu.Unlock()
	if ema1 < 380*time.Millisecond || ema1 > 600*time.Millisecond {
		t.Fatalf("first EMA=%v, want ~400ms", ema1)
	}
	if !gapCleared {
		t.Fatal("gapSince not cleared after head fill")
	}

	// 第二个缺口约 800ms：EMA=(400*3+800)/4≈500ms。
	sess.mu.Lock()
	sess.gapSince = time.Now().Add(-800 * time.Millisecond)
	sess.mu.Unlock()
	sess.downReceive(1, payload)
	sess.mu.Lock()
	ema2 := sess.gapFillEMA
	delay := sess.gapNackDelayLocked()
	sess.mu.Unlock()
	if ema2 < 450*time.Millisecond || ema2 > 700*time.Millisecond {
		t.Fatalf("second EMA=%v, want ~500ms", ema2)
	}
	// NACK 等待 = max(300ms, 2*EMA) 钳 1.2s，此处约 1s。
	if delay < 900*time.Millisecond || delay > stripeGapNackMax {
		t.Fatalf("gapNackDelay=%v, want ~1s (<=%v)", delay, stripeGapNackMax)
	}
}

// 上行 delivered 钳制正常路径：正常推进、过期小值不回退、
// ackNext 正常推进（此前只有伪造巨大值的钳制用例）。
func TestUpWindowDeliveredNormalAdvanceNoRegress(t *testing.T) {
	s := &Stream{recv: make(chan []byte, 64), done: make(chan struct{}),
		mc: &MuxConn{serverName: "test"}}
	sess := newStripeSession(s, "tok", 2, 8, 4<<20, 2<<20)
	defer sess.abortLocal()
	if err := sess.writeChunk(make([]byte, 1000), time.Time{}); err != nil {
		t.Fatal(err)
	}
	check := func(wantDelivered int64, wantAck uint32) {
		t.Helper()
		sess.mu.Lock()
		defer sess.mu.Unlock()
		if sess.upDelivered != wantDelivered || sess.upAckNext != wantAck {
			t.Fatalf("upDelivered=%d upAckNext=%d, want %d/%d",
				sess.upDelivered, sess.upAckNext, wantDelivered, wantAck)
		}
	}
	sess.upWindow(0, 400, stripeNackNone) // 正常推进
	check(400, 0)
	sess.upWindow(0, 300, stripeNackNone) // 过期 WINDOW 不回退
	check(400, 0)
	sess.upWindow(1, 1000, stripeNackNone) // ack + delivered 全推进
	check(1000, 1)
	sess.upWindow(0, 0, stripeNackNone) // 全过期不回退
	check(1000, 1)
}

// 路由覆盖四例（审计第三轮追加）：单域名指定时另一视频域名
// 的去向（有/无 bulk_pin_default）、双指定时显式优先、
// 指定节点不可用时故障转移顺序与实际节点记录。
func TestRouteVideoPinCoverage(t *testing.T) {
	yt := "www.youtube.com"
	gv := "rr1---sn.googlevideo.com"
	cases := []struct {
		name       string
		cfg        *Config
		host       string
		wantServer string
		wantSource string
		wantBulk   bool
	}{
		// (1) 只指定 youtube：googlevideo 有 bulk_pin 走兜底节点，
		// 无 bulk_pin 落默认（当前节点，Server 空）。
		{"only-youtube+bulkpin/gv", &Config{DefaultAction: "proxy", BulkPinDefault: "lax1",
			Rules: []Rule{{Pattern: "*.youtube.com", Action: "proxy", Server: "sgun", Bulk: true}}},
			gv, "lax1", "bulk-pin-default", true},
		{"only-youtube+bulkpin/yt", &Config{DefaultAction: "proxy", BulkPinDefault: "lax1",
			Rules: []Rule{{Pattern: "*.youtube.com", Action: "proxy", Server: "sgun", Bulk: true}}},
			yt, "sgun", "rule", true},
		{"only-youtube-nopin/gv", &Config{DefaultAction: "proxy",
			Rules: []Rule{{Pattern: "*.youtube.com", Action: "proxy", Server: "sgun", Bulk: true}}},
			gv, "", "default", false},
		// (2) 只指定 googlevideo：youtube 对称。
		{"only-googlevideo+bulkpin/yt", &Config{DefaultAction: "proxy", BulkPinDefault: "lax1",
			Rules: []Rule{{Pattern: "*.googlevideo.com", Action: "proxy", Server: "sgun", Bulk: true}}},
			yt, "lax1", "bulk-pin-default", true},
		{"only-googlevideo+bulkpin/gv", &Config{DefaultAction: "proxy", BulkPinDefault: "lax1",
			Rules: []Rule{{Pattern: "*.googlevideo.com", Action: "proxy", Server: "sgun", Bulk: true}}},
			gv, "sgun", "rule", true},
		{"only-googlevideo-nopin/yt", &Config{DefaultAction: "proxy",
			Rules: []Rule{{Pattern: "*.googlevideo.com", Action: "proxy", Server: "sgun", Bulk: true}}},
			yt, "", "default", false},
		// (3) 双指定 + bulk_pin 指向第三节点：显式规则优先。
		{"both-pinned/yt", &Config{DefaultAction: "proxy", BulkPinDefault: "lax1",
			Rules: []Rule{
				{Pattern: "*.youtube.com", Action: "proxy", Server: "sgun", Bulk: true},
				{Pattern: "*.googlevideo.com", Action: "proxy", Server: "sgtx", Bulk: true},
			}}, yt, "sgun", "rule", true},
		{"both-pinned/gv", &Config{DefaultAction: "proxy", BulkPinDefault: "lax1",
			Rules: []Rule{
				{Pattern: "*.youtube.com", Action: "proxy", Server: "sgun", Bulk: true},
				{Pattern: "*.googlevideo.com", Action: "proxy", Server: "sgtx", Bulk: true},
			}}, gv, "sgtx", "rule", true},
	}
	for _, tc := range cases {
		d := tc.cfg.RouteDecision(tc.host)
		if d.Action != "proxy" || d.Server != tc.wantServer || d.Source != tc.wantSource || d.Bulk != tc.wantBulk {
			t.Errorf("%s: decision=%+v, want proxy server=%q source=%q bulk=%v",
				tc.name, d, tc.wantServer, tc.wantSource, tc.wantBulk)
		}
	}
}

// (4) 指定节点不可用：故障转移顺序（指定→当前→其余；指定刚
// 失败时排末尾兜底；关 failover 只试指定）+ 实际节点记录
// （noteNodeDial 记实际节点 dial、指定节点 fail）+ Bulk 标记
// 在决策到建流预判全程保留。真实拨号层验证见
// TestIntegrationPinnedNodeFailoverBulkRetained。
func TestPinnedNodeFailoverOrderAndRecording(t *testing.T) {
	cfg := &Config{
		DefaultAction:  "proxy",
		BulkPinDefault: "sgun",
		Servers:        []Server{{Name: "lax1"}, {Name: "sgun"}, {Name: "sgtx"}},
		Rules: []Rule{
			{Pattern: "*.youtube.com", Action: "proxy", Server: "sgun", Bulk: true},
		},
	}
	cfg.mu = &sync.RWMutex{}
	cfg.poolMu = &sync.Mutex{}
	cfg.servers = []*Server{&cfg.Servers[0], &cfg.Servers[1], &cfg.Servers[2]} // lax1 当前
	cfg.active = &cfg.Servers[0]
	cfg.failover = true

	names := func(order []*Server) []string {
		out := make([]string, 0, len(order))
		for _, s := range order {
			out = append(out, s.Name)
		}
		return out
	}
	if got := names(cfg.fallbackOrder("sgun", true)); len(got) != 3 ||
		got[0] != "sgun" || got[1] != "lax1" || got[2] != "sgtx" {
		t.Fatalf("fallbackOrder(includePreferred)=%v, want [sgun lax1 sgtx]", got)
	}
	if got := names(cfg.fallbackOrder("sgun", false)); len(got) != 3 ||
		got[0] != "lax1" || got[1] != "sgtx" || got[2] != "sgun" {
		t.Fatalf("fallbackOrder(after preferred failed)=%v, want [lax1 sgtx sgun]", got)
	}
	cfg.failover = false
	if got := names(cfg.fallbackOrder("sgun", true)); len(got) != 1 || got[0] != "sgun" {
		t.Fatalf("fallbackOrder(failover off)=%v, want [sgun]", got)
	}
	cfg.failover = true

	// 实际节点记录：指定 sgun、实际 lax1（转移）→ lax1 dial+1、
	// sgun fail+1；指定与实际一致时不记 fail。
	cfg.noteNodeDial("sgun", "lax1")
	cfg.noteNodeDial("lax1", "lax1")
	h := cfg.ensureHealth()
	if dials, fails := h.counts("lax1"); dials != 2 || fails != 0 {
		t.Fatalf("lax1 dials=%d fails=%d, want 2/0", dials, fails)
	}
	if dials, fails := h.counts("sgun"); dials != 0 || fails != 1 {
		t.Fatalf("sgun dials=%d fails=%d, want 0/1", dials, fails)
	}

	// Bulk 保留：决策 Bulk=true 且建流预判为大流（故障转移只换
	// 节点池，不改流类别判定输入 ruleBulk）。
	d := cfg.RouteDecision("www.youtube.com")
	if d.Server != "sgun" || !d.Bulk {
		t.Fatalf("decision=%+v, want sgun bulk", d)
	}
	if cfg.classifyFlowAtOpenBulk("www.youtube.com", d.Bulk) != flowClassBulk {
		t.Fatal("bulk classification lost between decision and stream open")
	}
}

// (4) 拨号层集成：规则指定死节点（bulk:true）→ 故障转移到
// 当前节点，实际节点可记录（NodeNameOf + health 计数），
// Bulk 预判保留（Stream.likelyBulk）。需 TUNNEL_SERVER_BIN，
// 未设时跳过（与既有集成测试同口径）。
func TestIntegrationPinnedNodeFailoverBulkRetained(t *testing.T) {
	portA := startRealServerPort(t, "")
	echoHost, echoPort := startEchoServer(t)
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
  - name: "dead"
    host: "127.0.0.1"
    port: %d
    psk_hex: %q
    key_id: "main"
active_server: "lax1"
socks_listen: "127.0.0.1:18081"
verify_peer: false
pool_size: 2
pool_min_size: 1
pool_max_size: 4
console_listen: "off"
dial_timeout_sec: 3
rules:
  - pattern: "*.youtube.com"
    action: "proxy"
    server: "dead"
    bulk: true
default_action: "proxy"
`, portA, testPSKHex, deadPort, testPSKHex)
	cfg, err := LoadConfig(writeBatchAConfig(t, yamlData))
	if err != nil {
		t.Fatal(err)
	}
	defer cfg.ClosePool()

	dec := cfg.RouteDecision("www.youtube.com")
	if dec.Server != "dead" || !dec.Bulk {
		t.Fatalf("decision=%+v, want dead bulk", dec)
	}
	conn, err := DialStreamViaBulk(cfg, dec.Server, echoHost, echoPort, dec.Bulk)
	if err != nil {
		t.Fatalf("failover dial: %v", err)
	}
	defer conn.Close()
	if got := NodeNameOf(conn); got != "lax1" {
		t.Fatalf("actual node=%q, want lax1 (failover from dead)", got)
	}
	if st, ok := conn.(*Stream); ok {
		if !st.likelyBulk {
			t.Fatal("bulk pre-classification lost on failover stream")
		}
	} else {
		t.Logf("failover conn type %T (v2 single-conn): likelyBulk not applicable, decision bulk retained", conn)
	}
	echoRoundTrip(t, conn, "via-failover-bulk")
	// dead 已标记 down 后再拨：直接走当前节点池（mux Stream），
	// likelyBulk 预判须保留。
	conn2, err := DialStreamViaBulk(cfg, dec.Server, echoHost, echoPort, dec.Bulk)
	if err != nil {
		t.Fatalf("down-period dial: %v", err)
	}
	defer conn2.Close()
	if got := NodeNameOf(conn2); got != "lax1" {
		t.Fatalf("down-period actual node=%q, want lax1", got)
	}
	t.Logf("down-period conn type %T", conn2)
	if st, ok := conn2.(*Stream); ok && !st.likelyBulk {
		t.Fatal("bulk pre-classification lost on down-period stream")
	}
	h := cfg.ensureHealth()
	if dials, _ := h.counts("lax1"); dials < 1 {
		t.Fatalf("lax1 dials=%d, want >=1 (actual node recorded)", dials)
	}
	if _, fails := h.counts("dead"); fails < 1 {
		t.Fatalf("dead fails=%d, want >=1 (pinned node failure recorded)", fails)
	}
}

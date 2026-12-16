package tunnel

// v4.43 混合模式紧急修复测试（2026-12-15 真机 sanfo fast
// 下行 59/130Kbps 崩塌）：
//   A 计数口径与条带触发口径同步（256KiB 持续速率计入聚合
//     名额）+ TUN DNS 反查域名 BulkHintForHost；
//   B pick roomy 按真实大流数（不含辅助占位）、plain 大流
//     不叠条带成员连接、无落点先扩池；
//   C BEGIN 前放弃升级先给辅助占位发 FrameClose；
//   D 聚合降宽目标 4（不再压到 2）；
//   F TUN 形态集成：IP 字面量拨号多流下行，聚合在第 3 条
//     流进入、plain 流摊到不同非成员连接、吞吐正常；
//     hybrid-off 对照臂照旧条带。

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// A：256KiB 持续速率流（未达 1MiB 分类阈值、非预判）计入
// 大流数；慢速小流不计；达条带阈值的慢流计（触发口径）。
func TestHybridCountsSustainedTriggerEligible(t *testing.T) {
	cfg := &Config{}
	cfg.flow = &flowState{bulkHosts: make(map[string]time.Time)}
	mk := func(bytes int64, age time.Duration) *Stream {
		s := &Stream{done: make(chan struct{}), openedAt: time.Now().Add(-age)}
		s.bytesDown.Store(bytes)
		return s
	}
	sustained := mk(300<<10, time.Second) // 300KiB/s? 300KiB/1s < 512KiB/s
	// 修正：300KiB 用 0.5s 跑完 = 600KiB/s >= 512KiB/s 持续速率。
	sustained.openedAt = time.Now().Add(-500 * time.Millisecond)
	if sustained.bulk.Load() || sustained.likelyBulk {
		t.Fatal("precondition: sustained flow must be unclassified")
	}
	if !sustained.countsAsBulk(cfg) {
		t.Fatal("256KiB+ sustained-rate flow must count as bulk (stripe trigger caliber)")
	}
	slow := mk(300<<10, 10*time.Second) // 30KiB/s，未达阈值
	if slow.countsAsBulk(cfg) {
		t.Fatal("slow 300KiB flow must not count as bulk")
	}
	bigSlow := mk(2<<20, time.Hour) // 达 stripeThresholdBytes(1MiB)
	if !bigSlow.countsAsBulk(cfg) {
		t.Fatal("flow past stripe threshold must count as bulk")
	}
	small := mk(100<<10, 100*time.Millisecond) // 快但未达 256KiB
	if small.countsAsBulk(cfg) {
		t.Fatal("sub-256KiB flow must not count as bulk yet")
	}

	// 门控：第 3 条持续速率流进入聚合（前 2 条已占名额）。
	mc := &MuxConn{streams: make(map[uint32]*Stream), cfg: cfg}
	p := &Pool{cfg: cfg, conns: []*MuxConn{mc}}
	for i, s := range []*Stream{
		mk(300<<10, 500*time.Millisecond),
		mk(300<<10, 500*time.Millisecond),
	} {
		s.mc = mc
		mc.streams[uint32(i+1)] = s
	}
	third := mk(300<<10, 500*time.Millisecond)
	third.mc = mc
	mc.streams[3] = third
	if p.hybridAllowStripe(third) {
		t.Fatal("3rd sustained flow must enter aggregate (plain mux), not stripe")
	}
	if bulk, plain, striped := p.bulkFlowCounts(); bulk != 3 || plain != 3 || striped != 0 {
		t.Fatalf("counts bulk=%d plain=%d striped=%d, want 3/3/0", bulk, plain, striped)
	}
}

// A：TUN 反查域名预判（fast.com 后缀 + 同 host 历史）。
func TestBulkHintForHost(t *testing.T) {
	cfg := batchBConfig()
	if !cfg.BulkHintForHost("api.fast.com") {
		t.Fatal("fast.com subdomain must hint bulk (TUN reverse-DNS path)")
	}
	if !cfg.BulkHintForHost("rr1---sn.googlevideo.com") {
		t.Fatal("googlevideo must hint bulk")
	}
	if cfg.BulkHintForHost("203.0.113.7") {
		t.Fatal("IP literal without reverse domain must not hint bulk")
	}
	if cfg.BulkHintForHost("example.com") {
		t.Fatal("unknown domain must not hint bulk")
	}
	cfg.noteBulkHost("cdn.example.net")
	if !cfg.BulkHintForHost("cdn.example.net") {
		t.Fatal("host with confirmed bulk history must hint bulk")
	}
}

// B：pick 落点——辅助占位不算真实大流、成员连接不进 roomy、
// 聚合无落点返回扩池信号、干净连接超预留时摊开到干净连接。
func TestHybridPickSpreadAvoidsStripeMembers(t *testing.T) {
	cfg := batchBConfig()
	sessA := &stripeSession{}
	sessB := &stripeSession{}
	mkConn := func() *MuxConn {
		return &MuxConn{serverName: "sgun", cfg: cfg,
			streams: make(map[uint32]*Stream), done: make(chan struct{}),
			createdAt: time.Now()}
	}
	addPrimary := func(mc *MuxConn, sess *stripeSession) {
		s := &Stream{mc: mc, id: 1, likelyBulk: true, done: make(chan struct{}),
			recv: make(chan []byte, 1), openDone: make(chan error, 1)}
		s.stripePtr.Store(sess)
		mc.streams[1] = s
		mc.bulkStreams.Store(1)
	}
	addAux := func(mc *MuxConn, sess *stripeSession) {
		s := &Stream{mc: mc, id: 1, stripeAux: true, done: make(chan struct{}),
			recv: make(chan []byte, 1), openDone: make(chan error, 1)}
		s.stripePtr.Store(sess)
		mc.streams[1] = s
		mc.bulkStreams.Store(1) // 辅助占位 markBulk
	}
	// 池 8：2 个条带会话占 7 条（主+辅），干净只剩 1（<预留 2）。
	primA, primB := mkConn(), mkConn()
	addPrimary(primA, sessA)
	addPrimary(primB, sessB)
	conns := []*MuxConn{primA, primB}
	for i := 0; i < 5; i++ {
		aux := mkConn()
		if i < 3 {
			addAux(aux, sessA)
		} else {
			addAux(aux, sessB)
		}
		conns = append(conns, aux)
	}
	clean1 := mkConn()
	conns = append(conns, clean1)
	p := batchBPool(cfg, 8, 16, conns...)

	// 聚合期（真实大流=2，本流第 3 条）：无 roomy 非成员、
	// 干净<=预留、池可扩 -> nil 扩池信号，绝不叠成员连接。
	if got := p.pickForClass(nil, flowClassBulk); got != nil {
		t.Fatalf("aggregate plain pick = %p, want nil grow signal (not stripe member)", got)
	}
	// 扩池兜底 allowStack：只能叠成员时才叠（最后手段）。
	if got := p.pickForClassStack(nil, flowClassBulk, true); got == nil {
		t.Fatal("allowStack fallback must return a conn")
	} else {
		got.releasePendingOpen()
	}
	// 扩池后干净连接超预留：摊开到干净连接。
	clean2, clean3 := mkConn(), mkConn()
	p.conns = append(p.conns, clean2, clean3)
	p.size = 10
	got := p.pickForClass(nil, flowClassBulk)
	if got != clean1 && got != clean2 && got != clean3 {
		t.Fatalf("aggregate plain pick should spread to clean conn, got %p", got)
	}
	got.releasePendingOpen()

	// 非聚合期 roomy 按真实大流数：plain bulk 连接（真实 1）
	// 优先于辅助占位连接（真实 0 但成员）——v4.42 按
	// bulkStreams 算 roomy 会把新流叠到辅助连接上。
	plainBulk := mkConn()
	s := &Stream{mc: plainBulk, id: 1, likelyBulk: true, done: make(chan struct{}),
		recv: make(chan []byte, 1), openDone: make(chan error, 1)}
	plainBulk.streams[1] = s
	plainBulk.bulkStreams.Store(1)
	auxOnly := mkConn()
	addAux(auxOnly, sessA)
	p2 := batchBPool(cfg, 8, 16, plainBulk, auxOnly, mkConn(), mkConn(), mkConn())
	if got := p2.pickForClass(nil, flowClassBulk); got != plainBulk {
		t.Fatal("roomy must count real bulk flows excluding aux placeholders; member conn must not win")
	} else {
		got.releasePendingOpen()
	}
}

// C：BEGIN 前放弃升级给辅助占位发 FrameClose（服务端据此
// 立即回收 pending 会话，不等 30s TTL）。
func TestCloseAuxBeforeAbortSendsFrameClose(t *testing.T) {
	mc, c2, c2s, _ := pipeMuxConn(t)
	sess := &stripeSession{members: make(map[*MuxConn]*stripeMember)}
	primary := &Stream{mc: mc, id: 1, host: "203.0.113.7", port: 443,
		done: make(chan struct{}), recv: make(chan []byte, 1),
		openDone: make(chan error, 1)}
	sess.stream = primary
	auxMC, auxC2, auxC2S, _ := pipeMuxConn(t)
	placeholder := &Stream{mc: auxMC, id: 7, stripeAux: true,
		done: make(chan struct{}), recv: make(chan []byte, 1),
		openDone: make(chan error, 1)}
	sess.members[mc] = &stripeMember{mc: mc, id: 1}
	sess.members[auxMC] = &stripeMember{mc: auxMC, id: 7, aux: true, placeholder: placeholder}

	done := make(chan struct{})
	go func() {
		sess.closeAuxBeforeAbort()
		close(done)
	}()
	_ = auxC2.SetReadDeadline(time.Now().Add(3 * time.Second))
	typ, id, _, err := ReadMuxFrameV4(bufio.NewReader(auxC2), auxC2S)
	if err != nil {
		t.Fatalf("read aux frame: %v", err)
	}
	if typ != FrameClose || id != 7 {
		t.Fatalf("aux frame = type %d id %d, want FrameClose id 7", typ, id)
	}
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("closeAuxBeforeAbort hung")
	}
	// 主连接不应收到帧（普通流继续走 plain mux）。
	_ = c2.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if _, _, _, err := ReadMuxFrameV4(bufio.NewReader(c2), c2s); err == nil {
		t.Fatal("primary conn must not receive a frame on abort-before-BEGIN")
	}
}

// D：聚合降宽目标 2（v4.44 收回：plain 避成员已真机
// 证实，存量早期会话 carried 四成下行须真让路）。
func TestHybridAggregateWidthFloor(t *testing.T) {
	if hybridAggregateWidth != 2 {
		t.Fatalf("hybridAggregateWidth = %d, want 2 (v4.44)", hybridAggregateWidth)
	}
}

// tunShapeConfig TUN 形态客户端配置：池 8/4/16、默认条带
// 阈值（1MiB + 256KiB 持续速率触发，与真机一致；
// stripeTestConfig 的 64KiB 阈值会掩盖计数口径问题）。
func tunShapeConfig(t *testing.T, serverPort, extraClient string) *Config {
	t.Helper()
	dir := t.TempDir()
	yaml := fmt.Sprintf(`servers:
  - name: "itest"
    host: "127.0.0.1"
    port: %s
    psk_hex: %q
    key_id: "main"
socks_listen: "127.0.0.1:18081"
verify_peer: false
pool_size: 8
pool_min_size: 4
pool_max_size: 16
console_listen: "off"
%s
`, serverPort, testPSKHex, extraClient)
	path := filepath.Join(dir, "client.yaml")
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cfg.ClosePool)
	pool := cfg.Pool()
	for i := 0; i < 7; i++ {
		_, _ = pool.growOneWait(true)
	}
	return cfg
}

// F：TUN 形态集成——IP 字面量拨号（域名预判失效）、fast
// 形态多流并发下行、池 8。断言：聚合进入、条带会话 <=2、
// plain 流摊到不同连接且不在条带成员连接上、数据完整、
// 聚合吞吐正常（loopback 应远高于真机崩塌的 Kbps 级）。
func TestIntegrationHybridTunShapeIPLiteral(t *testing.T) {
	port := startRealServerPort(t, "")
	cfg := tunShapeConfig(t, port, "")
	host, tport, want := downloadTarget(t, 6<<20, 25*time.Millisecond) // v4.44 延迟门：流须活过 2s 验证聚合挡升级
	if host != "127.0.0.1" {
		t.Fatalf("target host = %s, want IP literal (TUN shape)", host)
	}
	const flows = 6
	start := time.Now()
	conns := make([]io.ReadWriteCloser, flows)
	var dialWG sync.WaitGroup
	dialErrs := make(chan error, flows)
	for i := 0; i < flows; i++ {
		dialWG.Add(1)
		go func(i int) {
			defer dialWG.Done()
			conn, err := DialStream(cfg, host, tport) // IP 字面量、无 bulk 标记
			if err != nil {
				dialErrs <- err
				return
			}
			conns[i] = conn
		}(i)
	}
	dialWG.Wait()
	close(dialErrs)
	for err := range dialErrs {
		t.Fatalf("dial: %v", err)
	}
	// 并发读；读期间快照 plain 流落点（聚合进入后）。
	type snapshot struct {
		plainConns  map[*MuxConn]int
		memberConns map[*MuxConn]bool
		plainFlows  int
	}
	snapCh := make(chan snapshot, 1)
	go func() {
		// 轮询快照直到 plain 大流 >=3（聚合刚进入瞬间其余流
		// 可能还没跑到 256KiB 计数口径），取 plain 最多的一帧。
		var best snapshot
		deadline := time.Now().Add(15 * time.Second)
		for time.Now().Before(deadline) {
			pool := cfg.Pool()
			pool.mu.Lock()
			mcs := append([]*MuxConn(nil), pool.conns...)
			pool.mu.Unlock()
			snap := snapshot{plainConns: make(map[*MuxConn]int), memberConns: make(map[*MuxConn]bool)}
			for _, mc := range mcs {
				if mc == nil {
					continue
				}
				mc.mu.Lock()
				for _, s := range mc.streams {
					if s.closed.Load() {
						continue
					}
					if s.stripeAux || s.stripePtr.Load() != nil {
						snap.memberConns[mc] = true
					}
				}
				mc.mu.Unlock()
			}
			for _, mc := range mcs {
				if mc == nil {
					continue
				}
				mc.mu.Lock()
				for _, s := range mc.streams {
					if s.stripeAux || s.closed.Load() || s.stripePtr.Load() != nil {
						continue
					}
					if s.countsAsBulk(cfg) {
						snap.plainConns[mc]++
						snap.plainFlows++
					}
				}
				mc.mu.Unlock()
			}
			if snap.plainFlows > best.plainFlows {
				best = snap
			}
			if best.plainFlows >= 3 && cfg.FlowStats().HybridEnter >= 1 {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		snapCh <- best
	}()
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
		t.Fatalf("tun-shape download: %v", err)
	}
	elapsed := time.Since(start)
	snap := <-snapCh
	st := cfg.FlowStats()
	if st.HybridEnter < 1 {
		t.Fatalf("aggregate never entered on IP-literal flows: pools=%v", st.HybridPools)
	}
	if st.StripeSessions > 1 {
		t.Fatalf("stripe sessions = %d, want <=1 (v4.44 delay gate, rest plain); pools=%v", st.StripeSessions, st.HybridPools)
	}
	if st.HybridPlainHeld < 1 {
		t.Fatalf("plain-held decisions = %d, want >=1", st.HybridPlainHeld)
	}
	if snap.plainFlows < 3 {
		t.Fatalf("snapshot plain bulk flows = %d, want >=3", snap.plainFlows)
	}
	for mc, n := range snap.plainConns {
		if n > 1 {
			t.Fatalf("%d plain bulk flows stacked on one conn, want spread distinct conns", n)
		}
		if snap.memberConns[mc] {
			t.Fatal("plain bulk flow stacked on stripe member conn")
		}
	}
	mbps := float64(flows*len(want)) * 8 / elapsed.Seconds() / 1e6
	if mbps < 5 {
		t.Fatalf("aggregate throughput %.2f Mbps, want sane (>5 Mbps loopback)", mbps)
	}
	pool := cfg.Pool()
	pool.mu.Lock()
	poolSize := pool.size
	pool.mu.Unlock()
	t.Logf("tun-shape: %.1f Mbps in %v stripe_sessions=%d plain_held=%d plain_flows=%d plain_conns=%d pool_size=%d pools=%v",
		mbps, elapsed.Round(time.Millisecond), st.StripeSessions, st.HybridPlainHeld,
		snap.plainFlows, len(snap.plainConns), poolSize, st.HybridPools)
}

// F 对照臂：hybrid_enabled: false 同 TUN 形态照旧条带
// （回滚开关真生效、聚合计数不动）。
func TestIntegrationHybridTunShapeDisabled(t *testing.T) {
	port := startRealServerPort(t, "")
	cfg := tunShapeConfig(t, port, "hybrid_enabled: false\n")
	host, tport, want := downloadTarget(t, 4<<20, 2*time.Millisecond)
	const flows = 4
	var wg sync.WaitGroup
	errs := make(chan error, flows)
	for i := 0; i < flows; i++ {
		conn, err := DialStream(cfg, host, tport)
		if err != nil {
			t.Fatalf("dial flow %d: %v", i, err)
		}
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
		t.Fatalf("hybrid-off tun-shape download: %v", err)
	}
	st := cfg.FlowStats()
	if st.HybridEnter != 0 || st.HybridPlainHeld != 0 {
		t.Fatalf("hybrid off but counters moved: enter=%d plain_held=%d", st.HybridEnter, st.HybridPlainHeld)
	}
	if st.StripeSessions < 3 {
		t.Fatalf("hybrid off stripe sessions = %d, want >=3 (old behavior)", st.StripeSessions)
	}
	t.Logf("tun-shape hybrid off: stripe_sessions=%d", st.StripeSessions)
}

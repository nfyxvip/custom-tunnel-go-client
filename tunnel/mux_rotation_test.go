// v4.5 池轮换 + 自适应大小的测试：
// 轮换：超龄连接不再接新流、被关闭并补上新连接；0 关闭轮换；v2 回落不受影响。
// 自适应：需求高时扩、持续空闲时缩、服务端压力大时不扩、上下限守住。
package tunnel

import (
	"bufio"
	"crypto/tls"
	"encoding/hex"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// writeTestConfigPool 写一份带连接池配置的测试 client.yaml。
// maxAgeSec < 0 时不写 pool_max_age_sec（测默认值）。
func writeTestConfigPool(t *testing.T, pskHex string, port, poolSize, minSize, maxSize, maxAgeSec int) string {
	t.Helper()
	yaml := "servers:\n" +
		"  - name: node1\n" +
		"    host: 127.0.0.1\n" +
		"    port: " + itoa(port) + "\n" +
		"    psk_hex: " + pskHex + "\n" +
		"    key_id: main\n" +
		"active_server: node1\n" +
		"socks_listen: 127.0.0.1:10808\n" +
		"http_listen: 127.0.0.1:10809\n" +
		"default_action: proxy\n" +
		"verify_peer: false\n" +
		"dial_timeout_sec: 5\n" +
		"setup_timeout_sec: 5\n" +
		"pool_size: " + itoa(poolSize) + "\n" +
		"pool_min_size: " + itoa(minSize) + "\n" +
		"pool_max_size: " + itoa(maxSize) + "\n"
	if maxAgeSec >= 0 {
		yaml += "pool_max_age_sec: " + itoa(maxAgeSec) + "\n"
	}
	p := filepath.Join(t.TempDir(), "client.yaml")
	if err := os.WriteFile(p, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// fakeMuxConn 造一条假连接（不跑 readLoop/pingLoop，只供 pick/refill 决策用）。
func fakeMuxConn(t *testing.T, createdAt time.Time) *MuxConn {
	t.Helper()
	c1, c2 := net.Pipe()
	t.Cleanup(func() { c1.Close(); c2.Close() })
	tc := &TunnelConn{conn: c1, br: bufio.NewReader(c1), keyC2S: make([]byte, 32), keyS2C: make([]byte, 32)}
	return &MuxConn{tc: tc, streams: make(map[uint32]*Stream), done: make(chan struct{}), createdAt: createdAt}
}

// literalPool 造一个不启动后台 refillLoop 的池（测试手动调 refill，
// 避免后台 tick 干扰断言）。测试结束时用 closePoolConns 关连接，
// 不要调 Pool.Close()（它会等 refillDone，而这里没有 refillLoop）。
func literalPool(cfg *Config, size, minSize, maxSize int, maxAge time.Duration) *Pool {
	return &Pool{cfg: cfg, size: size, minSize: minSize, maxSize: maxSize, maxAge: maxAge, stop: make(chan struct{}), refillDone: make(chan struct{})}
}

func closePoolConns(t *testing.T, p *Pool) {
	t.Helper()
	p.mu.Lock()
	conns := p.conns
	p.conns = nil
	p.mu.Unlock()
	for _, mc := range conns {
		if mc != nil {
			_ = mc.Close()
		}
	}
}

// startStubV3 起一个桩 v3 服务端，返回监听端口。
func startStubV3(t *testing.T, pskHex string) int {
	t.Helper()
	cert := testSelfSignedCert(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	psk, _ := hex.DecodeString(pskHex)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serveStubV3(t, c, psk, false)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func waitDead(t *testing.T, mc *MuxConn, what string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if mc.isDead() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("%s did not die within 2s", what)
}

// (a) 超龄连接不再接新流；排水中的连接也不接新流。
func TestPoolPickSkipsOverAgeConn(t *testing.T) {
	cfg, err := LoadConfigWithServer(writeTestConfig(t, testPSKHex), "")
	if err != nil {
		t.Fatal(err)
	}
	p := literalPool(cfg, 2, 2, 4, 5*time.Minute)
	old := fakeMuxConn(t, time.Now().Add(-10*time.Minute))
	fresh := fakeMuxConn(t, time.Now())
	p.mu.Lock()
	p.conns = []*MuxConn{old, fresh}
	p.mu.Unlock()
	if got := p.pick(); got != fresh {
		t.Fatalf("pick = %v, want fresh conn", got)
	}
	p.mu.Lock()
	p.conns = []*MuxConn{old}
	p.mu.Unlock()
	if got := p.pick(); got != nil {
		t.Fatal("pick must skip over-age conn")
	}
	p.mu.Lock()
	fresh.drainingAt = time.Now()
	p.conns = []*MuxConn{fresh}
	p.mu.Unlock()
	if got := p.pick(); got != nil {
		t.Fatal("pick must skip draining conn")
	}
}

// addFakeStream 给假连接挂一条“活着的流”（只占 streamCount，不跑数据）。
func addFakeStream(mc *MuxConn, id uint32) {
	mc.mu.Lock()
	mc.streams[id] = &Stream{mc: mc, id: id, recv: make(chan []byte, 4), openDone: make(chan error, 1), done: make(chan struct{})}
	mc.mu.Unlock()
}

// (4) 整池超龄且每条都有流：sweep 必须主动拨新连接顶上；
// 老连接不准被关、老流不准受影响；新开的流必须落在新连接上。
func TestPoolRotationAllOverAgeWithStreams(t *testing.T) {
	pskHex := testPSKHex
	port := startStubV3(t, pskHex)
	cfg, err := LoadConfigWithServer(writeTestConfigPool(t, pskHex, port, 2, 2, 4, 60), "")
	if err != nil {
		t.Fatal(err)
	}
	p := literalPool(cfg, 2, 2, 4, cfg.PoolMaxAge())
	t.Cleanup(func() { closePoolConns(t, p) })
	old1 := fakeMuxConn(t, time.Now().Add(-10*time.Minute))
	old2 := fakeMuxConn(t, time.Now().Add(-10*time.Minute))
	addFakeStream(old1, 1)
	addFakeStream(old2, 2)
	p.mu.Lock()
	p.conns = []*MuxConn{old1, old2}
	p.mu.Unlock()
	p.refill()
	// 老连接不准被关，老流原样留着。
	if old1.isDead() || old2.isDead() {
		t.Fatal("over-age conns with live streams must not be closed")
	}
	if old1.streamCount() != 1 || old2.streamCount() != 1 {
		t.Fatalf("existing streams changed: %d/%d, want 1/1", old1.streamCount(), old2.streamCount())
	}
	// 池里必须有 2 条新连接顶上（老连接是额外暂留，不占名额）。
	// 中-10：每轮最多轮换 1 条——一轮后只有 1 条老连接被标记
	// draining，另一条下轮再轮换（替代连接已先补齐）。
	p.mu.Lock()
	fresh := 0
	drainingOld := 0
	total := len(p.conns)
	for _, mc := range p.conns {
		if mc != old1 && mc != old2 {
			fresh++
		} else if !mc.drainingAt.IsZero() {
			drainingOld++
		}
	}
	p.mu.Unlock()
	if drainingOld != 1 {
		t.Fatalf("draining old conns after one refill = %d, want 1 (max one rotation per round)", drainingOld)
	}
	if fresh != 2 {
		t.Fatalf("fresh conns = %d, want 2", fresh)
	}
	if total != 4 {
		t.Fatalf("total conns = %d, want 4 (2 fresh + 2 draining)", total)
	}
	// 新开的流必须落在新连接上，且能正常建流。
	mc := p.pick()
	if mc == nil || mc == old1 || mc == old2 {
		t.Fatal("pick must return a fresh conn")
	}
	s, err := mc.openStream("example.com", 443)
	if err != nil {
		t.Fatalf("openStream on fresh conn: %v", err)
	}
	defer s.Close()
	if s.mc != mc {
		t.Fatal("new stream must live on the fresh conn")
	}
	// 老流还是开着的（done 没关）。
	select {
	case <-old1.streams[1].done:
		t.Fatal("old stream on old1 must stay open")
	default:
	}
	select {
	case <-old2.streams[2].done:
		t.Fatal("old stream on old2 must stay open")
	default:
	}
}

// (5) 真实挂起 200 条流时，池必须扩：直接对着假服务端开流、
// 挂着不关，再调 refill（第 2 轮就是自适应 tick），
// 断言 size 从 4 长到 5 且真的多拨了一条连接。
func TestPoolAdaptiveGrowWithLiveStreams(t *testing.T) {
	pskHex := testPSKHex
	port := startStubV3(t, pskHex)
	cfg, err := LoadConfigWithServer(writeTestConfigPool(t, pskHex, port, 4, 4, 16, 0), "")
	if err != nil {
		t.Fatal(err)
	}
	p := literalPool(cfg, 4, 4, 16, 0) // maxAge 0：关掉轮换，只测扩池
	t.Cleanup(func() { closePoolConns(t, p) })
	p.refill() // 拨满 4 条
	if got := p.healthyCountLocked(); got != 4 {
		t.Fatalf("healthy = %d, want 4", got)
	}
	// 并发开 200 条流，挂着不关。
	var wg sync.WaitGroup
	errs := make(chan error, 200)
	streams := make([]*Stream, 200)
	for i := 0; i < 200; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			mc := p.pick()
			if mc == nil {
				errs <- errTooManyStreams
				return
			}
			s, err := mc.openStream("example.com", 443)
			if err != nil {
				errs <- err
				return
			}
			streams[i] = s
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("openStream: %v", err)
	}
	defer func() {
		for _, s := range streams {
			if s != nil {
				s.Close()
			}
		}
	}()
	total, min := 0, -1
	p.mu.Lock()
	for _, mc := range p.conns {
		n := mc.streamCount()
		total += n
		if min < 0 || n < min {
			min = n
		}
	}
	p.mu.Unlock()
	t.Logf("held streams total=%d min=%d", total, min)
	if total != 200 {
		t.Fatalf("total streams = %d, want 200", total)
	}
	// 第 2 轮 refill 触发自适应：min 流数应 >= 48，必须扩到 5。
	p.refill()
	if p.size != 5 {
		t.Fatalf("pool size = %d, want 5 (min streams %d)", p.size, min)
	}
	if got := p.healthyCountLocked(); got != 5 {
		t.Fatalf("healthy = %d, want 5 after grow", got)
	}
}

// (b) refill 把超龄连接关掉，并补一条新连接，池大小不变。
func TestPoolRotationRetiresAndRefills(t *testing.T) {
	pskHex := testPSKHex
	port := startStubV3(t, pskHex)
	cfg, err := LoadConfigWithServer(writeTestConfigPool(t, pskHex, port, 1, 1, 4, 60), "")
	if err != nil {
		t.Fatal(err)
	}
	p := literalPool(cfg, 1, 1, 4, cfg.PoolMaxAge())
	t.Cleanup(func() { closePoolConns(t, p) })
	mc, proto, err := p.dialOne()
	if err != nil || proto < 3 {
		t.Fatalf("dialOne: proto=%d err=%v", proto, err)
	}
	p.mu.Lock()
	p.conns = []*MuxConn{mc}
	// 把连接年龄改老，模拟跑了很久。
	mc.createdAt = time.Now().Add(-10 * time.Minute)
	p.mu.Unlock()
	p.refill()
	// 排水关闭是异步的（go mc.Close()），等一下。
	waitDead(t, mc, "over-age conn")
	p.mu.Lock()
	n := len(p.conns)
	var fresh *MuxConn
	if n > 0 {
		fresh = p.conns[0]
	}
	p.mu.Unlock()
	if n != 1 {
		t.Fatalf("pool conns after rotation = %d, want 1", n)
	}
	if fresh == mc {
		t.Fatal("pool must hold a fresh conn after rotation")
	}
	if got := p.pick(); got != fresh {
		t.Fatal("pick must return the fresh conn")
	}
}

// (c) pool_max_age_sec=0 时不轮换：老连接照样留在池里、照样接新流。
func TestPoolRotationDisabled(t *testing.T) {
	pskHex := testPSKHex
	port := startStubV3(t, pskHex)
	cfg, err := LoadConfigWithServer(writeTestConfigPool(t, pskHex, port, 1, 1, 4, 0), "")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.PoolMaxAge() != 0 {
		t.Fatalf("PoolMaxAge = %v, want 0 (disabled)", cfg.PoolMaxAge())
	}
	p := literalPool(cfg, 1, 1, 4, cfg.PoolMaxAge())
	t.Cleanup(func() { closePoolConns(t, p) })
	mc, proto, err := p.dialOne()
	if err != nil || proto < 3 {
		t.Fatalf("dialOne: proto=%d err=%v", proto, err)
	}
	p.mu.Lock()
	p.conns = []*MuxConn{mc}
	mc.createdAt = time.Now().Add(-10 * time.Minute)
	p.mu.Unlock()
	p.refill()
	if mc.isDead() {
		t.Fatal("rotation disabled: old conn must not be closed")
	}
	p.mu.Lock()
	n := len(p.conns)
	p.mu.Unlock()
	if n != 1 {
		t.Fatalf("pool conns = %d, want 1", n)
	}
	if got := p.pick(); got != mc {
		t.Fatal("rotation disabled: pick must return the old conn")
	}
}

// (d) v2only 时 refill 不补连接、不轮换，回落路径不受影响。
func TestPoolRotationKeepsV2Fallback(t *testing.T) {
	cfg, err := LoadConfigWithServer(writeTestConfig(t, testPSKHex), "")
	if err != nil {
		t.Fatal(err)
	}
	p := literalPool(cfg, 2, 2, 4, time.Minute)
	p.markV2Only(nil)
	p.refill()
	p.mu.Lock()
	n := len(p.conns)
	p.mu.Unlock()
	if n != 0 {
		t.Fatalf("v2only pool conns = %d, want 0", n)
	}
	if !p.isV2Only() {
		t.Fatal("v2only must survive refill")
	}
}

// PoolMaxAge 配置解析：不填默认 300 秒；0 关闭；超范围
// v4.34 起启动报错（校验一致性，不再静默钳制）。
func TestPoolMaxAgeConfig(t *testing.T) {
	cfg, err := LoadConfigWithServer(writeTestConfig(t, testPSKHex), "")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.PoolMaxAge() != 300*time.Second {
		t.Fatalf("default PoolMaxAge = %v, want 300s", cfg.PoolMaxAge())
	}
	for _, tc := range []struct {
		yamlVal int
		want    time.Duration
	}{
		{0, 0},
		{120, 120 * time.Second}, // 正常值
	} {
		cfg, err := LoadConfigWithServer(writeTestConfigPool(t, testPSKHex, 1, 8, 4, 16, tc.yamlVal), "")
		if err != nil {
			t.Fatal(err)
		}
		if cfg.PoolMaxAge() != tc.want {
			t.Fatalf("pool_max_age_sec=%d: PoolMaxAge = %v, want %v", tc.yamlVal, cfg.PoolMaxAge(), tc.want)
		}
	}
	for _, bad := range []int{30, 9999} {
		if _, err := LoadConfigWithServer(writeTestConfigPool(t, testPSKHex, 1, 8, 4, 16, bad), ""); err == nil {
			t.Fatalf("pool_max_age_sec=%d must be rejected (v4.34)", bad)
		}
	}
}

// pool_min/max 校验：1 <= min <= size <= max <= 16。
func TestPoolMinMaxConfig(t *testing.T) {
	cfg, err := LoadConfigWithServer(writeTestConfigPool(t, testPSKHex, 1, 8, 10, 6, 300), "")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.PoolMinSize != 8 || cfg.PoolMaxSize != 8 {
		t.Fatalf("min/max = %d/%d, want 8/8 (clamped to size)", cfg.PoolMinSize, cfg.PoolMaxSize)
	}
	cfg, err = LoadConfigWithServer(writeTestConfigPool(t, testPSKHex, 1, 8, 4, 16, 300), "")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.PoolMinSize != 4 || cfg.PoolMaxSize != 16 || cfg.PoolSize != 8 {
		t.Fatalf("size/min/max = %d/%d/%d, want 8/4/16", cfg.PoolSize, cfg.PoolMinSize, cfg.PoolMaxSize)
	}
}

// adaptDecision 纯函数测试：扩、缩、刹车、上下限、空闲计数。
func TestAdaptDecision(t *testing.T) {
	cases := []struct {
		name                       string
		size, minSize, maxSize     int
		healthy, total, minStreams int
		idleTicks                  int
		waited, slow               bool
		wantSize, wantIdle         int
		wantReason                 string
	}{
		{"grow on high stream usage", 8, 4, 16, 2, 100, 50, 0, false, false, 9, 0, "demand high"},
		{"grow on wait", 8, 4, 16, 2, 10, 5, 0, true, false, 9, 0, "demand high"},
		{"no grow when server slow", 8, 4, 16, 2, 10, 5, 0, true, true, 8, 0, ""},
		{"no grow at max", 16, 4, 16, 2, 100, 50, 0, true, false, 16, 0, ""},
		{"idle tick 1 of 3", 8, 4, 16, 2, 10, 0, 0, false, false, 8, 1, ""},
		{"idle tick 3 of 3 shrinks", 8, 4, 16, 2, 10, 0, 2, false, false, 7, 0, "idle"},
		{"no shrink below min", 4, 4, 16, 2, 0, 0, 2, false, false, 4, 3, ""},
		{"busy resets idle counter", 8, 4, 16, 2, 200, 30, 2, false, false, 8, 0, ""},
		{"no healthy conns", 8, 4, 16, 0, 0, -1, 2, true, false, 8, 0, ""},
	}
	for _, tc := range cases {
		gotSize, gotIdle, gotReason := adaptDecision(tc.size, tc.minSize, tc.maxSize, tc.healthy, tc.total, tc.minStreams, tc.idleTicks, tc.waited, tc.slow)
		if gotSize != tc.wantSize || gotIdle != tc.wantIdle || gotReason != tc.wantReason {
			t.Errorf("%s: got (%d, %d, %q), want (%d, %d, %q)",
				tc.name, gotSize, gotIdle, gotReason, tc.wantSize, tc.wantIdle, tc.wantReason)
		}
	}
}

// 自适应扩池：有流等过空位时，两个 refill 轮次后（第 2 轮跑自适应）
// size 从 2 长到 3，并真的多拨了一条连接。
func TestPoolAdaptiveGrowOnWait(t *testing.T) {
	pskHex := testPSKHex
	port := startStubV3(t, pskHex)
	cfg, err := LoadConfigWithServer(writeTestConfigPool(t, pskHex, port, 2, 2, 4, 60), "")
	if err != nil {
		t.Fatal(err)
	}
	p := literalPool(cfg, 2, 2, 4, cfg.PoolMaxAge())
	t.Cleanup(func() { closePoolConns(t, p) })
	p.noteWait()
	p.refill() // 第 1 轮：补满 2 条，自适应还没跑
	p.refill() // 第 2 轮：自适应看到等待信号，扩到 3 并补一条
	p.mu.Lock()
	size, n := p.size, len(p.conns)
	p.mu.Unlock()
	if size != 3 {
		t.Fatalf("pool size = %d, want 3 after grow", size)
	}
	if n != 3 {
		t.Fatalf("pool conns = %d, want 3 after grow", n)
	}
}

// 自适应缩池：持续空闲 3 个自适应 tick 后 size 减 1，
// 被挑中的连接先排水（不直接掐流），下一轮流走完后关闭。
func TestPoolAdaptiveShrinkWhenIdle(t *testing.T) {
	pskHex := testPSKHex
	port := startStubV3(t, pskHex)
	cfg, err := LoadConfigWithServer(writeTestConfigPool(t, pskHex, port, 3, 2, 4, 60), "")
	if err != nil {
		t.Fatal(err)
	}
	p := literalPool(cfg, 3, 2, 4, cfg.PoolMaxAge())
	t.Cleanup(func() { closePoolConns(t, p) })
	p.refill() // 第 1 轮：补满 3 条
	for i := 0; i < 5; i++ {
		p.refill() // 自适应在第 2/4/6 轮跑，空闲计数 1/2/3，第 6 轮缩
	}
	p.mu.Lock()
	size := p.size
	draining := 0
	for _, mc := range p.conns {
		if !mc.drainingAt.IsZero() {
			draining++
		}
	}
	p.mu.Unlock()
	if size != 2 {
		t.Fatalf("pool size = %d, want 2 after shrink", size)
	}
	if draining != 1 {
		t.Fatalf("draining conns = %d, want 1", draining)
	}
	p.refill() // 排水连接流数为 0，下一轮关闭
	p.mu.Lock()
	n := len(p.conns)
	p.mu.Unlock()
	if n != 2 {
		t.Fatalf("pool conns after drain close = %d, want 2", n)
	}
}

// 服务端压力大（延迟 EMA 超 2 秒）时不扩池。
func TestPoolAdaptiveNoGrowWhenServerSlow(t *testing.T) {
	pskHex := testPSKHex
	port := startStubV3(t, pskHex)
	cfg, err := LoadConfigWithServer(writeTestConfigPool(t, pskHex, port, 2, 2, 4, 60), "")
	if err != nil {
		t.Fatal(err)
	}
	p := literalPool(cfg, 2, 2, 4, cfg.PoolMaxAge())
	t.Cleanup(func() { closePoolConns(t, p) })
	p.refill() // 第 1 轮：补满 2 条（拨号延迟进 EMA，很小）
	// 填满之后再把 EMA 抬高，模拟服务端变慢；再等一个自适应 tick。
	p.mu.Lock()
	p.latEMA = 3 * time.Second
	p.mu.Unlock()
	p.noteWait()
	p.refill() // 第 2 轮：自适应看到等待信号，但服务端慢，不扩
	p.mu.Lock()
	size := p.size
	p.mu.Unlock()
	if size != 2 {
		t.Fatalf("pool size = %d, want 2 (must not grow when server slow)", size)
	}
}

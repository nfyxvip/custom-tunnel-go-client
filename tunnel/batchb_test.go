// Batch B 测试（v4.22）：流分类/连接分配/写队列分级/节点质量/
// 自动切换，含队头阻塞前后对比 harness（人工每连接带宽限制）。
package tunnel

import (
	"bufio"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// batchBConfig 手工构造带两个节点的 Config（不拨号）。
func batchBConfig() *Config {
	cfg := &Config{
		Servers: []Server{
			{Name: "lax1", Host: "lax1.example.com", Port: 8444},
			{Name: "sgun", Host: "sgun.example.com", Port: 8443},
		},
		PoolSize: 8, PoolMinSize: 4, PoolMaxSize: 16,
	}
	cfg.mu = &sync.RWMutex{}
	cfg.poolMu = &sync.Mutex{}
	cfg.active = &cfg.Servers[0]
	cfg.servers = []*Server{&cfg.Servers[0], &cfg.Servers[1]}
	cfg.health = newNodeHealth()
	return cfg
}

func batchBPool(cfg *Config, size, maxSize int, conns ...*MuxConn) *Pool {
	return &Pool{
		cfg: cfg, size: size, minSize: 1, maxSize: maxSize,
		conns: conns, stop: make(chan struct{}),
		refillDone: make(chan struct{}), closedCh: make(chan struct{}),
	}
}

// batchBConn 手工构造一条 MuxConn（无底层连接，pick/分类测试用）。
func batchBConn(cfg *Config, name string, streams int, bulkStreams int32) *MuxConn {
	mc := &MuxConn{
		serverName: name, cfg: cfg,
		streams:   make(map[uint32]*Stream),
		done:      make(chan struct{}),
		createdAt: time.Now(),
	}
	for i := 0; i < streams; i++ {
		id := uint32(i + 1)
		mc.streams[id] = &Stream{mc: mc, id: id, recv: make(chan []byte, 1),
			openDone: make(chan error, 1), done: make(chan struct{})}
	}
	mc.bulkStreams.Store(bulkStreams)
	return mc
}

func TestBatchBClassifyAndHostCache(t *testing.T) {
	cfg := batchBConfig()
	// 后缀预判。
	if got := cfg.classifyFlowAtOpen("rr1---sn.googlevideo.com"); got != flowClassBulk {
		t.Fatalf("googlevideo classify = %d, want bulk", got)
	}
	// v4.25：youtube.com 进内置预判表（SABR 分片走此域），
	// 建流即大流立即条带化。
	if got := cfg.classifyFlowAtOpen("www.youtube.com"); got != flowClassBulk {
		t.Fatalf("youtube classify = %d, want bulk (v4.25 builtin)", got)
	}
	if got := cfg.classifyFlowAtOpen("example.com"); got != flowClassInteractive {
		t.Fatalf("example classify = %d, want interactive", got)
	}
	// 动态分类：累计达到阈值（默认 1MiB）标记大流+bulk 连接，
	// 同 host 后续流预判大流。
	mc := batchBConn(cfg, "sgun", 0, 0)
	s := &Stream{mc: mc, id: 1, host: "cdn.example.net", openedAt: time.Now(),
		recv: make(chan []byte, 1), openDone: make(chan error, 1), done: make(chan struct{})}
	s.noteBytes(false, 600<<10)
	if s.bulk.Load() || mc.isBulkConn() {
		t.Fatal("600KiB should not classify as bulk yet")
	}
	s.noteBytes(false, 600<<10)
	if !s.bulk.Load() || !mc.isBulkConn() {
		t.Fatal("1.2MiB should classify as bulk and mark conn")
	}
	if got := cfg.classifyFlowAtOpen("cdn.example.net"); got != flowClassBulk {
		t.Fatal("host with confirmed bulk should be likely-bulk next time")
	}
	if cfg.FlowStats().ClassifiedBulk != 1 {
		t.Fatalf("classifiedBulk = %d, want 1", cfg.FlowStats().ClassifiedBulk)
	}
	s.unmarkBulkOnConn()
	if mc.isBulkConn() {
		t.Fatal("conn should be clean again after bulk stream ends")
	}
	// 关闭分配：不动态分类；域名预判仍保留（v4.25 条带预判
	// 与流分配开关独立，stripe_enabled 才是条带开关），但
	// pick 退回最少流数、不占 bulk 名额。
	off := false
	cfg.FlowAllocation = &off
	if got := cfg.classifyFlowAtOpen("rr1.googlevideo.com"); got != flowClassBulk {
		t.Fatal("allocation off should keep domain bulk prediction for striping")
	}
	s2 := &Stream{mc: mc, id: 2, host: "x.example.com", openedAt: time.Now(),
		recv: make(chan []byte, 1), openDone: make(chan error, 1), done: make(chan struct{})}
	s2.noteBytes(false, 5<<20)
	if s2.bulk.Load() {
		t.Fatal("allocation off should not classify")
	}
}

func TestBatchBPickAllocation(t *testing.T) {
	cfg := batchBConfig()
	// bulk 连接只有 1 条流（旧 pick 最爱），干净连接有 4 条小流。
	bulkConn := batchBConn(cfg, "sgun", 1, 1)
	cleanConn := batchBConn(cfg, "sgun", 4, 0)
	p := batchBPool(cfg, 8, 16, bulkConn, cleanConn)

	if got := p.pickForClass(nil, flowClassInteractive); got != cleanConn {
		t.Fatal("interactive flow must avoid bulk conn even though it has fewer streams")
	} else {
		got.releasePendingOpen()
	}
	if got := p.pickForClass(nil, flowClassBulk); got != bulkConn {
		t.Fatal("likely-bulk flow must join existing bulk conn, not pollute clean conn")
	} else {
		got.releasePendingOpen()
	}
	// 关闭分配：回到最少流数（bulk 连接）。
	off := false
	cfg.FlowAllocation = &off
	if got := p.pickForClass(nil, flowClassInteractive); got != bulkConn {
		t.Fatal("allocation off should restore least-load pick")
	} else {
		got.releasePendingOpen()
	}
	cfg.FlowAllocation = nil

	// bulk 连接达到软上限（4）且干净连接多于预留：预判大流
	// 新开一条 bulk 连接（落干净连接）。
	fullBulk := batchBConn(cfg, "sgun", 4, 4)
	clean1 := batchBConn(cfg, "sgun", 0, 0)
	clean2 := batchBConn(cfg, "sgun", 0, 0)
	clean3 := batchBConn(cfg, "sgun", 0, 0)
	p2 := batchBPool(cfg, 8, 16, fullBulk, clean1, clean2, clean3)
	if got := p2.pickForClass(nil, flowClassBulk); got == fullBulk || got == nil {
		t.Fatal("bulk at cap with spare clean conns should open new bulk conn")
	} else {
		got.releasePendingOpen()
	}
	// 干净连接只剩预留数（2）：hybrid 关闭时预判大流宁可超
	// 软上限也不动预留（v4.41 旧行为）。
	// v4.43 修复 B：hybrid 开启时 fullBulk 上已有 4 条真实
	// 大流（聚合期），新大流无非成员落点且池可扩 -> 返回
	// nil 扩池信号，不堆叠、不吃预留；allowStack 兜底才堆。
	p3 := batchBPool(cfg, 8, 16, fullBulk, clean1, clean2)
	if got := p3.pickForClass(nil, flowClassBulk); got != nil {
		t.Fatal("hybrid aggregate bulk with no spread target should signal pool grow (nil)")
	}
	if got := p3.pickForClassStack(nil, flowClassBulk, true); got != fullBulk {
		t.Fatal("allowStack fallback should stack on non-member bulk conn")
	} else {
		got.releasePendingOpen()
	}
	hybridOff := false
	cfg.HybridEnabled = &hybridOff
	if got := p3.pickForClass(nil, flowClassBulk); got != fullBulk {
		t.Fatal("hybrid off: bulk should exceed soft cap rather than take reserved clean conns")
	} else {
		got.releasePendingOpen()
	}
	cfg.HybridEnabled = nil
	// 全是 bulk 连接：交互流选大流最少的那条。
	b1 := batchBConn(cfg, "sgun", 3, 3)
	b2 := batchBConn(cfg, "sgun", 1, 1)
	p4 := batchBPool(cfg, 8, 16, b1, b2)
	if got := p4.pickForClass(nil, flowClassInteractive); got != b2 {
		t.Fatal("interactive with no clean conn should pick least-bulk conn")
	} else {
		got.releasePendingOpen()
	}
}

func TestBatchBBumpSizeForClean(t *testing.T) {
	cfg := batchBConfig()
	b1 := batchBConn(cfg, "sgun", 1, 1)
	b2 := batchBConn(cfg, "sgun", 1, 1)
	p := batchBPool(cfg, 2, 4, b1, b2) // 满员、全 bulk、clean=0
	if !p.bumpSizeForClean() || p.size != 3 {
		t.Fatalf("bump = size %d, want grow to 3", p.size)
	}
	// 已达上限不扩。
	p.size, p.maxSize = 4, 4
	if p.bumpSizeForClean() {
		t.Fatal("must not grow beyond pool_max_size")
	}
	// 无大流不扩。
	c1 := batchBConn(cfg, "sgun", 0, 0)
	c2 := batchBConn(cfg, "sgun", 0, 0)
	p2 := batchBPool(cfg, 2, 4, c1, c2)
	if p2.bumpSizeForClean() {
		t.Fatal("must not grow when no bulk conn")
	}
}

func TestBatchBWriteQueuePriority(t *testing.T) {
	mk := func(id uint32, bulk bool) *writeRequest {
		return &writeRequest{typ: FrameData, streamID: id, bulk: bulk, done: make(chan error, 1)}
	}
	// 交互帧越过排队的大流帧。
	q := []*writeRequest{mk(1, true), mk(2, true), mk(3, false)}
	if idx, _ := pickWriteIndexClass(q, 0); idx != 2 {
		t.Fatalf("interactive should jump bulk queue, idx=%d", idx)
	}
	// 防饿死：连续 8 帧交互后先放大流。
	if idx, since := pickWriteIndexClass(q, writeBulkStarveLimit); idx != 0 || since != 0 {
		t.Fatalf("starvation guard: idx=%d since=%d, want bulk first", idx, since)
	}
	// 同流顺序不破：同流大流帧在前，交互帧（分类变化）不越过。
	q2 := []*writeRequest{mk(1, true), mk(1, false), mk(2, false)}
	if idx, _ := pickWriteIndexClass(q2, 0); idx != 2 {
		t.Fatalf("same-stream order: idx=%d, want other stream interactive", idx)
	}
	q3 := []*writeRequest{mk(1, true), mk(1, false)}
	if idx, _ := pickWriteIndexClass(q3, 0); idx != 0 {
		t.Fatalf("same-stream order: idx=%d, want earlier frame", idx)
	}
	// 控制帧仍最高优先。
	ctrl := &writeRequest{typ: FrameClose, streamID: 9, done: make(chan error, 1)}
	q4 := []*writeRequest{mk(1, false), ctrl}
	if idx, _ := pickWriteIndexClass(q4, 0); idx != 1 {
		t.Fatalf("control priority: idx=%d", idx)
	}
}

// --- 队头阻塞 harness：人工每连接带宽，量小流下行延迟 ---

// throttledFrameWriter 模拟服务端出站队列+链路带宽：帧按 FIFO
// 以 rateBytesPerSec 写出（分片写+sleep 限速）。
type throttledFrameWriter struct {
	conn  net.Conn
	queue chan []byte
	rate  int // bytes/sec
	done  chan struct{}
}

func newThrottledWriter(conn net.Conn, rate int) *throttledFrameWriter {
	w := &throttledFrameWriter{conn: conn, queue: make(chan []byte, 256), rate: rate, done: make(chan struct{})}
	go func() {
		defer close(w.done)
		for fr := range w.queue {
			time.Sleep(5 * time.Millisecond) // 基础链路延迟
			for len(fr) > 0 {
				n := 4096
				if n > len(fr) {
					n = len(fr)
				}
				if _, err := w.conn.Write(fr[:n]); err != nil {
					return
				}
				fr = fr[n:]
				time.Sleep(time.Duration(float64(n) / float64(w.rate) * float64(time.Second)))
			}
		}
	}()
	return w
}

// holScenario 跑一轮：connA 有 1 条大流（下行队列压了 bulkFrames
// 帧），connB 有 4 条空闲小流；新小流按 pick 落点，量其响应
// 帧到达延迟。allocation 开/关各一轮对比。
func holScenario(t *testing.T, allocation bool) time.Duration {
	t.Helper()
	cfg := batchBConfig()
	if !allocation {
		off := false
		cfg.FlowAllocation = &off
	}
	const rate = 512 << 10 // 每连接 512 KiB/s
	type side struct {
		mc     *MuxConn
		writer *throttledFrameWriter
		codec  *frameCodec
		pipe   net.Conn
	}
	mkSide := func(bulk bool, idleStreams int) *side {
		clientEnd, serverEnd := net.Pipe()
		key := make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			t.Fatal(err)
		}
		codec, err := newFrameCodec(key)
		if err != nil {
			t.Fatal(err)
		}
		tc := &TunnelConn{conn: clientEnd, br: bufio.NewReader(clientEnd),
			keyC2S: key, keyS2C: key, proto: 4, ServerName: "sgun", cfg: cfg}
		mc := &MuxConn{tc: tc, proto: 4, serverName: "sgun", cfg: cfg,
			streams: make(map[uint32]*Stream), done: make(chan struct{}),
			createdAt: time.Now(), readDone: make(chan struct{})}
		for i := 0; i < idleStreams; i++ {
			id := uint32(100 + i)
			mc.streams[id] = &Stream{mc: mc, id: id, recv: make(chan []byte, 64),
				openDone: make(chan error, 1), done: make(chan struct{})}
		}
		if bulk {
			s := &Stream{mc: mc, id: 1, host: "cdn.example.net", openedAt: time.Now(),
				recv: make(chan []byte, 64), openDone: make(chan error, 1), done: make(chan struct{})}
			s.bulk.Store(true)
			mc.streams[1] = s
			mc.bulkStreams.Store(1)
		}
		go mc.readLoop()
		return &side{mc: mc, writer: newThrottledWriter(serverEnd, rate), codec: codec, pipe: serverEnd}
	}
	a := mkSide(true, 0)  // 1 条大流
	b := mkSide(false, 4) // 4 条空闲小流（干净）
	defer func() {
		for _, sd := range []*side{a, b} {
			close(sd.writer.queue)
			sd.pipe.Close()
			sd.mc.Close()
		}
	}()
	p := batchBPool(cfg, 8, 16, a.mc, b.mc)
	picked := p.pickForClass(nil, flowClassInteractive)
	if picked == nil {
		t.Fatal("pick returned nil")
	}
	picked.releasePendingOpen()
	// 小流落到 picked 连接。
	small := &Stream{mc: picked, id: 7, host: "api.example.com", openedAt: time.Now(),
		recv: make(chan []byte, 64), openDone: make(chan error, 1), done: make(chan struct{})}
	picked.mu.Lock()
	picked.streams[7] = small
	picked.mu.Unlock()
	// 大流下行队列压 32 帧 × 16KiB = 512KiB（512KiB/s 下约 1 秒）。
	bulkBody := make([]byte, RelayChunk)
	for i := 0; i < 32; i++ {
		fr, err := a.codec.buildMuxV4(FrameData, 1, bulkBody)
		if err != nil {
			t.Fatal(err)
		}
		a.writer.queue <- fr
	}
	// 小流响应帧入队到它所在连接的出站队列。
	var pickedSide *side
	if picked == a.mc {
		pickedSide = a
	} else {
		pickedSide = b
	}
	fr, err := pickedSide.codec.buildMuxV4(FrameData, 7, []byte("pong"))
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	pickedSide.writer.queue <- fr
	buf := make([]byte, 4)
	if _, err := io.ReadFull(small, buf); err != nil {
		t.Fatalf("read small response: %v", err)
	}
	if string(buf) != "pong" {
		t.Fatalf("small response = %q", buf)
	}
	return time.Since(start)
}

func TestBatchBHOLImprovement(t *testing.T) {
	off := holScenario(t, false)
	on := holScenario(t, true)
	t.Logf("small-flow downlink latency under bulk load (512KiB queued @512KiB/s per conn): allocation OFF=%v ON=%v", off, on)
	if off < 500*time.Millisecond {
		t.Fatalf("OFF latency %v unexpectedly low; harness not creating HOL", off)
	}
	if on > off/3 {
		t.Fatalf("ON latency %v not < OFF/3 (%v)", on, off/3)
	}
}

// --- 节点质量 ---

func seedQuality(cfg *Config, name string, q *nodeQuality) {
	qs := cfg.ensureQuality()
	qs.mu.Lock()
	q.lastDecay = time.Now()
	if q.bulkRateMbpsEWMA > 0 && q.lastThroughputAt.IsZero() {
		q.lastThroughputAt = time.Now() // v4.24：种子吞吐视为刚测的
	}
	qs.nodes[name] = q
	qs.mu.Unlock()
}

func TestBatchBNodeQualityScoring(t *testing.T) {
	cfg := batchBConfig()
	// lax1 式丢包路径：拨号能通但握手慢、坏帧多、大流吞吐塌陷。
	seedQuality(cfg, "lax1", &nodeQuality{
		dialOK: 20, dialFail: 2, handshakeMsEWMA: 900, handshakeSamples: 20,
		openOK: 100, openMsEWMA: 800, openSamples: 100,
		badFrames: 40, bytesDown: 20e6, connDeaths: 2,
		bulkRateMbpsEWMA: 8, bulkRateSamples: 3,
	})
	seedQuality(cfg, "sgun", &nodeQuality{
		dialOK: 20, handshakeMsEWMA: 120, handshakeSamples: 20,
		openOK: 100, openMsEWMA: 150, openSamples: 100,
		bytesDown: 50e6, bulkRateMbpsEWMA: 160, bulkRateSamples: 3,
	})
	stats := cfg.NodeQualityStats()
	var lax, sgun *NodeQualityStat
	for i := range stats {
		switch stats[i].Name {
		case "lax1":
			lax = &stats[i]
		case "sgun":
			sgun = &stats[i]
		}
	}
	t.Logf("lax1 score=%d reasons=%v; sgun score=%d", lax.Score, lax.Reasons, sgun.Score)
	if !lax.Bad || lax.Score >= qualityBadScore {
		t.Fatalf("lossy node should be flagged bad, score=%d", lax.Score)
	}
	joined := strings.Join(lax.Reasons, " ")
	if !strings.Contains(joined, "坏帧") || !strings.Contains(joined, "吞吐") {
		t.Fatalf("reasons should mention bad frames and throughput: %v", lax.Reasons)
	}
	if sgun.Bad || sgun.Score < 85 {
		t.Fatalf("healthy node score=%d, want >=85", sgun.Score)
	}
	// 样本不足不下结论。
	cfg2 := batchBConfig()
	if st := cfg2.NodeQualityStats()[0]; st.Score != -1 || st.Bad {
		t.Fatalf("no samples: score=%d bad=%v, want -1/false", st.Score, st.Bad)
	}
}

func TestBatchBAutoSwitch(t *testing.T) {
	cfg := batchBConfig()
	cfg.NodeQualityAutoSwitch = true
	seedQuality(cfg, "lax1", &nodeQuality{
		dialOK: 10, dialFail: 10, handshakeMsEWMA: 1500, handshakeSamples: 10,
		openOK: 20, openOtherFail: 10, badFrames: 30, bytesDown: 5e6,
	})
	seedQuality(cfg, "sgun", &nodeQuality{
		dialOK: 20, handshakeMsEWMA: 100, handshakeSamples: 20,
		openOK: 100, openMsEWMA: 120, openSamples: 100,
	})
	now := time.Now()
	// 第一周期只记 pending，不切（持续性）。
	if cfg.evaluateAutoSwitch(now) {
		t.Fatal("first evaluation should not switch (needs 2 consecutive)")
	}
	if cfg.ActiveServerName() != "lax1" {
		t.Fatal("active changed too early")
	}
	// 第二周期切。
	if !cfg.evaluateAutoSwitch(now.Add(30 * time.Second)) {
		t.Fatal("second consecutive evaluation should switch")
	}
	if cfg.ActiveServerName() != "sgun" {
		t.Fatalf("active = %s, want sgun", cfg.ActiveServerName())
	}
	// 冷却期内不切回（哪怕 sgun 变差、lax1 变好）。
	seedQuality(cfg, "sgun", &nodeQuality{dialOK: 5, dialFail: 15, openOK: 10, openOtherFail: 10})
	seedQuality(cfg, "lax1", &nodeQuality{dialOK: 20, handshakeMsEWMA: 100, handshakeSamples: 20, openOK: 100})
	if cfg.evaluateAutoSwitch(now.Add(time.Minute)) || cfg.evaluateAutoSwitch(now.Add(2*time.Minute)) {
		t.Fatal("cooldown should block switch-back (no flapping)")
	}
	// 手动切节点暂停自动切换。
	cfg2 := batchBConfig()
	cfg2.NodeQualityAutoSwitch = true
	seedQuality(cfg2, "lax1", &nodeQuality{dialOK: 5, dialFail: 15, openOK: 10, openOtherFail: 10})
	seedQuality(cfg2, "sgun", &nodeQuality{dialOK: 20, handshakeMsEWMA: 100, handshakeSamples: 20, openOK: 100})
	if err := cfg2.SetActiveServer("lax1"); err != nil { // 手动选 lax1（已是当前也算手动确认）
		t.Fatal(err)
	}
	// SetActiveServer 同节点早返回不记暂停；先切走再切回模拟手动选择。
	if err := cfg2.SetActiveServer("sgun"); err != nil {
		t.Fatal(err)
	}
	if err := cfg2.SetActiveServer("lax1"); err != nil {
		t.Fatal(err)
	}
	if cfg2.evaluateAutoSwitch(now) || cfg2.evaluateAutoSwitch(now.Add(30*time.Second)) {
		t.Fatal("manual choice must pause auto-switch")
	}
	if cfg2.ActiveServerName() != "lax1" {
		t.Fatal("manual choice overridden by auto-switch")
	}
	// 当前节点还行（>=70）不切：迟滞。
	cfg3 := batchBConfig()
	cfg3.NodeQualityAutoSwitch = true
	seedQuality(cfg3, "lax1", &nodeQuality{dialOK: 20, handshakeMsEWMA: 400, handshakeSamples: 20, openOK: 100, openMsEWMA: 300, openSamples: 100})
	seedQuality(cfg3, "sgun", &nodeQuality{dialOK: 20, handshakeMsEWMA: 80, handshakeSamples: 20, openOK: 100})
	cfg3.evaluateAutoSwitch(now)
	if cfg3.evaluateAutoSwitch(now.Add(30 * time.Second)) {
		t.Fatal("should not switch away from a decent active node")
	}
	// 默认关：不评估不切。
	cfg4 := batchBConfig()
	seedQuality(cfg4, "lax1", &nodeQuality{dialFail: 20})
	seedQuality(cfg4, "sgun", &nodeQuality{dialOK: 20, openOK: 100})
	if cfg4.evaluateAutoSwitch(now) {
		t.Fatal("auto-switch off by default must not switch")
	}
}

func TestBatchBConfigValidationAndDefaults(t *testing.T) {
	// 旧配置（无 Batch B 字段）：分配开、自动切换关。
	cfg, err := LoadConfig(writeBatchAConfig(t, batchAServersYAML))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.FlowAllocationEnabled() || cfg.NodeQualityAutoSwitch {
		t.Fatal("defaults: flow allocation on, auto-switch off")
	}
	if cfg.bulkThresholdBytes() != 1<<20 || cfg.bulkMaxStreamsPerConn() != 4 {
		t.Fatal("default bulk threshold/cap wrong")
	}
	// 非法值报错。
	for _, extra := range []string{
		"bulk_threshold_kb: 10\n",
		"bulk_max_streams_per_conn: 99\n",
		"interactive_reserve_conns: 99\n",
		"node_quality_margin: 2\n",
		"node_quality_check_sec: 5\n",
		"bulk_host_suffixes: [\"bad suffix\"]\n",
	} {
		if _, err := LoadConfig(writeBatchAConfig(t, batchAServersYAML+extra)); err == nil {
			t.Fatalf("config %q should fail validation", extra)
		}
	}
	// 合法新字段加载。
	cfg, err = LoadConfig(writeBatchAConfig(t, batchAServersYAML+
		"flow_allocation: false\nbulk_threshold_kb: 512\nnode_quality_auto_switch: true\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.FlowAllocationEnabled() || !cfg.NodeQualityAutoSwitch || cfg.bulkThresholdBytes() != 512<<10 {
		t.Fatal("new fields not applied")
	}
}

// TestIntegrationBatchBAllocation 真实服务端：大流分类后，
// 下一条交互流落到另一条干净连接。
func TestIntegrationBatchBAllocation(t *testing.T) {
	cfg := startRealServer(t, "")
	// 大流量目标：连上就发 2MiB。
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				chunk := make([]byte, 64<<10)
				for i := 0; i < 32; i++ {
					if _, err := c.Write(chunk); err != nil {
						break
					}
				}
				// 保持连接打开（大流仍在），等客户端关。
				_, _ = io.Copy(io.Discard, c)
				c.Close()
			}()
		}
	}()
	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	var bulkPort int
	fmt.Sscanf(portStr, "%d", &bulkPort)

	bulkConn, err := DialStream(cfg, "127.0.0.1", bulkPort)
	if err != nil {
		t.Fatal(err)
	}
	defer bulkConn.Close()
	if _, err := io.CopyN(io.Discard, bulkConn, 2<<20); err != nil {
		t.Fatalf("read bulk: %v", err)
	}
	bulkStream, ok := bulkConn.(*Stream)
	if !ok {
		t.Fatalf("bulk conn type %T, want *Stream (mux)", bulkConn)
	}
	if !bulkStream.bulk.Load() {
		t.Fatal("2MiB stream should be classified bulk")
	}
	// 交互流（echo）应落到另一条干净连接。
	// 注意：echo 目标不能与大流同 host，否则按同 host 历史
	// 被预判大流、正确地归位到 bulk 连接。
	_, echoPort := startEchoServer(t)
	smallConn, err := DialStream(cfg, "localhost", echoPort)
	if err != nil {
		t.Fatal(err)
	}
	defer smallConn.Close()
	smallStream, ok := smallConn.(*Stream)
	if !ok {
		t.Fatalf("small conn type %T, want *Stream", smallConn)
	}
	if smallStream.mc == bulkStream.mc {
		t.Fatal("interactive stream landed on bulk conn")
	}
	echoRoundTrip(t, smallConn, "ping")
	if st := cfg.FlowStats(); st.ClassifiedBulk < 1 || st.InteractiveClean < 1 {
		t.Fatalf("flow stats = %+v", st)
	}
	// 节点质量已记录拨号/建流。
	if q := cfg.NodeQualityStats()[0]; q.DialOK < 1 || q.OpenMs <= 0 {
		t.Fatalf("node quality not recorded: %+v", q)
	}
}

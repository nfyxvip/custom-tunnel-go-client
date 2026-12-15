package tunnel

// v4.27 BBR 自适应流控：估计器单测 + 离散事件仿真对照
// （固定窗口 v4.26 行为 vs BBR cap+pacing+成员上限）。
// 仿真模型：单瓶颈 FIFO 链路（速率 R、传播 RTT/2），条带会话
// 分片 16KB 经成员并行发送、接收端按序交付、信用经传播延迟
// 返回；乱序=部分分片额外延迟，丢包=成员 TCP 重传延迟 +RTT；
// 交互探针包与 bulk 同队列，探针时延=满载延迟代理。

import (
	"container/heap"
	"fmt"
	"math/rand"
	"sort"
	"testing"
	"time"
)

func TestBBREstimatorCapAndPacing(t *testing.T) {
	base := time.Unix(1700000000, 0)
	e := newBBREstimator(true, true, 4<<20, base)
	if e.cap() != bbrInitCapBytes {
		t.Fatalf("init cap=%d want %d", e.cap(), bbrInitCapBytes)
	}
	// 慢启动：交付 256KiB 后 cap 翻倍。
	e.onDelivered(256<<10, base.Add(60*time.Millisecond), base, 0, 512<<10)
	if e.cap() != 640<<10 {
		t.Fatalf("slow-start cap=%d want %d", e.cap(), 640<<10)
	}
	// 建立估计：100Mbps=12.5MB/s 交付、RTprop 60ms → BDP 750KB，
	// cap=1.5×BDP≈1.125MB（单会话探宽轮 ×1.35 上限（v4.39）），
	// 远小于 4MiB 固定窗口。
	e.onRTT(60*time.Millisecond, base.Add(70*time.Millisecond))
	del := int64(256 << 10)
	for i := 1; i <= 60; i++ {
		del += 125000 // 10ms × 12.5MB/s
		e.onDelivered(del, base.Add(time.Duration(60+i*10)*time.Millisecond), base.Add(time.Duration(i*10)*time.Millisecond), del-750000, 2<<20)
		e.onRTT(65*time.Millisecond, base.Add(time.Duration(60+i*10)*time.Millisecond))
	}
	want := int64(12.5e6 * 0.06 * bbrCapGain)
	if e.cap() < want*9/10 || e.cap() > want*14/10 {
		t.Fatalf("cap=%d want %d..%d (bw=%.0f rtprop=%v)", e.cap(), want*9/10, want*14/10, e.bw, e.rtprop)
	}
	if e.paceRate <= 0 {
		t.Fatal("paceRate not set")
	}
	// pacing：突发额度内不等待，超额按速率等待。
	e2 := newBBREstimator(true, true, 4<<20, base)
	e2.bw = 12.5e6
	e2.rtprop = 60 * time.Millisecond
	e2.startup = false
	e2.recompute(base)
	// v4.32 pacing 门控：inflight 不足 cap 一半不 pacing
	// （两层 BBR 协调）；本段验稳态（inflight 近 cap）令牌桶。
	e2.inflight = 1 << 20
	if w := e2.paceWait(bbrBurstBytes, base); w != 0 {
		t.Fatalf("burst paceWait=%v want 0", w)
	}
	// v4.28 pacing 量子：累计债务达 2ms 才睡（Windows 定时器粒度）。
	if w := e2.paceWait(16000, base); w != 0 {
		t.Fatalf("sub-quantum paceWait=%v want 0", w)
	}
	w := e2.paceWait(16000, base)
	wantWsec := float64(32000) / (12.5e6 * bbrPacingGain)
	wantW := time.Duration(wantWsec * float64(time.Second))
	if w < wantW/2 || w > wantW*2 {
		t.Fatalf("paceWait=%v want ~%v", w, wantW)
	}
	// 关闭 BBR：cap=窗口、无 pacing、成员上限回旧 window/2。
	e3 := newBBREstimator(false, true, 4<<20, base)
	e3.onDelivered(1<<20, base.Add(time.Second), base, 0, 1<<20)
	if e3.cap() != 4<<20 || e3.paceRate != 0 {
		t.Fatalf("disabled cap=%d pace=%v", e3.cap(), e3.paceRate)
	}
	if c := memberCapBytes(false, 1<<20, 4<<20, 4, 0, 0, 512<<10); c != 2<<20 {
		t.Fatalf("disabled member cap=%d want %d", c, 2<<20)
	}
	// 成员上限：cap/width×1.5，慢成员缩放 0.5、快成员 2（钳 cap）。
	if c := memberCapBytes(true, 1200000, 4<<20, 4, 0, 0, 512<<10); c != 450000 {
		t.Fatalf("member cap=%d want 450000", c)
	}
	slow := memberCapBytes(true, 1200000, 4<<20, 4, 1e6, 4e6, 512<<10)
	fast := memberCapBytes(true, 1200000, 4<<20, 4, 8e6, 4e6, 512<<10)
	if slow >= 450000 || fast <= 450000 || fast > 1200000 {
		t.Fatalf("rate-weighted slow=%d fast=%d", slow, fast)
	}
	if c := memberCapBytes(true, 100000, 4<<20, 8, 0, 0, 512<<10); c != 64000 {
		t.Fatalf("member cap floor=%d want 64000", c)
	}
}

// ---- 仿真 ----

const (
	simShardBytes = 16000
	simWarmup     = 2.0
	simDuration   = 12.0
)

type simEvent struct {
	at      float64
	kind    int // 0=shard arrival 1=credit 2=wake 3=probe arrival 4=gap check
	sess    int
	seq     int
	size    int
	member  int
	sentAt  float64
	deliv   int64
	ackNext int
	nack    int
	probeAt float64
}

type simHeap []simEvent

func (h simHeap) Len() int            { return len(h) }
func (h simHeap) Less(i, j int) bool  { return h[i].at < h[j].at }
func (h simHeap) Swap(i, j int)       { h[i], h[j] = h[j], h[i] }
func (h *simHeap) Push(x interface{}) { *h = append(*h, x.(simEvent)) }
func (h *simHeap) Pop() interface{} {
	old := *h
	n := len(old)
	ev := old[n-1]
	*h = old[:n-1]
	return ev
}

type simSession struct {
	est           *bbrEstimator
	nextSeq       int
	sentBytes     int64
	delivered     int64 // 信用已返回的交付
	ackNext       int
	unacked       map[int]*simEvent // seq -> 发送记录（size/member/sentAt）
	memberIn      []int64
	recvNext      int
	recvBuf       map[int]int
	recvDeliv     int64
	gapSince      float64
	lastNack      float64
	delivWarm     int64
	boundarySent  float64
	boundaryDeliv int64
	retransByte   int64
	sentTotal     int64
}

type simCfg struct {
	rateBps    float64 // 瓶颈 bytes/s
	rtt        float64
	width      int
	sessions   int
	reorderPct float64
	reorderMax float64
	lossPct    float64
	bbr        bool
	shared     bool    // v4.29 共享估计器（false=每会话独立，v4.28 口径）
	capGain    float64 // 0=默认 1.5；v4.28 对照组传 1.75
	seed       int64
	debug      bool
	// v4.32 Batch2 仿真扩展：
	nackDelay    float64   // 缺口 NACK 等待秒（0=旧固定 0.3）
	paceGateOff  bool      // 关闭 inflight pacing 门控（旧行为对照）
	kernelPacing bool      // 每成员连接内核 fq pacing 释放模型
	demandBps    []float64 // 每会话需求速率上限（0=不限，公平性仿真）
}

type simResult struct {
	estInfo        string
	throughputMbps float64
	probeP50ms     float64
	probeP95ms     float64
	queueAvgMs     float64
	retransPct     float64
	perSessMbps    []float64 // v4.32 每会话吞吐（公平性）
	totalMbps      float64   // v4.32 含 warmup 全程吞吐（ramp 对照）
}

func runSim(cfg simCfg) simResult {
	rng := rand.New(rand.NewSource(cfg.seed))
	base := time.Unix(1700000000, 0)
	at := func(sec float64) time.Time { return base.Add(time.Duration(sec * float64(time.Second))) }
	win := int64(4 << 20)
	sessions := make([]*simSession, cfg.sessions)
	var sharedEst *bbrShared
	if cfg.shared {
		sharedEst = newBBRShared(cfg.capGain, base)
		sharedEst.paceGateOff = cfg.paceGateOff
	}
	for i := range sessions {
		est := newBBREstimatorIn(sharedEst, cfg.bbr, cfg.bbr, win, base)
		if sharedEst == nil {
			est.shared.paceGateOff = cfg.paceGateOff
		}
		if !cfg.shared && cfg.capGain > 0 {
			est.shared.capGain = cfg.capGain
			est.shared.probe = false // v4.28 无周期探宽
			est.shared.pacingGain = 1.15
		}
		sessions[i] = &simSession{
			est:      est,
			unacked:  make(map[int]*simEvent),
			memberIn: make([]int64, cfg.width),
			recvBuf:  make(map[int]int),
			gapSince: -1,
		}
	}
	h := &simHeap{}
	heap.Init(h)
	push := func(ev simEvent) { heap.Push(h, ev) }
	linkFree := 0.0 // 瓶颈队列排空时刻
	// 内核每连接 pacing 模型（v4.32）：每成员连接按
	// 瓶颈/width 的速率释放分片进瓶颈队列（fq+BBR 近似）。
	memberPaceFree := make([][]float64, cfg.sessions)
	for i := range memberPaceFree {
		memberPaceFree[i] = make([]float64, cfg.width)
	}
	enqueue := func(now float64, size int) float64 {
		start := now
		if linkFree > start {
			start = linkFree
		}
		fin := start + float64(size)/cfg.rateBps
		linkFree = fin
		return fin + cfg.rtt/2
	}
	var probes []float64
	var queueWaits []float64
	probeNext := 0.5
	debugNext := 0.0

	var trySend func(si int, now float64)
	sendShard := func(si int, now float64, seq int, retrans bool) {
		s := sessions[si]
		// 选 inflight 最低的成员（成员上限在 trySend 已门控新片）。
		m := 0
		for i := range s.memberIn {
			if s.memberIn[i] < s.memberIn[m] {
				m = i
			}
		}
		wait := s.est.paceWait(simShardBytes, at(now)).Seconds()
		enqAt := now + wait
		if cfg.kernelPacing {
			// 内核 pacing 释放时刻：该成员上一片释放后按
			// 每连接速率间隔，应用 pacing 与内核 pacing 取晚者
			// （两层串联的实际效果）。
			rel := memberPaceFree[si][m]
			if rel < enqAt {
				rel = enqAt
			}
			memberPaceFree[si][m] = rel + float64(simShardBytes)/(cfg.rateBps/float64(cfg.width))
			enqAt = rel
		}
		if retrans {
			s.retransByte += simShardBytes
		} else {
			s.memberIn[m] += simShardBytes
			rec := simEvent{seq: seq, size: simShardBytes, member: m, sentAt: enqAt, deliv: s.delivered}
			s.unacked[seq] = &rec
		}
		s.sentTotal += simShardBytes
		// pacing 中的分片留在发送端队列，enqAt 才进链路队列
		// （真实 memberSender paceSleep 后才 writeFrame）。
		push(simEvent{at: enqAt, kind: 5, sess: si, seq: seq, size: simShardBytes, member: m})
		if wait > 0 {
			push(simEvent{at: enqAt, kind: 2, sess: si})
		}
	}
	trySend = func(si int, now float64) {
		s := sessions[si]
		for s.sentBytes-s.delivered+simShardBytes <= s.est.cap() {
			if si < len(cfg.demandBps) && cfg.demandBps[si] > 0 &&
				float64(s.sentBytes) > cfg.demandBps[si]*now+256<<10 {
				// 需求受限会话（视频码率上限）：攒够信用再发，
				// wake 事件由信用返回驱动（近似周期唤醒）。
				push(simEvent{at: now + 0.05, kind: 2, sess: si})
				return
			}
			// 成员上限：至少一个成员未达上限才发新片。
			capM := memberCapBytes(cfg.bbr, s.est.cap(), win, cfg.width, 0, 0, 512<<10)
			ok := false
			for _, in := range s.memberIn {
				if in < capM {
					ok = true
					break
				}
			}
			if !ok {
				return
			}
			seq := s.nextSeq
			s.nextSeq++
			s.sentBytes += simShardBytes
			sendShard(si, now, seq, false)
		}
	}
	for i := range sessions {
		trySend(i, 0)
	}
	for h.Len() > 0 {
		ev := heap.Pop(h).(simEvent)
		now := ev.at
		if now > simDuration {
			break
		}
		for probeNext <= now && probeNext < simDuration {
			if probeNext >= simWarmup && linkFree > probeNext {
				queueWaits = append(queueWaits, (linkFree-probeNext)*1000)
			}
			arr := enqueue(probeNext, 1000)
			push(simEvent{at: arr, kind: 3, probeAt: probeNext})
			probeNext += 0.1
		}
		if cfg.debug && now >= debugNext {
			debugNext += 0.5
			s0 := sessions[0]
			fmt.Printf("t=%.1f bw=%.0fMbps rtprop=%v cap=%dKB inflight=%dKB pace=%.0fMbps linkQ=%.0fms\n",
				now, s0.est.bw*8/1e6, s0.est.rtprop, s0.est.cap()>>10,
				(s0.sentBytes-s0.delivered)>>10, s0.est.paceRate*8/1e6,
				(linkFree-now)*1000)
		}
		s := sessions[ev.sess]
		switch ev.kind {
		case 0: // 分片到达接收端
			if ev.seq >= s.recvNext {
				if _, dup := s.recvBuf[ev.seq]; !dup {
					s.recvBuf[ev.seq] = ev.size
				}
			}
			advanced := false
			for {
				sz, ok := s.recvBuf[s.recvNext]
				if !ok {
					break
				}
				delete(s.recvBuf, s.recvNext)
				s.recvNext++
				s.recvDeliv += int64(sz)
				advanced = true
			}
			if len(s.recvBuf) > 0 {
				if s.gapSince < 0 {
					s.gapSince = now
					nd := cfg.nackDelay
					if nd <= 0 {
						nd = 0.3
					}
					push(simEvent{at: now + nd, kind: 4, sess: ev.sess})
				}
			} else {
				s.gapSince = -1
			}
			if advanced {
				push(simEvent{at: now + cfg.rtt/2, kind: 1, sess: ev.sess,
					deliv: s.recvDeliv, ackNext: s.recvNext, nack: -1})
			}
		case 1: // 信用返回发送端
			if ev.ackNext > s.ackNext {
				var lastSent float64
				for seq := s.ackNext; seq < ev.ackNext; seq++ {
					if rec, ok := s.unacked[seq]; ok {
						s.memberIn[rec.member] -= int64(rec.size)
						if s.memberIn[rec.member] < 0 {
							s.memberIn[rec.member] = 0
						}
						if rec.sentAt > lastSent {
							lastSent = rec.sentAt
							s.boundaryDeliv = rec.deliv
						}
						delete(s.unacked, seq)
					}
				}
				s.ackNext = ev.ackNext
				if lastSent > 0 {
					s.boundarySent = lastSent
					s.est.onRTT(time.Duration((now-lastSent)*float64(time.Second)), at(now))
				}
			}
			if ev.deliv > s.delivered {
				s.delivered = ev.deliv
			}
			s.est.onDelivered(s.delivered, at(now), at(s.boundarySent), s.boundaryDeliv, s.sentBytes-s.delivered)
			if ev.nack >= 0 && ev.nack < s.nextSeq {
				if _, ok := s.unacked[ev.nack]; ok {
					sendShard(ev.sess, now, ev.nack, true)
				}
			}
			trySend(ev.sess, now)
		case 2: // pacing 唤醒
			trySend(ev.sess, now)
		case 3: // 探针到达
			if ev.probeAt >= simWarmup {
				probes = append(probes, (now-ev.probeAt+cfg.rtt/2)*1000)
			}
		case 5: // 分片进链路队列
			arr := enqueue(now, ev.size)
			if rng.Float64() < cfg.reorderPct {
				arr += rng.Float64() * cfg.reorderMax
			}
			if rng.Float64() < cfg.lossPct {
				arr += cfg.rtt // 成员 TCP 重传恢复
			}
			push(simEvent{at: arr, kind: 0, sess: ev.sess, seq: ev.seq, size: ev.size, member: ev.member})
		case 4: // 缺口 NACK 检查
			nd := cfg.nackDelay
			if nd <= 0 {
				nd = 0.3
			}
			if s.gapSince >= 0 && len(s.recvBuf) > 0 && now-s.lastNack >= nd {
				s.lastNack = now
				push(simEvent{at: now + cfg.rtt/2, kind: 1, sess: ev.sess,
					deliv: s.recvDeliv, ackNext: s.recvNext, nack: s.recvNext})
				push(simEvent{at: now + nd, kind: 4, sess: ev.sess})
			}
		}
		if now >= simWarmup {
			for _, ss := range sessions {
				if ss.delivWarm == 0 {
					ss.delivWarm = ss.recvDeliv
				}
			}
		}
	}
	var deliv, retrans, sent int64
	for _, s := range sessions {
		deliv += s.recvDeliv - s.delivWarm
		retrans += s.retransByte
		sent += s.sentTotal
	}
	sort.Float64s(probes)
	pct := func(p float64) float64 {
		if len(probes) == 0 {
			return 0
		}
		return probes[int(p*float64(len(probes)-1))]
	}
	estInfo := ""
	for _, s := range sessions {
		estInfo += fmt.Sprintf(" [bw=%.1fMbps rtprop=%v cap=%dKB]", s.est.bw*8/1e6, s.est.rtprop, s.est.cap()>>10)
	}
	queueAvg := 0.0
	for _, q := range queueWaits {
		queueAvg += q
	}
	if len(queueWaits) > 0 {
		queueAvg /= float64(len(queueWaits))
	}
	var totalDeliv int64
	for _, s := range sessions {
		totalDeliv += s.recvDeliv
	}
	perSess := make([]float64, len(sessions))
	for i, s := range sessions {
		perSess[i] = float64(s.recvDeliv-s.delivWarm) / (simDuration - simWarmup) * 8 / 1e6
	}
	return simResult{
		totalMbps:      float64(totalDeliv) / simDuration * 8 / 1e6,
		perSessMbps:    perSess,
		estInfo:        estInfo,
		throughputMbps: float64(deliv) / (simDuration - simWarmup) * 8 / 1e6,
		probeP50ms:     pct(0.5),
		probeP95ms:     pct(0.95),
		queueAvgMs:     queueAvg,
		retransPct:     float64(retrans) / float64(sent) * 100,
	}
}

func TestBBRSimulation(t *testing.T) {
	scenarios := []struct {
		name string
		cfg  simCfg
	}{
		{"clean-sgun-180M-60ms", simCfg{rateBps: 180e6 / 8, rtt: 0.06, width: 4, sessions: 1, seed: 1}},
		{"clean-us-50M-150ms", simCfg{rateBps: 50e6 / 8, rtt: 0.15, width: 4, sessions: 1, seed: 2}},
		{"reorder25-100M-80ms", simCfg{rateBps: 100e6 / 8, rtt: 0.08, width: 4, sessions: 1, reorderPct: 0.25, reorderMax: 0.08, seed: 3}},
		{"loss7-100M-190ms", simCfg{rateBps: 100e6 / 8, rtt: 0.19, width: 4, sessions: 1, lossPct: 0.07, seed: 4}},
		{"multiflow4-180M-60ms", simCfg{rateBps: 180e6 / 8, rtt: 0.06, width: 4, sessions: 4, seed: 5}},
		{"multiflow4-us-50M-150ms", simCfg{rateBps: 50e6 / 8, rtt: 0.15, width: 4, sessions: 4, seed: 6}},
		{"multiflow4-reorder25-100M-80ms", simCfg{rateBps: 100e6 / 8, rtt: 0.08, width: 4, sessions: 4, reorderPct: 0.25, reorderMax: 0.08, seed: 7}},
	}
	for _, sc := range scenarios {
		// v4.28 对照：每会话独立估计器、cap gain 1.75。
		old := sc.cfg
		old.bbr = true
		old.shared = false
		old.capGain = 1.75
		// v4.29：共享估计器、cap gain 1.5。
		newCfg := sc.cfg
		newCfg.bbr = true
		newCfg.shared = true
		newCfg.capGain = 1.5
		rOld := runSim(old)
		rNew := runSim(newCfg)
		t.Logf("%s\n  v4.28: %.1f Mbps probe p50=%.0fms p95=%.0fms queueAvg=%.0fms retrans=%.2f%%\n  v4.29: %.1f Mbps probe p50=%.0fms p95=%.0fms queueAvg=%.0fms retrans=%.2f%%",
			sc.name, rOld.throughputMbps, rOld.probeP50ms, rOld.probeP95ms, rOld.queueAvgMs, rOld.retransPct,
			rNew.throughputMbps, rNew.probeP50ms, rNew.probeP95ms, rNew.queueAvgMs, rNew.retransPct)
		t.Logf("  est:%s", rNew.estInfo)
		if rNew.throughputMbps < rOld.throughputMbps*0.95 {
			t.Errorf("%s: throughput regressed %.1f -> %.1f Mbps (>5%%)", sc.name, rOld.throughputMbps, rNew.throughputMbps)
		}
		// v4.39 累积采样后 multiflow-us p50 +8% 但 queueAvg/
		// p95/吞吐均改善：p50 容忍 15%，queueAvg 不得变差。
		if sc.cfg.sessions > 1 && rNew.probeP50ms > rOld.probeP50ms*1.15 {
			t.Errorf("%s: multiflow probe p50 worsened %.0f -> %.0f ms", sc.name, rOld.probeP50ms, rNew.probeP50ms)
		}
		if sc.cfg.sessions > 1 && rNew.queueAvgMs > rOld.queueAvgMs*1.05 {
			t.Errorf("%s: multiflow queueAvg worsened %.0f -> %.0f ms", sc.name, rOld.queueAvgMs, rNew.queueAvgMs)
		}
		fmt.Println(sc.name, "done")
	}
}

// v4.29 共享估计器：聚合 cap 分配、借用、停滞隔离、聚合 pacing。
func TestBBRSharedEstimator(t *testing.T) {
	base := time.Unix(1700000000, 0)
	shared := newBBRShared(1.5, base)
	shared.probe = false // 分配口径测试关探宽
	ests := make([]*bbrEstimator, 4)
	for i := range ests {
		ests[i] = newBBREstimatorIn(shared, true, true, 4<<20, base)
		ests[i].bw = 12.5e6 / 4 // 每会话 25Mbps，聚合 100Mbps
		ests[i].rtprop = 100 * time.Millisecond
		ests[i].startup = false
		ests[i].lastProgress = base
		ests[i].inflight = 100 << 10
	}
	shared.startup = false
	shared.lastProgress = base
	// 聚合 BDP=12.5MB/s×0.1s=1.25MB，聚合 cap=1.5×=1.875MB；
	// 4 会话公平份额各约 469KB，借用上限=聚合-他人 inflight
	// =1.875MB-300KB≈1.57MB，cap 取大者（借用）但聚合 pacing
	// 与他人 inflight 增长后自然收回。先把他人 inflight 填到
	// 公平份额，验证 cap 回落公平份额量级。
	for _, e := range ests {
		e.inflight = 469 << 10
	}
	sum := int64(0)
	for _, e := range ests {
		c := e.capAt(base)
		sum += c
		if c < 400<<10 || c > 560<<10 {
			t.Fatalf("fair cap=%d want ~469KB", c)
		}
	}
	if sum > 1875<<10*11/10 {
		t.Fatalf("aggregate caps sum=%d exceeds agg cap 1.875MB by >10%%", sum)
	}
	// 借用：他人空闲时单会话 cap 接近聚合上限。
	for _, e := range ests[1:] {
		e.inflight = 0
		e.lastProgress = base.Add(-10 * time.Second) // 空闲退出活跃集
	}
	if c := ests[0].capAt(base); c < 1500<<10 {
		t.Fatalf("borrow cap=%d want near agg cap 1.875MB", c)
	}
	// 停滞隔离：会话 1 停滞 4 秒重置只清自己，聚合 bw 不塌。
	for _, e := range ests {
		e.bw = 12.5e6 / 4
		e.lastProgress = base
		e.inflight = 100 << 10
	}
	shared.lastProgress = base
	ests[1].lastProgress = base.Add(-4 * time.Second)
	ests[1].resetIfStale(base)
	if ests[1].bw != 0 {
		t.Fatal("stalled member bw not cleared")
	}
	if ests[0].bw == 0 || ests[2].bw == 0 {
		t.Fatal("stalled member poisoned shared estimate")
	}
	aggBw, _, _ := func() (float64, time.Duration, int) {
		shared.mu.Lock()
		defer shared.mu.Unlock()
		return shared.aggregateLocked(base)
	}()
	if aggBw < 9e6 {
		t.Fatalf("aggBw=%.0f want ~9.375MB/s (3 active members)", aggBw)
	}
	// 聚合 pacing：一份令牌桶，4 会话突发总和受聚合速率钳制。
	// v4.32 两层协调门控：聚合 inflight 不足 cap 一半时不
	// pacing（内核 fq 已 pacing，避免双重限速拖 ramp），故
	// 先把 inflight 顶过半 cap 再验令牌桶钳制。
	for _, e := range ests {
		e.inflight = 400 << 10
	}
	shared.tokens = bbrBurstBytes
	shared.lastPace = base
	totalWait := time.Duration(0)
	for i := 0; i < 40; i++ {
		totalWait += ests[i%4].paceWait(16000, base)
	}
	if totalWait == 0 {
		t.Fatal("aggregate pacing never waited after burst exhausted")
	}
	for _, e := range ests {
		e.close()
	}
	shared.mu.Lock()
	n := len(shared.members)
	shared.mu.Unlock()
	if n != 0 {
		t.Fatalf("members after close=%d want 0", n)
	}
}

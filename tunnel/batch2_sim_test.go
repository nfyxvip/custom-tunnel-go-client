package tunnel

// v4.32 审计 Batch2 仿真：两层 BBR 协调（内核每连接 pacing
// + 应用聚合 pacing 门控）、NACK 时序（RTprop 相对）、多会话
// 公平性（视频需求受限 vs 下载不限）、慢应用读者扩宽抑制。
// 断言取宽松界（防回归），具体数值打日志供汇报引用。

import (
	"testing"
	"time"
)

// 两层 BBR：内核 pacing 开启时，应用 pacing 门控（inflight
// 不足 cap 一半不 pacing）不应降低吞吐、探针延迟不显著变差。
func TestBatch2TwoLayerPacingSim(t *testing.T) {
	base := simCfg{rateBps: 50e6 / 8, rtt: 0.223, width: 4, sessions: 1,
		bbr: true, shared: true, seed: 42, kernelPacing: true}
	gate := runSim(base)
	off := base
	off.paceGateOff = true
	noGate := runSim(off)
	t.Logf("kernel-pacing gate-on:  %.1fMbps (incl-ramp %.1f) probeP50=%.0fms P95=%.0fms queueAvg=%.0fms retrans=%.2f%%",
		gate.throughputMbps, gate.totalMbps, gate.probeP50ms, gate.probeP95ms, gate.queueAvgMs, gate.retransPct)
	t.Logf("kernel-pacing gate-off: %.1fMbps (incl-ramp %.1f) probeP50=%.0fms P95=%.0fms queueAvg=%.0fms retrans=%.2f%%",
		noGate.throughputMbps, noGate.totalMbps, noGate.probeP50ms, noGate.probeP95ms, noGate.queueAvgMs, noGate.retransPct)
	if gate.throughputMbps < noGate.throughputMbps*0.92 {
		t.Fatalf("gate-on throughput %.1f < gate-off %.1f*0.92", gate.throughputMbps, noGate.throughputMbps)
	}
	if gate.probeP95ms > noGate.probeP95ms*1.5+50 {
		t.Fatalf("gate-on probeP95 %.0f much worse than gate-off %.0f", gate.probeP95ms, noGate.probeP95ms)
	}
	// 无内核 pacing 时门控同样不塌吞吐（应用 pacing 仍在
	// inflight 近 cap 时生效）。
	base.kernelPacing = false
	gate2 := runSim(base)
	off2 := base
	off2.paceGateOff = true
	noGate2 := runSim(off2)
	t.Logf("no-kernel gate-on:  %.1fMbps probeP95=%.0fms queueAvg=%.0fms", gate2.throughputMbps, gate2.probeP95ms, gate2.queueAvgMs)
	t.Logf("no-kernel gate-off: %.1fMbps probeP95=%.0fms queueAvg=%.0fms", noGate2.throughputMbps, noGate2.probeP95ms, noGate2.queueAvgMs)
	if gate2.throughputMbps < noGate2.throughputMbps*0.92 {
		t.Fatalf("no-kernel gate-on throughput %.1f < gate-off %.1f*0.92", gate2.throughputMbps, noGate2.throughputMbps)
	}
}

// NACK 时序：乱序路径下比较固定 300ms vs RTprop 相对
// max(300,1.5×RTprop)。RTprop 223ms→334ms；400ms→600ms。
func TestBatch2NackTimingSim(t *testing.T) {
	for _, rtt := range []float64{0.223, 0.4} {
		base := simCfg{rateBps: 100e6 / 8, rtt: rtt, width: 4, sessions: 1,
			bbr: true, shared: true, seed: 7, reorderPct: 0.25, reorderMax: 0.35}
		fixed := base
		fixed.nackDelay = 0.3
		rel := base
		rel.nackDelay = 1.5 * rtt
		if rel.nackDelay < 0.3 {
			rel.nackDelay = 0.3
		}
		if rel.nackDelay > 0.6 {
			rel.nackDelay = 0.6
		}
		rf := runSim(fixed)
		rr := runSim(rel)
		t.Logf("rtt=%.0fms fixed300: %.1fMbps retrans=%.2f%% probeP95=%.0fms | rtprop-rel %.0fms: %.1fMbps retrans=%.2f%% probeP95=%.0fms",
			rtt*1000, rf.throughputMbps, rf.retransPct, rf.probeP95ms,
			rel.nackDelay*1000, rr.throughputMbps, rr.retransPct, rr.probeP95ms)
		if rr.retransPct > rf.retransPct+0.5 {
			t.Fatalf("rtt=%.0f rtprop-rel retrans %.2f%% worse than fixed %.2f%%", rtt, rr.retransPct, rf.retransPct)
		}
		if rr.throughputMbps < rf.throughputMbps*0.9 {
			t.Fatalf("rtt=%.0f rtprop-rel throughput %.1f < fixed %.1f*0.9", rtt, rr.throughputMbps, rf.throughputMbps)
		}
	}
}

// 多会话公平性：视频会话需求 20Mbps + 下载会话不限，共享
// 估计器下视频应拿到接近需求的份额，下载吃剩余。
func TestBatch2FairnessSim(t *testing.T) {
	cfg := simCfg{rateBps: 100e6 / 8, rtt: 0.15, width: 4, sessions: 2,
		bbr: true, shared: true, seed: 3,
		demandBps: []float64{20e6 / 8, 0}}
	r := runSim(cfg)
	t.Logf("fairness: video=%.1fMbps download=%.1fMbps agg=%.1fMbps probeP95=%.0fms",
		r.perSessMbps[0], r.perSessMbps[1], r.throughputMbps, r.probeP95ms)
	if r.perSessMbps[0] < 14 {
		t.Fatalf("video session starved: %.1fMbps want >=14 of 20 demand", r.perSessMbps[0])
	}
	if r.throughputMbps < 70 {
		t.Fatalf("aggregate %.1fMbps too low for 100Mbps link", r.throughputMbps)
	}
}

// 慢应用读者仿真：交付队列持续积压时 adaptGrowDecision
// 永不扩宽；乱序队列压力时正常扩宽。逐轮模拟 20 轮采样。
func TestBatch2SlowAppReaderSim(t *testing.T) {
	// 慢读者：到达 5MB/s、应用读 1MB/s，交付积压每轮
	// (500ms) 净增 2MB，乱序队列小。
	delivery := int64(0)
	grows := 0
	for round := 0; round < 20; round++ {
		delivery += 2 << 20
		want, _, suppressed := adaptGrowDecision(64<<10, delivery, 1<<20, true, 0)
		if want {
			grows++
		}
		if round > 0 && !suppressed {
			t.Fatalf("round %d delivery=%d not suppressed", round, delivery)
		}
	}
	if grows != 0 {
		t.Fatalf("slow app reader grew %d times, want 0", grows)
	}
	// 乱序压力：乱序队列 512KiB、交付队列小 -> 扩宽。
	want, reason, suppressed := adaptGrowDecision(512<<10, 32<<10, 1<<20, false, 0)
	if !want || suppressed || reason != "reorder-queue" {
		t.Fatalf("reorder pressure want=%v reason=%s suppressed=%v", want, reason, suppressed)
	}
	// 网络压力（乱序队列接近 cap 但未超缺口阈值）。
	want, reason, _ = adaptGrowDecision(200<<10, 0, 300<<10, false, 0)
	if !want || reason != "queue-pressure" {
		t.Fatalf("queue pressure want=%v reason=%s", want, reason)
	}
	// rising 且交付积压低 -> 扩宽；交付积压高 -> 抑制。
	want, _, _ = adaptGrowDecision(0, 0, 1<<20, true, 0)
	if !want {
		t.Fatal("rising with low delivery should grow")
	}
	want, _, suppressed = adaptGrowDecision(0, 512<<10, 1<<20, true, 0)
	if want || !suppressed {
		t.Fatalf("rising with delivery backlog want=%v suppressed=%v", want, suppressed)
	}
	// 重传率过高不扩（乱序风暴防护不变）。
	want, _, _ = adaptGrowDecision(512<<10, 0, 1<<20, false, 0.2)
	if want {
		t.Fatal("high retx rate should not grow")
	}
}

// gapNackDelayLocked RTprop 相对口径单测。
func TestBatch2GapNackDelay(t *testing.T) {
	sess := &stripeSession{upEst: newBBREstimator(true, true, 4<<20, time.Now())}
	if d := sess.gapNackDelayLocked(); d != stripeGapNackAfter {
		t.Fatalf("no rtprop delay=%v want %v", d, stripeGapNackAfter)
	}
	// 仿真不支持 RTprop 相对放大（见 TestBatch2NackTimingSim
	// 数值），RTprop 大也不改变基础等待，只靠 EMA 自适应。
	sess.upEst.onRTT(400*time.Millisecond, time.Now())
	if d := sess.gapNackDelayLocked(); d != stripeGapNackAfter {
		t.Fatalf("rtprop400 delay=%v want %v (sim: no RTprop scaling)", d, stripeGapNackAfter)
	}
	sess2 := &stripeSession{upEst: newBBREstimator(true, true, 4<<20, time.Now())}
	// EMA 主导时仍放大到上限 1.2s。
	sess2.gapFillEMA = 800 * time.Millisecond
	if d := sess2.gapNackDelayLocked(); d != stripeGapNackMax {
		t.Fatalf("ema delay=%v want %v", d, stripeGapNackMax)
	}
}

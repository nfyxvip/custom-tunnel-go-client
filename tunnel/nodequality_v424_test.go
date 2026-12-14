// v4.24 节点质量评分重校准测试：速度优先、无吞吐估算、
// 聚合速率采样、自动切换选最快实测节点。
package tunnel

import (
	"strings"
	"sync"
	"testing"
	"time"
)

func v424Config(names ...string) *Config {
	cfg := &Config{PoolSize: 8, PoolMinSize: 4, PoolMaxSize: 16}
	for _, n := range names {
		cfg.Servers = append(cfg.Servers, Server{Name: n, Host: n + ".example.com", Port: 8443})
	}
	cfg.mu = &sync.RWMutex{}
	cfg.poolMu = &sync.Mutex{}
	cfg.active = &cfg.Servers[0]
	for i := range cfg.Servers {
		cfg.servers = append(cfg.servers, &cfg.Servers[i])
	}
	cfg.health = newNodeHealth()
	return cfg
}

func cleanQuality(handshakeMs, openMs, mbps float64) *nodeQuality {
	return &nodeQuality{
		dialOK: 20, handshakeMsEWMA: handshakeMs, handshakeSamples: 20,
		openOK: 100, openMsEWMA: openMs, openSamples: 100,
		bytesDown: 100e6, bulkRateMbpsEWMA: mbps, bulkRateSamples: 10,
	}
}

// 用户 2026-12-14 早晨真实数据：旧评分 lax1 95 / lsj33 95 /
// sanfo 77 / cloudcone 74，与 fast.com 下行 110/190/240/170
// 完全倒挂。新评分必须按速度排：sanfo > lsj33 > cloudcone > lax1。
func TestV424ScoreRanksByThroughput(t *testing.T) {
	cfg := v424Config("lax1", "lsj33", "sanfo", "cloudcone")
	seedQuality(cfg, "lax1", cleanQuality(500, 700, 110))
	seedQuality(cfg, "lsj33", cleanQuality(480, 680, 190))
	seedQuality(cfg, "sanfo", cleanQuality(500, 700, 240))
	seedQuality(cfg, "cloudcone", cleanQuality(900, 1100, 170))

	stats := cfg.NodeQualityStats()
	score := map[string]NodeQualityStat{}
	for _, st := range stats {
		score[st.Name] = st
		t.Logf("%s score=%d estimate=%v reasons=%v", st.Name, st.Score, st.Estimate, st.Reasons)
		if st.Estimate || !st.HasThroughput {
			t.Fatalf("%s should have measured throughput, estimate=%v", st.Name, st.Estimate)
		}
	}
	order := []string{"sanfo", "lsj33", "cloudcone", "lax1"}
	for i := 0; i+1 < len(order); i++ {
		if score[order[i]].Score <= score[order[i+1]].Score {
			t.Fatalf("ranking inverted: %s=%d should be > %s=%d",
				order[i], score[order[i]].Score, order[i+1], score[order[i+1]].Score)
		}
	}
	if !strings.Contains(strings.Join(score["sanfo"].Reasons, " "), "实测下行 ~240 Mbps") {
		t.Fatalf("reasons should show measured throughput: %v", score["sanfo"].Reasons)
	}
}

// 无吞吐数据 / 吞吐样本过期 → 估算分并明确标记，不冒充实测。
func TestV424EstimateWithoutThroughput(t *testing.T) {
	cfg := v424Config("lax1", "sgun")
	seedQuality(cfg, "lax1", cleanQuality(300, 400, 0)) // 从未测到吞吐
	stale := cleanQuality(300, 400, 200)
	stale.lastThroughputAt = time.Now().Add(-20 * time.Minute) // 过期
	seedQuality(cfg, "sgun", stale)

	for _, st := range cfg.NodeQualityStats() {
		if !st.Estimate || st.HasThroughput {
			t.Fatalf("%s: estimate=%v hasThroughput=%v, want estimate without throughput",
				st.Name, st.Estimate, st.HasThroughput)
		}
		if !strings.Contains(strings.Join(st.Reasons, " "), "无吞吐数据") {
			t.Fatalf("%s reasons should mark estimate: %v", st.Name, st.Reasons)
		}
		if st.Bad {
			t.Fatalf("%s estimate score must not flag bad", st.Name)
		}
	}
}

// 聚合采样：多连接下行字节汇总成节点总速率（fast.com 口径），
// 低需求小流量不记样本。
func TestV424AggregateThroughputSampler(t *testing.T) {
	cfg := v424Config("sanfo")
	seedQuality(cfg, "sanfo", cleanQuality(500, 700, 0))
	// 预置采样窗起点为 2 秒前，喂 60MiB 聚合下行 ≈ 251 Mbps。
	qs := cfg.ensureQuality()
	qs.mu.Lock()
	qs.nodes["sanfo"].rateWindowStart = time.Now().Add(-2 * time.Second)
	qs.mu.Unlock()
	cfg.noteNodeBytesDown("sanfo", 60<<20)
	st := cfg.NodeQualityStats()[0]
	if !st.HasThroughput || st.BulkRateMbps < 200 || st.BulkRateMbps > 300 {
		t.Fatalf("aggregate sample: has=%v rate=%.0f, want ~251 Mbps", st.HasThroughput, st.BulkRateMbps)
	}
	// 小流量（<2MiB/窗）不产生新样本：速率不变、样本时刻不刷新。
	before := st.BulkRateMbps
	qs.mu.Lock()
	qs.nodes["sanfo"].rateWindowStart = time.Now().Add(-2 * time.Second)
	qs.nodes["sanfo"].rateWindowBytes = 0
	qs.mu.Unlock()
	cfg.noteNodeBytesDown("sanfo", 1<<20)
	if got := cfg.NodeQualityStats()[0].BulkRateMbps; got != before {
		t.Fatalf("low-demand traffic polluted throughput: %.0f -> %.0f", before, got)
	}
}

// 自动切换：当前节点明显变差时，选实测吞吐最高的健康节点；
// 估算分再高也不与实测候选竞争。默认关、迟滞/冷却不变
// （Batch B 测试覆盖）。
func TestV424AutoSwitchPicksFastestMeasured(t *testing.T) {
	cfg := v424Config("lax1", "lsj33", "sanfo", "sgun")
	cfg.NodeQualityAutoSwitch = true
	degraded := cleanQuality(900, 1500, 15)
	degraded.dialFail, degraded.openOtherFail, degraded.badFrames = 10, 20, 30
	seedQuality(cfg, "lax1", degraded)
	seedQuality(cfg, "lsj33", cleanQuality(480, 680, 190))
	seedQuality(cfg, "sanfo", cleanQuality(500, 700, 240))
	seedQuality(cfg, "sgun", cleanQuality(200, 300, 0)) // 估算分最高但无吞吐数据

	now := time.Now()
	if cfg.evaluateAutoSwitch(now) {
		t.Fatal("first evaluation should only pend (hysteresis)")
	}
	if !cfg.evaluateAutoSwitch(now.Add(30 * time.Second)) {
		t.Fatal("second evaluation should switch")
	}
	if got := cfg.ActiveServerName(); got != "sanfo" {
		t.Fatalf("auto-switch picked %s, want sanfo (fastest measured)", got)
	}
}

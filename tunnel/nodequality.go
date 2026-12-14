// 自定义加密隧道 - Go 客户端：节点质量感知（Batch B，v4.22）
//
// 客户端能直接观测的每节点信号：
//   - 复用连接 / v2 单连接拨号成败与握手耗时（TCP+TLS+认证+READY）；
//   - 建流（OPEN→OPEN-ACK）成败与耗时，RESET 原因分布
//     （busy / target-failed / protocol 分开记：target-failed 多为
//     目标问题，只小权重计入，避免把死边缘算到节点头上）；
//   - 实测下行吞吐（v4.24 起为节点聚合速率：全部连接/流的
//     下行字节按 1 秒窗采样 EWMA，与 fast.com 这类多连接
//     测速同口径；旧版用单流完成速率且只在相对塌陷 <40%
//     时扣分，出现过慢节点 95 分、快节点 77 分的倒挂）；
//   - 坏帧数（下行解密失败帧）、连接意外死亡数、条带重传率；
//   - 上行写队列等待 EWMA（连接被压满/对端不读的信号）。
//
// 评分速度优先（v4.24）：吞吐 55 + 可靠性 25 + 延迟 10 +
// 稳定性 10。无近期吞吐数据（从未测到或 >15 分钟未更新）
// 时只按其余 45 分折算并标 estimate（估算），不冒充实测分。
// 计数带时间衰减（半衰期 10 分钟）：旧账慢慢淡出，节点恢复后
// 分数能自己涨回来，不需要重启。评分 0-100，样本不足时标
// insufficient 不下结论。控制台展示分数+构成原因，坏节点
// （分数 <60 或 down 标记中）直接标红。
//
// 自动切换（node_quality_auto_switch，默认关）：开启后后台周期
// 评估，只在当前节点明显变差、且有样本充足的候选节点分数高出
// 迟滞边距（默认 15 分）并持续两个评估周期时才切；两次自动
// 切换之间有冷却（默认 10 分钟）；用户在控制台/安卓手动切
// 节点后自动切换暂停（默认 30 分钟），手动选择永远优先。
// 规则指定节点不受自动切换影响（只切 active）。
package tunnel

import (
	"fmt"
	"log"
	"math"
	"sort"
	"sync"
	"time"
)

const (
	qualityDecayHalfLife = 10 * time.Minute
	// qualityMinSamples 拨号+建流样本低于此数不下结论。
	qualityMinSamples = 5.0
	// qualityBadScore 低于此分数标坏节点。
	qualityBadScore = 60
	// qualityGoodScore 自动切换候选至少要达到的分数。
	qualityGoodScore = 70
	// qualityThroughputFresh 吞吐样本保鲜期：超过此久没新样本
	// 视为无吞吐数据（估算分），旧测量不许钉住分数。
	qualityThroughputFresh = 15 * time.Minute
	// 聚合速率采样窗：至少 1 秒且窗内下行 >=2MiB（证明有
	// 真实下载需求，低需求时的低速率不算节点慢）才记样本；
	// 窗口拖过 5 秒（中间空闲）直接重置不记。
	qualityRateWindow    = time.Second
	qualityRateMinBytes  = 2 << 20
	qualityRateWindowMax = 5 * time.Second
)

// nodeQuality 单节点的衰减计数与 EWMA（由 qualityState.mu 保护）。
type nodeQuality struct {
	dialOK, dialFail   float64
	handshakeMsEWMA    float64
	handshakeSamples   float64
	openOK             float64
	openBusy           float64
	openTargetFail     float64
	openOtherFail      float64
	openMsEWMA         float64
	openSamples        float64
	bulkRateMbpsEWMA   float64 // 实测下行聚合吞吐 EWMA（Mbps）
	bulkRateSamples    float64
	lastThroughputAt   time.Time // 最近一次吞吐样本时刻（保鲜判定）
	rateWindowStart    time.Time // 聚合速率采样窗
	rateWindowBytes    int64
	singleFlowMbpsEWMA float64 // 单流完成速率（仅展示，不入分）
	singleFlowSamples  float64
	badFrames          float64
	bytesDown          float64
	connDeaths         float64
	stripeShards       float64 // 条带分片总数（衰减计数）
	stripeRetrans      float64 // 条带重传分片数（衰减计数）
	writeWaitMsEWMA    float64
	writeWaitSamples   float64
	lastDecay          time.Time
	lastDialFailReason string
}

// decayLocked 按半衰期衰减全部计数（调用方持 qualityState.mu）。
func (q *nodeQuality) decayLocked(now time.Time) {
	if q.lastDecay.IsZero() {
		q.lastDecay = now
		return
	}
	elapsed := now.Sub(q.lastDecay)
	if elapsed < time.Second {
		return // 热路径：1 秒内不重复算衰减（不更新 lastDecay，累计到下次）
	}
	q.lastDecay = now
	f := math.Pow(0.5, float64(elapsed)/float64(qualityDecayHalfLife))
	if f > 0.999 {
		return
	}
	q.dialOK *= f
	q.dialFail *= f
	q.handshakeSamples *= f
	q.openOK *= f
	q.openBusy *= f
	q.openTargetFail *= f
	q.openOtherFail *= f
	q.openSamples *= f
	q.bulkRateSamples *= f
	q.singleFlowSamples *= f
	q.badFrames *= f
	q.bytesDown *= f
	q.connDeaths *= f
	q.stripeShards *= f
	q.stripeRetrans *= f
	q.writeWaitSamples *= f
}

func ewma(old, sample, samples float64) float64 {
	if samples <= 1 || old == 0 {
		return sample
	}
	// alpha 0.25：近样本权重高，但单次抖动不翻盘。
	return old*0.75 + sample*0.25
}

// qualityState 全部节点质量 + 自动切换状态（挂在 Config 上）。
type qualityState struct {
	mu    sync.Mutex
	nodes map[string]*nodeQuality

	// 自动切换状态机。
	monitorOnce    sync.Once
	stopMonitor    chan struct{}
	manualPauseTo  time.Time // 手动切节点后暂停自动切换到此时刻
	lastAutoSwitch time.Time
	pendingNode    string // 连续评估中胜出的候选
	pendingCount   int
	lastSwitchLog  string // 最近一次自动切换说明（控制台展示）
	autoSwitches   int64
}

func (c *Config) ensureQuality() *qualityState {
	if c.quality != nil {
		return c.quality
	}
	if c.poolMu == nil {
		c.quality = &qualityState{nodes: make(map[string]*nodeQuality)}
		return c.quality
	}
	c.poolMu.Lock()
	defer c.poolMu.Unlock()
	if c.quality == nil {
		c.quality = &qualityState{nodes: make(map[string]*nodeQuality)}
	}
	return c.quality
}

// nodeQ 取（或建）节点质量记录并先做衰减（调用方持 qs.mu）。
func (qs *qualityState) nodeQLocked(name string, now time.Time) *nodeQuality {
	q := qs.nodes[name]
	if q == nil {
		q = &nodeQuality{lastDecay: now}
		qs.nodes[name] = q
	}
	q.decayLocked(now)
	return q
}

func (c *Config) qualityNote(name string, fn func(q *nodeQuality)) {
	if c == nil || name == "" {
		return
	}
	qs := c.ensureQuality()
	qs.mu.Lock()
	fn(qs.nodeQLocked(name, time.Now()))
	qs.mu.Unlock()
}

// noteNodeDialResult 拨号（复用连接或 v2 单连接）结果与握手耗时。
func (c *Config) noteNodeDialResult(name string, ok bool, handshake time.Duration, cause error) {
	c.qualityNote(name, func(q *nodeQuality) {
		if ok {
			q.dialOK++
			if handshake > 0 {
				q.handshakeSamples++
				q.handshakeMsEWMA = ewma(q.handshakeMsEWMA, float64(handshake)/float64(time.Millisecond), q.handshakeSamples)
			}
			return
		}
		q.dialFail++
		if cause != nil {
			q.lastDialFailReason = DialErrorCategory(cause)
		}
	})
}

// noteNodeOpenResult 建流结果：err 为 nil 成功；busy/target-failed
// 分开记，其余（protocol/超时/连接死）记 other。
func (c *Config) noteNodeOpenResult(name string, err error, openDur time.Duration) {
	c.qualityNote(name, func(q *nodeQuality) {
		switch {
		case err == nil:
			q.openOK++
			if openDur > 0 {
				q.openSamples++
				q.openMsEWMA = ewma(q.openMsEWMA, float64(openDur)/float64(time.Millisecond), q.openSamples)
			}
		case err == errOpenBusy:
			q.openBusy++
		case err == ErrTargetConnectFailed:
			q.openTargetFail++
		default:
			q.openOtherFail++
		}
	})
}

// noteNodeBadFrame 下行坏帧（丢包/损坏路径信号）。
func (c *Config) noteNodeBadFrame(name string) {
	c.qualityNote(name, func(q *nodeQuality) { q.badFrames++ })
}

// noteNodeBytesDown 下行字节（坏帧率的分母 + 聚合吞吐采样）。
// 调用方按 >=1MiB 批量上报（mux 层），这里按节点汇总全部
// 连接/流的下行字节，满 1 秒窗且窗内 >=2MiB 时记一个
// 聚合速率样本——与多连接测速同口径，单流多连接条带、
// fast.com 并行流都如实反映为节点总吞吐。
func (c *Config) noteNodeBytesDown(name string, n int) {
	if n <= 0 {
		return
	}
	now := time.Now()
	c.qualityNote(name, func(q *nodeQuality) {
		q.bytesDown += float64(n)
		if q.rateWindowStart.IsZero() {
			q.rateWindowStart = now
		}
		q.rateWindowBytes += int64(n)
		elapsed := now.Sub(q.rateWindowStart)
		if elapsed < qualityRateWindow {
			return
		}
		// 口径修正（v4.34）：旧版窗内 <2MiB 就整窗丢弃重置，
		// 慢节点（<16Mbps）永远凑不满 2MiB/窗、永远无吞吐样本
		// 只能估算分；窗拖过 5s 也整窗丢弃。现在：未达量且未
		// 超时就延长窗口继续攒（慢而稳也能采样）；达量即按
		// 实际 elapsed 记样本（拖长了速率如实变低，不丢弃）；
		// 超时仍未达量才重置（低需求不算节点慢）。
		if q.rateWindowBytes < qualityRateMinBytes && elapsed <= qualityRateWindowMax {
			return
		}
		if q.rateWindowBytes >= qualityRateMinBytes {
			mbps := float64(q.rateWindowBytes) * 8 / elapsed.Seconds() / 1e6
			q.noteThroughputSampleLocked(mbps, elapsed, now)
		}
		q.rateWindowStart = now
		q.rateWindowBytes = 0
	})
}

// noteThroughputSampleLocked 记一个聚合吞吐样本：时间加权
// EWMA（时间常数约 5 秒，测速十几秒内收敛，单窗抖动不翻盘；
// 样本计数已衰减到很低时直接采用新样本，旧测量不钉分）。
func (q *nodeQuality) noteThroughputSampleLocked(mbps float64, window time.Duration, now time.Time) {
	if q.bulkRateSamples < 0.5 || q.bulkRateMbpsEWMA == 0 {
		q.bulkRateMbpsEWMA = mbps
	} else {
		alpha := 1 - math.Exp(-window.Seconds()/5)
		q.bulkRateMbpsEWMA += (mbps - q.bulkRateMbpsEWMA) * alpha
	}
	q.bulkRateSamples++
	q.lastThroughputAt = now
}

// noteNodeStripe 条带分片计数（重传率入稳定性分）。
// retrans=false 记一个正常分片，true 记一次重传
// （原分片发送时已计入总数，这里不重复计）。
func (c *Config) noteNodeStripe(name string, retrans bool) {
	c.qualityNote(name, func(q *nodeQuality) {
		if retrans {
			q.stripeRetrans++
		} else {
			q.stripeShards++
		}
	})
}

// noteNodeConnDeath 复用连接意外死亡（非主动关闭/轮换）。
func (c *Config) noteNodeConnDeath(name string) {
	c.qualityNote(name, func(q *nodeQuality) { q.connDeaths++ })
}

// noteNodeBulkRate 已确认大流结束时的单流完成速率（Mbps）。
// v4.24 起只作展示（单流含空闲等待、多流并行时被摊薄，
// 不代表节点总吞吐）；入分的是 noteNodeBytesDown 的聚合速率。
func (c *Config) noteNodeBulkRate(name string, bytesTotal int64, dur time.Duration) {
	if bytesTotal <= 0 || dur < time.Second {
		return
	}
	mbps := float64(bytesTotal) * 8 / dur.Seconds() / 1e6
	c.qualityNote(name, func(q *nodeQuality) {
		q.singleFlowSamples++
		q.singleFlowMbpsEWMA = ewma(q.singleFlowMbpsEWMA, mbps, q.singleFlowSamples)
	})
}

// noteNodeWriteWait 上行写队列等待样本。
func (c *Config) noteNodeWriteWait(name string, d time.Duration) {
	if d <= 0 {
		return
	}
	c.qualityNote(name, func(q *nodeQuality) {
		q.writeWaitSamples++
		q.writeWaitMsEWMA = ewma(q.writeWaitMsEWMA, float64(d)/float64(time.Millisecond), q.writeWaitSamples)
	})
}

// NodeQualityStat 一个节点的质量快照（控制台/安卓展示）。
type NodeQualityStat struct {
	Name           string   `json:"name"`
	Score          int      `json:"score"` // 0-100，样本不足为 -1
	Bad            bool     `json:"bad"`
	Estimate       bool     `json:"estimate,omitempty"` // 无近期吞吐数据，分数为估算
	Reasons        []string `json:"reasons,omitempty"`
	Samples        float64  `json:"samples"`
	DialOK         float64  `json:"dialOk"`
	DialFail       float64  `json:"dialFail"`
	HandshakeMs    float64  `json:"handshakeMs"`
	OpenMs         float64  `json:"openMs"`
	OpenBusy       float64  `json:"openBusy"`
	OpenTargetFail float64  `json:"openTargetFail"`
	BadFrames      float64  `json:"badFrames"`
	ConnDeaths     float64  `json:"connDeaths"`
	BulkRateMbps   float64  `json:"bulkRateMbps"` // 实测下行聚合吞吐 EWMA
	HasThroughput  bool     `json:"hasThroughput,omitempty"`
	SingleFlowMbps float64  `json:"singleFlowMbps,omitempty"`
	StripeRetrans  float64  `json:"stripeRetrans,omitempty"`
	StripeShards   float64  `json:"stripeShards,omitempty"`
	WriteWaitMs    float64  `json:"writeWaitMs"`
	LastFailReason string   `json:"lastFailReason,omitempty"`
}

// hasFreshThroughput 是否有保鲜期内的聚合吞吐样本。
func (q *nodeQuality) hasFreshThroughput(now time.Time) bool {
	return q.bulkRateMbpsEWMA > 0 && q.bulkRateSamples >= 0.5 &&
		!q.lastThroughputAt.IsZero() &&
		now.Sub(q.lastThroughputAt) <= qualityThroughputFresh
}

// throughputPoints 吞吐分（满分 55，速度优先的主项）：
// 相对分 60%（与最佳实测节点比，ratio^0.7 拉开差距）+
// 绝对分 40%（对数刻度，256 Mbps 满分，防只有一台测过时
// 慢节点也拿满分；也让分数跨时段可比）。
func throughputPoints(mbps, bestMbps float64) float64 {
	if mbps <= 0 {
		return 0
	}
	if bestMbps < mbps {
		bestMbps = mbps
	}
	ratio := mbps / bestMbps
	abs := math.Log2(1+mbps/8) / math.Log2(1+256.0/8)
	if abs > 1 {
		abs = 1
	}
	return 55 * (0.6*math.Pow(ratio, 0.7) + 0.4*abs)
}

// scoreLocked 计算分数与构成原因（v4.24 速度优先）：
// 吞吐 55 + 可靠性 25 + 延迟 10 + 稳定性 10。
// 无近期吞吐数据时按其余 45 分折算到百分并标 estimate，
// 避免没测过的节点凭低延迟冒充高分。bestBulkMbps 为全部
// 节点里最高的保鲜聚合吞吐（相对分基准）。
func (q *nodeQuality) scoreLocked(bestBulkMbps float64, now time.Time) (score int, reasons []string, samples float64, estimate bool) {
	samples = q.dialOK + q.dialFail + q.openOK + q.openBusy + q.openOtherFail
	if samples < qualityMinSamples {
		return -1, []string{"样本不足"}, samples, false
	}

	// 可靠性 25：拨号失败 15 + 建流失败 7 + busy 3。
	// target-failed 多为目标问题，不扣节点分。
	reliability := 25.0
	if total := q.dialOK + q.dialFail; total >= 2 && q.dialFail > 0 {
		rate := q.dialFail / total
		reliability -= rate * 15
		if rate >= 0.05 {
			reasons = append(reasons, fmt.Sprintf("拨号失败率 %.0f%%", rate*100))
		}
	}
	if total := q.openOK + q.openBusy + q.openOtherFail; total >= 5 {
		if q.openOtherFail > 0 {
			rate := q.openOtherFail / total
			reliability -= rate * 7
			if rate >= 0.05 {
				reasons = append(reasons, fmt.Sprintf("建流失败率 %.0f%%", rate*100))
			}
		}
		if q.openBusy > 0 {
			rate := q.openBusy / total
			reliability -= rate * 3
			if rate >= 0.1 {
				reasons = append(reasons, fmt.Sprintf("服务端 busy 率 %.0f%%", rate*100))
			}
		}
	}
	if reliability < 0 {
		reliability = 0
	}

	// 延迟 10：握手 5（<=400ms 满分，2s 零分）+ 建流 5
	// （<=600ms 满分，3s 零分，含目标拨号故阈值放宽）。
	// 跨洋节点天然 200ms+ RTT，延迟只作小权重，不许再
	// 把快节点压到慢节点下面。
	latency := 10.0
	if q.handshakeSamples >= 1 && q.handshakeMsEWMA > 400 {
		latency -= math.Min(5, (q.handshakeMsEWMA-400)/1600*5)
		if q.handshakeMsEWMA > 800 {
			reasons = append(reasons, fmt.Sprintf("握手慢 %.0fms", q.handshakeMsEWMA))
		}
	}
	if q.openSamples >= 2 && q.openMsEWMA > 600 {
		latency -= math.Min(5, (q.openMsEWMA-600)/2400*5)
		if q.openMsEWMA > 1200 {
			reasons = append(reasons, fmt.Sprintf("建流慢 %.0fms", q.openMsEWMA))
		}
	}
	if latency < 0 {
		latency = 0
	}

	// 稳定性 10：坏帧 4 + 连接死亡 2 + 条带重传率 2 + 上行排队 2。
	stability := 10.0
	if q.badFrames >= 1 {
		perMB := q.badFrames / math.Max(1, q.bytesDown/1e6)
		stability -= math.Min(4, perMB*2)
		reasons = append(reasons, fmt.Sprintf("坏帧 %.1f 个（%.2f/MB，疑似丢包路径）", q.badFrames, perMB))
	}
	if q.connDeaths >= 1 {
		stability -= math.Min(2, q.connDeaths*0.5)
		reasons = append(reasons, fmt.Sprintf("连接意外断开 %.0f 次", q.connDeaths))
	}
	if q.stripeShards >= 100 && q.stripeRetrans > 0 {
		rate := q.stripeRetrans / q.stripeShards
		stability -= math.Min(2, rate*20)
		if rate >= 0.02 {
			reasons = append(reasons, fmt.Sprintf("条带重传率 %.1f%%", rate*100))
		}
	}
	if q.writeWaitSamples >= 5 && q.writeWaitMsEWMA > 200 {
		stability -= math.Min(2, (q.writeWaitMsEWMA-200)/800*2)
		if q.writeWaitMsEWMA > 500 {
			reasons = append(reasons, fmt.Sprintf("上行排队 %.0fms", q.writeWaitMsEWMA))
		}
	}
	if stability < 0 {
		stability = 0
	}

	if !q.hasFreshThroughput(now) {
		// 无吞吐数据：其余三项折算，明确标估算。
		est := (reliability + latency + stability) / 45 * 100
		reasons = append([]string{"无吞吐数据（估算，跑一次测速/下载后更新）"}, reasons...)
		return int(math.Round(est)), reasons, samples, true
	}
	tp := throughputPoints(q.bulkRateMbpsEWMA, bestBulkMbps)
	tpReason := fmt.Sprintf("实测下行 ~%.0f Mbps（吞吐分 %.0f/55）", q.bulkRateMbpsEWMA, tp)
	if bestBulkMbps > q.bulkRateMbpsEWMA*1.2 {
		tpReason = fmt.Sprintf("实测下行 ~%.0f Mbps，仅为最佳节点 %.0f%%（吞吐分 %.0f/55）",
			q.bulkRateMbpsEWMA, q.bulkRateMbpsEWMA/bestBulkMbps*100, tp)
	}
	reasons = append([]string{tpReason}, reasons...)
	total := tp + reliability + latency + stability
	if total > 100 {
		total = 100
	}
	return int(math.Round(total)), reasons, samples, false
}

// NodeQualityStats 全部节点质量快照（按配置顺序）。
func (c *Config) NodeQualityStats() []NodeQualityStat {
	qs := c.ensureQuality()
	now := time.Now()
	qs.mu.Lock()
	defer qs.mu.Unlock()
	bestBulk := 0.0
	for _, q := range qs.nodes {
		q.decayLocked(now)
		if q.hasFreshThroughput(now) && q.bulkRateMbpsEWMA > bestBulk {
			bestBulk = q.bulkRateMbpsEWMA
		}
	}
	out := make([]NodeQualityStat, 0, len(c.Servers))
	for i := range c.Servers {
		name := c.Servers[i].Name
		st := NodeQualityStat{Name: name, Score: -1, Reasons: []string{"样本不足"}}
		if q := qs.nodes[name]; q != nil {
			score, reasons, samples, estimate := q.scoreLocked(bestBulk, now)
			st.Score, st.Reasons, st.Samples, st.Estimate = score, reasons, samples, estimate
			st.Bad = score >= 0 && score < qualityBadScore && !estimate
			st.HasThroughput = q.hasFreshThroughput(now)
			st.DialOK, st.DialFail = q.dialOK, q.dialFail
			st.HandshakeMs, st.OpenMs = q.handshakeMsEWMA, q.openMsEWMA
			st.OpenBusy, st.OpenTargetFail = q.openBusy, q.openTargetFail
			st.BadFrames, st.ConnDeaths = q.badFrames, q.connDeaths
			st.BulkRateMbps, st.WriteWaitMs = q.bulkRateMbpsEWMA, q.writeWaitMsEWMA
			st.SingleFlowMbps = q.singleFlowMbpsEWMA
			st.StripeRetrans, st.StripeShards = q.stripeRetrans, q.stripeShards
			st.LastFailReason = q.lastDialFailReason
		}
		out = append(out, st)
	}
	return out
}

// AutoSwitchStatus 自动切换状态（控制台展示）。
type AutoSwitchStatus struct {
	Enabled      bool   `json:"enabled"`
	ManualPaused bool   `json:"manualPaused"`
	PauseUntil   string `json:"pauseUntil,omitempty"`
	LastSwitch   string `json:"lastSwitch,omitempty"`
	AutoSwitches int64  `json:"autoSwitches"`
	PendingNode  string `json:"pendingNode,omitempty"`
}

// AutoSwitchStatus 返回自动切换状态快照。
func (c *Config) AutoSwitchStatus() AutoSwitchStatus {
	qs := c.ensureQuality()
	qs.mu.Lock()
	defer qs.mu.Unlock()
	st := AutoSwitchStatus{
		Enabled:      c.NodeQualityAutoSwitch,
		LastSwitch:   qs.lastSwitchLog,
		AutoSwitches: qs.autoSwitches,
		PendingNode:  qs.pendingNode,
	}
	if time.Now().Before(qs.manualPauseTo) {
		st.ManualPaused = true
		st.PauseUntil = qs.manualPauseTo.Format("15:04:05")
	}
	return st
}

// noteManualSwitch 用户手动切节点：暂停自动切换一段时间，
// 手动选择优先（自动逻辑绝不马上把用户切回去）。
func (c *Config) noteManualSwitch() {
	qs := c.ensureQuality()
	pause := c.autoSwitchManualPause()
	qs.mu.Lock()
	qs.manualPauseTo = time.Now().Add(pause)
	qs.pendingNode, qs.pendingCount = "", 0
	qs.mu.Unlock()
}

func (c *Config) autoSwitchCheckInterval() time.Duration {
	if c.NodeQualityCheckSec > 0 {
		return time.Duration(c.NodeQualityCheckSec) * time.Second
	}
	return 30 * time.Second
}

func (c *Config) autoSwitchCooldown() time.Duration {
	if c.NodeQualityCooldownSec > 0 {
		return time.Duration(c.NodeQualityCooldownSec) * time.Second
	}
	return 10 * time.Minute
}

func (c *Config) autoSwitchManualPause() time.Duration {
	if c.NodeQualityManualPauseSec > 0 {
		return time.Duration(c.NodeQualityManualPauseSec) * time.Second
	}
	return 30 * time.Minute
}

func (c *Config) autoSwitchMargin() int {
	if c.NodeQualityMargin > 0 {
		return c.NodeQualityMargin
	}
	return 15
}

// StartNodeQualityMonitor 启动自动切换评估 goroutine（幂等）。
// 配置未开启自动切换时直接返回不启动。桌面 main 与安卓 Start
// 调用；评估逻辑本身在 evaluateAutoSwitch（可单测）。
func (c *Config) StartNodeQualityMonitor() {
	if !c.NodeQualityAutoSwitch {
		return
	}
	qs := c.ensureQuality()
	qs.monitorOnce.Do(func() {
		qs.stopMonitor = make(chan struct{})
		go func() {
			t := time.NewTicker(c.autoSwitchCheckInterval())
			defer t.Stop()
			for {
				select {
				case <-qs.stopMonitor:
					return
				case <-t.C:
					func() {
						defer func() {
							if r := recover(); r != nil {
								log.Printf("node quality: panic in auto-switch evaluate: %v", r)
							}
						}()
						c.evaluateAutoSwitch(time.Now())
					}()
				}
			}
		}()
		log.Printf("node quality: auto-switch enabled (check %v, margin %d, cooldown %v)",
			c.autoSwitchCheckInterval(), c.autoSwitchMargin(), c.autoSwitchCooldown())
	})
}

// StopNodeQualityMonitor 停止评估 goroutine（安卓 Stop/重载配置用）。
func (c *Config) StopNodeQualityMonitor() {
	if c.quality == nil {
		return
	}
	qs := c.quality
	qs.mu.Lock()
	stop := qs.stopMonitor
	qs.stopMonitor = nil
	qs.mu.Unlock()
	if stop != nil {
		close(stop)
	}
	qs.monitorOnce = sync.Once{}
}

// evaluateAutoSwitch 一次自动切换评估（迟滞+持续+冷却+手动暂停）。
// 返回是否发生了切换。now 参数化供测试。
func (c *Config) evaluateAutoSwitch(now time.Time) bool {
	if !c.NodeQualityAutoSwitch {
		return false
	}
	qs := c.ensureQuality()
	qs.mu.Lock()
	if now.Before(qs.manualPauseTo) || now.Sub(qs.lastAutoSwitch) < c.autoSwitchCooldown() && !qs.lastAutoSwitch.IsZero() {
		qs.pendingNode, qs.pendingCount = "", 0
		qs.mu.Unlock()
		return false
	}
	qs.mu.Unlock()

	stats := c.NodeQualityStats()
	active := c.ActiveServerName()
	var activeStat *NodeQualityStat
	var candidates []NodeQualityStat
	for i := range stats {
		if stats[i].Name == active {
			activeStat = &stats[i]
		} else if stats[i].Score >= qualityGoodScore && !c.nodeDown(stats[i].Name) {
			candidates = append(candidates, stats[i])
		}
	}
	// 有实测吞吐的候选优先：估算分（无吞吐数据）不与实测分
	// 同台竞争，避免切到一个只是延迟低、速度未知的节点。
	measured := candidates[:0:0]
	for _, cand := range candidates {
		if cand.HasThroughput {
			measured = append(measured, cand)
		}
	}
	if len(measured) > 0 {
		candidates = measured
	}
	if activeStat == nil || len(candidates) == 0 {
		qs.mu.Lock()
		qs.pendingNode, qs.pendingCount = "", 0
		qs.mu.Unlock()
		return false
	}
	sort.Slice(candidates, func(i, j int) bool { return candidates[i].Score > candidates[j].Score })
	best := candidates[0]
	// 迟滞：当前节点样本不足时不切（没证据说它坏）；当前分数
	// 还行（>=70）也不切——只在当前明显变差且候选明显更好时动。
	if activeStat.Score < 0 || activeStat.Score >= qualityGoodScore ||
		best.Score-activeStat.Score < c.autoSwitchMargin() {
		qs.mu.Lock()
		qs.pendingNode, qs.pendingCount = "", 0
		qs.mu.Unlock()
		return false
	}
	// 持续性：同一候选连续两个评估周期胜出才切，防单次抖动。
	qs.mu.Lock()
	if qs.pendingNode == best.Name {
		qs.pendingCount++
	} else {
		qs.pendingNode, qs.pendingCount = best.Name, 1
	}
	ready := qs.pendingCount >= 2
	qs.mu.Unlock()
	if !ready {
		return false
	}
	if err := c.setActiveServerInternal(best.Name); err != nil {
		log.Printf("node quality: auto-switch to %s failed: %v", best.Name, err)
		return false
	}
	qs.mu.Lock()
	qs.lastAutoSwitch = now
	qs.pendingNode, qs.pendingCount = "", 0
	qs.autoSwitches++
	qs.lastSwitchLog = fmt.Sprintf("%s 自动切换 %s（%d 分）→ %s（%d 分）",
		now.Format("15:04:05"), active, activeStat.Score, best.Name, best.Score)
	qs.mu.Unlock()
	log.Printf("node quality: auto-switched active %s (score %d) -> %s (score %d); manual switch pauses auto for %v",
		active, activeStat.Score, best.Name, best.Score, c.autoSwitchManualPause())
	return true
}

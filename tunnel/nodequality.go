// 自定义加密隧道 - Go 客户端：节点质量感知（Batch B，v4.22）
//
// 客户端能直接观测的每节点信号：
//   - 复用连接 / v2 单连接拨号成败与握手耗时（TCP+TLS+认证+READY）；
//   - 建流（OPEN→OPEN-ACK）成败与耗时，RESET 原因分布
//     （busy / target-failed / protocol 分开记：target-failed 多为
//     目标问题，只小权重计入，避免把死边缘算到节点头上）；
//   - 已确认大流的完成吞吐（字节/时长 EWMA）——丢包路径
//     （如 lax1 那种）最直接的表现就是大流吞吐塌陷；
//   - 坏帧数（下行解密失败帧）、连接意外死亡数；
//   - 上行写队列等待 EWMA（连接被压满/对端不读的信号）。
//
// 计数带时间衰减（半衰期 10 分钟）：旧账慢慢淡出，节点恢复后
// 分数能自己涨回来，不需要重启。评分 0-100，样本不足时标
// insufficient 不下结论。控制台展示分数+扣分原因，坏节点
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
	bulkRateMbpsEWMA   float64 // 已确认大流完成吞吐
	bulkRateSamples    float64
	badFrames          float64
	bytesDown          float64
	connDeaths         float64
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
	q.badFrames *= f
	q.bytesDown *= f
	q.connDeaths *= f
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

// noteNodeBytesDown 下行字节（坏帧率的分母）。
func (c *Config) noteNodeBytesDown(name string, n int) {
	if n <= 0 {
		return
	}
	c.qualityNote(name, func(q *nodeQuality) { q.bytesDown += float64(n) })
}

// noteNodeConnDeath 复用连接意外死亡（非主动关闭/轮换）。
func (c *Config) noteNodeConnDeath(name string) {
	c.qualityNote(name, func(q *nodeQuality) { q.connDeaths++ })
}

// noteNodeBulkRate 已确认大流结束时的完成吞吐样本（Mbps）。
func (c *Config) noteNodeBulkRate(name string, bytesTotal int64, dur time.Duration) {
	if bytesTotal <= 0 || dur < time.Second {
		return
	}
	mbps := float64(bytesTotal) * 8 / dur.Seconds() / 1e6
	c.qualityNote(name, func(q *nodeQuality) {
		q.bulkRateSamples++
		q.bulkRateMbpsEWMA = ewma(q.bulkRateMbpsEWMA, mbps, q.bulkRateSamples)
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
	BulkRateMbps   float64  `json:"bulkRateMbps"`
	WriteWaitMs    float64  `json:"writeWaitMs"`
	LastFailReason string   `json:"lastFailReason,omitempty"`
}

// scoreLocked 计算分数与扣分原因。bestBulkMbps 为全部节点里
// 最高的已确认大流吞吐（相对比较：绝对吞吐受本地带宽影响，
// 同一客户端下节点间相对塌陷才是丢包路径信号）。
func (q *nodeQuality) scoreLocked(bestBulkMbps float64) (int, []string, float64) {
	samples := q.dialOK + q.dialFail + q.openOK + q.openBusy + q.openOtherFail
	if samples < qualityMinSamples {
		return -1, []string{"样本不足"}, samples
	}
	score := 100.0
	var reasons []string
	penalize := func(points float64, format string, args ...any) {
		if points < 1 {
			return
		}
		score -= points
		reasons = append(reasons, fmt.Sprintf(format, args...))
	}
	// 拨号失败率：最重（连不上 = 直接不可用）。
	if total := q.dialOK + q.dialFail; total >= 2 {
		rate := q.dialFail / total
		penalize(rate*50, "拨号失败率 %.0f%%", rate*100)
	}
	// 握手耗时：>300ms 开始扣，2s 扣满 15。
	if q.handshakeSamples >= 1 && q.handshakeMsEWMA > 300 {
		penalize(math.Min(15, (q.handshakeMsEWMA-300)/1700*15), "握手慢 %.0fms", q.handshakeMsEWMA)
	}
	// 建流耗时：>500ms 开始扣，3s 扣满 15（目标拨号也含在内，
	// 阈值放宽，只抓明显异常）。
	if q.openSamples >= 2 && q.openMsEWMA > 500 {
		penalize(math.Min(15, (q.openMsEWMA-500)/2500*15), "建流慢 %.0fms", q.openMsEWMA)
	}
	// busy / 其他建流失败率。
	if total := q.openOK + q.openBusy + q.openOtherFail; total >= 5 {
		penalize(q.openBusy/total*20, "服务端 busy 率 %.0f%%", q.openBusy/total*100)
		penalize(q.openOtherFail/total*30, "建流失败率 %.0f%%", q.openOtherFail/total*100)
	}
	// 坏帧：每 MB 下行坏帧数。正常路径应为 0；>0.5/MB 已很差。
	if q.badFrames >= 1 {
		perMB := q.badFrames / math.Max(1, q.bytesDown/1e6)
		penalize(math.Min(25, perMB*10), "坏帧 %.1f 个（%.2f/MB，疑似丢包路径）", q.badFrames, perMB)
	}
	// 连接意外死亡。
	penalize(math.Min(15, q.connDeaths*5), "连接意外断开 %.0f 次", q.connDeaths)
	// 大流吞吐相对塌陷：有对比基准且本节点样本够时才判。
	if q.bulkRateSamples >= 1 && bestBulkMbps >= 20 && q.bulkRateMbpsEWMA > 0 &&
		q.bulkRateMbpsEWMA < bestBulkMbps*0.4 {
		ratio := q.bulkRateMbpsEWMA / bestBulkMbps
		penalize((0.4-ratio)/0.4*25, "大流吞吐 %.0f Mbps，仅为最佳节点 %.0f%%（疑似丢包限速）",
			q.bulkRateMbpsEWMA, ratio*100)
	}
	// 写队列等待：>200ms 开始扣（连接被压满）。
	if q.writeWaitSamples >= 5 && q.writeWaitMsEWMA > 200 {
		penalize(math.Min(10, (q.writeWaitMsEWMA-200)/800*10), "上行排队 %.0fms", q.writeWaitMsEWMA)
	}
	if score < 0 {
		score = 0
	}
	return int(math.Round(score)), reasons, samples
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
		if q.bulkRateSamples >= 1 && q.bulkRateMbpsEWMA > bestBulk {
			bestBulk = q.bulkRateMbpsEWMA
		}
	}
	out := make([]NodeQualityStat, 0, len(c.Servers))
	for i := range c.Servers {
		name := c.Servers[i].Name
		st := NodeQualityStat{Name: name, Score: -1, Reasons: []string{"样本不足"}}
		if q := qs.nodes[name]; q != nil {
			score, reasons, samples := q.scoreLocked(bestBulk)
			st.Score, st.Reasons, st.Samples = score, reasons, samples
			st.Bad = score >= 0 && score < qualityBadScore
			st.DialOK, st.DialFail = q.dialOK, q.dialFail
			st.HandshakeMs, st.OpenMs = q.handshakeMsEWMA, q.openMsEWMA
			st.OpenBusy, st.OpenTargetFail = q.openBusy, q.openTargetFail
			st.BadFrames, st.ConnDeaths = q.badFrames, q.connDeaths
			st.BulkRateMbps, st.WriteWaitMs = q.bulkRateMbpsEWMA, q.writeWaitMsEWMA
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

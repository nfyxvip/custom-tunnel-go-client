// 自定义加密隧道 - Go 客户端：混合模式（v4.42，hybrid）
//
// 背景（2026-12-15 真机同节点/同网络/同出口 sanfo 对照）：
// 简单 mux 池（无条带/BBR/pacing）的对照工具 fast.com 下行
// 44-96Mbps，我方全条带+BBR 整形只有 20-23Mbps，关 pacing
// 31-35Mbps 但 loaded 589-980ms；共享估计器修复链多次振荡
// （120Mbps/loaded 1.2s、阻尼过校正塌到 1.7-2.1Mbps）。
// 结论：多流聚合场景条带化没有收益——并行度已由流本身提供，
// 条带只叠加乱序重组、BBR cap 与 pacing 整形三层损耗；
// 条带化的价值在单流（YouTube/googlevideo 单连接被丢包+RTT
// 封顶时多连接分片救吞吐）。混合模式据此分工，按池（每节点）
// 独立判定：
//
//   - 池内并发大流 >= hybridEnterBulkFlows（3）：聚合模式，
//     新大流走普通 mux（不条带、无 BBR/pacing 整形，流控全交
//     内核 TCP，与对照工具同构），落点在池连接间摊开；
//     存量条带会话不杀，降宽到 hybridAggregateWidth（2）让出
//     连接，跑完自然结束；
//   - 并发大流 <= hybridExitBulkFlows（1）且聚合模式已持续
//     >= hybridMinDwell（5s）：退出聚合，单/双大流照旧条带化
//     （含 youtube/googlevideo 指定节点池——与测速池互不影响）；
//   - 并发=2 是迟滞带：保持当前模式，防阈值附近振荡；
//     大流归零立即退出（无流可振荡，紧接着的单流视频不等驻留）。
//
// 阈值取 3 的理由：1-2 条流时条带分片是主要并行度来源；
// 3 条起流级并行已足够摊满路径，继续条带只增加重组/整形
// 开销。hybrid_enabled: false 整体关闭、精确恢复 v4.41 行为
// （回滚开关）。判定与计数全部打日志并进控制台 FlowStats，
// A/B 每臂是否真生效可核（2026-12-15 关条带配置未生效教训）。
package tunnel

import (
	"log"
	"time"
)

const (
	// hybridEnterBulkFlows 进入聚合模式的并发大流阈值（含本流）。
	hybridEnterBulkFlows = 3
	// hybridExitBulkFlows 退出聚合模式的并发大流上限（迟滞带=2）。
	hybridExitBulkFlows = 1
	// hybridMinDwell 聚合模式最短驻留：退出须满足（归零除外），
	// 防测速流短暂间隙里模式来回翻、后续流一半条带一半普通。
	hybridMinDwell = 5 * time.Second
	// hybridPlainRecheck 普通 mux 大流复查间隔：聚合退出后
	// 长流仍可升级条带（下载变单流场景），不永久锁死普通。
	hybridPlainRecheck = 2 * time.Second
	// hybridAggregateWidth 聚合模式存量条带会话降宽目标：
	// 不杀会话（字节序/尾部完整），只让出辅助连接给普通流摊开。
	hybridAggregateWidth = 2
)

// hybridEnabled 混合模式开关（默认开，hybrid_enabled: false 关闭）。
func (c *Config) hybridEnabled() bool {
	if c == nil || c.HybridEnabled == nil {
		return true
	}
	return *c.HybridEnabled
}

// HybridEnabledExport 供控制台/安卓状态展示混合模式开关。
func (c *Config) HybridEnabledExport() bool { return c.hybridEnabled() }

// hybridDecide 纯判定函数（迟滞+驻留）：输入当前模式、池内
// 并发大流数（含候选流）、当前时刻与进入聚合时刻，返回
// (新模式是否聚合, 是否发生切换)。
func hybridDecide(aggregate bool, activeBulk int, now, since time.Time) (bool, bool) {
	if !aggregate {
		if activeBulk >= hybridEnterBulkFlows {
			return true, true
		}
		return false, false
	}
	if activeBulk == 0 {
		return false, true
	}
	if activeBulk <= hybridExitBulkFlows && now.Sub(since) >= hybridMinDwell {
		return false, true
	}
	return true, false
}

// bulkFlowCounts 扫描池内真实大流构成：bulk=预判/已确认大流
// 总数（不含条带辅助占位），plain=其中未条带化，striped=
// 已升级/升级中。扫描式计数无注册表泄漏，流结束即自然消失。
func (p *Pool) bulkFlowCounts() (bulk, plain, striped int) {
	if p == nil {
		return 0, 0, 0
	}
	p.mu.Lock()
	conns := make([]*MuxConn, 0, len(p.conns))
	for _, mc := range p.conns {
		if mc != nil {
			conns = append(conns, mc)
		}
	}
	p.mu.Unlock()
	for _, mc := range conns {
		mc.mu.Lock()
		for _, s := range mc.streams {
			if s.stripeAux || s.closed.Load() {
				continue
			}
			if !s.likelyBulk && !s.bulk.Load() {
				continue
			}
			bulk++
			if s.stripePtr.Load() != nil {
				striped++
			} else {
				plain++
			}
		}
		mc.mu.Unlock()
	}
	return bulk, plain, striped
}

// hybridEvaluate 按当前池内大流数推进模式状态机，切换时打
// 决策日志+计数。extraBulk 为尚未计入扫描的候选流（持续速率
// 触发但未达分类阈值的流，扫描里还不算大流）。返回当前
// 是否聚合模式。hybrid 关闭时恒 false 且不打日志。
func (p *Pool) hybridEvaluate(extraBulk int) bool {
	if p == nil || p.cfg == nil || !p.cfg.hybridEnabled() {
		return false
	}
	bulk, plain, striped := p.bulkFlowCounts()
	active := bulk + extraBulk
	now := time.Now()
	p.hybridMu.Lock()
	agg, changed := hybridDecide(p.hybridAggregate.Load(), active, now, p.hybridSince)
	if changed {
		p.hybridAggregate.Store(agg)
		if agg {
			p.hybridSince = now
		}
	}
	since := p.hybridSince
	p.hybridMu.Unlock()
	if changed {
		f := p.cfg.ensureFlow()
		mode := "single"
		if agg {
			mode = "aggregate"
			f.hybridEnter.Add(1)
		} else {
			f.hybridExit.Add(1)
		}
		log.Printf("hybrid: mode=%s server=%s active_bulk=%d plain=%d striped=%d (enter>=%d exit<=%d dwell=%s)",
			mode, p.hybridServerName(), active, plain, striped,
			hybridEnterBulkFlows, hybridExitBulkFlows, hybridMinDwell)
		_ = since
	}
	return agg
}

// hybridAllowStripe 条带升级门控：聚合模式下新大流走普通 mux
// （返回 false），单/双流放行条带。self 为候选流本身。
func (p *Pool) hybridAllowStripe(self *Stream) bool {
	if p == nil || p.cfg == nil || !p.cfg.hybridEnabled() {
		return true
	}
	extra := 0
	if self != nil && !self.likelyBulk && !self.bulk.Load() {
		extra = 1 // 候选流已达条带触发条件但扫描尚未计入
	}
	if p.hybridEvaluate(extra) {
		p.cfg.ensureFlow().hybridPlainHeld.Add(1)
		return false
	}
	return true
}

// hybridAggregateNow 当前是否聚合模式（顺带按最新计数推进
// 状态机，供 adaptLoop 降宽/停扩判定；无候选流 extra=0）。
func (p *Pool) hybridAggregateNow() bool {
	return p.hybridEvaluate(0)
}

// hybridServerName 池绑定节点名（日志用；不走 Pool.serverName
// 的 ActiveServerName 回落，手工构造 Config 时 cfg.mu 为 nil）。
func (p *Pool) hybridServerName() string {
	if p != nil && p.server != nil {
		return p.server.Name
	}
	return ""
}

// HybridPoolStat 单池混合模式快照（控制台/状态页）：模式与
// 大流构成，A/B 时一眼可核普通/条带各几条。
type HybridPoolStat struct {
	Server     string `json:"server"`
	Mode       string `json:"mode"` // single / aggregate / off
	ActiveBulk int    `json:"activeBulk"`
	Plain      int    `json:"plain"`
	Striped    int    `json:"striped"`
}

// hybridPoolStats 全部池的混合模式快照（按池 map 迭代，
// 控制台展示不要求顺序稳定；节点名标识）。
func (c *Config) hybridPoolStats() []HybridPoolStat {
	if c == nil || c.poolMu == nil {
		return nil
	}
	c.poolMu.Lock()
	pools := make([]*Pool, 0, len(c.pools))
	for _, p := range c.pools {
		pools = append(pools, p)
	}
	c.poolMu.Unlock()
	out := make([]HybridPoolStat, 0, len(pools))
	for _, p := range pools {
		// 先按最新计数推进状态机，流全结束后模式不滞留 aggregate。
		p.hybridEvaluate(0)
		bulk, plain, striped := p.bulkFlowCounts()
		mode := "single"
		switch {
		case !c.hybridEnabled():
			mode = "off"
		case p.hybridAggregate.Load():
			mode = "aggregate"
		}
		out = append(out, HybridPoolStat{
			Server: p.hybridServerName(), Mode: mode,
			ActiveBulk: bulk, Plain: plain, Striped: striped,
		})
	}
	return out
}

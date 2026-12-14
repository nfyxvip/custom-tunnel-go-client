// 自定义加密隧道 - Go 客户端：条带重传风暴防护（v4.26）
//
// 2026-12-14 下午 A/B 实锤：sgun 条带开 fast.com 下行 14 Mbps、
// 关条带几分钟后 130 Mbps。服务端证据：TCP 重传 <0.1% 但严重
// 乱序，条带分片重传 25%。机制：乱序使分片迟到 >75ms 缺口
// NACK 阈值，接收端误判丢失发 NACK，发送端重传；重传分片与
// 原件重复到达又加重队列与乱序；v4.25 还把"有重传"当扩宽
// 信号，越重传越扩宽，正反馈。测速多流全员条带化抢池，交互
// 预留被吃光，lsj33 撞服务端每 IP 16 连接上限。
//
// 防护四层：
//  1. 并发条带会话上限（默认 4/节点）：超限大流走单连接 bulk
//     连接，测速多流不再全员扩宽。
//  2. 重传熔断：池级滑动窗统计分片与重传/重复分片，重传率
//     >10% 且样本够大即熔断——存量会话降宽、冷却期内不新
//     升级，冷却后单会话窄宽度探针，干净才恢复。
//  3. 扩宽不再以重传为信号（见 stripe.go adaptLoop），且加
//     迟滞（连续两采样 + 扩宽冷却）。
//  4. 缺口 NACK 等待自适应乱序（见 stripe.go gapNackDelay）：
//     迟到分片不再轻易误判丢失。
package tunnel

import (
	"log"
	"time"
)

const (
	// stripeBreakerMinShards 熔断评估最小样本（分片数）。
	stripeBreakerMinShards = 200
	// stripeBreakerRetxRatio 熔断重传率阈值（重传+重复 / 分片）。
	stripeBreakerRetxRatio = 0.10
	// stripeBreakerWindow 评估窗长：窗内累计，超时重置。
	stripeBreakerWindow = 10 * time.Second
	// stripeBreakerCooldown 熔断冷却：期间不新升级条带。
	// v4.29 由 60s 降到 30s：2026-12-14 晚高峰实测 lax1 熔断
	// 后视频流在冷却期只能单连接，丢包/乱序路径单流约
	// 2Mbps 不够 1440p60（需 >20Mbps）；30s+探针干净 10s
	// 恢复，风暴复发仍会被重传率再次熔断。
	stripeBreakerCooldown = 30 * time.Second
	// stripeProbeCleanFor 探针会话干净运行时长，达到即解除熔断。
	stripeProbeCleanFor = 10 * time.Second
	// stripeProbeWidth 探针会话宽度上限。v4.29 由 2 提到 4
	// （=正常初始宽度）：探针期视频单流宽度 2 在乱序路径
	// 撑不起 1440p60；探针仍限单会话，风暴风险由重传率
	// 熔断兜底。
	stripeProbeWidth = 4
)

// stripeMaxSessions 每节点并发条带会话上限（默认 4）。
func (c *Config) stripeMaxSessions() int {
	if c != nil && c.StripeMaxSessions >= 1 {
		return c.StripeMaxSessions
	}
	return 4
}

// serverConnCapPerIP 服务端每 IP 连接上限认知（默认 16）。
func (c *Config) serverConnCapPerIP() int {
	if c != nil && c.ServerConnCapPerIP >= 4 {
		return c.ServerConnCapPerIP
	}
	return 16
}

// 名额拒绝原因（v4.28：日志与退避按原因区分，此前 cap/breaker
// 混在一条日志里无法判断）。
const (
	stripeDenySessionCap = "session-cap"
	stripeDenyBreaker    = "breaker-cooldown"
	stripeDenyProbeBusy  = "breaker-probe-busy"
)

// acquireStripeSlot 尝试占一个条带会话名额（兼容旧调用，普通优先级）。
func (p *Pool) acquireStripeSlot() (bool, bool) {
	probe, _, ok, _ := p.acquireStripeSlotPriority(false)
	return probe, ok
}

// acquireStripeSlotPriority 同 acquireStripeSlot，另返回拒绝原因。
// priority=true 为预判大流（规则 bulk/视频测速域名/同 host 历史）：
// 普通持续速率升级最多占 cap-1 个名额，始终给预判大流留 1 个
// （v4.28 公平性；活跃会话无法安全原地降级单连接，故用预留
// 而非抢占）。熔断对所有优先级一视同仁。
func (p *Pool) acquireStripeSlotPriority(priority bool) (bool, bool, bool, string) {
	maxSess := 4
	if p.cfg != nil {
		maxSess = p.cfg.stripeMaxSessions()
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	// v4.30 熔断旁路：预判大流（视频/测速域名、规则 bulk）在
	// 熔断冷却/探针忙期间允许窄宽（2）条带化，上限 2 个旁路
	// 会话且不超会话总上限。晚高峰实测熔断反复触发、探针忙
	// 把视频流堵在单连接 >30s（连接速度 <2Mbps）；窄宽旁路
	// 让视频至少有 2 条连接分片，风暴风险由宽度 2 + 旁路
	// 上限 + 重传率再次熔断兜底。普通流仍被熔断挡住。
	bypass := func() (bool, bool, bool, string) {
		if priority && p.stripeBypassActive < 2 && p.stripeActiveSessions < maxSess {
			p.stripeBypassActive++
			p.stripeActiveSessions++
			return false, true, true, ""
		}
		return false, false, false, ""
	}
	if now.Before(p.stripeBreakerUntil) {
		if _, b, ok, _ := bypass(); ok {
			return false, b, true, ""
		}
		return false, false, false, stripeDenyBreaker
	}
	if !p.stripeBreakerUntil.IsZero() {
		// 冷却刚结束：只放一个探针会话；预判大流可旁路。
		if p.stripeProbeActive || p.stripeActiveSessions > 0 {
			if _, b, ok, _ := bypass(); ok {
				return false, b, true, ""
			}
			return false, false, false, stripeDenyProbeBusy
		}
		p.stripeProbeActive = true
		p.stripeProbeSince = now
		p.stripeActiveSessions++
		return true, false, true, ""
	}
	limit := maxSess
	if !priority && maxSess >= 2 {
		limit = maxSess - 1 // 给预判大流预留 1 个名额
	}
	if p.stripeActiveSessions >= limit {
		return false, false, false, stripeDenySessionCap
	}
	p.stripeActiveSessions++
	return false, false, true, ""
}

// logStripeDenial 名额拒绝日志聚合（v4.28）：同节点同原因最多
// 10 秒一条，带被抑制条数。2026-12-14 用户日志 18 秒约 50 条
// 拒绝刷屏即源于此。此前每条流每 2 秒重试各打一条。
func (p *Pool) logStripeDenial(reason, hostTag, serverName string) {
	p.mu.Lock()
	if p.stripeDenyLogAt == nil {
		p.stripeDenyLogAt = make(map[string]time.Time)
		p.stripeDenySuppressed = make(map[string]int64)
	}
	now := time.Now()
	if last, ok := p.stripeDenyLogAt[reason]; ok && now.Sub(last) < 10*time.Second {
		p.stripeDenySuppressed[reason]++
		p.mu.Unlock()
		return
	}
	suppressed := p.stripeDenySuppressed[reason]
	p.stripeDenySuppressed[reason] = 0
	p.stripeDenyLogAt[reason] = now
	active := p.stripeActiveSessions
	p.mu.Unlock()
	if suppressed > 0 {
		log.Printf("stripe: slot denied reason=%s active=%d host=%s server=%s (+%d similar suppressed)",
			reason, active, hostTag, serverName, suppressed)
	} else {
		log.Printf("stripe: slot denied reason=%s active=%d host=%s server=%s",
			reason, active, hostTag, serverName)
	}
}

// releaseStripeSlot 释放会话名额。探针会话结束时若未再熔断
// 且干净运行够久，解除熔断状态恢复正常升级。
func (p *Pool) releaseStripeSlot(probe bool) { p.releaseStripeSlotMode(probe, false) }

func (p *Pool) releaseStripeSlotMode(probe, bypass bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.stripeActiveSessions > 0 {
		p.stripeActiveSessions--
	}
	if bypass && p.stripeBypassActive > 0 {
		p.stripeBypassActive--
	}
	if probe {
		p.stripeProbeActive = false
		if !p.stripeBreakerUntil.IsZero() &&
			time.Since(p.stripeProbeSince) >= stripeProbeCleanFor {
			p.stripeBreakerUntil = time.Time{}
			p.stripeWinShards, p.stripeWinRetx = 0, 0
			log.Printf("stripe: breaker cleared after clean probe, server %s", p.stripeServerName())
		}
	}
}

// stripeSlotHold 一次名额占用的所有权凭证（v4.31 审计修复）：
// upgradeStripe 占名额后，会话 CAS 成功即 transfer（改由
// abortLocal 释放）；其余失败路径 releaseIfHeld 释放。恰好
// 释放一次——旧逻辑以 stripePtr==nil 判断，all-joins-failed
// 双重释放、CAS 失败泄漏（见 stripe.go upgradeStripe 注释）。
type stripeSlotHold struct {
	pool        *Pool
	probe       bool
	bypass      bool
	transferred bool
}

// transfer 所有权转交已建成会话（abortLocal 负责释放）。
func (h *stripeSlotHold) transfer() { h.transferred = true }

// releaseIfHeld 未转交时释放名额；重复调用无副作用。
func (h *stripeSlotHold) releaseIfHeld() {
	if h.transferred {
		return
	}
	h.transferred = true
	h.pool.releaseStripeSlotMode(h.probe, h.bypass)
}

// stripeBreakerTripped 当前是否熔断冷却中（adaptLoop 降宽用）。
func (p *Pool) stripeBreakerTripped() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return time.Now().Before(p.stripeBreakerUntil)
}

// noteStripeShard 记录分片事件并评估熔断。retx=true 表示一次
// 重传/重复分片（NACK 回队、成员死亡回队、重复分片到达）。
// 返回 true 表示本次触发了熔断（调用方应降宽存量会话）。
func (p *Pool) noteStripeShard(retx bool) bool {
	p.mu.Lock()
	now := time.Now()
	if p.stripeWinStart.IsZero() || now.Sub(p.stripeWinStart) > stripeBreakerWindow {
		p.stripeWinStart = now
		p.stripeWinShards, p.stripeWinRetx = 0, 0
	}
	p.stripeWinShards++
	if retx {
		p.stripeWinRetx++
	}
	trip := false
	if now.After(p.stripeBreakerUntil) &&
		p.stripeWinShards >= stripeBreakerMinShards &&
		float64(p.stripeWinRetx)/float64(p.stripeWinShards) > stripeBreakerRetxRatio {
		p.stripeBreakerUntil = now.Add(stripeBreakerCooldown)
		// 探针期间再触发：探针失败，重新冷却。
		p.stripeProbeActive = false
		p.stripeWinShards, p.stripeWinRetx = 0, 0
		p.stripeWinStart = now
		trip = true
	}
	p.mu.Unlock()
	if trip {
		if p.cfg != nil {
			p.cfg.ensureFlow().stripeBreakerTrips.Add(1)
		}
		log.Printf("stripe: retransmit breaker tripped (reorder storm suspected), cooling down %v, server %s",
			stripeBreakerCooldown, p.stripeServerName())
	}
	return trip
}

// noteStripeDup 记录重复分片（v4.30 口径修正）：此前重复分片
// 同时计入分母与分子，重传率被系统性低估/口径混乱；现只计
// 分子，分母为正常分片数，率 = 重传+重复 / 正常分片。
func (p *Pool) noteStripeDup() {
	p.mu.Lock()
	now := time.Now()
	if p.stripeWinStart.IsZero() || now.Sub(p.stripeWinStart) > stripeBreakerWindow {
		p.stripeWinStart = now
		p.stripeWinShards, p.stripeWinRetx = 0, 0
	}
	p.stripeWinRetx++
	trip := false
	if now.After(p.stripeBreakerUntil) &&
		p.stripeWinShards >= stripeBreakerMinShards &&
		float64(p.stripeWinRetx)/float64(p.stripeWinShards) > stripeBreakerRetxRatio {
		p.stripeBreakerUntil = now.Add(stripeBreakerCooldown)
		p.stripeProbeActive = false
		p.stripeWinShards, p.stripeWinRetx = 0, 0
		p.stripeWinStart = now
		trip = true
	}
	p.mu.Unlock()
	if trip {
		if p.cfg != nil {
			p.cfg.ensureFlow().stripeBreakerTrips.Add(1)
		}
		log.Printf("stripe: retransmit breaker tripped (reorder storm suspected), cooling down %v, server %s",
			stripeBreakerCooldown, p.stripeServerName())
	}
}

// stripeRetxRate 当前评估窗重传率（样本不足返回 -1）。
func (p *Pool) stripeRetxRate() float64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.stripeWinShards < 50 {
		return -1
	}
	return float64(p.stripeWinRetx) / float64(p.stripeWinShards)
}

// stripeServerName 日志用节点名（手工构造 Config/Pool 时不 panic）。
func (p *Pool) stripeServerName() string {
	if p.server != nil {
		return p.server.Name
	}
	if p.cfg != nil && p.cfg.mu != nil {
		return p.cfg.ActiveServerName()
	}
	return "?"
}

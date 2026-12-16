// 自定义加密隧道 - Go 客户端：流分类与连接分配（Batch B，v4.22）
//
// 问题：一条复用连接上同时跑大流量流（视频/下载）和小交互流
// （网页/API）时，小流被大流队头阻塞——下行方向服务端出站队列
// 里排着几 MB 大流帧，小流的响应帧排在后面；上行方向写队列
// FIFO，大流帧排在小流前面。池子有 8 条连接，但旧 pick 只看
// 流数：一条只有 1 条大流的连接反而最"闲"，新小流优先落上去，
// 正好落进队头阻塞最重的那条。
//
// 约束：流不能迁移——服务端的目标连接绑在它所在的复用连接上，
// 客户端没有协议手段把一条已建流搬到另一条连接。所以分配只能
// 做在建流时，动态分类影响的是后续流的落点：
//
//   - 每条流统计上下行字节，累计达到 bulk_threshold_kb（默认
//     1 MiB）即分类为大流量（bulk）流，它所在的连接标记为
//     bulk 连接（大流量专用）；
//   - 新流默认按交互流分配：优先落到没有大流的干净连接；
//   - 同一 host 近期产生过大流（或命中 bulk_host_suffixes，如
//     googlevideo.com），新流预判为大流，优先落到已有 bulk
//     连接（每条 bulk 连接的预判大流数有上限，避免一条连接被
//     压爆），不再去污染一条新的干净连接；
//   - 干净连接不足 interactive_reserve_conns（默认 2）且池里
//     有大流时，池子在 pool_max_size 内自动扩容补干净连接，
//     空闲缩池时不缩到 bulk 连接数 + 预留数以下；
//   - 上行写队列同连接内分级：控制帧 > 交互流 DATA > 大流
//     DATA，大流有防饿死配额（每 8 帧交互 DATA 至少放行 1 帧
//     大流 DATA）。
//
// flow_allocation: false 可整体关闭（回到旧的最少流数 pick 与
// FIFO 写队列），旧配置不写任何新字段即启用默认值。
package tunnel

import (
	"fmt"
	"log"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// 流类别（建流时预判 + 运行中动态分类）。
const (
	flowClassInteractive = iota // 交互/未知小流
	flowClassBulk               // 大流量流（预判或已确认）
)

// Batch B 默认值（配置可调，见 Config 字段注释）。
const (
	defaultBulkThresholdKB       = 1024 // 累计 1 MiB 判定大流
	defaultBulkMaxStreamsPerConn = 4    // 每条 bulk 连接预判大流软上限
	defaultInteractiveReserve    = 2    // 保留的干净连接数
	bulkHostCacheTTL             = 10 * time.Minute
	bulkHostCacheMax             = 512
	// writeBulkStarveLimit 写队列防饿死：连续放行这么多帧交互
	// DATA 后，若有大流 DATA 在等，下一帧先放大流。
	writeBulkStarveLimit = 8
)

// defaultBulkHostSuffixes 预判大流的域名后缀（配置未写时用，
// v4.25 扩表）。只放确定性极高的大流量域名：视频分片 CDN、
// 视频站、测速站。命中即建流立即条带化（不等累计阈值），
// 起播/测速第一秒就多连接并行。写了 bulk_host_suffixes
// （含空列表）即完全按配置来；bulk_domains 在生效表上追加。
var defaultBulkHostSuffixes = []string{
	"googlevideo.com", // YouTube 视频分片
	"youtube.com",     // YouTube 页面/API（SABR 分片也走此域）
	"fast.com",        // Netflix 测速
	"nflxvideo.net",   // Netflix 视频 CDN
	"nflxext.com",     // Netflix 静态/分片
	"netflix.com",
}

// flowState 流分配的共享状态（挂在 Config 上，指针共享）：
// 大流 host 缓存 + 计数器。手工构造 Config 时懒建。
type flowState struct {
	mu        sync.Mutex
	bulkHosts map[string]time.Time // host -> 过期时刻
	// sessions 活跃条带会话注册表（v4.32 可观测性：控制台
	// per-video-flow 实际宽度/单流吞吐）。mu 保护。
	sessions map[*stripeSession]struct{}
	// summaryOnce 5 分钟汇总日志 goroutine 只启一次。
	summaryOnce sync.Once

	classifiedBulk      atomic.Int64 // 运行中被分类为大流的流数
	likelyBulkPlaced    atomic.Int64 // 预判大流落到 bulk 连接次数
	likelyBulkNewConn   atomic.Int64 // 预判大流无 bulk 连接可用、落干净连接次数
	interactiveClean    atomic.Int64 // 交互流落到干净连接次数
	interactiveOnBulk   atomic.Int64 // 交互流被迫落到 bulk 连接次数（队头阻塞暴露）
	poolGrewForClean    atomic.Int64 // 为补干净连接扩池次数
	writeWaitInterCount atomic.Int64
	writeWaitInterNanos atomic.Int64
	writeWaitInterMax   atomic.Int64
	writeWaitBulkCount  atomic.Int64
	writeWaitBulkNanos  atomic.Int64
	writeWaitBulkMax    atomic.Int64
	bytesBulk           atomic.Int64 // 大流（含分类后）字节
	bytesInteractive    atomic.Int64
	// Batch C 条带化计数
	stripeSessions      atomic.Int64
	stripePreemptive    atomic.Int64 // 预判大流建流即条带化次数（v4.25）
	stripeWidthGrow     atomic.Int64 // 自适应扩宽次数（v4.25）
	stripeWidthShrink   atomic.Int64 // 空闲缩宽次数（v4.25）
	stripeUpgradeFailed atomic.Int64
	stripeShardsDown    atomic.Int64
	stripeShardsUp      atomic.Int64
	stripeRetransmit    atomic.Int64
	stripeMemberLoss    atomic.Int64
	stripeBreakerTrips  atomic.Int64 // v4.26 重传熔断触发次数
	stripeDupShards     atomic.Int64 // v4.26 重复分片到达（乱序误重传证据）
	stripeSlotDenied    atomic.Int64 // v4.26 会话上限/熔断拒绝升级次数
	// v4.32 审计 Batch2 可观测性计数（控制台+5 分钟汇总）：
	// JOIN 成功率、重传拆分、缺口时长分布、pacing 等待、
	// RTT/loaded RTT、WINDOW 重发、扩宽原因与抑制。
	stripeJoinOK         atomic.Int64
	stripeJoinFail       atomic.Int64
	stripeRetxNack       atomic.Int64 // NACK 触发上行重传
	stripeRetxMemberLoss atomic.Int64 // 成员死亡回队重传
	stripeWindowResend   atomic.Int64 // WINDOW 信用周期重发
	gapCount             atomic.Int64
	gapNanos             atomic.Int64
	gapHist              [5]atomic.Int64 // <=100/300/600/1200/>1200ms
	paceWaitCount        atomic.Int64
	paceWaitNanos        atomic.Int64
	paceWaitMaxNanos     atomic.Int64
	rttCount             atomic.Int64 // ack RTT 样本（loaded RTT）
	rttNanos             atomic.Int64
	rtpropNanos          atomic.Int64
	growReorder          atomic.Int64 // 扩宽原因：乱序队列
	growPressure         atomic.Int64 // 扩宽原因：网络队列压力
	growRising           atomic.Int64 // 扩宽原因：速率爬升
	growSuppressed       atomic.Int64 // 交付积压抑制扩宽次数
	// v4.42 混合模式计数（hybrid.go）：模式切换与 plain 决策。
	hybridEnter         atomic.Int64 // 进入聚合模式次数（全池合计）
	hybridExit          atomic.Int64 // 退出聚合模式次数
	hybridPlainHeld     atomic.Int64 // 聚合期条带升级被门控走普通 mux 次数
	hybridStripeDelayed atomic.Int64 // v4.44 非视频大流条带升级被延迟门拦下流数
}

// noteGap 记录一次下行缺口填补时长。
func (f *flowState) noteGap(d time.Duration) {
	if d < 0 {
		return
	}
	f.gapCount.Add(1)
	f.gapNanos.Add(int64(d))
	switch {
	case d <= 100*time.Millisecond:
		f.gapHist[0].Add(1)
	case d <= 300*time.Millisecond:
		f.gapHist[1].Add(1)
	case d <= 600*time.Millisecond:
		f.gapHist[2].Add(1)
	case d <= 1200*time.Millisecond:
		f.gapHist[3].Add(1)
	default:
		f.gapHist[4].Add(1)
	}
}

// notePaceWait 记录一次上行 BBR pacing 等待。
func (f *flowState) notePaceWait(d time.Duration) {
	if d <= 0 {
		return
	}
	f.paceWaitCount.Add(1)
	f.paceWaitNanos.Add(int64(d))
	for {
		old := f.paceWaitMaxNanos.Load()
		if int64(d) <= old || f.paceWaitMaxNanos.CompareAndSwap(old, int64(d)) {
			return
		}
	}
}

// noteRTT 记录 ack RTT 样本（loaded）与同期 RTprop。
func (f *flowState) noteRTT(rtt, rtprop time.Duration) {
	if rtt <= 0 {
		return
	}
	f.rttCount.Add(1)
	f.rttNanos.Add(int64(rtt))
	if rtprop > 0 {
		f.rtpropNanos.Add(int64(rtprop))
	}
}

// registerStripeSession / unregisterStripeSession 维护活跃
// 条带会话注册表（控制台 per-flow 宽度/吞吐）。
func (f *flowState) registerStripeSession(sess *stripeSession) {
	f.mu.Lock()
	if f.sessions == nil {
		f.sessions = make(map[*stripeSession]struct{})
	}
	f.sessions[sess] = struct{}{}
	f.mu.Unlock()
}

func (f *flowState) unregisterStripeSession(sess *stripeSession) {
	f.mu.Lock()
	delete(f.sessions, sess)
	f.mu.Unlock()
}

// StripeFlowStat 单条活跃条带流的控制台快照：实际宽度
// （存活成员数 1/2/4/8）、单流吞吐、队列拆分、熔断状态。
// HostTag 为匿名哈希标签，不暴露目标。
type StripeFlowStat struct {
	HostTag        string  `json:"hostTag"`
	Server         string  `json:"server"`
	Width          int     `json:"width"` // 实际存活成员数
	MaxWidth       int     `json:"maxWidth"`
	BytesUp        int64   `json:"bytesUp"`
	BytesDown      int64   `json:"bytesDown"`
	RateMbps       float64 `json:"rateMbps"` // 单流平均吞吐（自升级起）
	ReorderBytes   int64   `json:"reorderQueueBytes"`
	DeliveryBytes  int64   `json:"deliveryQueueBytes"`
	BreakerTripped bool    `json:"breakerTripped"`
	Probe          bool    `json:"probe"`
	Bypass         bool    `json:"bypass"`
}

// stripeFlowStats 快照全部活跃条带流。
func (c *Config) stripeFlowStats() []StripeFlowStat {
	f := c.ensureFlow()
	f.mu.Lock()
	sessions := make([]*stripeSession, 0, len(f.sessions))
	for sess := range f.sessions {
		sessions = append(sessions, sess)
	}
	f.mu.Unlock()
	out := make([]StripeFlowStat, 0, len(sessions))
	for _, sess := range sessions {
		sess.mu.Lock()
		if sess.closed {
			sess.mu.Unlock()
			continue
		}
		st := StripeFlowStat{
			HostTag:       TargetTag(sess.stream.host, sess.stream.port),
			Server:        sess.stream.mc.serverName,
			Width:         sess.aliveCountLocked(),
			MaxWidth:      sess.maxW,
			ReorderBytes:  sess.downBufBytes,
			DeliveryBytes: sess.deliverBytes,
			Probe:         sess.slotProbe,
			Bypass:        sess.slotBypass,
		}
		started := sess.startedAt
		sess.mu.Unlock()
		st.BytesUp = sess.stream.bytesUp.Load()
		st.BytesDown = sess.stream.bytesDown.Load()
		if !started.IsZero() {
			if sec := time.Since(started).Seconds(); sec > 0 {
				st.RateMbps = float64(st.BytesUp+st.BytesDown) * 8 / sec / 1e6
			}
		}
		if sess.stream.mc.pool != nil {
			st.BreakerTripped = sess.stream.mc.pool.stripeBreakerTripped()
		}
		out = append(out, st)
	}
	return out
}

// StartFlowStatsLogger 启动 5 分钟汇总日志（幂等）：只记计数
// 与速率，不记目标/IP（host 一律哈希标签口径）。计数无变化
// 时不打（空闲不刷日志）。
func (c *Config) StartFlowStatsLogger() {
	if c == nil {
		return
	}
	f := c.ensureFlow()
	f.summaryOnce.Do(func() {
		go func() {
			ticker := time.NewTicker(5 * time.Minute)
			defer ticker.Stop()
			var last string
			var lastAt time.Time
			var lastBytes int64
			for range ticker.C {
				st := c.FlowStats()
				bytes := st.BytesBulk + st.BytesInteractive
				now := time.Now()
				agg := 0.0
				if !lastAt.IsZero() && now.After(lastAt) {
					agg = float64(bytes-lastBytes) * 8 / now.Sub(lastAt).Seconds() / 1e6
				}
				lastAt, lastBytes = now, bytes
				line := fmt.Sprintf("stats: agg_mbps=%.1f stripe_sessions=%d active_flows=%d join_ok=%d join_fail=%d shards_down=%d shards_up=%d retrans=%d retx_nack=%d retx_mloss=%d dup_shards=%d reorder_rate=%.4f dup_rate=%.4f gap_avg_ms=%.0f gap_hist=%v pace_waits=%d pace_wait_avg_ms=%.1f pace_wait_max_ms=%.1f queue_wait_inter_avg_ms=%.1f queue_wait_bulk_avg_ms=%.1f rtt_loaded_avg_ms=%.0f rtprop_avg_ms=%.0f win_resend=%d breaker_trips=%d grow_reorder=%d grow_pressure=%d grow_rising=%d grow_suppressed=%d reorder_q=%d delivery_q=%d hybrid=%v hybrid_enter=%d hybrid_exit=%d hybrid_plain_held=%d hybrid_stripe_delayed=%d hybrid_pools=%v",
					agg, st.StripeSessions, len(st.StripeFlows), st.StripeJoinOK, st.StripeJoinFail,
					st.StripeShardsDown, st.StripeShardsUp, st.StripeRetransmit, st.StripeRetxNack,
					st.StripeRetxMemberLoss, st.StripeDupShards, st.ReorderRate, st.DupShardRate,
					st.GapAvgMs, st.GapHistMs, st.PaceWaitCount, st.PaceWaitAvgMs, st.PaceWaitMaxMs,
					st.WriteWaitInterAvgMs, st.WriteWaitBulkAvgMs, st.RTTLoadedAvgMs, st.RTpropAvgMs,
					st.StripeWindowResend, st.StripeBreakerTrips, st.GrowReorder, st.GrowPressure,
					st.GrowRising, st.GrowSuppressed, st.ReorderQueueBytes, st.DeliveryQueueBytes,
					st.HybridEnabled, st.HybridEnter, st.HybridExit, st.HybridPlainHeld, st.HybridStripeDelayed, st.HybridPools)
				if line == last {
					continue
				}
				last = line
				log.Print(line)
			}
		}()
	})
}

// ensureFlow 懒建流分配状态（手工构造 Config 的兜底）。
func (c *Config) ensureFlow() *flowState {
	if c.flow != nil {
		return c.flow
	}
	if c.poolMu == nil { // 手工构造 Config（测试）：单线程兜底
		c.flow = &flowState{bulkHosts: make(map[string]time.Time)}
		return c.flow
	}
	c.poolMu.Lock()
	defer c.poolMu.Unlock()
	if c.flow == nil {
		c.flow = &flowState{bulkHosts: make(map[string]time.Time)}
	}
	return c.flow
}

// FlowAllocationEnabled 流分配是否启用（默认开，flow_allocation: false 关闭）。
func (c *Config) FlowAllocationEnabled() bool {
	if c == nil || c.FlowAllocation == nil {
		return true
	}
	return *c.FlowAllocation
}

// bulkThresholdBytes 大流判定阈值（字节）。
func (c *Config) bulkThresholdBytes() int64 {
	kb := defaultBulkThresholdKB
	if c != nil && c.BulkThresholdKB > 0 {
		kb = c.BulkThresholdKB
	}
	return int64(kb) << 10
}

// bulkMaxStreamsPerConn 每条 bulk 连接的预判大流软上限。
func (c *Config) bulkMaxStreamsPerConn() int {
	if c != nil && c.BulkMaxStreamsPerConn > 0 {
		return c.BulkMaxStreamsPerConn
	}
	return defaultBulkMaxStreamsPerConn
}

// interactiveReserve 希望保留的干净连接数（钳在池大小-1 内，
// 保证至少留一条给大流；poolSize<=1 时为 0，分配退化为旧行为）。
func (c *Config) interactiveReserve(poolSize int) int {
	r := defaultInteractiveReserve
	if c != nil && c.InteractiveReserveConns != nil {
		r = *c.InteractiveReserveConns
	}
	if r < 0 {
		r = 0
	}
	if poolSize > 0 && r > poolSize-1 {
		r = poolSize - 1
	}
	return r
}

// bulkHostSuffixes 生效的预判大流域名后缀表：bulk_host_suffixes
// 写了按配置、没写用内置表；bulk_domains 始终追加合并。
func (c *Config) bulkHostSuffixes() []string {
	base := defaultBulkHostSuffixes
	if c != nil && c.BulkHostSuffixes != nil {
		base = c.BulkHostSuffixes
	}
	if c == nil || len(c.BulkDomains) == 0 {
		return base
	}
	out := make([]string, 0, len(base)+len(c.BulkDomains))
	out = append(out, base...)
	out = append(out, c.BulkDomains...)
	return out
}

// isBulkDomain host 是否命中预判大流域名表（后缀匹配）。
func (c *Config) isBulkDomain(host string) bool {
	h := NormalizeTargetHost(host)
	if h == "" {
		return false
	}
	for _, suf := range c.bulkHostSuffixes() {
		suf = strings.TrimPrefix(NormalizeTargetHost(suf), ".")
		if suf != "" && (h == suf || strings.HasSuffix(h, "."+suf)) {
			return true
		}
	}
	return false
}

// classifyFlowAtOpen 建流时预判流类别：命中大流域名后缀、或同一
// host 近期产生过已确认大流 → 预判大流；其余按交互流。
// 分配关闭时恒为交互（pick 退回旧行为）。
func (c *Config) classifyFlowAtOpen(host string) int {
	return c.classifyFlowAtOpenBulk(host, false)
}

// classifyFlowAtOpenBulk 同 classifyFlowAtOpen，ruleBulk 为规则
// bulk: true 标记（v4.25）：直接预判大流。注意条带预判不依赖
// 流分配开关——flow_allocation: false 时域名/规则预判仍生效
// （条带化是独立功能），只是落点分离关闭。
func (c *Config) classifyFlowAtOpenBulk(host string, ruleBulk bool) int {
	if ruleBulk || c.isBulkDomain(host) {
		return flowClassBulk
	}
	if !c.FlowAllocationEnabled() {
		return flowClassInteractive
	}
	h := NormalizeTargetHost(host)
	if h == "" {
		return flowClassInteractive
	}
	f := c.ensureFlow()
	f.mu.Lock()
	defer f.mu.Unlock()
	if exp, ok := f.bulkHosts[h]; ok {
		if time.Now().Before(exp) {
			return flowClassBulk
		}
		delete(f.bulkHosts, h)
	}
	return flowClassInteractive
}

// BulkHintForHost 导出预判大流判定（v4.43 修复 A）：TUN 路径
// 拨 IP 字面量时域名后缀/同 host 历史预判全部失效（fast.com
// 流被当交互流、混合模式计数迟到），安卓 netstack 用 DNS
// 反查到的域名调本函数，把 likelyBulk 标记带进
// DialStreamViaBulk——拨号仍走 IP（不重解析、CDN 边缘不变），
// 只借域名的分类。命中口径与 classifyFlowAtOpenBulk 一致
// （大流域名后缀表 + 近期已确认大流 host 缓存）。
func (c *Config) BulkHintForHost(host string) bool {
	return c.classifyFlowAtOpenBulk(host, false) == flowClassBulk
}

// noteBulkHost 记录某 host 产生过已确认大流（后续同 host 流预判大流）。
func (c *Config) noteBulkHost(host string) {
	h := NormalizeTargetHost(host)
	if h == "" {
		return
	}
	f := c.ensureFlow()
	now := time.Now()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.bulkHosts) >= bulkHostCacheMax {
		// 有界：先清过期项，仍满则不记新项（预判只是优化，丢了无碍）。
		for k, exp := range f.bulkHosts {
			if now.After(exp) {
				delete(f.bulkHosts, k)
			}
		}
		if len(f.bulkHosts) >= bulkHostCacheMax {
			return
		}
	}
	f.bulkHosts[h] = now.Add(bulkHostCacheTTL)
}

// noteWriteWait 记录一帧 DATA 在写队列里的等待（入队→写完），
// 按流类别分开——交互流等待是否被大流压住的直接证据。
func (c *Config) noteWriteWait(bulk bool, d time.Duration) {
	if c == nil || d < 0 {
		return
	}
	f := c.ensureFlow()
	ns := d.Nanoseconds()
	if bulk {
		f.writeWaitBulkCount.Add(1)
		f.writeWaitBulkNanos.Add(ns)
		for {
			old := f.writeWaitBulkMax.Load()
			if ns <= old || f.writeWaitBulkMax.CompareAndSwap(old, ns) {
				break
			}
		}
		return
	}
	f.writeWaitInterCount.Add(1)
	f.writeWaitInterNanos.Add(ns)
	for {
		old := f.writeWaitInterMax.Load()
		if ns <= old || f.writeWaitInterMax.CompareAndSwap(old, ns) {
			break
		}
	}
}

// FlowStats 流分配计数器快照（控制台/安卓状态页用）。
type FlowStats struct {
	Enabled             bool    `json:"enabled"`
	BulkThresholdKB     int     `json:"bulkThresholdKb"`
	ClassifiedBulk      int64   `json:"classifiedBulk"`
	LikelyBulkPlaced    int64   `json:"likelyBulkPlaced"`
	LikelyBulkNewConn   int64   `json:"likelyBulkNewConn"`
	InteractiveClean    int64   `json:"interactiveClean"`
	InteractiveOnBulk   int64   `json:"interactiveOnBulk"`
	PoolGrewForClean    int64   `json:"poolGrewForClean"`
	BytesBulk           int64   `json:"bytesBulk"`
	BytesInteractive    int64   `json:"bytesInteractive"`
	WriteWaitInterAvgMs float64 `json:"writeWaitInteractiveAvgMs"`
	WriteWaitInterMaxMs float64 `json:"writeWaitInteractiveMaxMs"`
	WriteWaitBulkAvgMs  float64 `json:"writeWaitBulkAvgMs"`
	WriteWaitBulkMaxMs  float64 `json:"writeWaitBulkMaxMs"`
	StripeSessions      int64   `json:"stripeSessions"`
	StripePreemptive    int64   `json:"stripePreemptive"`
	StripeWidthGrow     int64   `json:"stripeWidthGrow"`
	StripeWidthShrink   int64   `json:"stripeWidthShrink"`
	StripeUpgradeFailed int64   `json:"stripeUpgradeFailed"`
	StripeShardsDown    int64   `json:"stripeShardsDown"`
	StripeShardsUp      int64   `json:"stripeShardsUp"`
	StripeRetransmit    int64   `json:"stripeRetransmit"`
	StripeMemberLoss    int64   `json:"stripeMemberLoss"`
	// v4.32 审计 Batch2 可观测性（控制台 /api/status）。
	StripeJoinOK         int64            `json:"stripeJoinOk"`
	StripeJoinFail       int64            `json:"stripeJoinFail"`
	JoinSuccessRate      float64          `json:"joinSuccessRate"`
	StripeRetxNack       int64            `json:"stripeRetxNack"`
	StripeRetxMemberLoss int64            `json:"stripeRetxMemberLoss"`
	StripeDupShards      int64            `json:"stripeDupShards"`
	StripeBreakerTrips   int64            `json:"stripeBreakerTrips"`
	StripeSlotDenied     int64            `json:"stripeSlotDenied"`
	StripeWindowResend   int64            `json:"stripeWindowResend"`
	ReorderRate          float64          `json:"reorderRate"`  // 缺口次数/下行分片
	DupShardRate         float64          `json:"dupShardRate"` // 重复分片/下行分片
	GapAvgMs             float64          `json:"gapAvgMs"`
	GapHistMs            [5]int64         `json:"gapHistMs"` // <=100/300/600/1200/>1200
	PaceWaitCount        int64            `json:"paceWaitCount"`
	PaceWaitAvgMs        float64          `json:"paceWaitAvgMs"`
	PaceWaitMaxMs        float64          `json:"paceWaitMaxMs"`
	RTTLoadedAvgMs       float64          `json:"rttLoadedAvgMs"`
	RTpropAvgMs          float64          `json:"rtpropAvgMs"`
	GrowReorder          int64            `json:"growReorder"`
	GrowPressure         int64            `json:"growPressure"`
	GrowRising           int64            `json:"growRising"`
	GrowSuppressed       int64            `json:"growSuppressed"`
	ReorderQueueBytes    int64            `json:"reorderQueueBytes"`  // 活跃会话合计
	DeliveryQueueBytes   int64            `json:"deliveryQueueBytes"` // 活跃会话合计
	StripeFlows          []StripeFlowStat `json:"stripeFlows"`
	BreakerState         string           `json:"breakerState"` // 当前节点池熔断状态
	// v4.42 混合模式（hybrid.go）：开关、切换/门控计数与每池
	// 模式+大流构成（plain vs striped），A/B 生效可核。
	HybridEnabled       bool             `json:"hybridEnabled"`
	HybridEnter         int64            `json:"hybridEnter"`
	HybridExit          int64            `json:"hybridExit"`
	HybridPlainHeld     int64            `json:"hybridPlainHeld"`
	HybridStripeDelayed int64            `json:"hybridStripeDelayed"`
	HybridPools         []HybridPoolStat `json:"hybridPools"`
}

// FlowStats 返回流分配计数器快照。
func (c *Config) FlowStats() FlowStats {
	f := c.ensureFlow()
	avg := func(count, nanos int64) float64 {
		if count <= 0 {
			return 0
		}
		return float64(nanos) / float64(count) / 1e6
	}
	kb := defaultBulkThresholdKB
	if c.BulkThresholdKB > 0 {
		kb = c.BulkThresholdKB
	}
	st := FlowStats{
		Enabled:              c.FlowAllocationEnabled(),
		BulkThresholdKB:      kb,
		ClassifiedBulk:       f.classifiedBulk.Load(),
		LikelyBulkPlaced:     f.likelyBulkPlaced.Load(),
		LikelyBulkNewConn:    f.likelyBulkNewConn.Load(),
		InteractiveClean:     f.interactiveClean.Load(),
		InteractiveOnBulk:    f.interactiveOnBulk.Load(),
		PoolGrewForClean:     f.poolGrewForClean.Load(),
		BytesBulk:            f.bytesBulk.Load(),
		BytesInteractive:     f.bytesInteractive.Load(),
		WriteWaitInterAvgMs:  avg(f.writeWaitInterCount.Load(), f.writeWaitInterNanos.Load()),
		WriteWaitInterMaxMs:  float64(f.writeWaitInterMax.Load()) / 1e6,
		WriteWaitBulkAvgMs:   avg(f.writeWaitBulkCount.Load(), f.writeWaitBulkNanos.Load()),
		WriteWaitBulkMaxMs:   float64(f.writeWaitBulkMax.Load()) / 1e6,
		StripeSessions:       f.stripeSessions.Load(),
		StripePreemptive:     f.stripePreemptive.Load(),
		StripeWidthGrow:      f.stripeWidthGrow.Load(),
		StripeWidthShrink:    f.stripeWidthShrink.Load(),
		StripeUpgradeFailed:  f.stripeUpgradeFailed.Load(),
		StripeShardsDown:     f.stripeShardsDown.Load(),
		StripeShardsUp:       f.stripeShardsUp.Load(),
		StripeRetransmit:     f.stripeRetransmit.Load(),
		StripeMemberLoss:     f.stripeMemberLoss.Load(),
		StripeJoinOK:         f.stripeJoinOK.Load(),
		StripeJoinFail:       f.stripeJoinFail.Load(),
		StripeRetxNack:       f.stripeRetxNack.Load(),
		StripeRetxMemberLoss: f.stripeRetxMemberLoss.Load(),
		StripeDupShards:      f.stripeDupShards.Load(),
		StripeBreakerTrips:   f.stripeBreakerTrips.Load(),
		StripeSlotDenied:     f.stripeSlotDenied.Load(),
		StripeWindowResend:   f.stripeWindowResend.Load(),
		GapAvgMs:             avg(f.gapCount.Load(), f.gapNanos.Load()),
		PaceWaitCount:        f.paceWaitCount.Load(),
		PaceWaitAvgMs:        avg(f.paceWaitCount.Load(), f.paceWaitNanos.Load()),
		PaceWaitMaxMs:        float64(f.paceWaitMaxNanos.Load()) / 1e6,
		RTTLoadedAvgMs:       avg(f.rttCount.Load(), f.rttNanos.Load()),
		RTpropAvgMs:          avg(f.rttCount.Load(), f.rtpropNanos.Load()),
		GrowReorder:          f.growReorder.Load(),
		GrowPressure:         f.growPressure.Load(),
		GrowRising:           f.growRising.Load(),
		GrowSuppressed:       f.growSuppressed.Load(),
	}
	for i := range st.GapHistMs {
		st.GapHistMs[i] = f.gapHist[i].Load()
	}
	if ok, fail := st.StripeJoinOK, st.StripeJoinFail; ok+fail > 0 {
		st.JoinSuccessRate = float64(ok) / float64(ok+fail)
	}
	if st.StripeShardsDown > 0 {
		st.ReorderRate = float64(f.gapCount.Load()) / float64(st.StripeShardsDown)
		st.DupShardRate = float64(st.StripeDupShards) / float64(st.StripeShardsDown)
	}
	st.StripeFlows = c.stripeFlowStats()
	for _, fl := range st.StripeFlows {
		st.ReorderQueueBytes += fl.ReorderBytes
		st.DeliveryQueueBytes += fl.DeliveryBytes
	}
	st.BreakerState = c.breakerState()
	st.HybridEnabled = c.hybridEnabled()
	st.HybridEnter = f.hybridEnter.Load()
	st.HybridExit = f.hybridExit.Load()
	st.HybridPlainHeld = f.hybridPlainHeld.Load()
	st.HybridStripeDelayed = f.hybridStripeDelayed.Load()
	st.HybridPools = c.hybridPoolStats()
	return st
}

// breakerState 当前节点池的熔断状态字符串（控制台展示）：
// normal / cooldown（剩余秒）/ probe。池未建返回 normal。
func (c *Config) breakerState() string {
	if c == nil || c.poolMu == nil {
		return "normal"
	}
	c.poolMu.Lock()
	var p *Pool
	if c.pools != nil {
		p = c.pools[c.ActiveServerName()]
	}
	c.poolMu.Unlock()
	if p == nil {
		return "normal"
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	if now.Before(p.stripeBreakerUntil) {
		return fmt.Sprintf("cooldown %ds", int(time.Until(p.stripeBreakerUntil).Seconds()))
	}
	if !p.stripeBreakerUntil.IsZero() {
		if p.stripeProbeActive {
			return "probe"
		}
		return "probe-pending"
	}
	return "normal"
}

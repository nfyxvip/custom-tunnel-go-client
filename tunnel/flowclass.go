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
	return FlowStats{
		Enabled:             c.FlowAllocationEnabled(),
		BulkThresholdKB:     kb,
		ClassifiedBulk:      f.classifiedBulk.Load(),
		LikelyBulkPlaced:    f.likelyBulkPlaced.Load(),
		LikelyBulkNewConn:   f.likelyBulkNewConn.Load(),
		InteractiveClean:    f.interactiveClean.Load(),
		InteractiveOnBulk:   f.interactiveOnBulk.Load(),
		PoolGrewForClean:    f.poolGrewForClean.Load(),
		BytesBulk:           f.bytesBulk.Load(),
		BytesInteractive:    f.bytesInteractive.Load(),
		WriteWaitInterAvgMs: avg(f.writeWaitInterCount.Load(), f.writeWaitInterNanos.Load()),
		WriteWaitInterMaxMs: float64(f.writeWaitInterMax.Load()) / 1e6,
		WriteWaitBulkAvgMs:  avg(f.writeWaitBulkCount.Load(), f.writeWaitBulkNanos.Load()),
		WriteWaitBulkMaxMs:  float64(f.writeWaitBulkMax.Load()) / 1e6,
		StripeSessions:      f.stripeSessions.Load(),
		StripePreemptive:    f.stripePreemptive.Load(),
		StripeWidthGrow:     f.stripeWidthGrow.Load(),
		StripeWidthShrink:   f.stripeWidthShrink.Load(),
		StripeUpgradeFailed: f.stripeUpgradeFailed.Load(),
		StripeShardsDown:    f.stripeShardsDown.Load(),
		StripeShardsUp:      f.stripeShardsUp.Load(),
		StripeRetransmit:    f.stripeRetransmit.Load(),
		StripeMemberLoss:    f.stripeMemberLoss.Load(),
	}
}

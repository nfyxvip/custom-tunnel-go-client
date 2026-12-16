// 自定义加密隧道 - Go 客户端：条带 BBR 风格自适应流控（v4.27，
// v4.29 共享估计器）
//
// 背景（2026-12-14 审计）：条带固定窗口下行 4MiB / 上行 2MiB 远超
// 路径 BDP，满载延迟 323-807ms，排队全在应用层（节点内核已
// BBR+fq）。v4.27 给每个条带会话/方向一个 BBR 风格估计器后单流
// 满载延迟大降，但 2026-12-14 晚高峰实测 loaded 仍 860ms-1.2s：
// 4 个条带会话各估各的 BtlBw、各定 cap=1.75×BDP，共享同一瓶颈
// 却互不知情，聚合 inflight 可达设计值约 4 倍。v4.29 改为每节点
// （客户端每池上行 / 服务端每客户端组下行）一个共享估计器：
//
//   - 每会话仍按交付边界采样自己的交付速率（max 滤波）与 RTprop
//     （min 滤波）；聚合 BtlBw = 活跃会话速率之和，聚合 RTprop =
//     活跃会话最小值；
//   - 聚合 inflight 上限 = capGain(默认 1.5) × 聚合 BDP，按会话
//     速率权重公平分配，未用份额可借（cap_i 至少公平份额、至多
//     聚合上限减他人 inflight），协商窗口仍是单会话硬上限；
//   - pacing 令牌桶聚合一份：速率 = 1.15×聚合 BtlBw（Startup 期
//     2.89×），突发额度聚合 256KiB，不再每会话一份；
//   - 估计未建立前 Startup：聚合 cap = 256KiB + 1.5×聚合已交付；
//   - 停滞看门狗（v4.28）：paceWait 上限 250ms、pacing 速率下限、
//     单会话 3 秒无交付只摘除自己的估计份额（不毒化共享估计），
//     聚合 3 秒无交付才整体重置回 Startup 打破自锁。
//
// 开关：stripe_bbr_enabled / stripe_pacing_enabled（默认开）、
// stripe_bbr_cap_gain（默认 1.5，范围 1.0-2.5）。关闭 BBR 时 cap
// 恒为协商窗口、成员上限回旧 window/2，行为与 v4.26 一致。
// 服务端同名实现见服务端仓库 bbr.go，两处逻辑保持一致。
package tunnel

import (
	"math"
	"sync"
	"time"
)

const (
	bbrMinCapBytes  = 256 << 10 // 单会话 inflight 上限下限（多会话时按活跃数分摊，见 allocateLocked）
	bbrInitCapBytes = 256 << 10 // Startup 初始聚合 cap
	bbrCapGain      = 1.5       // 聚合 cap = BDP × gain（v4.29 由 1.75 降：共享估计后聚合口径已准，1.75 只剩排队）
	bbrPacingGain   = 1.15      // pacing 速率 = 聚合 BtlBw × gain
	bbrBurstBytes   = 256 << 10 // pacing 突发额度（聚合一份）
	bbrRTpropWindow = 10 * time.Second
	// 交付速率采样最小间隔：信用批处理（32KiB）下间隔太短会把
	// 批到达误读成瞬时高速率；攒到 5ms 再采样，max 滤波兜底。
	bbrMinSampleInterval = 5 * time.Millisecond
	// v4.28 防停滞：paceWait 上限与估计过期重置。2026-12-14
	// lsj33 fast.com 下行 7.4Kbps 实锤：交付停滞后无新样本，
	// bw 估计停在极低值，paceWait=债务/极低速率可达分钟级，
	// 成员全睡死、更无交付，自锁。pacing 只是整形，单片等待
	// 绝不许超过 250ms。
	bbrMaxPaceWait    = 250 * time.Millisecond
	bbrStaleAfter     = 3 * time.Second
	bbrMinPaceRateBps = 1 << 20 // pacing 速率下限 1MiB/s，低于此不整形
	// bbrActiveWindow 会话算“活跃”的交付推进新鲜度：超窗会话的
	// bw 不计入聚合、份额释放给他人（停滞会话不毒化共享估计）。
	bbrActiveWindow = 3 * time.Second
)

type bbrBwSample struct {
	at   time.Time
	rate float64 // bytes/s
}

// bbrShared 每节点/每客户端组共享的聚合估计状态（v4.29）。
// mu 保护全部字段；会话估计器的方法持会话锁再取本锁，顺序固定
// （会话锁 -> shared.mu），shared 内不回调会话，无死锁环。
type bbrShared struct {
	mu          sync.Mutex
	capGain     float64
	pacingGain  float64
	probe       bool // 单会话周期探宽（仿真对照组可关）
	paceGateOff bool // 关闭 inflight pacing 门控（仿真对照组用，生产恒 false）
	members     map[*bbrEstimator]struct{}

	// 聚合 Startup 状态：聚合交付够大且聚合 bw 平台后退出。
	startup       bool
	aggDelivered  int64 // 本轮 Startup 以来聚合已交付（重置清零）
	bwAtRound     float64
	roundCheck    time.Time
	plateauRounds int

	// 聚合 BtlBw max 滤波记忆：会话退出/空闲时聚合速率不立即
	// 塌陷，剩余会话可借满聚合上限（否则 cap 钳在自己当前
	// 速率的 1.5×BDP、爬升被拖慢）。窗长约 10×RTprop 下限 2s，
	// 与 BBR bw max 滤波同口径。
	bwPeak   float64
	bwPeakAt time.Time
	// 聚合 pacing 令牌桶（可为负=债务）。
	tokens   float64
	lastPace time.Time
	// lastProgress 最近一次任一会话交付推进（聚合停滞看门狗）。
	lastProgress time.Time
	// 聚合交付速率下限（v2.10.13/v4.39）：200ms 窗内聚合实际
	// 交付字节/时长。aggBw 不得低于已观测到的聚合交付速率
	// （×0.95）——簇状 WINDOW 下每会话采样可系统性低估，
	// 但聚合交付量本身不会说谎，下限直接打破低估固定点。
	delivWinBytes int64
	delivWinFirst int64
	delivWinAt    time.Time
	// underEst 聚合交付下限显著高于会话采样和（估计确证
	// 低估）：强探宽只在此启用，饱和路径保持温和探宽防队列。
	underEst     bool
	delivFloor   float64
	delivFloorAt time.Time
	// 稳定性阻尼（2026-12-15 真机 22 vs 120 Mbps 震荡）：
	// rtpropMin 长期最小 RTT，cap 用的 rtprop 不得远超它，
	// 否则排队抬高的 rtprop 与 aggBw 相乘把 cap 顶爆；
	// drainUntil 排队延迟过大时短暂收 cap/pacing 排空队列。
	rtpropMin   time.Duration
	rtpropMinAt time.Time
	drainUntil  time.Time
	// aggCapBytes/aggInflight 最近一次重算的聚合 cap 与聚合
	// inflight（pacing 门控用，见 paceWait）。
	aggCapBytes int64
	aggInflight int64
}

func newBBRShared(capGain float64, now time.Time) *bbrShared {
	if capGain <= 0 {
		capGain = bbrCapGain
	}
	return &bbrShared{
		capGain:      capGain,
		pacingGain:   bbrPacingGain,
		probe:        true,
		members:      make(map[*bbrEstimator]struct{}),
		startup:      true,
		tokens:       bbrBurstBytes,
		lastPace:     now,
		lastProgress: now,
	}
}

// bbrEstimator 单会话单方向的估计句柄：自己的交付速率/RTprop
// 采样 + 共享聚合的 cap 分配与 pacing。
//
// 锁纪律（v2.10.8/v4.32 审计 Batch2 修复跨会话数据竞争）：
// 本结构体全部可变字段只在 shared.mu 内读写——聚合重算
// （aggregateLocked/recomputeLocked）持 shared.mu 读其他会话
// 的 bw/rtprop/inflight/lastProgress，若 onDelivered/onRTT 在
// 锁外写自己的字段即与之竞争（v2.10.5/v4.29 引入共享估计器
// 时 onDelivered 前半段、onRTT 全段、cap() 都在锁外）。
// enabled/pacing/maxWin/start/shared 建后不变，可锁外读。
// 调用方通常先持会话锁再进本锁（顺序固定 会话锁->shared.mu），
// shared 内不回调会话，无死锁环。paceWait 的睡眠在锁外。
type bbrEstimator struct {
	enabled bool
	pacing  bool
	maxWin  int64
	start   time.Time
	shared  *bbrShared

	delivered       int64 // 已观察到的累计交付（信用绝对量）
	prevDelivered   int64 // 上次信用推进量（Δdelivered/Δt 采样）
	prevDeliveredAt time.Time
	// 累积采样窗（v2.10.13/v4.39）：子间隔交付字节累积不清零，
	// 攒满 20ms 才采样。旧实现每 call 无条件重置计时并丢弃
	// <20ms 的字节：簇状 WINDOW（缺口释放后一簇信用帧）只有
	// 簇首一小片按整段缺口时长采样、其余全丢，估计锁死在
	// 簇首片/缺口时长（sanfo 实测聚合 ~20Mbps vs 路径 44-96）。
	accumBytes   int64
	accumFirst   int64 // 窗首片字节（采样分子扣除，防 off-by-one 高估）
	accumSince   time.Time
	lastSampleAt time.Time
	startup      bool // 本会话是否还在 Startup（与共享状态同步展示）
	samples      []bbrBwSample
	bw           float64 // 本会话交付速率 max 滤波 bytes/s，0=未知
	rtprop       time.Duration
	rtpropAt     time.Time
	capBytes     int64
	paceRate     float64 // 聚合 pacing 速率（展示/测试用）
	inflight     int64   // 本会话已发送未交付近似量（份额借用计算）
	// lastProgress 最近一次交付推进时刻（停滞看门狗/活跃判定）。
	lastProgress time.Time
	closed       bool
}

func newBBREstimator(enabled, pacing bool, maxWin int64, now time.Time) *bbrEstimator {
	return newBBREstimatorIn(nil, enabled, pacing, maxWin, now)
}

// newBBREstimatorIn 在共享估计器下建会话句柄；shared 为 nil 时
// 自建一份（单会话行为与 v4.28 一致，仅 cap gain 默认 1.5）。
func newBBREstimatorIn(shared *bbrShared, enabled, pacing bool, maxWin int64, now time.Time) *bbrEstimator {
	if shared == nil {
		shared = newBBRShared(bbrCapGain, now)
	}
	e := &bbrEstimator{enabled: enabled, pacing: pacing, maxWin: maxWin, start: now, shared: shared, startup: enabled, lastProgress: now}
	shared.mu.Lock()
	shared.resetAggIfStaleLocked(now)
	shared.members[e] = struct{}{}
	e.recomputeLocked(now)
	shared.mu.Unlock()
	return e
}

// close 注销会话（会话结束时调）：份额与 bw 立即退出聚合。
func (e *bbrEstimator) close() {
	if e == nil {
		return
	}
	e.shared.mu.Lock()
	delete(e.shared.members, e)
	e.closed = true
	e.shared.mu.Unlock()
}

// onDelivered 信用推进时调用。delivered 为对端累计已交付绝对量；
// boundarySentAt/boundaryDeliveredAtSend 为交付边界（最高 ack
// 分片）的发送时刻与发送时已交付量（无 ack 推进时为零值）。
// 交付速率按 BBR 原生口径采样：
// rate = (delivered - boundaryDeliveredAtSend) / (now - boundarySentAt)
// 即边界分片在途期间的交付速率。乱序缺口填补的信用突发、慢
// 启动首批突发都不会尖峰误读（分子分母同含缺口/RTT 时长）。
func (e *bbrEstimator) onDelivered(delivered int64, now, boundarySentAt time.Time, boundaryDeliveredAtSend, inflight int64) {
	if e == nil {
		return
	}
	e.shared.mu.Lock()
	defer e.shared.mu.Unlock()
	if delivered <= e.delivered {
		return
	}
	delta := delivered - e.delivered
	// Δdelivered/Δt 采样（2026-12-15 聚合固定点修复）：边界
	// 采样在信用大跳（乱序缺口释放/WINDOW 合并）时被
	// (cap-D)/RTprop  bound 住，估计无法增长、多会话又无探宽，
	// 聚合锁死在低估值（sanfo 实测 23 vs 简单 mux 96 Mbps）。
	// 信用推进速率本身是交付速率的直接观测，与边界采样取
	// max 滤波后者。
	// 累积 Δdelivered/Δt 采样：字节与计时都累积到满 20ms
	// 才采样，子间隔字节不丢弃、计时不无条件重置（见
	// accumBytes 注释）。簇状 WINDOW 的整簇字节按含缺口的
	// 真实时长计速率，不再只剩簇首一小片。
	if e.accumSince.IsZero() {
		e.accumSince = now
		e.accumFirst = delta
	}
	e.accumBytes += delta
	if dt := now.Sub(e.accumSince); dt >= 20*time.Millisecond && e.accumBytes > e.accumFirst {
		// 分子扣窗首片：首片是窗开始前交付的，计入会把
		// 速率高估一个片/窗长（10ms 间隔时高估 50%）。
		rate := float64(e.accumBytes-e.accumFirst) / dt.Seconds()
		// 突发守卫：单样本至多 4×当前估计（旧 2× 在低估
		// 固定点爬升太慢，簇间隔 ~250ms 时翻倍要数秒）；
		// 无估计时不钳，首样本即真实交付速率。
		if e.bw > 0 && rate > 4*e.bw {
			rate = 4 * e.bw
		}
		e.samples = append(e.samples, bbrBwSample{at: now, rate: rate})
		e.pruneSamples(now)
		e.accumBytes, e.accumFirst = 0, 0
		e.accumSince = time.Time{}
	}
	// 聚合交付下限窗：200ms 聚合实际交付速率（见 delivFloor）。
	sh := e.shared
	if sh.delivWinAt.IsZero() {
		sh.delivWinAt = now
		sh.delivWinFirst = delta
	}
	sh.delivWinBytes += delta
	if dt := now.Sub(sh.delivWinAt); dt >= 200*time.Millisecond && sh.delivWinBytes > sh.delivWinFirst {
		if sh.delivWinFirst*2 > sh.delivWinBytes && sh.delivFloor > 0 {
			// 首片占窗大半（HOL trickle 窗）：raw=(bytes-first)/dt
			// 是扣除假象而非真实交付速率，丢弃该窗保 floor。
			// v2.10.14 实锤：此类窗把 floor ratchet 塌到
			// 1.3-4.6Mbps，cap 下限 256KiB 固定点 ~1.7Mbps。
			sh.delivWinBytes, sh.delivWinFirst = 0, 0
			sh.delivWinAt = time.Time{}
			goto floorDone
		}
		rawFloor := float64(sh.delivWinBytes-sh.delivWinFirst) / dt.Seconds()
		// 下限平滑：缺口释放的簇交付会在 200ms 窗内把原始
		// 下限冲到路径数倍，floor 直接当 aggBw 会过冲排队。
		// 上升每窗至多 1.6 倍并与旧值各半混合；下降慢跟随
		// 0.85/0.15——trickle 窗 raw 是信用节律非路径速率，
		// 原 0.3/0.7 快速跟随即 ratchet 塌陷（v2.10.15 修正）。
		if sh.delivFloor > 0 && now.Sub(sh.delivFloorAt) < 2*time.Second {
			if rawFloor > sh.delivFloor {
				if cap := sh.delivFloor * 1.6; rawFloor > cap {
					rawFloor = cap
				}
				sh.delivFloor = 0.5*sh.delivFloor + 0.5*rawFloor
			} else {
				sh.delivFloor = 0.85*sh.delivFloor + 0.15*rawFloor
			}
		} else {
			sh.delivFloor = rawFloor
		}
		sh.delivFloorAt = now
		sh.delivWinBytes, sh.delivWinFirst = 0, 0
		sh.delivWinAt = time.Time{}
	}
floorDone:
	e.prevDelivered = delivered
	e.prevDeliveredAt = now
	e.delivered = delivered
	e.lastProgress = now
	e.inflight = inflight
	if !boundarySentAt.IsZero() && now.Sub(e.lastSampleAt) >= bbrMinSampleInterval {
		if interval := now.Sub(boundarySentAt); interval > 0 {
			rate := float64(delivered-boundaryDeliveredAtSend) / interval.Seconds()
			// 物理上限 inflight/RTprop 兜底钳制。
			if e.rtprop > 0 && inflight > 0 {
				if maxRate := float64(inflight+delta) / e.rtprop.Seconds(); rate > maxRate {
					rate = maxRate
				}
			}
			if rate > 0 {
				e.lastSampleAt = now
				e.samples = append(e.samples, bbrBwSample{at: now, rate: rate})
				e.pruneSamples(now)
			}
		}
	}
	e.shared.aggDelivered += delta
	e.shared.lastProgress = now
	e.shared.checkStartupExitLocked(now)
	e.recomputeLocked(now)
}

// checkStartupExitLocked 聚合 bw 平台判定：聚合交付够大后每
// RTprop 检查一次，聚合 bw 增长 <25% 连续 3 轮即退出 Startup。
// 调用方持 shared.mu。
func (s *bbrShared) checkStartupExitLocked(now time.Time) {
	if !s.startup {
		return
	}
	aggBw, rtprop, _ := s.aggregateLocked(now)
	// 退出门槛随 BDP 缩放：1MiB 在 240ms/96Mbps 下不足半个
	// BDP，720ms 平台就退出会把 cap 砍到低估 BDP 上锁死。
	need := int64(1 << 20)
	if aggBw > 0 && rtprop > 0 {
		if b := int64(3 * aggBw * rtprop.Seconds()); b > need {
			need = b
		}
	}
	if s.aggDelivered < need {
		return
	}
	if aggBw <= 0 {
		return
	}
	round := rtprop
	if round <= 0 {
		round = 200 * time.Millisecond
	}
	if s.roundCheck.IsZero() {
		s.roundCheck = now
		s.bwAtRound = aggBw
		return
	}
	if now.Sub(s.roundCheck) < round {
		return
	}
	if aggBw < s.bwAtRound*1.25 {
		// 连续 3 轮平台才退出：丢包/乱序的单轮停滞不是平台，
		// 提前退出会把 cap 钳在低估 bw 的 BDP 上爬不起来。
		s.plateauRounds++
		if s.plateauRounds >= 3 {
			s.startup = false
			return
		}
	} else {
		s.plateauRounds = 0
	}
	s.roundCheck = now
	s.bwAtRound = aggBw
}

// onRTT 分片 ack RTT 样本（发送→ackNext 覆盖）。含信用批处理与
// 乱序等待，只取 min 滤波，样本偏大无害。
func (e *bbrEstimator) onRTT(rtt time.Duration, now time.Time) {
	if e == nil || rtt <= 0 {
		return
	}
	e.shared.mu.Lock()
	defer e.shared.mu.Unlock()
	// 排队延迟检测：样本远超 rtprop 说明队列已深，短暂 drain。
	// 触发 2×rtprop+250ms、时长 rtprop/2、冷却期内不重触发
	// （v2.10.14 trap 场景 drain 占用 0.79-0.83 永久重触发，
	// cap×0.85 常驻压制；修正后占用与幅度都减半以上）。
	if e.rtprop > 0 && rtt > 2*e.rtprop+250*time.Millisecond &&
		now.After(e.shared.drainUntil.Add(e.rtprop)) {
		e.shared.drainUntil = now.Add(e.rtprop / 2)
	}
	switch {
	case e.rtprop == 0 || rtt < e.rtprop:
		e.rtprop = rtt
		e.rtpropAt = now
	case now.Sub(e.rtpropAt) > bbrRTpropWindow:
		// 过期后不直接接受当前样本（多半带自造排队，接受即
		// cap 正反馈顶到窗口）；只缓慢上调 10%/周期，路由 RTT
		// 真变大时几十秒内跟上。
		e.rtprop += e.rtprop / 10
		if e.rtprop > rtt {
			e.rtprop = rtt
		}
		e.rtpropAt = now
	}
	e.pruneSamples(now)
	e.recomputeLocked(now)
}

func (e *bbrEstimator) pruneSamples(now time.Time) {
	win := 10 * e.rtprop
	if win < time.Second {
		win = time.Second
	}
	cut := now.Add(-win)
	keep := e.samples[:0]
	bw := 0.0
	for _, s := range e.samples {
		if s.at.After(cut) {
			keep = append(keep, s)
			if s.rate > bw {
				bw = s.rate
			}
		}
	}
	e.samples = keep
	e.bw = bw
}

// aggregateLocked 聚合 BtlBw（活跃会话速率和）与 RTprop（活跃
// 会话最小值）及活跃会话数。调用方持 shared.mu。
func (s *bbrShared) aggregateLocked(now time.Time) (aggBw float64, rtprop time.Duration, active int) {
	for m := range s.members {
		if !m.enabled || m.closed {
			continue
		}
		if now.Sub(m.lastProgress) > bbrActiveWindow {
			continue // 停滞/空闲会话不占聚合份额（陈旧 inflight 不保活）
		}
		active++
		aggBw += m.bw
		if m.rtprop > 0 && (rtprop == 0 || m.rtprop < rtprop) {
			rtprop = m.rtprop
		}
	}
	// 聚合交付下限：aggBw 不低于近期已观测聚合交付速率。
	s.underEst = false
	if s.delivFloor > 0 && now.Sub(s.delivFloorAt) < 2*time.Second {
		if aggBw > 0 && s.delivFloor > aggBw*1.15 {
			s.underEst = true
		}
		if f := s.delivFloor * 0.95; f > aggBw {
			aggBw = f
		}
	}
	// rtprop 钳制：长期最小值 30s 记忆，cap 口径 rtprop
	// 上限 = 1.5×min+50ms。排队样本把 rtprop 抬到 726ms
	// （真机）时 cap=aggBw×rtprop×1.5 自我放大排队。
	if rtprop > 0 {
		switch {
		case s.rtpropMin == 0 || rtprop < s.rtpropMin:
			s.rtpropMin, s.rtpropMinAt = rtprop, now
		case now.Sub(s.rtpropMinAt) > 30*time.Second:
			// 过期慢升 +10%+5ms/周期，不跳到当前（多半带排队）
			// rtprop，否则钳制上限一步放开、cap 正反馈。
			s.rtpropMin += s.rtpropMin/10 + 5*time.Millisecond
			if s.rtpropMin > rtprop {
				s.rtpropMin = rtprop
			}
			s.rtpropMinAt = now
		}
		if cap := s.rtpropMin*3/2 + 50*time.Millisecond; rtprop > cap {
			rtprop = cap
		}
	}
	win := 10 * rtprop
	if win < 2*time.Second {
		win = 2 * time.Second
	}
	if aggBw >= s.bwPeak || now.Sub(s.bwPeakAt) > win {
		s.bwPeak = aggBw
		s.bwPeakAt = now
	} else if s.bwPeak > aggBw {
		// 峰值记忆衰减：旧实现整窗持有峰值，冲高后 cap/pacing
		// 数秒不回落（loaded 1.2s）。指数衰减 0.85^(elapsed/
		// rtprop)：v2.10.14 线性衰减 6.67 RTprop 归零，把
		// floor 塌陷时唯一的桥也拆了；指数尾巴保留桥接。
		decay := 1.0
		if rtprop > 0 {
			decay = math.Pow(0.85, float64(now.Sub(s.bwPeakAt))/float64(rtprop))
		}
		if v := s.bwPeak * decay; v > aggBw {
			aggBw = v
		}
	}
	return aggBw, rtprop, active
}

// probeRoundLocked 探宽轮判定：8 轮中 2 轮，确证低估时
// 3 轮（更长探宽打破固定点，饱和时不额外加队列）。
func (s *bbrShared) probeRoundLocked(now time.Time, rtprop time.Duration) bool {
	if rtprop <= 0 {
		return false
	}
	rounds := int64(2)
	if s.underEst {
		rounds = 3 // 确证低估 3/8 轮探宽（v2.10.14 收窄到 2 轮探不出固定点）
	}
	return int64(now.UnixNano()/int64(rtprop))%8 < rounds
}

// aggCapLocked 聚合 inflight 上限。调用方持 shared.mu。
func (s *bbrShared) aggCapLocked(now time.Time) (aggCap int64, aggBw float64, active int) {
	aggBw, rtprop, active := s.aggregateLocked(now)
	if active < 1 {
		active = 1
	}
	// 任一活跃会话已稳态且有估计时共享 Startup 视为已退出
	// （新会话加入已建立的共享估计不重走 Startup）。
	if s.startup && aggBw > 0 {
		for m := range s.members {
			if m.enabled && !m.startup && m.bw > 0 && now.Sub(m.lastProgress) <= bbrActiveWindow {
				s.startup = false
				break
			}
		}
	}
	if !s.startup && aggBw > 0 && rtprop > 0 {
		// 单会话周期探宽（v4.29）：8 个 RTprop 中 4 轮 cap×1.3。
		// 纯 1.5 gain 在丢包/乱序缺口停滞时 inflight 被钳、
		// 吞吐∝cap 掉 6-12%（仿真 loss7/reorder 实锤）；探宽轮
		// 补满管道、其余轮回 1.5 排队，平均 gain≈1.72。多会话
		// 时他人流量已补满，不探宽（只剩排队）。
		factor := 1.0
		if s.probe && s.probeRoundLocked(now, rtprop) {
			// 多会话探宽幅度收窄：仿真中 1.3 在已饱和多流
			// 场景只加排队；1.15 足够打破固定点（增长因子
			// 每轮 >1），单会话保持 1.3。
			factor = 1.15
			if active == 1 {
				factor = 1.3
			}
			if s.underEst {
				// 确证低估才加强探宽；饱和路径强探只加队列
				// （仿真 multiflow probe p50 变差实锤）。
				factor = 1.22
				if active == 1 {
					factor = 1.3
				}
			}
		}
		if now.Before(s.drainUntil) {
			factor *= 0.9 // 排队过深：本轮收 cap 排空
		}
		aggCap = int64(aggBw * rtprop.Seconds() * s.capGain * factor)
	} else {
		// Startup：cap = 初始 + 1.5×聚合已交付（cwnd 增益约
		// BBR Startup 口径），bw 平台后 BDP cap 接管（回落）。
		aggCap = int64(bbrInitCapBytes) + s.aggDelivered*3/2
		if aggBw > 0 && rtprop > 0 {
			if bdpCap := int64(aggBw * rtprop.Seconds() * s.capGain); bdpCap > aggCap {
				aggCap = bdpCap
			}
		}
	}
	if aggCap < bbrMinCapBytes {
		aggCap = bbrMinCapBytes
		if s.underEst && rtprop > 0 && s.probeRoundLocked(now, rtprop) {
			// 低估探宽轮聚合 cap 下限 256→384KiB：256KiB 在
			// 250ms 路径即 ~8Mbps 固定点天花板，探宽轮抬高
			// 下限让交付样本能证明更高带宽（cap gain 仍 1.5）。
			aggCap = bbrMinCapBytes * 3 / 2
		}
	}
	return aggCap, aggBw, active
}

// recomputeLocked 按聚合估计给本会话分配 cap 与 pacing 速率。
// 分配：权重=本会话 bw（下限聚合 bw/(2×活跃数)，新会话也有
// 份额爬升）；cap = max(公平份额, 聚合上限-他人 inflight)
// ——他人未用满时可借，借满时公平份额保底。调用方持 shared.mu。
func (e *bbrEstimator) recomputeLocked(now time.Time) {
	s := e.shared
	if !e.enabled {
		e.capBytes = e.maxWin
		e.paceRate = 0
		return
	}
	aggCap, aggBw, active := s.aggCapLocked(now)
	s.aggCapBytes = aggCap
	e.startup = s.startup || e.bw == 0 // 本会话无估计时仍算 Startup（停滞重置后展示口径）
	// pacing 聚合速率：Startup 期增益 2.89（BBR Startup），稳态 1.15。
	if e.pacing && aggBw > 0 {
		gain := s.pacingGain
		if s.startup {
			gain = 2.89
		} else if s.probe {
			// 探宽轮 pacing 同步放宽，否则 cap 探宽被 pacing
			// 1.15×低估 bw 钳住、探不出新带宽。
			if _, rt, _ := s.aggregateLocked(now); rt > 0 && s.probeRoundLocked(now, rt) {
				// 探宽 pacing：确证低估时 1.6× 强探（pacing
				// 不得把聚合硬钳在路径之下），否则 1.25×；
				// cap gain 仍 1.5 钳住 inflight 队列上界，
				// loaded 不重演 pacing-off 的 ~980ms。
				gain = 1.25
				if s.underEst {
					gain = 1.5 // v2.10.14 的 1.35 探不出低估固定点；1.6 过冲，取 1.5
				}
			}
		}
		e.paceRate = aggBw * gain
	} else {
		e.paceRate = 0
	}
	weightFloor := 1.0
	if aggBw > 0 {
		weightFloor = aggBw / (2 * float64(active))
	}
	var wSum, wSelf float64
	var othersInflight int64
	s.aggInflight = 0
	for m := range s.members {
		if m.enabled && !m.closed {
			s.aggInflight += m.inflight
		}
	}
	for m := range s.members {
		if !m.enabled || m.closed {
			continue
		}
		if now.Sub(m.lastProgress) > bbrActiveWindow && m != e {
			continue
		}
		w := m.bw
		if w < weightFloor {
			w = weightFloor
		}
		wSum += w
		if m == e {
			wSelf = w
		} else {
			othersInflight += m.inflight
		}
	}
	if wSum <= 0 {
		wSum, wSelf = 1, 1
	}
	fair := int64(float64(aggCap) * wSelf / wSum)
	borrow := aggCap - othersInflight
	capB := fair
	if borrow > capB {
		capB = borrow
	}
	// 下限：单会话保 256KiB 并行度；多会话分摊下限防聚合地板
	// 本身变成排队（4 会话×256KiB=1MiB），但不低于 4 分片。
	floor := int64(bbrMinCapBytes) / int64(active)
	if floor < 64<<10 {
		floor = 64 << 10
	}
	if capB < floor {
		capB = floor
	}
	if capB > e.maxWin {
		capB = e.maxWin
	}
	e.capBytes = capB
}

// recompute 兼容入口（测试手工设 bw/rtprop 后调用）。
func (e *bbrEstimator) recompute(now time.Time) {
	e.shared.mu.Lock()
	e.recomputeLocked(now)
	e.shared.mu.Unlock()
}

// capAt 当前 inflight 上限，顺带跑停滞看门狗并按最新聚合重分配
// （他人份额/借用随 inflight 变化，写路径每片都问，必须新鲜）。
func (e *bbrEstimator) capAt(now time.Time) int64 {
	if e == nil {
		return 0
	}
	e.resetIfStale(now)
	e.shared.mu.Lock()
	e.recomputeLocked(now)
	c := e.capBytes
	e.shared.mu.Unlock()
	return c
}

// cap 当前 inflight 上限（字节，缓存值）。
func (e *bbrEstimator) cap() int64 {
	if e == nil {
		return 0
	}
	e.shared.mu.Lock()
	defer e.shared.mu.Unlock()
	return e.capBytes
}

// rtpropValue 当前 RTprop 估计（锁内读，adaptLoop/队头重复判定用）。
func (e *bbrEstimator) rtpropValue() time.Duration {
	if e == nil {
		return 0
	}
	e.shared.mu.Lock()
	defer e.shared.mu.Unlock()
	return e.rtprop
}

// bbrSnapshot 估计器可观测快照（控制台/汇总日志）：本会话
// bw/rtprop/cap/pacing 速率 + 聚合 cap/inflight。windowLimited
// 表示 BDP 估计已超协商窗口、cap 被窗口钳住（窗口 vs BDP
// 协调的直接证据：此时扩窗才有用，加宽成员无用）。
type bbrSnapshot struct {
	BwBps         float64
	RTprop        time.Duration
	CapBytes      int64
	PaceRateBps   float64
	AggCapBytes   int64
	AggInflight   int64
	WindowLimited bool
}

func (e *bbrEstimator) snapshot() bbrSnapshot {
	if e == nil {
		return bbrSnapshot{}
	}
	e.shared.mu.Lock()
	defer e.shared.mu.Unlock()
	snap := bbrSnapshot{
		BwBps: e.bw, RTprop: e.rtprop, CapBytes: e.capBytes,
		PaceRateBps: e.paceRate, AggCapBytes: e.shared.aggCapBytes,
		AggInflight: e.shared.aggInflight,
	}
	if e.bw > 0 && e.rtprop > 0 && e.maxWin > 0 &&
		e.bw*e.rtprop.Seconds()*e.shared.capGain > float64(e.maxWin) {
		snap.WindowLimited = true
	}
	return snap
}

// paceWait 预留 n 字节的聚合 pacing 额度，返回发送前应等待的
// 时长。令牌桶聚合一份：全部会话/成员共用，总速率钳在聚合
// paceRate。无估计/关闭 pacing 时恒 0。
func (e *bbrEstimator) paceWait(n int, now time.Time) time.Duration {
	if e == nil || n <= 0 {
		return 0
	}
	e.resetIfStale(now)
	s := e.shared
	s.mu.Lock()
	defer s.mu.Unlock()
	e.inflight += int64(n)
	e.recomputeLocked(now)
	rate := e.paceRate
	if rate < bbrMinPaceRateBps {
		return 0
	}
	// 两层 BBR 协调（v2.10.8/v4.32）：节点内核每连接 BBR+fq
	// 已在连接层 pacing，应用层聚合 pacing 的价值只在聚合
	// inflight 接近 cap 时摊平信用批处理引发的突发；inflight
	// 不足聚合 cap 一半时（启动爬升/缺口恢复/交互小流）再
	// pacing 只是叠加延迟、拖慢 ramp（双重限速）。此时不扣
	// 令牌直接放行，突发量仍被 cap 本身有界约束。
	if !s.paceGateOff && s.aggCapBytes > 0 && s.aggInflight < s.aggCapBytes*2/3 {
		if dt := now.Sub(s.lastPace).Seconds(); dt > 0 {
			s.tokens += dt * rate
			if s.tokens > bbrBurstBytes {
				s.tokens = bbrBurstBytes
			}
			s.lastPace = now
		}
		return 0
	}
	if dt := now.Sub(s.lastPace).Seconds(); dt > 0 {
		s.tokens += dt * rate
		if s.tokens > bbrBurstBytes {
			s.tokens = bbrBurstBytes
		}
		s.lastPace = now
	}
	s.tokens -= float64(n)
	if s.tokens >= 0 {
		return 0
	}
	wait := time.Duration(-s.tokens / rate * float64(time.Second))
	if wait < 2*time.Millisecond {
		// pacing 量子：<2ms 的等待不睡。Windows 定时器粒度约
		// 15.6ms，逐片小睡会被放大成每片 15ms，成员发送
		// 串行化、吞吐塌陷（v4.28）。债务保留，累计再睡。
		return 0
	}
	if wait > bbrMaxPaceWait {
		// 债务封顶：等待钳到上限并把债务清到上限对应量，
		// 后续成员不叠加分钟级睡眠。
		wait = bbrMaxPaceWait
		s.tokens = -bbrMaxPaceWait.Seconds() * rate
	}
	return wait
}

// resetAggIfStaleLocked 聚合停滞重置：全部会话 3 秒无交付推进
// 时估计已不可信（可能自锁），聚合回 Startup、清令牌债务。
// 调用方持 shared.mu。返回是否重置。
func (s *bbrShared) resetAggIfStaleLocked(now time.Time) bool {
	if s.lastProgress.IsZero() || now.Sub(s.lastProgress) < bbrStaleAfter {
		return false
	}
	s.startup = true
	s.aggDelivered = 0
	s.bwPeak = 0
	s.plateauRounds = 0
	s.roundCheck = time.Time{}
	s.tokens = bbrBurstBytes
	s.lastPace = now
	s.delivWinBytes, s.delivWinFirst, s.delivFloor = 0, 0, 0
	s.drainUntil = time.Time{}
	s.rtpropMin, s.rtpropMinAt = 0, time.Time{} // 毒化/过期 min 不跨重置残留
	s.delivWinAt, s.delivFloorAt = time.Time{}, time.Time{}
	s.lastProgress = now // 下一轮停滞 3 秒后再重置，不忙转
	return true
}

// resetIfStale 停滞看门狗：本会话 3 秒无交付推进时只摘除自己
// 的估计（清样本/bw、回 Startup 展示），不毒化共享估计——其他
// 会话的 bw/份额不受影响；聚合也停滞时才整体重置。返回是否
// 发生任一重置。
func (e *bbrEstimator) resetIfStale(now time.Time) bool {
	if e == nil || !e.enabled {
		return false
	}
	s := e.shared
	s.mu.Lock()
	defer s.mu.Unlock()
	reset := s.resetAggIfStaleLocked(now)
	if !e.lastProgress.IsZero() && now.Sub(e.lastProgress) >= bbrStaleAfter {
		e.samples = nil
		e.bw = 0
		e.accumBytes, e.accumFirst, e.accumSince = 0, 0, time.Time{}
		e.startup = true
		e.lastProgress = now // 下一轮停滞 3 秒后再重置，不忙转
		reset = true
	}
	if reset {
		e.recomputeLocked(now)
	}
	return reset
}

// memberCapBytes 单成员 inflight 上限（v4.27）：
//   - BBR 开：max(4 分片, cap/width×1.5)，再按成员近期交付速率
//     相对均值缩放（0.5–2×）——慢成员少埋片、快成员多拉；
//     上限不超过会话 cap 本身。
//   - BBR 关：旧行为 max(oldFloor, window/2)，A/B 口径不变。
func memberCapBytes(enabled bool, capBytes, window int64, width int, rate, avgRate float64, oldFloor int64) int64 {
	if !enabled {
		c := window / 2
		if c > 2<<20 {
			c = 2 << 20 // v4.45: window doubled; BBR-off residency unchanged
		}
		if c < oldFloor {
			c = oldFloor
		}
		return c
	}
	if width < 1 {
		width = 1
	}
	base := float64(capBytes) * 1.5 / float64(width)
	if avgRate > 0 && rate > 0 {
		scale := rate / avgRate
		if scale < 0.5 {
			scale = 0.5
		}
		if scale > 2 {
			scale = 2
		}
		base *= scale
	}
	c := int64(base)
	if floor := int64(4 * 16000); c < floor {
		c = floor
	}
	if c > capBytes {
		c = capBytes
	}
	return c
}

// arrivalRate 接收侧到达速率 max 滤波（客户端下行扩宽判定用：
// 接收端没有发送 inflight，用到达 BtlBw×RTprop 估 BDP cap）。
type arrivalRate struct {
	accum   int64
	winAt   time.Time
	samples []bbrBwSample
	bw      float64
}

func (a *arrivalRate) add(n int, now time.Time) {
	if a.winAt.IsZero() {
		a.winAt = now
	}
	a.accum += int64(n)
	if dt := now.Sub(a.winAt); dt >= 50*time.Millisecond {
		rate := float64(a.accum) / dt.Seconds()
		a.accum = 0
		a.winAt = now
		a.samples = append(a.samples, bbrBwSample{at: now, rate: rate})
		cut := now.Add(-2 * time.Second)
		keep := a.samples[:0]
		bw := 0.0
		for _, s := range a.samples {
			if s.at.After(cut) {
				keep = append(keep, s)
				if s.rate > bw {
					bw = s.rate
				}
			}
		}
		a.samples = keep
		a.bw = bw
	}
}

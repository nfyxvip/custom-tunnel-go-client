// 自定义加密隧道 - Go 客户端：条带会话 BBR 风格自适应流控（v4.27）
//
// 背景（2026-12-14 审计）：条带固定窗口下行 4MiB / 上行 2MiB 远超
// 路径 BDP（sgun 180Mbps/60ms BDP≈1.35MB，窗口多出约 118ms 排队；
// 美国节点 50Mbps/150ms BDP≈0.94MB，多出约 496ms），满载延迟
// 323-807ms，排队全在应用层（节点内核已 BBR+fq）。本文件给每个
// 条带会话/方向一个 BBR 风格估计器：
//
//   - BtlBw：WINDOW 信用返回的交付速率采样（Δdelivered/Δt），
//     max 滤波窗约 10×RTprop（下限 1s）；
//   - RTprop：分片发送→ackNext 覆盖的 RTT 样本 min 滤波，10s 过期；
//   - inflight 上限 = clamp(BtlBw×RTprop×1.5, 256KiB, 协商窗口)，
//     协商窗口仍是硬上限，协议不变、旧对端兼容；
//   - 估计未建立前慢启动：cap = 256KiB + 累计已交付（cwnd+=acked）；
//   - pacing：令牌桶按 1.15×BtlBw 整形分片发送，突发额度 128KiB，
//     无估计时不整形；控制/交互帧不走本路径、天然豁免。
//
// 开关：stripe_bbr_enabled / stripe_pacing_enabled（默认开）。
// 关闭 BBR 时 cap 恒为协商窗口、成员上限回旧 window/2，行为与
// v4.26 一致（A/B 与回滚用）。服务端同名实现见服务端仓库 bbr.go，
// 两处逻辑保持一致。
package tunnel

import "time"

const (
	bbrMinCapBytes  = 256 << 10 // inflight 上限下限：低 BDP 路径也保并行度
	bbrInitCapBytes = 256 << 10 // 慢启动初始 cap
	bbrCapGain      = 1.75      // cap = BDP × gain（吸收乱序/丢包缺口停滞与信用批处理抖动）
	bbrPacingGain   = 1.15      // pacing 速率 = BtlBw × gain
	bbrBurstBytes   = 256 << 10 // pacing 突发额度（v4.28 放大，吸收定时器粒度）
	bbrRTpropWindow = 10 * time.Second
	// 交付速率采样最小间隔：信用批处理（32KiB）下间隔太短会把
	// 批到达误读成瞬时高速率；攒到 5ms 再采样，max 滤波兜底。
	bbrMinSampleInterval = 5 * time.Millisecond
	// v4.28/v2.10.4 防停滞：paceWait 上限与估计过期重置。
	// 2026-12-14 lsj33 fast.com 下行 7.4Kbps 实锤：交付停滞后
	// 无新样本，bw 估计停在极低值，paceWait=债务/极低速率
	// 可达分钟级，成员全睡死、更无交付，自锁。pacing 只是
	// 整形，单片等待绝不许超过 250ms；估计 3 秒无交付推进
	// 即重置回 Startup（不整形、cap 慢启动），打破自锁。
	bbrMaxPaceWait    = 250 * time.Millisecond
	bbrStaleAfter     = 3 * time.Second
	bbrMinPaceRateBps = 1 << 20 // pacing 速率下限 1MiB/s，低于此不整形
)

type bbrBwSample struct {
	at   time.Time
	rate float64 // bytes/s
}

// bbrEstimator 单会话单方向的 BBR 估计器。非并发安全：调用方持
// 会话锁访问（paceWait 同样在会话锁内预留，睡眠在锁外）。
type bbrEstimator struct {
	enabled bool
	pacing  bool
	maxWin  int64
	start   time.Time

	delivered    int64 // 已观察到的累计交付（信用绝对量）
	lastSampleAt time.Time
	// startup 阶段（BBR Startup）：bw 未平台前 cap 指数增长，
	// 避免大 BDP 路径被低估的 bw 钳住爬升（仿真 loss 实锤）。
	startup       bool
	bwAtRound     float64
	roundCheck    time.Time
	plateauRounds int
	samples       []bbrBwSample
	bw            float64 // BtlBw bytes/s，0=未知
	rtprop        time.Duration
	rtpropAt      time.Time
	capBytes      int64
	paceRate      float64 // bytes/s，0=不整形

	tokens   float64
	lastPace time.Time
	// lastProgress 最近一次交付推进时刻（停滞看门狗用）。
	lastProgress time.Time
}

func newBBREstimator(enabled, pacing bool, maxWin int64, now time.Time) *bbrEstimator {
	e := &bbrEstimator{enabled: enabled, pacing: pacing, maxWin: maxWin, start: now, tokens: bbrBurstBytes, lastPace: now, startup: enabled, lastProgress: now}
	e.recompute(now)
	return e
}

// onDelivered 信用推进时调用。delivered 为对端累计已交付绝对量；
// boundarySentAt/boundaryDeliveredAtSend 为交付边界（最高 ack
// 分片）的发送时刻与发送时已交付量（无 ack 推进时为零值）。
// 交付速率按 BBR 原生口径采样：
// rate = (delivered - boundaryDeliveredAtSend) / (now - boundarySentAt)
// 即边界分片在途期间的交付速率。乱序缺口填补的信用突发、慢
// 启动首批突发都不会尖峰误读（分子分母同含缺口/RTT 时长），
// 仿真 reorder 首版按 Δdelivered/Δt 采样尖峰到 2.6 倍路径速率。
func (e *bbrEstimator) onDelivered(delivered int64, now, boundarySentAt time.Time, boundaryDeliveredAtSend, inflight int64) {
	if e == nil || delivered <= e.delivered {
		return
	}
	e.delivered = delivered
	e.lastProgress = now
	if !boundarySentAt.IsZero() && now.Sub(e.lastSampleAt) >= bbrMinSampleInterval {
		if interval := now.Sub(boundarySentAt); interval > 0 {
			rate := float64(delivered-boundaryDeliveredAtSend) / interval.Seconds()
			// 物理上限 inflight/RTprop 兜底钳制。
			if e.rtprop > 0 && inflight > 0 {
				if maxRate := float64(inflight) / e.rtprop.Seconds(); rate > maxRate {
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
	e.checkStartupExit(now)
	e.recompute(now)
}

// checkStartupExit bw 平台判定：交付量够大后每 RTprop 检查一次，
// bw 增长 <25% 即退出 Startup 转入 BDP cap 稳态。
func (e *bbrEstimator) checkStartupExit(now time.Time) {
	if !e.startup || e.delivered < 1<<20 || e.bw <= 0 {
		return
	}
	round := e.rtprop
	if round <= 0 {
		round = 200 * time.Millisecond
	}
	if e.roundCheck.IsZero() {
		e.roundCheck = now
		e.bwAtRound = e.bw
		return
	}
	if now.Sub(e.roundCheck) < round {
		return
	}
	if e.bw < e.bwAtRound*1.25 {
		// 连续 3 轮平台才退出：丢包/乱序的单轮停滞不是平台，
		// 提前退出会把 cap 钳在低估 bw 的 BDP 上爬不起来。
		e.plateauRounds++
		if e.plateauRounds >= 3 {
			e.startup = false
			return
		}
	} else {
		e.plateauRounds = 0
	}
	e.roundCheck = now
	e.bwAtRound = e.bw
}

// onRTT 分片 ack RTT 样本（发送→ackNext 覆盖）。含信用批处理与
// 乱序等待，只取 min 滤波，样本偏大无害。
func (e *bbrEstimator) onRTT(rtt time.Duration, now time.Time) {
	if e == nil || rtt <= 0 {
		return
	}
	switch {
	case e.rtprop == 0 || rtt < e.rtprop:
		e.rtprop = rtt
		e.rtpropAt = now
	case now.Sub(e.rtpropAt) > bbrRTpropWindow:
		// 过期后不直接接受当前样本（多半带自造排队，接受即
		// cap 正反馈顶到窗口，仿真 t=10s 实锤）；只缓慢上调
		// 10%/周期，路由 RTT 真变大时几十秒内跟上。
		e.rtprop += e.rtprop / 10
		if e.rtprop > rtt {
			e.rtprop = rtt
		}
		e.rtpropAt = now
	}
	e.pruneSamples(now)
	e.recompute(now)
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

func (e *bbrEstimator) recompute(now time.Time) {
	if !e.enabled {
		e.capBytes = e.maxWin
		e.paceRate = 0
		return
	}
	if e.bw > 0 && e.rtprop > 0 && !e.startup {
		bdp := e.bw * e.rtprop.Seconds()
		capB := int64(bdp * bbrCapGain)
		if capB < bbrMinCapBytes {
			capB = bbrMinCapBytes
		}
		if capB > e.maxWin {
			capB = e.maxWin
		}
		e.capBytes = capB
		if e.pacing {
			e.paceRate = e.bw * bbrPacingGain
		} else {
			e.paceRate = 0
		}
		return
	}
	// Startup/慢启动：cap = 初始 + 1.5×累计交付（cwnd 增益
	// 约 BBR Startup 口径），bw 平台后 BDP cap 接管（回落）。
	// pacing 增益 Startup 期 2.89（BBR Startup），稳态 1.15。
	capB := int64(bbrInitCapBytes) + e.delivered*3/2
	if e.bw > 0 && e.rtprop > 0 {
		if bdpCap := int64(e.bw * e.rtprop.Seconds() * bbrCapGain); bdpCap > capB {
			capB = bdpCap
		}
	}
	if capB > e.maxWin {
		capB = e.maxWin
	}
	e.capBytes = capB
	if e.pacing && e.bw > 0 {
		e.paceRate = e.bw * 2.89
	} else {
		e.paceRate = 0
	}
}

// capAt 当前 inflight 上限，顺带跑停滞看门狗。
func (e *bbrEstimator) capAt(now time.Time) int64 {
	if e == nil {
		return 0
	}
	e.resetIfStale(now)
	return e.capBytes
}

// cap 当前 inflight 上限（字节）。
func (e *bbrEstimator) cap() int64 {
	if e == nil {
		return 0
	}
	return e.capBytes
}

// paceWait 预留 n 字节的 pacing 额度，返回发送前应等待的时长。
// 令牌可为负（债务）：并发成员各自预留、各自按债务睡眠，总速率
// 被钳在 paceRate。无估计/关闭 pacing 时恒 0。
func (e *bbrEstimator) paceWait(n int, now time.Time) time.Duration {
	if e == nil || n <= 0 {
		return 0
	}
	e.resetIfStale(now)
	if e.paceRate < bbrMinPaceRateBps {
		return 0
	}
	if dt := now.Sub(e.lastPace).Seconds(); dt > 0 {
		e.tokens += dt * e.paceRate
		if e.tokens > bbrBurstBytes {
			e.tokens = bbrBurstBytes
		}
		e.lastPace = now
	}
	e.tokens -= float64(n)
	if e.tokens >= 0 {
		return 0
	}
	wait := time.Duration(-e.tokens / e.paceRate * float64(time.Second))
	if wait < 2*time.Millisecond {
		// v4.28 pacing 量子：<2ms 的等待不睡。Windows 定时器
		// 粒度约 15.6ms，逐片小睡会被放大成每片 15ms，
		// 成员发送串行化、吞吐塌陷（PC 下行异常而手机正常
		// 的嫌疑项之一）。债务保留，后续累计到量子再睡。
		return 0
	}
	if wait > bbrMaxPaceWait {
		// 债务封顶：等待钳到上限并把债务清到上限对应量，
		// 后续成员不叠加分钟级睡眠。
		wait = bbrMaxPaceWait
		e.tokens = -bbrMaxPaceWait.Seconds() * e.paceRate
	}
	return wait
}

// resetIfStale 停滞看门狗：有已发送未交付数据且 3 秒无交付
// 推进时，估计已不可信（可能自锁），重置回 Startup：清样本、
// 不整形、cap 回慢启动。返回是否重置。调用方持会话锁。
func (e *bbrEstimator) resetIfStale(now time.Time) bool {
	if e == nil || !e.enabled {
		return false
	}
	if e.lastProgress.IsZero() || now.Sub(e.lastProgress) < bbrStaleAfter {
		return false
	}
	e.samples = nil
	e.bw = 0
	e.startup = true
	e.plateauRounds = 0
	e.roundCheck = time.Time{}
	e.tokens = bbrBurstBytes
	e.lastPace = now
	e.lastProgress = now // 下一轮停滞 3 秒后再重置，不忙转
	e.recompute(now)
	return true
}

// memberCapBytes 单成员 inflight 上限（v4.27）：
//   - BBR 开：max(4 分片, cap/width×1.5)，再按成员近期交付速率
//     相对均值缩放（0.5–2×）——慢成员少埋片、快成员多拉；
//     上限不超过会话 cap 本身。
//   - BBR 关：旧行为 max(oldFloor, window/2)，A/B 口径不变。
func memberCapBytes(enabled bool, capBytes, window int64, width int, rate, avgRate float64, oldFloor int64) int64 {
	if !enabled {
		c := window / 2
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

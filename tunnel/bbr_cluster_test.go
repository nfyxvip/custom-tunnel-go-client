package tunnel

import (
	"testing"
	"time"
)

// 2026-12-15 sanfo 簇状 WINDOW 固定点仿真：路径 78Mbps（V2 同刻 DL78/loaded390 实测），
// 信用每 250ms 一簇到达（缺口释放），每会话一簇 8 个
// WINDOW（8ms 内）。旧采样：簇首一小片按 250ms 采样、其余
// 子间隔字节丢弃，叠加边界采样约 0.87×实际速率的低估，
// pacing 1.15×0.87≈1.0 构成固定点，聚合锁在初始 ~20Mbps。
// 新采样（累积+聚合交付下限+探宽 pacing 1.6）须达 60-78。
func TestBBRClusteredWindowFixedPointSim(t *testing.T) {
	const pathBps = 9.75e6 // 78 Mbps
	// 旧模型迭代（纯算术复刻旧采样+pacing 固定点）。
	oldThr := 2.5e6 // 20 Mbps 初始
	for i := 0; i < 40; i++ {
		chunk := oldThr * 0.25 / 32 // 4 会话×8 WINDOW
		deltaAgg := 4 * (chunk / 0.25)
		boundaryAgg := 0.87 * oldThr
		agg := deltaAgg
		if boundaryAgg > agg {
			agg = boundaryAgg
		}
		oldThr = 1.15 * agg
		if oldThr > pathBps {
			oldThr = pathBps
		}
	}
	// 新实现：真估计器驱动同一簇状信用模式。
	base := time.Unix(1700000000, 0)
	shared := newBBRShared(1.5, base)
	ests := make([]*bbrEstimator, 4)
	for i := range ests {
		ests[i] = newBBREstimatorIn(shared, true, true, 4<<20, base)
		ests[i].bw = 0.625e6 // 聚合 2.5MB/s = 20Mbps
		ests[i].rtprop = 240 * time.Millisecond
		ests[i].startup = false
		ests[i].lastProgress = base
	}
	shared.startup = false
	shared.lastProgress = base
	delivered := make([]int64, 4)
	thr := 2.5e6
	now := base
	for cycle := 0; cycle < 40; cycle++ {
		now = now.Add(250 * time.Millisecond)
		cycleBytes := thr * 0.25
		chunk := int64(cycleBytes / 32)
		for k := 0; k < 8; k++ {
			at := now.Add(time.Duration(k) * time.Millisecond)
			for i, e := range ests {
				delivered[i] += chunk
				e.onDelivered(delivered[i], at, time.Time{}, 0, 1<<20)
			}
		}
		pace := ests[0].paceRate
		if pace <= 0 {
			pace = pathBps
		}
		thr = pace
		if thr > pathBps {
			thr = pathBps
		}
	}
	t.Logf("clustered-WINDOW sim: old=%.1fMbps new=%.1fMbps path=78Mbps",
		oldThr*8/1e6, thr*8/1e6)
	if oldThr*8/1e6 > 25 {
		t.Fatalf("old model thr=%.1fMbps, want locked ~20", oldThr*8/1e6)
	}
	if thr*8/1e6 < 60 {
		t.Fatalf("new thr=%.1fMbps, want >=60 (target 60-78)", thr*8/1e6)
	}
}

// 子间隔字节累积不丢弃 + 聚合交付下限。
func TestBBRAccumSampleAndDeliveredFloor(t *testing.T) {
	base := time.Unix(1700000000, 0)
	shared := newBBRShared(1.5, base)
	e := newBBREstimatorIn(shared, true, true, 4<<20, base)
	e.rtprop = 240 * time.Millisecond
	shared.startup = false
	// 簇：8 次 ×64KiB，间隔 1ms（旧实现全丢弃/只采簇首）。
	var d int64
	for k := 0; k < 8; k++ {
		d += 64 << 10
		e.onDelivered(d, base.Add(time.Duration(k)*time.Millisecond), time.Time{}, 0, 1<<20)
	}
	// 下一簇首片 250ms 后触发累积采样：512KiB+/250ms≈2MB/s。
	d += 64 << 10
	e.onDelivered(d, base.Add(250*time.Millisecond), time.Time{}, 0, 1<<20)
	if e.bw < 1.5e6 {
		t.Fatalf("accum sample bw=%.0f want ~2.3MB/s", e.bw)
	}
	// 聚合下限：持续交付 250ms 后 floor 入账且 aggBw 不低于它。
	for k := 1; k <= 25; k++ {
		d += 128 << 10
		e.onDelivered(d, base.Add(250*time.Millisecond+time.Duration(k)*10*time.Millisecond), time.Time{}, 0, 1<<20)
	}
	shared.mu.Lock()
	agg, _, _ := shared.aggregateLocked(base.Add(600 * time.Millisecond))
	floor := shared.delivFloor
	shared.mu.Unlock()
	if floor <= 0 || agg < floor*0.9 {
		t.Fatalf("agg=%.0f floor=%.0f, want agg>=0.95*floor", agg, floor)
	}
}

// 重传门：RTprop 缩放、次数退避、慢成员判定、多流限宽。
func TestStripeRetxGateAndWidthCap(t *testing.T) {
	if g := stripeRetxGate(400*time.Millisecond, 838*time.Millisecond); g != 900*time.Millisecond {
		t.Fatalf("gate=%v want 900ms cap", g)
	}
	if g := stripeRetxGate(400*time.Millisecond, 100*time.Millisecond); g != 400*time.Millisecond {
		t.Fatalf("gate=%v want base 400ms", g)
	}
	now := time.Unix(1700000000, 0)
	sent := now.Add(-500 * time.Millisecond)
	if !stripeRetxAllowed(now, sent, time.Time{}, 0, 400*time.Millisecond, 100*time.Millisecond) {
		t.Fatal("ct=0 age500ms should allow")
	}
	if stripeRetxAllowed(now, sent, time.Time{}, 2, 400*time.Millisecond, 100*time.Millisecond) {
		t.Fatal("ct=2 backoff x2 should block at 500ms")
	}
	if stripeRetxAllowed(now, now.Add(-1500*time.Millisecond), time.Time{}, 4, 400*time.Millisecond, 100*time.Millisecond) {
		t.Fatal("ct=4 backoff x4 should block at 1500ms")
	}
	for _, tc := range []struct{ maxW, active, want int }{
		{8, 1, 8}, {8, 2, 6}, {8, 4, 4}, {8, 12, 2}, {4, 12, 2}, {2, 1, 2},
	} {
		if got := stripeWidthCapForSessions(tc.maxW, tc.active); got != tc.want {
			t.Fatalf("widthCap(%d,%d)=%d want %d", tc.maxW, tc.active, got, tc.want)
		}
	}
}

// v2.10.14 阻尼回归 trap3（HOL trickle 信用，3s 周期）：首片占窗
// 大半的 trickle 窗 raw=(bytes-first)/dt 是扣除假象，旧不对称平滑
// （升 max1.3x/窗、降 0.3/0.7）把 delivFloor ratchet 塌到
// 1.3-4.6Mbps，cap 下限 256KiB 固定点 ~1.7Mbps（真机 DL1.7-2.1）。
// 修正：此类窗丢弃保 floor；合法低窗下降慢跟随 0.85/0.15。
func TestBBRFloorTrap3TrickleRatchet(t *testing.T) {
	base := time.Unix(1700000000, 0)
	shared := newBBRShared(1.5, base)
	e := newBBREstimatorIn(shared, true, true, 4<<20, base)
	e.rtprop = 250 * time.Millisecond
	shared.startup = false
	// 建立 floor ~9.6MB/s（78Mbps 路径量级）。
	var d int64 = 100 << 10
	e.onDelivered(d, base, time.Time{}, 0, 1<<20)
	d += 2400 << 10
	e.onDelivered(d, base.Add(250*time.Millisecond), time.Time{}, 0, 1<<20)
	floor0 := shared.delivFloor
	if floor0 < 8e6 {
		t.Fatalf("initial floor=%.0f want ~9.6MB/s", floor0)
	}
	// 8 个 trickle 窗：首片 128KiB、窗尾只多 16KiB（首片 > 半窗）。
	now := base.Add(250 * time.Millisecond)
	for i := 0; i < 8; i++ {
		now = now.Add(10 * time.Millisecond)
		d += 128 << 10
		e.onDelivered(d, now, time.Time{}, 0, 1<<20)
		now = now.Add(210 * time.Millisecond)
		d += 16 << 10
		e.onDelivered(d, now, time.Time{}, 0, 1<<20)
	}
	if shared.delivFloor < floor0*0.9 {
		t.Fatalf("trap3 floor collapsed %.0f -> %.0f, want retained >=90%%",
			floor0, shared.delivFloor)
	}
	// 合法低窗（首片小）下降慢跟随：一窗至多掉 ~15%，旧 0.3/0.7
	// 一窗掉 ~65%。
	now = now.Add(10 * time.Millisecond)
	d += 16 << 10
	e.onDelivered(d, now, time.Time{}, 0, 1<<20)
	now = now.Add(210 * time.Millisecond)
	d += 100 << 10
	e.onDelivered(d, now, time.Time{}, 0, 1<<20)
	if shared.delivFloor < floor0*0.8 {
		t.Fatalf("slow-fall floor=%.0f want >=80%% of %.0f", shared.delivFloor, floor0)
	}
}

// v2.10.14 阻尼回归 poison100：首个 RTT 样本被毒化到 100ms（真
// RTprop 250ms）时 rtpropMin 钳制、bwPeak 线性衰减归零、drain
// 永久重触发、探宽收窄叠加放大塌陷。修正后逐项断言：
// 钳制 1.5×min+50ms、过期慢升、stale 重置清 min、峰值指数衰减
// 保留桥、drain 冷却不重触发、underEst 探宽 3/8 轮且聚合 cap
// 下限探宽轮 384KiB。
func TestBBRPoison100DampingRecovery(t *testing.T) {
	base := time.Unix(1700000000, 0)
	shared := newBBRShared(1.5, base)
	e := newBBREstimatorIn(shared, true, true, 4<<20, base)
	shared.startup = false
	e.bw = 1e6
	e.lastProgress = base
	// 毒化样本：rtpropMin=100ms，随后真实 rtprop 回到 250ms，
	// cap 口径钳到 200ms（不塌到 100，也不放任排队样本）。
	e.rtprop = 100 * time.Millisecond
	shared.aggregateLocked(base)
	e.rtprop = 250 * time.Millisecond
	e.lastProgress = base.Add(time.Second)
	if _, rt, _ := shared.aggregateLocked(base.Add(time.Second)); rt != 200*time.Millisecond {
		t.Fatalf("poison clamp rt=%v want 200ms", rt)
	}
	// 30s 过期慢升 +10%+5ms：min 100->115ms，钳制 222.5ms，
	// 不一步跳到 250ms（旧实现过期直接接受当前值）。
	e.lastProgress = base.Add(31 * time.Second)
	_, rt, _ := shared.aggregateLocked(base.Add(31 * time.Second))
	if shared.rtpropMin > 120*time.Millisecond || rt >= 240*time.Millisecond {
		t.Fatalf("expiry slow-rise min=%v rt=%v want min<=120ms rt<240ms", shared.rtpropMin, rt)
	}
	// bwPeak 指数衰减：6.67 RTprop 后仍剩 0.85^6.67≈34% 桥接
	// （旧线性衰减此时归零）。
	shared.bwPeak, shared.bwPeakAt = 10e6, base
	shared.delivFloor = 0
	e.lastProgress = base.Add(1667 * time.Millisecond)
	agg, _, _ := shared.aggregateLocked(base.Add(1667 * time.Millisecond))
	if agg < 2.5e6 {
		t.Fatalf("peak bridge agg=%.0f want >=2.5MB/s (exponential decay)", agg)
	}
	// drain：触发 2×rtprop+250ms、时长 rtprop/2、冷却不重触发。
	e.rtprop = 250 * time.Millisecond
	e.onRTT(900*time.Millisecond, base.Add(10*time.Second))
	drain1 := shared.drainUntil
	if !drain1.Equal(base.Add(10*time.Second + 125*time.Millisecond)) {
		t.Fatalf("drainUntil=%v want +125ms", drain1)
	}
	e.onRTT(900*time.Millisecond, base.Add(10*time.Second+200*time.Millisecond))
	if !shared.drainUntil.Equal(drain1) {
		t.Fatalf("drain retriggered in cooldown: %v -> %v", drain1, shared.drainUntil)
	}
	// underEst 探宽 3/8 轮（非低估 2/8）。
	count := func(under bool) int {
		shared.underEst = under
		n := 0
		for k := 0; k < 8; k++ {
			if shared.probeRoundLocked(base.Add(time.Duration(k)*250*time.Millisecond), 250*time.Millisecond) {
				n++
			}
		}
		return n
	}
	if count(true) != 3 || count(false) != 2 {
		t.Fatalf("probe rounds underEst=%d normal=%d want 3/2", count(true), count(false))
	}
	// underEst 探宽轮聚合 cap 下限 384KiB，非探宽轮 256KiB。
	e.bw = 100e3
	shared.delivFloor = 200e3
	saw384, saw256 := false, false
	for k := 0; k < 200; k++ {
		now := base.Add(20*time.Second + time.Duration(k)*10*time.Millisecond)
		e.lastProgress = now
		shared.delivFloorAt = now
		capBytes, _, _ := shared.aggCapLocked(now)
		switch capBytes {
		case 384 << 10:
			saw384 = true
		case 256 << 10:
			saw256 = true
		}
	}
	if !saw384 || !saw256 {
		t.Fatalf("min-cap escape saw384=%v saw256=%v want both", saw384, saw256)
	}
	// stale 重置清 rtpropMin，毒化 min 不跨重置残留。
	shared.lastProgress = base
	if !shared.resetAggIfStaleLocked(base.Add(time.Minute)) {
		t.Fatal("stale reset did not fire")
	}
	if shared.rtpropMin != 0 || !shared.rtpropMinAt.IsZero() {
		t.Fatalf("rtpropMin not cleared: %v %v", shared.rtpropMin, shared.rtpropMinAt)
	}
}

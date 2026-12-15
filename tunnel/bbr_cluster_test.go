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

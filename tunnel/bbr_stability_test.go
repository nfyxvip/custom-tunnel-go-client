package tunnel

import (
	"testing"
	"time"
)

// 2026-12-15 真机震荡回归：floor 平滑、峰值衰减、rtprop 钳制、drain。
func TestBBRStabilityDamping(t *testing.T) {
	now := time.Unix(1700000000, 0)
	sh := newBBRShared(1.5, now)
	e := newBBREstimatorIn(sh, true, true, 4<<20, now)
	e.onRTT(240*time.Millisecond, now)
	// 簇交付冲高 floor：第二次窗 raw 10 倍，floor 涨幅受限。
	e.onDelivered(1<<20, now, time.Time{}, 0, 0)
	e.onDelivered(2<<20, now.Add(210*time.Millisecond), time.Time{}, 0, 0)
	f1 := sh.delivFloor
	e.onDelivered(22<<20, now.Add(420*time.Millisecond), time.Time{}, 0, 0)
	if sh.delivFloor > f1*1.35 {
		t.Fatalf("floor jump %.0f -> %.0f too large", f1, sh.delivFloor)
	}
	// rtprop 排队抬高后 cap 口径被钳到 1.5*min+50ms。
	e.rtprop = 900 * time.Millisecond
	_, rt, _ := sh.aggregateLocked(now.Add(time.Second))
	if rt > 410*time.Millisecond {
		t.Fatalf("rtprop cap %v want <=410ms", rt)
	}
	// 排队样本触发 drain。
	e.rtprop = 240 * time.Millisecond
	e.onRTT(900*time.Millisecond, now.Add(2*time.Second))
	if !sh.drainUntil.After(now.Add(2 * time.Second)) {
		t.Fatal("drain not triggered")
	}
}

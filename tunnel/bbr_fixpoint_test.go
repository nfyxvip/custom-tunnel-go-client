package tunnel

import (
	"testing"
	"time"
)

// 2026-12-15 聚合固定点回归：多会话也须有探宽轮，
// 且 Δdelivered/Δt 采样能让 bw 估计增长。
func TestBBRMultiSessionProbeAndDeltaSample(t *testing.T) {
	base := time.Unix(1700000000, 0)
	shared := newBBRShared(1.5, base)
	ests := make([]*bbrEstimator, 4)
	for i := range ests {
		ests[i] = newBBREstimatorIn(shared, true, true, 4<<20, base)
		ests[i].bw = 3e6 // 聚合 12MB/s ≈ 96Mbps
		ests[i].rtprop = 240 * time.Millisecond
		ests[i].startup = false
		ests[i].lastProgress = base
		ests[i].inflight = 259 << 10
	}
	shared.startup = false
	shared.lastProgress = base
	// 找探宽轮与非探宽轮时刻，聚合 cap 应差约 1.3 倍。
	var probeCap, plainCap int64
	for k := 0; k < 16; k++ {
		now := base.Add(time.Duration(k) * 240 * time.Millisecond)
		for _, e := range ests {
			e.lastProgress = now
		}
		shared.lastProgress = now
		shared.mu.Lock()
		c, _, _ := shared.aggCapLocked(now)
		shared.mu.Unlock()
		if int64(now.UnixNano()/int64(240*time.Millisecond))%8 < 2 {
			probeCap = c
		} else {
			plainCap = c
		}
	}
	if probeCap <= plainCap*11/10 {
		t.Fatalf("multi-session probe cap=%d plain=%d want ~1.15x", probeCap, plainCap)
	}
	// Δdelivered/Δt：50ms 内交付 600KB = 12MB/s 采样入账。
	e := ests[0]
	e.bw = 0
	e.samples = nil
	e.onDelivered(100<<10, base, time.Time{}, 0, 1<<20)
	e.onDelivered((100<<10)+600000, base.Add(50*time.Millisecond), time.Time{}, 0, 1<<20)
	if e.bw < 6e6 {
		t.Fatalf("delta sample bw=%.0f want ~12MB/s", e.bw)
	}
}

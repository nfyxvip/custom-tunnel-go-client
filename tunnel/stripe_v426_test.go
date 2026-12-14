package tunnel

import (
	"testing"
	"time"
)

// v4.26 条带风暴防护：会话上限、重传熔断+探针、乱序 NACK
// 等待、交互预留硬保护、配置默认值。

func TestStripeSessionCap(t *testing.T) {
	cfg := &Config{}
	p := &Pool{cfg: cfg}
	// v4.28：普通优先级最多 cap-1，预留 1 个给预判大流。
	for i := 0; i < 3; i++ {
		probe, ok := p.acquireStripeSlot()
		if !ok || probe {
			t.Fatalf("slot %d: probe=%v ok=%v, want normal slot", i, probe, ok)
		}
	}
	if _, ok := p.acquireStripeSlot(); ok {
		t.Fatal("4th normal session should hit priority reserve")
	}
	if _, _, ok, _ := p.acquireStripeSlotPriority(true); !ok {
		t.Fatal("priority session should use reserved slot (cap 4)")
	}
	if _, _, ok, _ := p.acquireStripeSlotPriority(true); ok {
		t.Fatal("5th session should be denied by default cap 4")
	}
	p.releaseStripeSlot(false)
	if _, _, ok, _ := p.acquireStripeSlotPriority(true); !ok {
		t.Fatal("slot should be reusable after release")
	}
	// 配置可调。
	cfg2 := &Config{StripeMaxSessions: 2}
	p2 := &Pool{cfg: cfg2}
	p2.acquireStripeSlot() // 普通占 1，预留 1
	if _, ok := p2.acquireStripeSlot(); ok {
		t.Fatal("cap 2 normal should stop at reserve")
	}
	if _, _, ok, _ := p2.acquireStripeSlotPriority(true); !ok {
		t.Fatal("cap 2 priority should take reserved slot")
	}
	if _, _, ok, _ := p2.acquireStripeSlotPriority(true); ok {
		t.Fatal("cap 2 should deny 3rd")
	}
}

func TestStripeBreakerTripAndProbe(t *testing.T) {
	p := &Pool{cfg: &Config{}}
	// 200 分片 25% 重传（复现 2026-12-14 风暴量级）应熔断。
	tripped := false
	for i := 0; i < 200; i++ {
		if p.noteStripeShard(i%4 == 0) {
			tripped = true
		}
	}
	if !tripped {
		t.Fatal("25% retrans over 200 shards should trip breaker")
	}
	if !p.stripeBreakerTripped() {
		t.Fatal("breaker should be cooling down")
	}
	if _, ok := p.acquireStripeSlot(); ok {
		t.Fatal("no new stripe sessions during cooldown")
	}
	// 冷却结束：只放一个探针。
	p.mu.Lock()
	p.stripeBreakerUntil = time.Now().Add(-time.Second)
	p.mu.Unlock()
	probe, ok := p.acquireStripeSlot()
	if !ok || !probe {
		t.Fatalf("after cooldown want probe slot, got probe=%v ok=%v", probe, ok)
	}
	if _, ok := p.acquireStripeSlot(); ok {
		t.Fatal("second session during probe should be denied")
	}
	// 探针干净运行够久后释放，熔断解除。
	p.mu.Lock()
	p.stripeProbeSince = time.Now().Add(-stripeProbeCleanFor - time.Second)
	p.mu.Unlock()
	p.releaseStripeSlot(true)
	if p.stripeBreakerTripped() {
		t.Fatal("breaker should clear after clean probe")
	}
	if probe, ok := p.acquireStripeSlot(); !ok || probe {
		t.Fatalf("normal sessions should resume, probe=%v ok=%v", probe, ok)
	}
}

func TestStripeBreakerNoTripClean(t *testing.T) {
	p := &Pool{cfg: &Config{}}
	for i := 0; i < 500; i++ {
		if p.noteStripeShard(i%50 == 0) { // 2% 重传
			t.Fatal("2% retrans should not trip")
		}
	}
	// 样本不足不熔断。
	p2 := &Pool{cfg: &Config{}}
	for i := 0; i < 100; i++ {
		if p2.noteStripeShard(true) {
			t.Fatal("below min sample should not trip")
		}
	}
}

func TestGapNackDelayAdaptive(t *testing.T) {
	sess := &stripeSession{}
	if d := sess.gapNackDelayLocked(); d != 300*time.Millisecond {
		t.Fatalf("base delay = %v, want 300ms", d)
	}
	sess.gapFillEMA = 200 * time.Millisecond
	if d := sess.gapNackDelayLocked(); d != 400*time.Millisecond {
		t.Fatalf("reorder delay = %v, want 400ms", d)
	}
	sess.gapFillEMA = 5 * time.Second
	if d := sess.gapNackDelayLocked(); d != stripeGapNackMax {
		t.Fatalf("capped delay = %v, want %v", d, stripeGapNackMax)
	}
}

func TestStripeGuardConfigDefaults(t *testing.T) {
	cfg := &Config{}
	if cfg.stripeMaxSessions() != 4 {
		t.Fatalf("default max sessions = %d, want 4", cfg.stripeMaxSessions())
	}
	if cfg.serverConnCapPerIP() != 16 {
		t.Fatalf("default conn cap = %d, want 16", cfg.serverConnCapPerIP())
	}
	cfg.StripeMaxSessions = 8
	cfg.ServerConnCapPerIP = 32
	if cfg.stripeMaxSessions() != 8 || cfg.serverConnCapPerIP() != 32 {
		t.Fatal("configured values not honored")
	}
}

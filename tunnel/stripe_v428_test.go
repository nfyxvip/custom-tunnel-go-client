package tunnel

import (
	"bytes"
	"log"
	"strings"
	"testing"
	"time"
)

// v4.28：名额拒绝退避/日志聚合/优先预留 + BBR 防停滞。

func TestStripePriorityReserve(t *testing.T) {
	p := &Pool{cfg: &Config{}} // cap 4
	for i := 0; i < 3; i++ {
		if _, _, ok, _ := p.acquireStripeSlotPriority(false); !ok {
			t.Fatalf("normal slot %d denied", i)
		}
	}
	if _, _, ok, reason := p.acquireStripeSlotPriority(false); ok || reason != stripeDenySessionCap {
		t.Fatalf("4th normal should be denied session-cap, ok=%v reason=%s", ok, reason)
	}
	if _, _, ok, _ := p.acquireStripeSlotPriority(true); !ok {
		t.Fatal("priority bulk should get reserved slot")
	}
	if _, _, ok, _ := p.acquireStripeSlotPriority(true); ok {
		t.Fatal("cap 4 hard limit for priority too")
	}
}

func TestStripeDenialBackoffGiveUp(t *testing.T) {
	s := &Stream{openedAt: time.Now()}
	s.noteStripeDenial(stripeDenySessionCap)
	next := time.Unix(0, s.stripeNextTry.Load())
	if d := time.Until(next); d < 4*time.Second || d > 8*time.Second {
		t.Fatalf("first backoff %v, want ~5s+jitter", d)
	}
	for i := 0; i < 7; i++ {
		s.noteStripeDenial(stripeDenySessionCap)
	}
	if !s.stripeGiveUp.Load() {
		t.Fatal("8 denials should give up for flow lifetime")
	}
	// 单连接速率足够时 3 次拒绝即放弃。
	s2 := &Stream{openedAt: time.Now().Add(-10 * time.Second)}
	s2.bytesDown.Store(100 << 20) // 10MiB/s
	for i := 0; i < 3; i++ {
		s2.noteStripeDenial(stripeDenyBreaker)
	}
	if !s2.stripeGiveUp.Load() {
		t.Fatal("adequate single-conn rate + 3 denials should give up")
	}
}

func TestStripeDenialLogAggregation(t *testing.T) {
	var buf bytes.Buffer
	old := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(old)
	p := &Pool{cfg: &Config{}}
	for i := 0; i < 50; i++ {
		p.logStripeDenial(stripeDenySessionCap, "t#x:443", "lsj33")
	}
	if n := strings.Count(buf.String(), "slot denied"); n != 1 {
		t.Fatalf("50 denials logged %d lines, want 1", n)
	}
	p.logStripeDenial(stripeDenyBreaker, "t#x:443", "lsj33")
	if n := strings.Count(buf.String(), "slot denied"); n != 2 {
		t.Fatalf("different reason should log separately, lines=%d", n)
	}
}

func TestBBRPaceWaitClampAndStaleReset(t *testing.T) {
	now := time.Now()
	e := newBBREstimator(true, true, 4<<20, now)
	e.bw = 1000 // 极低估计：旧行为 paceWait 分钟级
	e.rtprop = 150 * time.Millisecond
	e.startup = false
	e.recompute(now)
	e.lastProgress = now
	if w := e.paceWait(16000, now); w > bbrMaxPaceWait {
		t.Fatalf("paceWait %v exceeds clamp %v", w, bbrMaxPaceWait)
	}
	// 停滞 4 秒无交付：重置回 Startup、不整形。
	e.lastProgress = now.Add(-4 * time.Second)
	if w := e.paceWait(16000, now); w != 0 {
		t.Fatalf("stale estimator should reset and not pace, wait=%v", w)
	}
	if !e.startup || e.bw != 0 {
		t.Fatal("stale reset should restore startup state")
	}
}

func TestIPv6FallbackConfig(t *testing.T) {
	if (&Config{}).IPv6DirectFallbackEnabled() {
		t.Fatal("P2: default should be disabled (privacy)")
	}
	on := true
	if !(&Config{IPv6DirectFallback: &on}).IPv6DirectFallbackEnabled() {
		t.Fatal("explicit true should enable")
	}
	off := false
	if (&Config{IPv6DirectFallback: &off}).IPv6DirectFallbackEnabled() {
		t.Fatal("explicit false should disable")
	}
}

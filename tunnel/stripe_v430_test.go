package tunnel

import (
	"testing"
	"time"
)

// v4.30：熔断冷却/探针忙时预判大流窄宽旁路（上限 2），普通流仍挡。
func TestBreakerPriorityBypass(t *testing.T) {
	p := &Pool{}
	p.stripeBreakerUntil = time.Now().Add(30 * time.Second)
	if _, _, ok, reason := p.acquireStripeSlotPriority(false); ok || reason != stripeDenyBreaker {
		t.Fatalf("normal flow must be denied during cooldown: ok=%v reason=%s", ok, reason)
	}
	for i := 0; i < 2; i++ {
		_, bypass, ok, _ := p.acquireStripeSlotPriority(true)
		if !ok || !bypass {
			t.Fatalf("priority bypass %d must succeed", i)
		}
	}
	if _, _, ok, _ := p.acquireStripeSlotPriority(true); ok {
		t.Fatal("third bypass must be denied (cap 2)")
	}
	p.releaseStripeSlotMode(false, true)
	if _, bypass, ok, _ := p.acquireStripeSlotPriority(true); !ok || !bypass {
		t.Fatal("bypass after release must succeed")
	}
	// 探针忙同样旁路
	p2 := &Pool{stripeBreakerUntil: time.Now().Add(-time.Second), stripeProbeActive: true, stripeActiveSessions: 1}
	if _, bypass, ok, _ := p2.acquireStripeSlotPriority(true); !ok || !bypass {
		t.Fatal("priority bypass during probe-busy must succeed")
	}
	if _, _, ok, reason := p2.acquireStripeSlotPriority(false); ok || reason != stripeDenyProbeBusy {
		t.Fatalf("normal flow probe-busy denied: ok=%v reason=%s", ok, reason)
	}
}

// v4.30：重复分片只计分子。
func TestDupShardCounting(t *testing.T) {
	p := &Pool{}
	for i := 0; i < 100; i++ {
		p.noteStripeShard(false)
	}
	for i := 0; i < 10; i++ {
		p.noteStripeDup()
	}
	if p.stripeWinShards != 100 || p.stripeWinRetx != 10 {
		t.Fatalf("shards=%d retx=%d want 100/10", p.stripeWinShards, p.stripeWinRetx)
	}
}

// v4.30：bulk_pin_default opt-in 指定，规则优先。
func TestBulkPinDefault(t *testing.T) {
	cfg := &Config{BulkPinDefault: "sgun", DefaultAction: "proxy"}
	d := cfg.RouteDecision("rr1---sn.googlevideo.com")
	if d.Server != "sgun" || !d.Bulk {
		t.Fatalf("bulk pin default: %+v", d)
	}
	cfg.Rules = []Rule{{Pattern: "*.googlevideo.com", Action: "proxy", Server: "lax1", Bulk: true}}
	d = cfg.RouteDecision("rr1---sn.googlevideo.com")
	if d.Server != "lax1" {
		t.Fatalf("rule must win: %+v", d)
	}
	cfg2 := &Config{DefaultAction: "proxy"}
	if d := cfg2.RouteDecision("www.youtube.com"); d.Server != "" {
		t.Fatalf("default off must not pin: %+v", d)
	}
}

// v4.30：DoH 直连连败指数冷却 + 隧道优先。
func TestDoHExponentialCooldown(t *testing.T) {
	r := newGeoIPResolver("")
	for i := 0; i < 3; i++ {
		r.notePathResult("direct", false)
	}
	first := time.Until(r.directBreaker.until)
	for i := 0; i < 6; i++ {
		// 模拟冷却结束后的试探失败
		r.mu.Lock()
		r.directBreaker.until = time.Time{}
		r.mu.Unlock()
		r.notePathResult("direct", false)
	}
	later := time.Until(r.directBreaker.until)
	if later <= first {
		t.Fatalf("cooldown must grow: first=%v later=%v", first, later)
	}
	if r.directBreaker.consecFail < 9 {
		t.Fatalf("consecFail=%d", r.directBreaker.consecFail)
	}
}

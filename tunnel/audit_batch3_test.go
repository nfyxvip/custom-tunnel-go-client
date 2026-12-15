package tunnel

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// Batch3: explicit rules (incl. direct) win over bulk_pin_default.
func TestBulkPinExplicitRuleWins(t *testing.T) {
	cfg := &Config{BulkPinDefault: "sgun", DefaultAction: "proxy", Rules: []Rule{
		{Pattern: "*.youtube.com", Action: "direct"},
		{Pattern: "*.googlevideo.com", Action: "proxy", Server: "lax1"},
	}}
	if d := cfg.RouteDecision("www.youtube.com"); d.Action != "direct" || d.Server != "" {
		t.Fatalf("explicit direct must win over bulk_pin: %+v", d)
	}
	if d := cfg.RouteDecision("rr1.googlevideo.com"); d.Server != "lax1" {
		t.Fatalf("explicit server must win over bulk_pin: %+v", d)
	}
	// No rule hits: bulk_pin fills the gap, even over default direct.
	cfg2 := &Config{BulkPinDefault: "sgun", DefaultAction: "direct"}
	if d := cfg2.RouteDecision("www.youtube.com"); d.Action != "proxy" || d.Server != "sgun" || !d.Bulk {
		t.Fatalf("bulk_pin must fill unmatched video: %+v", d)
	}
	if d := cfg2.RouteDecision("example.com"); d.Action != "direct" {
		t.Fatalf("non-video must keep default: %+v", d)
	}
}

// Batch3: pin detection must not substring-match unrelated patterns.
func TestHasVideoPinNoSubstringFalsePositive(t *testing.T) {
	for _, pat := range []string{"*.notyoutube.com", "youtube.evil.example", "*.mygooglevideo.com", "notyoutube.com"} {
		cfg := &Config{Rules: []Rule{{Pattern: pat, Action: "proxy", Server: "lax1"}}}
		if cfg.hasVideoPin() {
			t.Fatalf("pattern %q must not count as video pin", pat)
		}
	}
	cfg := &Config{Rules: []Rule{{Pattern: "*.youtube.com", Action: "direct", Server: "lax1"}}}
	if cfg.hasVideoPin() {
		t.Fatal("direct rule is not a pin")
	}
	cfg = &Config{Rules: []Rule{{Pattern: "*.googlevideo.com", Action: "proxy", Server: "sgun"}}}
	if cfg.hasVideoPin() {
		t.Fatal("googlevideo-only pin must not silence warning (youtube unpinned)")
	}
	cfg = &Config{Rules: []Rule{
		{Pattern: "*.youtube.com", Action: "proxy", Server: "sgun"},
		{Pattern: "*.googlevideo.com", Action: "proxy", Server: "sgun"},
	}}
	if !cfg.hasVideoPin() {
		t.Fatal("both video pins must be detected")
	}
}

// v4.36 外部审计第二轮：bulk_pin_default 逐域名兜底。只给部分
// 视频域名写显式指定规则时，未被规则命中的视频域名仍走
// bulk_pin_default（不是整体退出）；Bulk 标记随决策带出，
// classifyFlowAtOpenBulk 据此预判大流（建流/选连接/条带升级
// 全链路的入口判定）。
func TestBulkPinPartialExplicitRule(t *testing.T) {
	cfg := &Config{BulkPinDefault: "sgun", DefaultAction: "proxy", Rules: []Rule{
		{Pattern: "www.youtube.com", Action: "proxy", Server: "lax1", Bulk: true},
	}}
	if d := cfg.RouteDecision("www.youtube.com"); d.Server != "lax1" || !d.Bulk {
		t.Fatalf("explicit rule domain: %+v, want lax1 bulk", d)
	}
	for _, host := range []string{"m.youtube.com", "rr1---sn.googlevideo.com", "youtube.com"} {
		d := cfg.RouteDecision(host)
		if d.Server != "sgun" || !d.Bulk || d.Source != "bulk-pin-default" {
			t.Fatalf("%s: %+v, want bulk_pin_default sgun bulk", host, d)
		}
		if cfg.classifyFlowAtOpenBulk(host, d.Bulk) != flowClassBulk {
			t.Fatalf("%s: Bulk flag must classify as bulk flow at open", host)
		}
	}
}

// Batch3: NXDOMAIN is a successful empty answer, not a breaker failure.
func TestDoHNXDOMAINNotFailure(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/dns-json")
		fmt.Fprint(w, `{"Status":3}`)
	}))
	defer srv.Close()
	r := newGeoIPResolver(srv.URL)
	ips, err := r.query(context.Background(), srv.Client(), srv.URL, "dead.example", "A")
	if err != nil || len(ips) != 0 {
		t.Fatalf("NXDOMAIN must be empty success: ips=%v err=%v", ips, err)
	}
	if _, ok := r.queryAll(srv.Client(), srv.URL, "dead.example", time.Second); !ok {
		t.Fatal("NXDOMAIN queryAll must report queryOK")
	}
	// SERVFAIL still fails.
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"Status":2}`)
	}))
	defer srv2.Close()
	if _, err := r.query(context.Background(), srv2.Client(), srv2.URL, "x.example", "A"); err == nil {
		t.Fatal("SERVFAIL must remain an error")
	}
}

// Batch3: tunnel-first as soon as the direct breaker opens (3 fails),
// one direct-first probe after cooldown expiry.
func TestDoHTunnelFirstTimely(t *testing.T) {
	r := newGeoIPResolver("")
	if got := r.pathOrder(); got[0] != "direct" {
		t.Fatalf("initial order %v", got)
	}
	for i := 0; i < dohBreakerThreshold; i++ {
		r.notePathResult("direct", false)
	}
	if got := r.pathOrder(); got[0] != "tunnel" {
		t.Fatalf("after breaker opens must be tunnel-first, got %v", got)
	}
	// Cooldown expired: one direct-first recovery probe.
	r.mu.Lock()
	r.directBreaker.until = time.Now().Add(-time.Second)
	r.mu.Unlock()
	if got := r.pathOrder(); got[0] != "direct" {
		t.Fatalf("after cooldown must probe direct first, got %v", got)
	}
	r.notePathResult("direct", true)
	if got := r.pathOrder(); got[0] != "direct" || r.directBreaker.consecFail != 0 {
		t.Fatalf("direct success must reset: %v consec=%d", got, r.directBreaker.consecFail)
	}
}

// Batch3: bypass traffic must not pollute the clean-probe judgement
// (neither dirty it nor dilute it), and a clean probe sample clears
// the breaker without waiting for the probe session to end.
func TestBreakerBypassProbeIsolation(t *testing.T) {
	p := &Pool{stripeBreakerUntil: time.Now().Add(-time.Second)}
	probe, _, ok, _ := p.acquireStripeSlotPriority(false)
	if !ok || !probe {
		t.Fatal("first session after cooldown must be the probe")
	}
	// Bypass storm during the probe: must not re-trip.
	for i := 0; i < 300; i++ {
		if p.noteStripeShardMode(i%2 == 0, false, true) {
			t.Fatal("bypass retx must not trip breaker during probe")
		}
		p.noteStripeDupMode(false, true)
	}
	if p.stripeWinShards != 0 || p.stripeWinRetx != 0 {
		t.Fatalf("bypass leaked into pool window: %d/%d", p.stripeWinShards, p.stripeWinRetx)
	}
	// Clean probe sample clears early.
	for i := 0; i < stripeBreakerMinShards; i++ {
		p.noteStripeShardMode(false, true, false)
	}
	if !p.stripeBreakerUntil.IsZero() {
		t.Fatal("clean probe sample must clear breaker")
	}
	// Normal striping resumes while probe session still running.
	if _, _, ok, _ := p.acquireStripeSlotPriority(false); !ok {
		t.Fatal("normal session must be admitted after probe clears")
	}
}

// Batch3: a dirty probe re-arms the breaker on its own stats;
// bypass clean shards must not dilute it.
func TestBreakerDirtyProbeRearms(t *testing.T) {
	p := &Pool{stripeBreakerUntil: time.Now().Add(-time.Second)}
	if _, _, ok, _ := p.acquireStripeSlotPriority(false); !ok {
		t.Fatal("probe grant failed")
	}
	for i := 0; i < 1000; i++ { // bypass clean dilution attempt
		p.noteStripeShardMode(false, false, true)
	}
	tripped := false
	for i := 0; i < stripeBreakerMinShards; i++ {
		if p.noteStripeShardMode(i%4 == 0, true, false) { // 25% retx
			tripped = true
		}
	}
	if !tripped || time.Until(p.stripeBreakerUntil) <= 0 {
		t.Fatal("dirty probe must re-arm breaker")
	}
}

// Batch3: short-lived clean probes accumulate evidence instead of
// serialising normal striping forever.
func TestBreakerShortProbesAccumulate(t *testing.T) {
	p := &Pool{stripeBreakerUntil: time.Now().Add(-time.Second)}
	for round := 0; round < 4; round++ {
		probe, _, ok, _ := p.acquireStripeSlotPriority(false)
		if !ok || !probe {
			t.Fatalf("round %d: expected probe grant", round)
		}
		for i := 0; i < 60; i++ { // short, clean, below sample threshold
			p.noteStripeShardMode(false, true, false)
		}
		p.releaseStripeSlotMode(true, false)
		if p.stripeBreakerUntil.IsZero() {
			if round < 3 {
				t.Fatalf("cleared too early at round %d", round)
			}
			return // 4*60=240 >= 200 clean shards accumulated
		}
	}
	t.Fatal("accumulated clean probe evidence must clear breaker")
}

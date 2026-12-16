package tunnel

// mux-pilot: pure mux defaults + bulk spread + TUN-form integration.

import (
	"io"
	"sync"
	"testing"
	"time"
)

func TestMuxPilotDefaultsOff(t *testing.T) {
	cfg := &Config{}
	if cfg.stripeEnabled() || cfg.stripeBBREnabled() || cfg.stripePacingEnabled() {
		t.Fatal("mux-pilot defaults must disable stripe/BBR/pacing")
	}
	on := true
	cfg.StripeEnabled = &on
	if !cfg.stripeEnabled() {
		t.Fatal("explicit stripe_enabled: true must re-enable for A/B")
	}
}

func TestMuxPilotBulkSpreads(t *testing.T) {
	cfg := batchBConfig() // stripe default off in pilot
	var conns []*MuxConn
	for i := 0; i < 8; i++ {
		conns = append(conns, batchBConn(cfg, "sgun", 0, 0))
	}
	p := batchBPool(cfg, 8, 16, conns...)
	seen := map[*MuxConn]bool{}
	for i := 0; i < 6; i++ {
		got := p.pickForClass(nil, flowClassBulk)
		if got == nil {
			t.Fatalf("pick %d nil", i)
		}
		// Simulate the stream landing: bulk count grows, pending released.
		got.bulkStreams.Add(1)
		got.releasePendingOpen()
		seen[got] = true
	}
	if len(seen) < 6 {
		t.Fatalf("bulk flows spread to %d conns, want 6 distinct", len(seen))
	}
}

// TUN form: IP-literal target (no domain bulk prediction), 6 concurrent
// downloads against the real server binary. No stripe sessions, data
// intact, flows spread over multiple pool connections.
func TestIntegrationMuxPilotIPLateral(t *testing.T) {
	port := startRealServerPort(t, "")
	cfg := stripeTestConfig(t, port, "stripe_enabled: false\nstripe_bbr_enabled: false\nstripe_pacing_enabled: false\n")
	host, tport, want := downloadTarget(t, 2<<20, 2*time.Millisecond)
	var wg sync.WaitGroup
	errs := make(chan error, 6)
	mcs := make(chan *MuxConn, 6)
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			conn, err := DialStream(cfg, host, tport)
			if err != nil {
				errs <- err
				return
			}
			defer conn.Close()
			if s, ok := conn.(*Stream); ok {
				mcs <- s.mc
			}
			_ = conn.(interface{ SetDeadline(time.Time) error }).SetDeadline(time.Now().Add(15 * time.Second))
			got, err := io.ReadAll(conn)
			if err != nil || hashHex(got) != hashHex(want) {
				errs <- err
				return
			}
			errs <- nil
		}()
	}
	wg.Wait()
	close(errs)
	close(mcs)
	for err := range errs {
		if err != nil {
			t.Fatalf("download: %v", err)
		}
	}
	distinct := map[*MuxConn]bool{}
	for mc := range mcs {
		distinct[mc] = true
	}
	if len(distinct) < 4 {
		t.Fatalf("flows spread to %d conns, want >=4", len(distinct))
	}
	if n := cfg.FlowStats().StripeSessions; n != 0 {
		t.Fatalf("stripe sessions = %d, want 0 in pure mux", n)
	}
}

package tunnel

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
)

// Pool-supply pilot: reserve scales with pool size.
func TestInteractiveReserveScales(t *testing.T) {
	cfg := &Config{}
	for size, want := range map[int]int{1: 0, 2: 1, 4: 1, 5: 1, 6: 2, 8: 2, 12: 3, 16: 3} {
		if got := cfg.interactiveReserve(size); got != want {
			t.Fatalf("reserve(%d)=%d want %d", size, got, want)
		}
	}
	two := 2
	cfg.InteractiveReserveConns = &two
	if got := cfg.interactiveReserve(4); got != 2 {
		t.Fatalf("explicit reserve must win, got %d", got)
	}
}

func TestBulkSupplyGrow(t *testing.T) {
	cases := []struct {
		size, max, bulk int
		rate            float64
		slow, want      bool
	}{
		{4, 8, 2, 80, false, true},   // stealth saturated bulk
		{4, 8, 3, 80, false, true},   // per-conn 26Mbps
		{7, 8, 6, 80, false, false},  // already wide, per-conn low
		{8, 8, 3, 200, false, false}, // at max
		{4, 8, 0, 200, false, false}, // no bulk
		{4, 8, 2, 20, false, false},  // low rate
		{4, 8, 2, 80, true, false},   // server slow brake
	}
	for i, tc := range cases {
		if got := bulkSupplyGrow(tc.size, tc.max, tc.bulk, tc.rate, tc.slow); got != tc.want {
			t.Fatalf("case %d got %v want %v", i, got, tc.want)
		}
	}
}

// Override: atomic persist, clear restores YAML profile.
func TestPoolOverrideClearRestoresYAML(t *testing.T) {
	dir := t.TempDir()
	cfg := &Config{PoolSize: 4, PoolMinSize: 2, PoolMaxSize: 8, mu: &sync.RWMutex{}, poolMu: &sync.Mutex{}}
	cfg.configPath = filepath.Join(dir, "client.yaml")
	cfg.applyPoolOverrideFile()
	if err := cfg.SetPoolProfile(8, 4, 16); err != nil {
		t.Fatal(err)
	}
	if s, _, _ := cfg.PoolProfile(); s != 8 {
		t.Fatalf("size=%d want 8", s)
	}
	if _, err := os.Stat(filepath.Join(dir, "pool-override.json.tmp")); !os.IsNotExist(err) {
		t.Fatal("tmp file left behind")
	}
	if err := cfg.ClearPoolProfile(); err != nil {
		t.Fatal(err)
	}
	if s, mn, mx := cfg.PoolProfile(); s != 4 || mn != 2 || mx != 8 {
		t.Fatalf("after clear %d/%d/%d want 4/2/8", s, mn, mx)
	}
	if _, err := os.Stat(filepath.Join(dir, "pool-override.json")); !os.IsNotExist(err) {
		t.Fatal("override file not removed")
	}
}

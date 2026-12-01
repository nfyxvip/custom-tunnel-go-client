package proxy

import (
	"testing"
	"time"
)

func TestRunBestEffortCompletes(t *testing.T) {
	if !runBestEffort(func() {}, time.Second) {
		t.Fatal("runBestEffort: instant function should complete")
	}
}

func TestRunBestEffortTimesOut(t *testing.T) {
	start := time.Now()
	if runBestEffort(func() { time.Sleep(2 * time.Second) }, 50*time.Millisecond) {
		t.Fatal("runBestEffort: slow function should time out")
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("runBestEffort took %v, expected ~50ms", d)
	}
}

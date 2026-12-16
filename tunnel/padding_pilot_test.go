package tunnel

import (
	"bytes"
	"crypto/rand"
	"sort"
	"testing"
)

func TestPaddingPilotBucketsAndBulk(t *testing.T) {
	SetPaddingEnabled(true)
	defer SetPaddingEnabled(false)
	for _, tc := range []struct{ n, lo, hi int }{{10, 200, 1024}, {100, 100, 1024}, {500, 400, 1600}, {16000, 0, 63}} {
		for i := 0; i < 200; i++ {
			var r [1029]byte
			rand.Read(r[:])
			p := paddingLen(tc.n, r[:])
			if p < tc.lo || p > tc.hi {
				t.Fatalf("n=%d pad=%d want %d-%d", tc.n, p, tc.lo, tc.hi)
			}
		}
	}
	// old-peer decode: baseline unpad accepts pad>255
	key := make([]byte, 32)
	fr, err := BuildDataFrame(key, []byte("hello"))
	if err != nil {
		t.Fatal(err)
	}
	out, err := ReadDataFrame(bytes.NewReader(fr), key)
	if err != nil || string(out) != "hello" {
		t.Fatalf("%q %v", out, err)
	}
}
func TestPaddingDistributionOverhead(t *testing.T) {
	sizes := []int{64, 256, 1024, 4096, 16000}
	weights := []int{40, 25, 15, 10, 10}
	for _, enabled := range []bool{false, true} {
		SetPaddingEnabled(enabled)
		var frames, pad, payload int
		var lens []int
		for si, n := range sizes {
			for i := 0; i < weights[si]*100; i++ {
				var r [1029]byte
				rand.Read(r[:])
				p := paddingLen(n, r[:])
				frames++
				pad += p
				payload += n
				lens = append(lens, n+p)
			}
		}
		sort.Ints(lens)
		t.Logf("enabled=%v frames=%d avgPad=%.1f overhead=%.2f%% p50=%d p95=%d", enabled, frames, float64(pad)/float64(frames), 100*float64(pad)/float64(payload), lens[len(lens)/2], lens[len(lens)*95/100])
	}
	SetPaddingEnabled(false)
}

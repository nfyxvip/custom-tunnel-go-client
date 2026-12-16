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

// Hot-path regression: buildFrame itself must apply bucket padding when
// enabled (audit found it hardcoded 0-255, uplink unpadded), bulk stays
// minimal, disabled stays baseline, and frames round-trip.
func TestPaddingHotPathBuildFrame(t *testing.T) {
	key := make([]byte, 32)
	codec, err := newFrameCodec(key)
	if err != nil {
		t.Fatal(err)
	}
	measure := func(enabled bool, bodyLen int) (min, max int, avg float64) {
		SetPaddingEnabled(enabled)
		min, max = 1<<30, 0
		sum := 0
		for i := 0; i < 300; i++ {
			fr, err := codec.buildMuxV4(1, 7, make([]byte, bodyLen))
			if err != nil {
				t.Fatal(err)
			}
			// frame = 2 len + 24 nonce + 5 header + 2 padLen + pad + body + 16 tag
			pad := len(fr) - (2 + 24 + 5 + 2 + bodyLen + 16)
			if pad < min {
				min = pad
			}
			if pad > max {
				max = pad
			}
			sum += pad
			typ, id, out, err := codec.readMuxV4(bytes.NewReader(fr))
			if err != nil || typ != 1 || id != 7 || len(out) != bodyLen {
				t.Fatalf("roundtrip typ=%d id=%d len=%d err=%v", typ, id, len(out), err)
			}
		}
		return min, max, float64(sum) / 300
	}
	defer SetPaddingEnabled(false)
	if mn, mx, avg := measure(true, 10); mn < 200 || mx > 1024 || avg < 250 {
		t.Fatalf("enabled small pad min=%d max=%d avg=%.0f, want bucket >=200", mn, mx, avg)
	}
	if _, mx, avg := measure(true, 16000); mx > 63 || avg > 40 {
		t.Fatalf("enabled bulk pad max=%d avg=%.0f, want <=63", mx, avg)
	}
	if _, mx, _ := measure(false, 10); mx > 255 {
		t.Fatalf("disabled pad max=%d, want baseline <=255", mx)
	}
	// buildPaddedPlaintext must not panic for bucket pads >255.
	SetPaddingEnabled(true)
	for _, n := range []int{0, 10, 100, 500, 16000} {
		for i := 0; i < 100; i++ {
			pt, err := buildPaddedPlaintext(make([]byte, n))
			if err != nil {
				t.Fatal(err)
			}
			out, err := unpadPlaintext(pt)
			if err != nil || len(out) != n {
				t.Fatalf("n=%d len=%d err=%v", n, len(out), err)
			}
		}
	}
}

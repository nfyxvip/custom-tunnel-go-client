package tunnel

import (
	"bytes"
	"testing"
)

// Batch 4 基准：帧编解码（客户端热路径）、写队列挑选、分流路由。
// 运行：go test ./tunnel/ -run '^$' -bench . -benchmem

var benchKey = bytes.Repeat([]byte{0x42}, 32)

func BenchmarkBuildMuxFrameV4_16K(b *testing.B) {
	body := bytes.Repeat([]byte("x"), 16000)
	b.SetBytes(16000)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		fr, err := BuildMuxFrameV4(benchKey, FrameData, 7, body)
		if err != nil {
			b.Fatal(err)
		}
		if len(fr) == 0 {
			b.Fatal("empty frame")
		}
	}
}

func BenchmarkBuildMuxFrameV4_32K(b *testing.B) {
	body := bytes.Repeat([]byte("x"), 32768)
	b.SetBytes(32768)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		fr, err := BuildMuxFrameV4(benchKey, FrameData, 7, body)
		if err != nil {
			b.Fatal(err)
		}
		if len(fr) == 0 {
			b.Fatal("empty frame")
		}
	}
}

func BenchmarkBuildDataFrame_16K(b *testing.B) {
	body := bytes.Repeat([]byte("x"), 16000)
	b.SetBytes(16000)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		fr, err := BuildDataFrame(benchKey, body)
		if err != nil {
			b.Fatal(err)
		}
		if len(fr) == 0 {
			b.Fatal("empty frame")
		}
	}
}

func BenchmarkReadMuxFrameV4_16K(b *testing.B) {
	body := bytes.Repeat([]byte("x"), 16000)
	fr, err := BuildMuxFrameV4(benchKey, FrameData, 7, body)
	if err != nil {
		b.Fatal(err)
	}
	b.SetBytes(16000)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _, got, err := ReadMuxFrameV4(bytes.NewReader(fr), benchKey)
		if err != nil {
			b.Fatal(err)
		}
		if len(got) != 16000 {
			b.Fatalf("got %d bytes", len(got))
		}
	}
}

func BenchmarkPickWriteIndex512(b *testing.B) {
	q := make([]*writeRequest, 512)
	for i := range q {
		q[i] = &writeRequest{typ: FrameData, streamID: uint32(i%64 + 1)}
	}
	q[511] = &writeRequest{typ: FrameClose, streamID: 9999}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if idx := pickWriteIndex(q); idx != 511 {
			b.Fatalf("idx=%d", idx)
		}
	}
}

func BenchmarkRoute(b *testing.B) {
	cfg := &Config{
		DefaultAction: "proxy",
		Rules: []Rule{
			{Pattern: "*.cn", Action: "direct"},
			{Pattern: "geosite:CN", Action: "direct"},
			{Pattern: "192.168.0.0/16", Action: "direct"},
		},
	}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if cfg.Route("www.example.com") != "proxy" {
			b.Fatal("route mismatch")
		}
	}
}

// 热路径形态：codec 缓存（TunnelConn 实际走的路径），无每帧 NewX。
func BenchmarkBuildMuxFrameV4Codec16K(b *testing.B) {
	codec, err := newFrameCodec(benchKey)
	if err != nil {
		b.Fatal(err)
	}
	body := bytes.Repeat([]byte("x"), 16000)
	b.SetBytes(16000)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		fr, err := codec.buildMuxV4(FrameData, 7, body)
		if err != nil {
			b.Fatal(err)
		}
		if len(fr) == 0 {
			b.Fatal("empty frame")
		}
	}
}

func BenchmarkReadMuxFrameV4Codec16K(b *testing.B) {
	codec, err := newFrameCodec(benchKey)
	if err != nil {
		b.Fatal(err)
	}
	body := bytes.Repeat([]byte("x"), 16000)
	fr, err := codec.buildMuxV4(FrameData, 7, body)
	if err != nil {
		b.Fatal(err)
	}
	b.SetBytes(16000)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _, got, err := codec.readMuxV4(bytes.NewReader(fr))
		if err != nil {
			b.Fatal(err)
		}
		if len(got) != 16000 {
			b.Fatalf("got %d bytes", len(got))
		}
	}
}

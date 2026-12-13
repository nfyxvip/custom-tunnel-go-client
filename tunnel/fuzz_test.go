package tunnel

import (
	"bytes"
	"testing"
)

// Batch 4 fuzz 目标：客户端解析的不可信输入（服务端帧、READY、
// 分流 host）。种子语料用 f.Add 内置；运行如：
//   go test ./tunnel/ -run '^$' -fuzz FuzzReadMuxFrameV4 -fuzztime 30s

var fuzzKey = bytes.Repeat([]byte{0x42}, 32)

func FuzzReadMuxFrameV4(f *testing.F) {
	good, _ := BuildMuxFrameV4(fuzzKey, FrameData, 7, []byte("hello"))
	f.Add(good)
	f.Add([]byte{0, 42, 1, 2, 3})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		// 不得 panic；错误分类只应是坏帧或帧边界丢失两类。
		_, _, _, _ = ReadMuxFrameV4(bytes.NewReader(data), fuzzKey)
		_, _ = ReadDataFrame(bytes.NewReader(data), fuzzKey)
		_, _ = ReadDataFrameV4(bytes.NewReader(data), fuzzKey)
	})
}

func FuzzParseMuxPayloadAndReady(f *testing.F) {
	f.Add(BuildMuxPayload(FrameData, 1, []byte("x")))
	f.Add([]byte(`{"t":"ready","ecdh":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","proto":4}`))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _, _, _ = ParseMuxPayload(data)
		_, _, _, _, _ = ParseReady(data)
		_ = ParseResetReason(data)
	})
}

func FuzzRouteNormalize(f *testing.F) {
	cfg := &Config{
		DefaultAction: "proxy",
		Rules: []Rule{
			{Pattern: "*.example.com", Action: "direct"},
			{Pattern: "geosite:CN", Action: "direct"},
			{Pattern: "10.0.0.0/8", Action: "direct"},
		},
	}
	f.Add("www.example.com.")
	f.Add("::ffff:10.0.0.1")
	f.Add("")
	f.Fuzz(func(t *testing.T, host string) {
		// Route 恒返回 proxy/direct 且不 panic；归一化幂等。
		if r := cfg.Route(host); r != "proxy" && r != "direct" {
			t.Fatalf("Route(%q) = %q", host, r)
		}
		once := NormalizeTargetHost(host)
		if twice := NormalizeTargetHost(once); once != twice {
			t.Fatalf("NormalizeTargetHost not idempotent: %q -> %q -> %q", host, once, twice)
		}
		_ = TargetTag(host, 443)
	})
}

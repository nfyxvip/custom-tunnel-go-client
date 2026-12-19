package tunnel

import (
	"bytes"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Batch 4：尾随点分流归一化。
func TestRouteTrailingDot(t *testing.T) {
	cfg := &Config{
		DefaultAction: "proxy",
		Rules: []Rule{
			{Pattern: "*.example.com", Action: "direct"},
			{Pattern: "geosite:CN", Action: "direct"},
			{Pattern: "192.168.0.0/16", Action: "direct"},
		},
	}
	for _, host := range []string{"www.example.com.", "EXAMPLE.com.", "www.baidu.com.", "192.168.1.2"} {
		if got := cfg.Route(host); got != "direct" {
			t.Fatalf("Route(%q) = %s, want direct", host, got)
		}
	}
	if got := cfg.Route("www.google.com."); got != "proxy" {
		t.Fatalf("Route(google.) = %s, want proxy", got)
	}
	// 规则 pattern 本身带尾随点也应命中。
	cfg2 := &Config{DefaultAction: "proxy", Rules: []Rule{{Pattern: "*.example.com.", Action: "direct"}}}
	if got := cfg2.Route("a.example.com"); got != "direct" {
		t.Fatalf("trailing-dot pattern: got %s, want direct", got)
	}
}

func TestNormalizeTargetHost(t *testing.T) {
	cases := map[string]string{
		"Example.COM.":     "example.com",
		"  a.b.c.. ":       "a.b.c",
		"[::ffff:1.2.3.4]": "1.2.3.4",
		"::ffff:0102:0304": "1.2.3.4",
		"[2001:DB8::1]":    "2001:db8::1",
		"1.2.3.4.":         "1.2.3.4",
		"localhost":        "localhost",
	}
	for in, want := range cases {
		if got := NormalizeTargetHost(in); got != want {
			t.Fatalf("NormalizeTargetHost(%q) = %q, want %q", in, got, want)
		}
	}
	if !IsIPv6Literal("2001:db8::1") || IsIPv6Literal("::ffff:1.2.3.4") || IsIPv6Literal("example.com") {
		t.Fatal("IsIPv6Literal mismatch")
	}
}

// Batch 4：IPv6 字面量经隧道快速失败（不静默直连）。
func TestDialStreamIPv6LiteralFastFail(t *testing.T) {
	cfg := &Config{}
	if _, err := DialStream(cfg, "2001:db8::1", 443); !errors.Is(err, ErrIPv6TargetUnsupported) {
		t.Fatalf("DialStream IPv6 err = %v, want ErrIPv6TargetUnsupported", err)
	}
	if _, err := DialTunnel(cfg, "[2001:db8::1]", 443); !errors.Is(err, ErrIPv6TargetUnsupported) {
		t.Fatalf("DialTunnel IPv6 err = %v, want ErrIPv6TargetUnsupported", err)
	}
	if _, err := DialStream(cfg, "example.com", 70000); err == nil {
		t.Fatal("DialStream port 70000 must fail validation")
	}
}

// Batch 4：流 ID 回绕守卫（跳过 0 与在用 ID）。
func TestAllocStreamIDWraparound(t *testing.T) {
	m := &MuxConn{streams: map[uint32]*Stream{1: {}, 2: {}}, nextID: ^uint32(0) - 1}
	if id := m.allocStreamIDLocked(); id != ^uint32(0) {
		t.Fatalf("id = %d, want max", id)
	}
	// 回绕：0 跳过，1/2 在用跳过，落到 3。
	if id := m.allocStreamIDLocked(); id != 3 {
		t.Fatalf("wrapped id = %d, want 3", id)
	}
}

// Batch 4：日志目标标签不含 host、同目标稳定、不同目标不同。
func TestTargetTagAnonymized(t *testing.T) {
	a := TargetTag("www.example.com.", 443)
	b := TargetTag("www.example.com", 443)
	c := TargetTag("other.example.com", 443)
	if a != b {
		t.Fatalf("tag not stable under normalization: %s vs %s", a, b)
	}
	if a == c {
		t.Fatal("different hosts must not share a tag (with overwhelming probability)")
	}
	if strings.Contains(a, "example") || !strings.HasPrefix(a, "t#") || !strings.HasSuffix(a, ":443") {
		t.Fatalf("tag format unexpected: %s", a)
	}
}

// Batch 4：配置校验（端口范围/监听地址/时限）与 ca_file 相对配置目录。
func TestConfigValidationBatch4(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	base := "server_host: example.com\npsk_hex: \"" + testPSKHex + "\"\nsocks_listen: \"127.0.0.1:10808\"\nverify_peer: false\n"
	bad := map[string]string{
		"server port too big": strings.Replace(base, "server_host: example.com", "server_host: example.com\nserver_port: 70000", 1),
		"listen port zero":    strings.Replace(base, "127.0.0.1:10808", "127.0.0.1:0", 1),
		"listen no port":      strings.Replace(base, "127.0.0.1:10808", "127.0.0.1", 1),
		"listen bad host":     strings.Replace(base, "127.0.0.1:10808", "bad host!:10808", 1),
		"console bad":         base + "console_listen: \"127.0.0.1:99999\"\n",
		"dial timeout neg":    base + "dial_timeout_sec: -5\n",
		"setup timeout huge":  base + "setup_timeout_sec: 99999\n",
	}
	for name, body := range bad {
		if _, err := LoadConfig(write("bad.yaml", body)); err == nil {
			t.Fatalf("%s: LoadConfig must fail", name)
		}
	}
	// ca_file 相对路径按配置目录解析（与 cwd 无关）。
	cfg, err := LoadConfig(write("ok.yaml", base+"ca_file: \"cacert.pem\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(dir, "cacert.pem"); cfg.CAFile != want {
		t.Fatalf("CAFile = %q, want %q", cfg.CAFile, want)
	}
	if cfg.servers[0].CAFile != cfg.CAFile {
		t.Fatalf("server CAFile = %q, want %q", cfg.servers[0].CAFile, cfg.CAFile)
	}
	// console off 合法。
	if _, err := LoadConfig(write("off.yaml", base+"console_listen: \"off\"\n")); err != nil {
		t.Fatalf("console off must load: %v", err)
	}
}

// Batch 4：TLS 配置缓存——ca_file 只读一次，返回的是独立拷贝。
func TestTLSConfigCache(t *testing.T) {
	srv := &Server{Host: "example.com", CAFile: filepath.Join(t.TempDir(), "ca.pem")}
	// 文件不存在：首次报错且不缓存错误。
	if _, err := srv.tlsConfig(true, ""); err == nil {
		t.Fatal("missing ca_file must error")
	}
	// verify=false 不读文件并缓存；改返回拷贝不污染缓存。
	a, err := srv.tlsConfig(false, "")
	if err != nil {
		t.Fatal(err)
	}
	a.ServerName = "mutated.example.com"
	b, err := srv.tlsConfig(false, "")
	if err != nil {
		t.Fatal(err)
	}
	if b.ServerName != "example.com" {
		t.Fatalf("cached TLS config polluted: ServerName = %q", b.ServerName)
	}
	if a == b {
		t.Fatal("tlsConfig must return a copy, not the cached pointer")
	}
}

// Batch 4：frameCodec 单缓冲构建与旧兼容入口互通（含 v3 内嵌流头）。
func TestFrameCodecInterop(t *testing.T) {
	key := bytes.Repeat([]byte{0x11}, 32)
	codec, err := newFrameCodec(key)
	if err != nil {
		t.Fatal(err)
	}
	body := bytes.Repeat([]byte("y"), 16000)
	fr, err := codec.buildMuxV4(FrameData, 42, body)
	if err != nil {
		t.Fatal(err)
	}
	typ, id, got, err := ReadMuxFrameV4(bytes.NewReader(fr), key)
	if err != nil || typ != FrameData || id != 42 || !bytes.Equal(got, body) {
		t.Fatalf("mux v4 interop: typ=%d id=%d err=%v", typ, id, err)
	}
	fr3, err := codec.buildMuxV3(FrameData, 7, body)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := ReadDataFrame(bytes.NewReader(fr3), key)
	if err != nil {
		t.Fatal(err)
	}
	typ, id, got, err = ParseMuxPayload(payload)
	if err != nil || typ != FrameData || id != 7 || !bytes.Equal(got, body) {
		t.Fatalf("mux v3 interop: typ=%d id=%d err=%v", typ, id, err)
	}
	// 空 body 与超长校验。
	if _, err := codec.buildData(nil); err != nil {
		t.Fatal(err)
	}
	if _, err := codec.buildMuxV4(FrameData, 1, make([]byte, 70000)); err == nil {
		t.Fatal("oversize frame must error")
	}
	if RelayChunk != 16000 {
		t.Fatalf("RelayChunk = %d, want 16000 (TLS record fit)", RelayChunk)
	}
}

// Batch 4：geo 数据版本可查。
func TestGeoDataVersions(t *testing.T) {
	gip, gsite := GeoDataVersions()
	if gip == "" || gsite == "" {
		t.Fatal("geo versions must be stamped")
	}
}

// Batch 4 跨版本 fixture：下面两帧由 v4.16 代码（commit 9c4c5f4，
// git archive 后在 sanfo 上用其 BuildMuxFrameV4/BuildDataFrame 生成，
// key = 32×0x5a）产生，当前客户端必须能解——证明帧格式跨版本兼容
// （含 RelayChunk 改小只是发送端分块，不影响接收）。
func TestCrossVersionV416Frames(t *testing.T) {
	key := bytes.Repeat([]byte{0x5a}, 32)
	muxHex := "0067c695c953b6f35d8c57c330599befe7a8ae1d6e4be5140bfa020000002a958c0da18f69dbc59caf00336e22e8e550b67eb25d6cbd6f3e3bcd475c5d4a38ecb9d3707913f15060e9671d390a2cb16f6c3b2c22096fa50b19e1fa1f0dd93840b95983c643b4bf6b46"
	muxFrame, err := hex.DecodeString(muxHex)
	if err != nil {
		t.Fatal(err)
	}
	typ, id, body, err := ReadMuxFrameV4(bytes.NewReader(muxFrame), key)
	if err != nil || typ != FrameData || id != 42 || string(body) != "v4.16-era-frame-body" {
		t.Fatalf("v4.16 mux frame: typ=%d id=%d body=%q err=%v", typ, id, body, err)
	}
	dataHex := "01164f69c02edf5f6383bce5b70d924f1d6a5d4321814fa50862f1fd16e16e3b8d07c1045ebf11e1533008fb8f16fb205507bd0da64e3d668c26944545fc8d436d3a59ff908c9531cb82d4f9099922ff0cf46aa9c92cf48d9e555111a0c26418f74047c0c48c542788a6c9994ed0225c1536b79bf2fe518520b952473c6449189798727c789665b68cf5470243758d99d79a71b9d2459eded3717b6f5a4bcb41d022ecb471e671c3716d9485b4decb991118783398c5d8185e81e6bfedc8b574f788d9b767493464255d15cd4822eb489c19f3f4bdf636cfee0b357ca6386a286f9af90c4ea596631ec1829f21e2ca66acfbbe6f91b57ba61065539b19a572dd87513419c6ed8916e598f2df70f520165944684c099ce0e3"
	dataFrame, err := hex.DecodeString(dataHex)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := ReadDataFrame(bytes.NewReader(dataFrame), key)
	if err != nil || string(payload) != "v4.16-era-data-frame" {
		t.Fatalf("v4.16 data frame: payload=%q err=%v", payload, err)
	}
}

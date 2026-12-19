package tunnel

// compat1 对方兼容模式端到端：mock 服务端模拟对方 mux v3.2
// 期望——SNI 必须带标签、认证 proto=3 且不带 caps/sg、READY
// 回 proto=3（不回显 salt/key_id）、v3 无 AAD 帧回显。开关关
// 时对我方 mock（proto4）行为不变。另测切开关清 v2only。

import (
	"bufio"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
)

type compatCapture struct {
	mu   sync.Mutex
	sni  string
	auth authData
}

func startCompatMock(t *testing.T, pskHex string, cap *compatCapture) int {
	t.Helper()
	cert := testSelfSignedCert(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			cap.mu.Lock()
			cap.sni = hello.ServerName
			cap.mu.Unlock()
			// sni_auth=required：无标签直接断。
			parts := strings.Split(hello.ServerName, ".")
			if len(parts) < 3 || len(parts[0]) != sniTagLen {
				return nil, errNoSNITag
			}
			return nil, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	psk, _ := hex.DecodeString(pskHex)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serveCompatMock(c, psk, cap)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func serveCompatMock(conn net.Conn, psk []byte, cap *compatCapture) {
	defer conn.Close()
	br := bufio.NewReader(conn)
	_, body, err := readRawFrame(br)
	if err != nil || len(body) < 1+1+16+24+16 {
		return
	}
	keyIDLen := int(body[0])
	if len(body) < 1+keyIDLen+40 {
		return
	}
	salt := body[1+keyIDLen : 1+keyIDLen+16]
	nonce := body[1+keyIDLen+16 : 1+keyIDLen+40]
	ct := body[1+keyIDLen+40:]
	authKey := deriveAuthKey(psk, salt)
	pt, err := aeadDecrypt(authKey, nonce, ct)
	if err != nil {
		return
	}
	var a authData
	if json.Unmarshal(pt, &a) != nil {
		return
	}
	cap.mu.Lock()
	cap.auth = a
	cap.mu.Unlock()
	// 对方期望：proto=3、不带 caps/sg，否则静默断开。
	if a.Proto != 3 || len(a.Caps) != 0 || a.SG != "" {
		return
	}
	cPub, err := base64.StdEncoding.DecodeString(a.ECDH)
	if err != nil {
		return
	}
	sPriv, sPub, err := generateECDHKeypair()
	if err != nil {
		return
	}
	shared, err := ecdhShared(sPriv, cPub)
	if err != nil {
		return
	}
	c2s, s2c := deriveSessionKeys(shared, psk, salt)
	ready, _ := json.Marshal(readyData{T: "ready", ECDH: base64.StdEncoding.EncodeToString(sPub), Proto: 3})
	fr, err := BuildDataFrame(authKey, ready)
	if err != nil || func() bool { _, e := conn.Write(fr); return e != nil }() {
		return
	}
	for {
		payload, err := ReadDataFrame(br, c2s)
		if err != nil {
			return
		}
		typ, id, data, err := ParseMuxPayload(payload)
		if err != nil {
			return
		}
		switch typ {
		case FrameOpen:
			fr, _ = BuildDataFrame(s2c, BuildMuxPayload(FrameOpenAck, id, nil))
			_, _ = conn.Write(fr)
		case FrameData:
			fr, _ = BuildDataFrame(s2c, BuildMuxPayload(FrameData, id, data))
			_, _ = conn.Write(fr)
		case FramePing:
			fr, _ = BuildDataFrame(s2c, BuildMuxPayload(FramePong, id, nil))
			_, _ = conn.Write(fr)
		case FrameClose:
			return
		}
	}
}

func TestCompatModeEndToEnd(t *testing.T) {
	cap := &compatCapture{}
	port := startCompatMock(t, testPSKHex, cap)
	cfg := fakeConfig(t, testPSKHex, port)
	cfg.SetSNITagOverride(true) // 双开=对方兼容模式
	cfg.SetProto3Override(true)
	if !cfg.CompatMode() {
		t.Fatal("CompatMode 应为开")
	}
	servers := cfg.ServersSnapshot()
	mc, proto, err := dialMuxServer(cfg, servers[0])
	if err != nil {
		t.Fatalf("compat dial: %v", err)
	}
	defer mc.Close()
	if proto != 3 || mc.proto != 3 || !mc.compat || mc.halfCap {
		t.Fatalf("proto=%d mc.proto=%d compat=%v halfCap=%v, want 3/3/true/false", proto, mc.proto, mc.compat, mc.halfCap)
	}
	cap.mu.Lock()
	sni, auth := cap.sni, cap.auth
	cap.mu.Unlock()
	if !strings.HasSuffix(sni, ".main.127.0.0.1") {
		t.Fatalf("ClientHello SNI = %q, want <tag>.main.127.0.0.1", sni)
	}
	if auth.Proto != 3 || len(auth.Caps) != 0 || auth.SG != "" {
		t.Fatalf("auth proto=%d caps=%v sg=%q, want 3/[]/empty", auth.Proto, auth.Caps, auth.SG)
	}
	s, err := mc.openStream("example.com", 443)
	if err != nil {
		t.Fatalf("openStream: %v", err)
	}
	defer s.Close()
	if _, err := s.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 5)
	if _, err := io.ReadFull(s, buf); err != nil || string(buf) != "hello" {
		t.Fatalf("echo = %q, %v", buf, err)
	}
}

// 开关关：我方模式对 proto4 mock 不变（proto4+caps half1+真实 SNI 由抓包测试覆盖）。
func TestCompatOffProto4Unchanged(t *testing.T) {
	port := startFakeServer(t, testPSKHex, 4, true)
	cfg := fakeConfig(t, testPSKHex, port)
	cfg.SetSNITagOverride(false)
	cfg.SetProto3Override(false)
	if cfg.CompatMode() {
		t.Fatal("CompatMode 应为关")
	}
	muxRoundTrip(t, cfg, 4, 4)
}

// 切开关/切节点清 v2only 标记。
func TestCompatToggleClearsV2Only(t *testing.T) {
	port := startFakeServer(t, testPSKHex, 4, false)
	cfg := fakeConfig(t, testPSKHex, port)
	pool := cfg.Pool()
	defer pool.Close()
	pool.markV2Only(nil)
	if !pool.isV2Only() {
		t.Fatal("应已标记 v2only")
	}
	cfg.SetSNITagOverride(true)
	if pool.isV2Only() {
		t.Fatal("切开关应清 v2only")
	}
	pool.markV2Only(nil)
	if err := cfg.SetActiveServer("node1"); err != nil {
		t.Fatal(err)
	}
	if pool.isV2Only() {
		t.Fatal("重选节点应清 v2only")
	}
}

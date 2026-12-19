package tunnel

// split1 双开关四组合端到端：mock 捕获 ClientHello SNI 与认证
// proto/caps，READY 按认证 proto 回（4 回显 salt/key_id 并回授
// half1，3 不回显），帧格式跟随。断言：都关=真实SNI+proto4+caps、
// 都开=标签+proto3无caps、只开proto3=真实SNI+proto3无caps、
// 只开标签=标签+proto4+caps。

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

type splitCapture struct {
	mu   sync.Mutex
	sni  string
	auth authData
}

func startSplitMock(t *testing.T, pskHex string, cap *splitCapture) int {
	t.Helper()
	cert := testSelfSignedCert(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			cap.mu.Lock()
			cap.sni = hello.ServerName
			cap.mu.Unlock()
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
			go serveSplitMock(c, psk, cap)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func serveSplitMock(conn net.Conn, psk []byte, cap *splitCapture) {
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
	keyID := string(body[1 : 1+keyIDLen])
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
	ready := readyData{T: "ready", ECDH: base64.StdEncoding.EncodeToString(sPub), Proto: a.Proto}
	if a.Proto == 4 {
		ready.Salt = base64.StdEncoding.EncodeToString(salt)
		ready.KeyID = keyID
		ready.Caps = []string{HalfCloseCapV1}
	}
	readyPt, _ := json.Marshal(ready)
	fr, err := BuildDataFrame(authKey, readyPt)
	if err != nil {
		return
	}
	if _, err := conn.Write(fr); err != nil {
		return
	}
	for {
		var typ byte
		var id uint32
		var data []byte
		if a.Proto == 4 {
			typ, id, data, err = ReadMuxFrameV4(br, c2s)
		} else {
			var payload []byte
			payload, err = ReadDataFrame(br, c2s)
			if err == nil {
				typ, id, data, err = ParseMuxPayload(payload)
			}
		}
		if err != nil {
			return
		}
		write := func(t byte, d []byte) {
			var fr []byte
			if a.Proto == 4 {
				fr, _ = BuildMuxFrameV4(s2c, t, id, d)
			} else {
				fr, _ = BuildDataFrame(s2c, BuildMuxPayload(t, id, d))
			}
			_, _ = conn.Write(fr)
		}
		switch typ {
		case FrameOpen:
			write(FrameOpenAck, nil)
		case FrameData:
			write(FrameData, data)
		case FramePing:
			write(FramePong, nil)
		case FrameClose:
			return
		}
	}
}

func TestSplitSwitchFourCombos(t *testing.T) {
	cases := []struct {
		name       string
		sniOn      bool
		proto3On   bool
		wantTagged bool
		wantProto  int
		wantCaps   bool
	}{
		{"both-off", false, false, false, 4, true},
		{"both-on", true, true, true, 3, false},
		{"proto3-only", false, true, false, 3, false},
		{"sni-only", true, false, true, 4, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cap := &splitCapture{}
			port := startSplitMock(t, testPSKHex, cap)
			cfg := fakeConfig(t, testPSKHex, port)
			cfg.SetSNITagOverride(tc.sniOn)
			cfg.SetProto3Override(tc.proto3On)
			if cfg.Proto3Mode() != tc.proto3On {
				t.Fatalf("Proto3Mode=%v want %v", cfg.Proto3Mode(), tc.proto3On)
			}
			servers := cfg.ServersSnapshot()
			if got := cfg.SNITagEnabledFor(servers[0]); got != tc.sniOn {
				t.Fatalf("SNITagEnabledFor=%v want %v", got, tc.sniOn)
			}
			mc, proto, err := dialMuxServer(cfg, servers[0])
			if err != nil {
				t.Fatalf("dial: %v", err)
			}
			defer mc.Close()
			if proto != tc.wantProto || mc.proto != tc.wantProto {
				t.Fatalf("proto=%d mc.proto=%d want %d", proto, mc.proto, tc.wantProto)
			}
			if mc.compat != tc.proto3On {
				t.Fatalf("mc.compat=%v want %v", mc.compat, tc.proto3On)
			}
			if mc.halfCap != tc.wantCaps {
				t.Fatalf("halfCap=%v want %v", mc.halfCap, tc.wantCaps)
			}
			cap.mu.Lock()
			sni, auth := cap.sni, cap.auth
			cap.mu.Unlock()
			tagged := strings.HasSuffix(sni, ".main.127.0.0.1")
			if tagged != tc.wantTagged {
				t.Fatalf("SNI=%q tagged=%v want %v", sni, tagged, tc.wantTagged)
			}
			// 测试节点 host 是 IP 字面量，TLS 不发 SNI（正式版
			// 行为）；域名节点关标签时 SNI=真实 host 由 sni 抓包
			// 测试覆盖。这里断言未带标签即可。
			if !tc.wantTagged && sni != "" && sni != "127.0.0.1" {
				t.Fatalf("SNI=%q want untagged", sni)
			}
			if auth.Proto != tc.wantProto {
				t.Fatalf("auth proto=%d want %d", auth.Proto, tc.wantProto)
			}
			hasCaps := len(auth.Caps) != 0
			if hasCaps != tc.wantCaps {
				t.Fatalf("auth caps=%v wantCaps=%v", auth.Caps, tc.wantCaps)
			}
			if tc.wantProto == 3 && auth.SG != "" {
				t.Fatalf("proto3 auth sg=%q want empty", auth.SG)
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
				t.Fatalf("echo=%q %v", buf, err)
			}
		})
	}
}

// 任一开关切换都清 v2only。
func TestSplitSwitchToggleClearsV2Only(t *testing.T) {
	port := startFakeServer(t, testPSKHex, 4, false)
	cfg := fakeConfig(t, testPSKHex, port)
	pool := cfg.Pool()
	defer pool.Close()
	pool.markV2Only(nil)
	cfg.SetProto3Override(true)
	if pool.isV2Only() {
		t.Fatal("切 proto3 开关应清 v2only")
	}
	pool.markV2Only(nil)
	cfg.SetSNITagOverride(true)
	if pool.isV2Only() {
		t.Fatal("切 SNI 开关应清 v2only")
	}
}

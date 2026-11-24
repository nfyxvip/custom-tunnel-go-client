// 协商矩阵测试（v4）：进程内假服务端，覆盖 4↔4、4↔3、4↔v2、3↔4、3↔3。
// 假服务端按模式行事：
//   - mode 4：READY 回 proto=min(客户端 proto,4)，回显 salt/key_id（proto 4 时）；
//     帧格式跟随 READY 的 proto（4 → v4 mux 帧，3 → v3 帧）。
//   - mode 3：READY 回 proto:3（不回显 salt），v3 帧。
//   - mode 2：空 host 认证直接断开（v2 服务端不认复用认证）；
//     带 host 的认证回无 proto 的 READY，之后按 v2 单连接回显数据帧。
package tunnel

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// serveFakeV4 假服务端的一条连接：完成认证 + READY，之后按模式回显。
// readyAAD 为 true 时 READY 帧用 AAD=totalLen 加密（v4 服务端可能的做法）。
func serveFakeV4(t *testing.T, conn net.Conn, psk []byte, mode int, readyAAD bool) {
	t.Helper()
	defer conn.Close()
	br := bufio.NewReader(conn)
	lenb, body, err := readRawFrame(br)
	if err != nil {
		return
	}
	_ = lenb
	if len(body) < 1+1+16+24+16 {
		return
	}
	keyIDLen := int(body[0])
	keyID := string(body[1 : 1+keyIDLen])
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
	if err := json.Unmarshal(pt, &a); err != nil {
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

	// v2 模式：空 host 的复用认证直接断开；带 host 才回 READY（无 proto）。
	if mode == 2 {
		if a.Host == "" {
			return
		}
		ready, _ := json.Marshal(readyData{T: "ready", ECDH: base64.StdEncoding.EncodeToString(sPub)})
		fr, err := BuildDataFrame(authKey, ready)
		if err != nil {
			return
		}
		if _, err := conn.Write(fr); err != nil {
			return
		}
		// v2 单连接回显：读一帧、原样回一帧。
		for {
			payload, err := ReadDataFrame(br, c2s)
			if err != nil {
				return
			}
			fr, _ := BuildDataFrame(s2c, payload)
			if _, err := conn.Write(fr); err != nil {
				return
			}
		}
	}

	// 复用模式：READY proto = min(客户端 proto, 服务端 mode)。
	readyProto := a.Proto
	if readyProto > mode {
		readyProto = mode
	}
	if readyProto < 3 {
		readyProto = mode // 客户端没发 proto 时按服务端模式回
	}
	ready := readyData{T: "ready", ECDH: base64.StdEncoding.EncodeToString(sPub), Proto: readyProto}
	if readyProto == 4 {
		ready.Salt = base64.StdEncoding.EncodeToString(salt)
		ready.KeyID = keyID
	}
	readyPt, _ := json.Marshal(ready)
	var fr []byte
	if readyAAD {
		fr, err = BuildDataFrameV4(authKey, readyPt)
	} else {
		fr, err = BuildDataFrame(authKey, readyPt)
	}
	if err != nil {
		return
	}
	if _, err := conn.Write(fr); err != nil {
		return
	}
	// 复用回显循环：帧格式跟随 READY 的 proto。
	for {
		var typ byte
		var id uint32
		var data []byte
		if readyProto == 4 {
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
		switch typ {
		case FrameOpen:
			if readyProto == 4 {
				fr, _ = BuildMuxFrameV4(s2c, FrameOpenAck, id, nil)
			} else {
				fr, _ = BuildDataFrame(s2c, BuildMuxPayload(FrameOpenAck, id, nil))
			}
			if _, err := conn.Write(fr); err != nil {
				return
			}
		case FrameData:
			if readyProto == 4 {
				fr, _ = BuildMuxFrameV4(s2c, FrameData, id, data)
			} else {
				fr, _ = BuildDataFrame(s2c, BuildMuxPayload(FrameData, id, data))
			}
			if _, err := conn.Write(fr); err != nil {
				return
			}
		case FrameClose:
			return
		case FramePing:
			if readyProto == 4 {
				fr, _ = BuildMuxFrameV4(s2c, FramePong, id, nil)
			} else {
				fr, _ = BuildDataFrame(s2c, BuildMuxPayload(FramePong, id, nil))
			}
			_, _ = conn.Write(fr)
		}
	}
}

// startFakeServer 起一个假服务端监听器，返回端口；mode 见 serveFakeV4。
func startFakeServer(t *testing.T, pskHex string, mode int, readyAAD bool) int {
	t.Helper()
	cert := testSelfSignedCert(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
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
			go serveFakeV4(t, c, psk, mode, readyAAD)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func fakeConfig(t *testing.T, pskHex string, port int) *Config {
	t.Helper()
	cfg, err := LoadConfigWithServer(writeTestConfigPort(t, pskHex, port, false), "")
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

// muxRoundTrip 对假服务端开一条流并回显 "hello"，断言协商出的 proto。
func muxRoundTrip(t *testing.T, cfg *Config, clientProto, wantProto int) {
	t.Helper()
	servers := cfg.ServersSnapshot()
	mc, proto, err := dialMuxServerProto(cfg, servers[0], clientProto)
	if err != nil {
		t.Fatalf("dialMuxServerProto(%d): %v", clientProto, err)
	}
	defer mc.Close()
	if proto != wantProto {
		t.Fatalf("negotiated proto = %d, want %d", proto, wantProto)
	}
	if mc.proto != wantProto {
		t.Fatalf("MuxConn.proto = %d, want %d", mc.proto, wantProto)
	}
	s, err := mc.openStream("example.com", 443)
	if err != nil {
		t.Fatalf("openStream: %v", err)
	}
	defer s.Close()
	if _, err := s.Write([]byte("hello")); err != nil {
		t.Fatalf("Stream.Write: %v", err)
	}
	buf := make([]byte, 5)
	if _, err := io.ReadFull(s, buf); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if string(buf) != "hello" {
		t.Fatalf("echo = %q, want %q", buf, "hello")
	}
}

func TestNegotiation4x4(t *testing.T) {
	pskHex := strings.Repeat("cd", 32)
	port := startFakeServer(t, pskHex, 4, true) // v4 服务端，READY 用 AAD 加密
	cfg := fakeConfig(t, pskHex, port)
	muxRoundTrip(t, cfg, 4, 4)
}

func TestNegotiation4x3(t *testing.T) {
	pskHex := strings.Repeat("cd", 32)
	port := startFakeServer(t, pskHex, 3, false) // v3 服务端：READY proto 3，无 salt 回显
	cfg := fakeConfig(t, pskHex, port)
	muxRoundTrip(t, cfg, 4, 3)
}

func TestNegotiation3x4(t *testing.T) {
	pskHex := strings.Repeat("cd", 32)
	port := startFakeServer(t, pskHex, 4, false) // v4 服务端，客户端只发 proto 3
	cfg := fakeConfig(t, pskHex, port)
	muxRoundTrip(t, cfg, 3, 3)
}

func TestNegotiation3x3(t *testing.T) {
	pskHex := strings.Repeat("cd", 32)
	port := startFakeServer(t, pskHex, 3, false)
	cfg := fakeConfig(t, pskHex, port)
	muxRoundTrip(t, cfg, 3, 3)
}

func TestNegotiation4xV2(t *testing.T) {
	// 4↔v2：复用握手被拒后 DialStream 回落到 v2 单连接，仍能通。
	pskHex := strings.Repeat("cd", 32)
	port := startFakeServer(t, pskHex, 2, false)
	cfg := fakeConfig(t, pskHex, port)
	pool := cfg.Pool()
	defer pool.Close()

	s, err := DialStream(cfg, "example.com", 443)
	if err != nil {
		t.Fatalf("DialStream fallback to v2: %v", err)
	}
	defer s.Close()
	// 回落走的是 TunnelConn（v2 单连接），不是 Stream。
	if _, ok := s.(*TunnelConn); !ok {
		t.Fatalf("fallback conn type = %T, want *TunnelConn", s)
	}
	if _, err := s.Write([]byte("hello")); err != nil {
		t.Fatalf("TunnelConn.Write: %v", err)
	}
	buf := make([]byte, 5)
	if _, err := io.ReadFull(s, buf); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if string(buf) != "hello" {
		t.Fatalf("echo = %q, want %q", buf, "hello")
	}
	if !pool.isV2Only() {
		t.Fatal("pool must be marked v2only after v2 fallback")
	}
}

func TestNegotiationV4ReadyBindingMismatch(t *testing.T) {
	// v4 服务端回显了错误的 salt：客户端必须拒绝连接（M-17）。
	pskHex := strings.Repeat("cd", 32)
	cert := testSelfSignedCert(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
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
			go func(c net.Conn) {
				defer c.Close()
				br := bufio.NewReader(c)
				_, body, err := readRawFrame(br)
				if err != nil {
					return
				}
				keyIDLen := int(body[0])
				salt := body[1+keyIDLen : 1+keyIDLen+16]
				nonce := body[1+keyIDLen+16 : 1+keyIDLen+40]
				ct := body[1+keyIDLen+40:]
				authKey := deriveAuthKey(psk, salt)
				pt, err := aeadDecrypt(authKey, nonce, ct)
				if err != nil {
					return
				}
				var a authData
				if err := json.Unmarshal(pt, &a); err != nil {
					return
				}
				cPub, _ := base64.StdEncoding.DecodeString(a.ECDH)
				_ = cPub // 只校验 salt 回显，不用真的派生会话密钥
				_, sPub, _ := generateECDHKeypair()
				// 故意回显错误的 salt。
				wrongSalt := bytes.Repeat([]byte{0x09}, 16)
				ready, _ := json.Marshal(readyData{T: "ready", ECDH: base64.StdEncoding.EncodeToString(sPub), Proto: 4, Salt: base64.StdEncoding.EncodeToString(wrongSalt), KeyID: "main"})
				fr, _ := BuildDataFrame(authKey, ready)
				_, _ = c.Write(fr)
				// 保持连接一会儿，让客户端有机会读 READY。
				time.Sleep(2 * time.Second)
			}(c)
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	cfg := fakeConfig(t, pskHex, port)
	servers := cfg.ServersSnapshot()
	if _, _, err := dialMuxServerProto(cfg, servers[0], 4); err == nil {
		t.Fatal("READY salt mismatch must fail the connection")
	} else if !strings.Contains(err.Error(), "salt mismatch") {
		t.Fatalf("error = %v, want salt mismatch", err)
	}
}

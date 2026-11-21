// 复用池与流的测试（审计 v3：MUX-5 / MUX-6 / MUX-7 / CRY-1 / TEST-1）。
package tunnel

import (
	"bufio"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeTestConfig(t *testing.T, pskHex string) string {
	return writeTestConfigPort(t, pskHex, 1, true)
}

func writeTestConfigPort(t *testing.T, pskHex string, port int, verifyPeer bool) string {
	t.Helper()
	yaml := "servers:\n" +
		"  - name: node1\n" +
		"    host: 127.0.0.1\n" +
		"    port: " + itoa(port) + "\n" +
		"    psk_hex: " + pskHex + "\n" +
		"    key_id: main\n" +
		"active_server: node1\n" +
		"socks_listen: 127.0.0.1:10808\n" +
		"http_listen: 127.0.0.1:10809\n" +
		"default_action: proxy\n" +
		"verify_peer: " + boolStr(verifyPeer) + "\n" +
		"dial_timeout_sec: 5\n" +
		"setup_timeout_sec: 5\n"
	p := filepath.Join(t.TempDir(), "client.yaml")
	if err := os.WriteFile(p, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [8]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

func boolStr(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

// testSelfSignedCert 生成一张 127.0.0.1 自签名证书，供桩服务端做 TLS。
func testSelfSignedCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// serveStubV3 一个最小的 v3 桩服务端：完成认证 + READY，OPEN 回 ACK，
// DATA 原样回显；closeAfterEcho 时回显后立刻发 CLOSE（模拟目标关闭）。
func serveStubV3(t *testing.T, conn net.Conn, psk []byte, closeAfterEcho bool) {
	t.Helper()
	defer conn.Close()
	br := bufio.NewReader(conn)
	var lenBuf [2]byte
	if _, err := io.ReadFull(br, lenBuf[:]); err != nil {
		return
	}
	body := make([]byte, int(binary.BigEndian.Uint16(lenBuf[:])))
	if _, err := io.ReadFull(br, body); err != nil {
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
	ready, _ := json.Marshal(readyData{T: "ready", ECDH: base64.StdEncoding.EncodeToString(sPub), Proto: 3})
	fr, err := BuildDataFrame(authKey, ready)
	if err != nil {
		return
	}
	if _, err := conn.Write(fr); err != nil {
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
			fr, _ := BuildDataFrame(s2c, BuildMuxPayload(FrameOpenAck, id, nil))
			if _, err := conn.Write(fr); err != nil {
				return
			}
		case FrameData:
			fr, _ := BuildDataFrame(s2c, BuildMuxPayload(FrameData, id, data))
			if _, err := conn.Write(fr); err != nil {
				return
			}
			if closeAfterEcho {
				fr, _ := BuildDataFrame(s2c, BuildMuxPayload(FrameClose, id, nil))
				_, _ = conn.Write(fr)
			}
		case FrameClose:
			return
		case FramePing:
			fr, _ := BuildDataFrame(s2c, BuildMuxPayload(FramePong, id, nil))
			_, _ = conn.Write(fr)
		}
	}
}

// MUX-5：v2only 标记在重试期内为 true，重试期（10 分钟）过后自动清除。
func TestPoolV2OnlyGate(t *testing.T) {
	cfg, err := LoadConfigWithServer(writeTestConfig(t, strings.Repeat("ab", 32)), "")
	if err != nil {
		t.Fatal(err)
	}
	pool := cfg.Pool()
	defer pool.Close()

	if pool.isV2Only() {
		t.Fatal("fresh pool must not be v2only")
	}
	pool.markV2Only()
	if !pool.isV2Only() {
		t.Fatal("after markV2Only, isV2Only must be true")
	}
	// 重试期已过：清标记，下次再试复用。
	pool.mu.Lock()
	pool.v2since = time.Now().Add(-11 * time.Minute)
	pool.mu.Unlock()
	if pool.isV2Only() {
		t.Fatal("v2only must expire after 10 minutes")
	}
	pool.mu.Lock()
	expired := !pool.v2only
	pool.mu.Unlock()
	if !expired {
		t.Fatal("expired v2only flag must be cleared")
	}
}

// MUX-5：v2only 时 DialStream 直接走 v2，不再先拨复用连接。
// 127.0.0.1:1 拒绝连接，DialTunnel 立即失败；若错误是复用特有的
// ErrMuxNotSupported，说明走了复用路径。
func TestDialStreamV2OnlyGoesStraightToV2(t *testing.T) {
	cfg, err := LoadConfigWithServer(writeTestConfig(t, strings.Repeat("ab", 32)), "")
	if err != nil {
		t.Fatal(err)
	}
	pool := cfg.Pool()
	defer pool.Close()
	pool.markV2Only()
	start := time.Now()
	_, err = DialStream(cfg, "example.com", 443)
	if err == nil {
		t.Fatal("expected dial error to refused port")
	}
	if err == ErrMuxNotSupported {
		t.Fatal("v2only DialStream must not attempt mux handshake")
	}
	if time.Since(start) > 5*time.Second {
		t.Fatalf("v2only DialStream took too long: %v", time.Since(start))
	}
}

// MUX-6：Close 等 refillLoop 退出、再关连接；重复 Close 不 panic；
// Close 之后池为空，且 in-flight 的 refill 不会再往池里加连接。
func TestPoolCloseWaitsRefill(t *testing.T) {
	cfg, err := LoadConfigWithServer(writeTestConfig(t, strings.Repeat("ab", 32)), "")
	if err != nil {
		t.Fatal(err)
	}
	pool := cfg.Pool()
	pool.Close()
	pool.Close() // 幂等
	select {
	case <-pool.refillDone:
	default:
		t.Fatal("refillDone must be closed after Pool.Close")
	}
	pool.mu.Lock()
	n := len(pool.conns)
	closed := pool.closed
	pool.mu.Unlock()
	if n != 0 {
		t.Fatalf("pool conns after Close = %d, want 0", n)
	}
	if !closed {
		t.Fatal("pool.closed must be true after Close")
	}
}

// MUX-7：Stream.fail() 必须把流从池 map 里删掉。
func TestStreamFailRemovesFromMap(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	tc := &TunnelConn{conn: c1, br: bufio.NewReader(c1), keyC2S: make([]byte, 32), keyS2C: make([]byte, 32)}
	mc := &MuxConn{tc: tc, streams: make(map[uint32]*Stream), done: make(chan struct{})}
	s := &Stream{mc: mc, id: 7, recv: make(chan []byte, 4), openDone: make(chan error, 1), done: make(chan struct{})}
	mc.streams[7] = s
	if mc.streamCount() != 1 {
		t.Fatalf("streamCount = %d, want 1", mc.streamCount())
	}
	s.fail(io.EOF)
	if mc.streamCount() != 0 {
		t.Fatalf("streamCount after fail = %d, want 0", mc.streamCount())
	}
	select {
	case <-s.done:
	default:
		t.Fatal("stream done must be closed after fail")
	}
}

// MUX-7：SetDeadline 的定时器到期后流失败并从 map 里删除。
func TestStreamSetDeadlineTimer(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	tc := &TunnelConn{conn: c1, br: bufio.NewReader(c1), keyC2S: make([]byte, 32), keyS2C: make([]byte, 32)}
	mc := &MuxConn{tc: tc, streams: make(map[uint32]*Stream), done: make(chan struct{})}
	s := &Stream{mc: mc, id: 9, recv: make(chan []byte, 4), openDone: make(chan error, 1), done: make(chan struct{})}
	mc.streams[9] = s
	if err := s.SetDeadline(time.Now().Add(30 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-s.done:
	case <-time.After(2 * time.Second):
		t.Fatal("stream did not fail after SetDeadline expired")
	}
	if mc.streamCount() != 0 {
		t.Fatalf("streamCount after deadline fail = %d, want 0", mc.streamCount())
	}
}

// TEST-1：DialStream 对桩 v3 服务端往返：OPEN/DATA 回显，
// 目标关闭后客户端 Read 返回 io.EOF（MUX-1 客户端侧）。
func TestDialStreamRoundTrip(t *testing.T) {
	cert := testSelfSignedCert(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	pskHex := strings.Repeat("cd", 32)
	psk, _ := hex.DecodeString(pskHex)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serveStubV3(t, c, psk, true)
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	cfg, err := LoadConfigWithServer(writeTestConfigPort(t, pskHex, port, false), "")
	if err != nil {
		t.Fatal(err)
	}
	pool := cfg.Pool()
	defer pool.Close()

	s, err := DialStream(cfg, "example.com", 443)
	if err != nil {
		t.Fatalf("DialStream: %v", err)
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
	// 桩服务端回显后发了 CLOSE：下一次 Read 必须是 EOF。
	errCh := make(chan error, 1)
	go func() {
		_, err := s.Read(buf)
		errCh <- err
	}()
	select {
	case err := <-errCh:
		if err != io.EOF {
			t.Fatalf("after target close, Read err = %v, want io.EOF", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for EOF after target close")
	}
}

// TEST-1：服务端不认 v3（认证后直接断开）时，DialStream 必须回落 v2，
// 而不是把 ErrMuxNotSupported 抛给调用方。
func TestDialStreamV2Fallback(t *testing.T) {
	cert := testSelfSignedCert(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				// 读掉认证包再断开：模拟 v2 服务端不认 proto=3 的空 host 认证。
				_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
				buf := make([]byte, 4096)
				_, _ = c.Read(buf)
			}(c)
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	cfg, err := LoadConfigWithServer(writeTestConfigPort(t, strings.Repeat("cd", 32), port, false), "")
	if err != nil {
		t.Fatal(err)
	}
	pool := cfg.Pool()
	defer pool.Close()

	_, err = DialStream(cfg, "example.com", 443)
	if err == nil {
		t.Fatal("expected DialStream error (stub closes every conn)")
	}
	if errors.Is(err, ErrMuxNotSupported) {
		t.Fatal("DialStream must fall back to v2, not return ErrMuxNotSupported")
	}
	// 回落后 v2only 应被标记，下次直接走 v2。
	if !pool.isV2Only() {
		t.Fatal("pool must be marked v2only after v2 fallback")
	}
}

// CRY-1：zeroBytes 清零；deriveSessionKeys 返回两个不同的 32 字节密钥。
func TestZeroBytesAndSessionKeys(t *testing.T) {
	b := []byte{1, 2, 3, 4}
	zeroBytes(b)
	for i, v := range b {
		if v != 0 {
			t.Fatalf("zeroBytes: b[%d] = %d, want 0", i, v)
		}
	}
	shared := make([]byte, 32)
	for i := range shared {
		shared[i] = byte(i + 1)
	}
	psk := make([]byte, 32)
	for i := range psk {
		psk[i] = byte(0xA0 + i)
	}
	salt := make([]byte, 16)
	c2s, s2c := deriveSessionKeys(shared, psk, salt)
	if len(c2s) != 32 || len(s2c) != 32 {
		t.Fatalf("session keys len = %d/%d, want 32/32", len(c2s), len(s2c))
	}
	if string(c2s) == string(s2c) {
		t.Fatal("c2s and s2c must differ")
	}
}

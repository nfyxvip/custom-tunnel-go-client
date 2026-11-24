// v4.7 控制台测试：H-14（/api/test 也要 token；空头请求被拒）、
// L-24（/api/test 循环读满 body 再解析 IP；速率限制）。
package console

import (
	"bufio"
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
	"tunnel-client/proxy"
	"tunnel-client/tunnel"
)

func v47TestConfig(t *testing.T, pskHex string, port int) *tunnel.Config {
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
		"verify_peer: false\n" +
		"dial_timeout_sec: 2\n" +
		"setup_timeout_sec: 3\n"
	p := filepath.Join(t.TempDir(), "client.yaml")
	if err := os.WriteFile(p, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := tunnel.LoadConfigWithServer(p, "")
	if err != nil {
		t.Fatal(err)
	}
	return cfg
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

// authedGET 构造一个带 token 与同源 Origin 的 GET 请求。
func authedGET(t *testing.T, s *Server, path string) (*httptest.ResponseRecorder, *http.Request) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.Header.Set("Origin", "http://127.0.0.1:10810")
	req.Header.Set("X-Console-Token", s.token)
	return httptest.NewRecorder(), req
}

// H-14：/api/test 无 token 被拒；有 token 但无 Origin/Referer 也被拒；
// 两者都有才放行（节点不通时返回 ok:false 的 200，而不是 403）。
func TestConsoleTestRequiresToken(t *testing.T) {
	cfg := testConfig(t)
	s := New(cfg, &proxy.Manager{}, "127.0.0.1:10810", func() {})
	defer cfg.ClosePool()

	// 无 token。
	req := httptest.NewRequest(http.MethodGet, "/api/test", nil)
	req.Header.Set("Origin", "http://127.0.0.1:10810")
	rec := httptest.NewRecorder()
	s.handleTest(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("no-token /api/test: code = %d, want 403", rec.Code)
	}
	// 有 token 但无 Origin 又无 Referer。
	req = httptest.NewRequest(http.MethodGet, "/api/test", nil)
	req.Header.Set("X-Console-Token", s.token)
	rec = httptest.NewRecorder()
	s.handleTest(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("empty-headers /api/test: code = %d, want 403", rec.Code)
	}
	// 有 token + 同源 Origin：通过鉴权（节点 127.0.0.1:1 不通，返回 ok:false 的 200）。
	rec, req = authedGET(t, s, "/api/test")
	s.handleTest(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("authed /api/test: code = %d, want 200 (body %q)", rec.Code, rec.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("authed /api/test body is not JSON: %v", err)
	}
	if body["ok"] != false {
		t.Fatalf("authed /api/test body = %s, want ok:false (node is down)", rec.Body.String())
	}
}

// L-24：/api/test 速率限制——每 IP 每分钟最多 10 次，第 11 次返回 429。
func TestConsoleTestRateLimit(t *testing.T) {
	cfg := testConfig(t)
	s := New(cfg, &proxy.Manager{}, "127.0.0.1:10810", func() {})
	defer cfg.ClosePool()

	var lastCode int
	for i := 0; i < 11; i++ {
		rec, req := authedGET(t, s, "/api/test")
		s.handleTest(rec, req)
		lastCode = rec.Code
		if i < 10 && rec.Code != http.StatusOK {
			t.Fatalf("request %d: code = %d, want 200", i+1, rec.Code)
		}
	}
	if lastCode != http.StatusTooManyRequests {
		t.Fatalf("11th request: code = %d, want 429", lastCode)
	}
}

// --- L-24 读满 body 测试用的最小 v2 假服务端 ---
// 认证后回无 proto 的 READY；收到数据帧（HTTP 请求）后把响应分两次写
// （先响应头，50ms 后再写 body），最后关闭连接。
// 旧的“只读一次”实现会在第一次 Read 只拿到响应头时把 "HTTP/1.0 200 OK"
// 当成出口 IP 返回；新实现循环读满才能拿到真正的 IP。
//
// 以下协议函数是测试本地的 v2 复刻（与 tunnel/protocol.go 同逻辑），
// console 包调不到 tunnel 的未导出函数。

type fakeAuthData struct {
	T    string `json:"t"`
	Host string `json:"host"`
	Port int    `json:"port"`
	ECDH string `json:"ecdh"`
}

type fakeReadyData struct {
	T    string `json:"t"`
	ECDH string `json:"ecdh"`
}

func fakeDeriveAuthKey(psk, salt []byte) []byte {
	out := make([]byte, 32)
	r := hkdf.New(sha256.New, psk, salt, []byte("tunnel-auth-v2"))
	if _, err := io.ReadFull(r, out); err != nil {
		panic(err)
	}
	return out
}

func fakeDeriveSessionKeys(shared, psk, salt []byte) (c2s, s2c []byte) {
	ikm := append(append([]byte{}, shared...), psk...)
	c2s = make([]byte, 32)
	s2c = make([]byte, 32)
	r := hkdf.New(sha256.New, ikm, salt, []byte("tunnel-c2s-v2"))
	if _, err := io.ReadFull(r, c2s); err != nil {
		panic(err)
	}
	r = hkdf.New(sha256.New, ikm, salt, []byte("tunnel-s2c-v2"))
	if _, err := io.ReadFull(r, s2c); err != nil {
		panic(err)
	}
	return c2s, s2c
}

func fakeAEADEncrypt(key, plaintext []byte) (nonce, ct []byte, err error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, nil, err
	}
	nonce = make([]byte, chacha20poly1305.NonceSizeX)
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, err
	}
	return nonce, aead.Seal(nil, nonce, plaintext, nil), nil
}

func fakeAEADDecrypt(key, nonce, ct []byte) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	return aead.Open(nil, nonce, ct, nil)
}

func fakeBuildDataFrame(key, payload []byte) ([]byte, error) {
	var b [1]byte
	if _, err := rand.Read(b[:]); err != nil {
		return nil, err
	}
	padLen := int(b[0])
	var pad []byte
	if padLen > 0 {
		pad = make([]byte, padLen)
		if _, err := rand.Read(pad); err != nil {
			return nil, err
		}
	}
	pt := make([]byte, 0, 2+padLen+len(payload))
	var tmp [2]byte
	binary.BigEndian.PutUint16(tmp[:], uint16(padLen))
	pt = append(pt, tmp[:]...)
	pt = append(pt, pad...)
	pt = append(pt, payload...)
	nonce, ct, err := fakeAEADEncrypt(key, pt)
	if err != nil {
		return nil, err
	}
	bodyLen := 24 + len(ct)
	out := make([]byte, 0, 2+bodyLen)
	out = append(out, byte(bodyLen>>8), byte(bodyLen))
	out = append(out, nonce...)
	out = append(out, ct...)
	return out, nil
}

func fakeReadDataFrame(r io.Reader, key []byte) ([]byte, error) {
	var lenb [2]byte
	if _, err := io.ReadFull(r, lenb[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(lenb[:]))
	if n < 42 || n > 65535 {
		return nil, io.ErrUnexpectedEOF
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}
	pt, err := fakeAEADDecrypt(key, body[:24], body[24:])
	if err != nil {
		return nil, err
	}
	if len(pt) < 2 {
		return nil, io.ErrUnexpectedEOF
	}
	padLen := int(binary.BigEndian.Uint16(pt[:2]))
	if 2+padLen > len(pt) {
		return nil, io.ErrUnexpectedEOF
	}
	return pt[2+padLen:], nil
}

func v47SelfSignedCert(t *testing.T) tls.Certificate {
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

func TestConsoleTestReadsFullBody(t *testing.T) {
	pskHex := strings.Repeat("cd", 32)
	psk, _ := hex.DecodeString(pskHex)
	cert := v47SelfSignedCert(t)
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
			go serveSplitV2(t, c, psk)
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	cfg := v47TestConfig(t, pskHex, port)
	defer cfg.ClosePool()
	s := New(cfg, &proxy.Manager{}, "127.0.0.1:10810", func() {})

	rec, req := authedGET(t, s, "/api/test")
	s.handleTest(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("handleTest: code = %d, body %q", rec.Code, rec.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("handleTest body is not JSON: %v", err)
	}
	if body["ok"] != true || body["exitIP"] != "1.2.3.4" {
		t.Fatalf("handleTest body = %s, want ok:true exitIP 1.2.3.4", rec.Body.String())
	}
}

// serveSplitV2 假 v2 服务端：空 host 认证直接断开（复用握手回落用）；
// 带 host 的认证回 READY；收到 HTTP 请求后分两次写响应。
func serveSplitV2(t *testing.T, conn net.Conn, psk []byte) {
	t.Helper()
	defer conn.Close()
	br := bufio.NewReader(conn)
	var lenb [2]byte
	if _, err := io.ReadFull(br, lenb[:]); err != nil {
		return
	}
	n := int(binary.BigEndian.Uint16(lenb[:]))
	body := make([]byte, n)
	if _, err := io.ReadFull(br, body); err != nil {
		return
	}
	if len(body) < 1+1+16+24+16 {
		return
	}
	keyIDLen := int(body[0])
	salt := body[1+keyIDLen : 1+keyIDLen+16]
	nonce := body[1+keyIDLen+16 : 1+keyIDLen+40]
	ct := body[1+keyIDLen+40:]
	authKey := fakeDeriveAuthKey(psk, salt)
	pt, err := fakeAEADDecrypt(authKey, nonce, ct)
	if err != nil {
		return
	}
	var a fakeAuthData
	if err := json.Unmarshal(pt, &a); err != nil {
		return
	}
	if a.Host == "" {
		return // 复用认证：v2 服务端直接断开，客户端回落 v2
	}
	cPub, err := base64.StdEncoding.DecodeString(a.ECDH)
	if err != nil {
		return
	}
	sPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return
	}
	sPub := sPriv.PublicKey().Bytes()
	pub, err := ecdh.X25519().NewPublicKey(cPub)
	if err != nil {
		return
	}
	shared, err := sPriv.ECDH(pub)
	if err != nil {
		return
	}
	c2s, s2c := fakeDeriveSessionKeys(shared, psk, salt)
	ready, _ := json.Marshal(fakeReadyData{T: "ready", ECDH: base64.StdEncoding.EncodeToString(sPub)})
	fr, err := fakeBuildDataFrame(authKey, ready)
	if err != nil {
		return
	}
	if _, err := conn.Write(fr); err != nil {
		return
	}
	// 读客户端发来的 HTTP 请求帧。
	if _, err := fakeReadDataFrame(br, c2s); err != nil {
		return
	}
	// 分两次写响应：先响应头，50ms 后再写 body。
	head, err := fakeBuildDataFrame(s2c, []byte("HTTP/1.0 200 OK\r\n\r\n"))
	if err != nil {
		return
	}
	if _, err := conn.Write(head); err != nil {
		return
	}
	time.Sleep(50 * time.Millisecond)
	tail, err := fakeBuildDataFrame(s2c, []byte("1.2.3.4"))
	if err != nil {
		return
	}
	if _, err := conn.Write(tail); err != nil {
		return
	}
	// 关闭连接，让客户端的 ReadAll 收到 EOF。
	time.Sleep(50 * time.Millisecond)
}

var _ = bytes.MinRead

package tunnel

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
)

// Batch 4 集成测试：客户端 ↔ 真实服务端二进制端到端。
//
// 运行方式（服务端从 ~/workspace/custom-tunnel-go 的 git HEAD 构建，
// 避免与并发修改的工作树互相干扰）：
//
//	cd ~/workspace/custom-tunnel-go && git archive HEAD | tar -x -C /tmp/tunnel-server-src
//	cd /tmp/tunnel-server-src && go build -o /tmp/tunnel-server .
//	cd ~/workspace/custom-tunnel-go-client
//	TUNNEL_SERVER_BIN=/tmp/tunnel-server go test ./tunnel/ -run TestIntegration -v
//
// 未设 TUNNEL_SERVER_BIN 时全部跳过（普通 go test 不受影响）。
// 覆盖：proto 0/3/4 × host/no-host、fallback 单连接、RESET 原因码
// （target-failed / busy / protocol-error）。

func startEchoServer(t *testing.T) (host string, port int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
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
			go func() { _, _ = io.Copy(c, c); c.Close() }()
		}
	}()
	h, p, _ := net.SplitHostPort(ln.Addr().String())
	port, _ = strconv.Atoi(p)
	return h, port
}

func writeSelfSignedCert(t *testing.T, dir string) (certFile, keyFile string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDer, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certFile = filepath.Join(dir, "cert.pem")
	keyFile = filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDer}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile
}

// startRealServer 启动真实服务端二进制，返回客户端 Config（已指向它）。
// extraYAML 追加服务端配置（如 max_streams_per_ip）。
func startRealServer(t *testing.T, extraYAML string) *Config {
	t.Helper()
	portStr := startRealServerPort(t, extraYAML)
	dir := t.TempDir()
	clientYAML := fmt.Sprintf(`servers:
  - name: "itest"
    host: "127.0.0.1"
    port: %s
    psk_hex: %q
    key_id: "main"
socks_listen: "127.0.0.1:18080"
verify_peer: false
pool_size: 2
pool_min_size: 1
pool_max_size: 4
console_listen: "off"
`, portStr, testPSKHex)
	clientCfg := filepath.Join(dir, "client.yaml")
	if err := os.WriteFile(clientCfg, []byte(clientYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(clientCfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cfg.ClosePool)
	return cfg
}

// startRealServerPort 启动一个真实服务端实例，返回其监听端口
// （Batch A 双节点集成测试用：起两个实例当两个节点）。
func startRealServerPort(t *testing.T, extraYAML string) string {
	t.Helper()
	bin := os.Getenv("TUNNEL_SERVER_BIN")
	if bin == "" {
		t.Skip("TUNNEL_SERVER_BIN not set; see integration_test.go header for how to run")
	}
	dir := t.TempDir()
	certFile, keyFile := writeSelfSignedCert(t, dir)
	// 找一个空闲端口给服务端。
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	ln.Close()
	serverYAML := fmt.Sprintf(`psks:
  - key_id: "main"
    psk_hex: %q
listen_addr: "127.0.0.1"
listen_port: %s
cert_file: %q
key_file: %q
allow_private_targets: true
max_conns: 64
max_conns_per_ip: 64
%s
`, testPSKHex, portStr, certFile, keyFile, extraYAML)
	serverCfg := filepath.Join(dir, "server.yaml")
	if err := os.WriteFile(serverCfg, []byte(serverYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "-config", serverCfg)
	var logBuf bytes.Buffer
	cmd.Stdout, cmd.Stderr = &logBuf, &logBuf
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
		if t.Failed() {
			t.Logf("server log:\n%s", logBuf.String())
		}
	})
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", "127.0.0.1:"+portStr, 200*time.Millisecond)
		if err == nil {
			c.Close()
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	return portStr
}

func echoRoundTrip(t *testing.T, conn io.ReadWriteCloser, msg string) {
	t.Helper()
	defer conn.Close()
	if sd, ok := conn.(interface{ SetDeadline(time.Time) error }); ok {
		_ = sd.SetDeadline(time.Now().Add(10 * time.Second))
	}
	if _, err := io.WriteString(conn, msg); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if string(buf) != msg {
		t.Fatalf("echo = %q, want %q", buf, msg)
	}
}

// rawAuth 手工完成一次认证（指定 proto 与 host/port），返回连接与
// 会话密钥，供 proto×host 组合与 RESET 原因码的原始帧测试。
func rawAuth(t *testing.T, cfg *Config, host string, port, proto int) (net.Conn, *bufio.Reader, []byte, []byte) {
	t.Helper()
	srv := cfg.ServersSnapshot()[0]
	tlsCfg, err := srv.tlsConfig(false, "")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := net.DialTimeout("tcp", net.JoinHostPort(srv.Host, strconv.Itoa(srv.Port)), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	conn := utls.UClient(raw, tlsCfg, utls.HelloChrome_Auto)
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if err := conn.Handshake(); err != nil {
		t.Fatal(err)
	}
	packet, authKey, cPriv, salt, err := BuildAuthPacket(srv.psk, srv.KeyID, host, port, proto)
	if err != nil {
		t.Fatal(err)
	}
	defer zeroBytes(authKey)
	if _, err := WriteAll(conn, packet); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	payload, err := readFirstFrame(br, authKey)
	if err != nil {
		t.Fatalf("read READY (proto=%d host=%q): %v", proto, host, err)
	}
	if string(payload) == "ERROR" {
		t.Fatalf("server ERROR (proto=%d host=%q)", proto, host)
	}
	sPub, _, _, _, err := ParseReady(payload)
	if err != nil {
		t.Fatal(err)
	}
	shared, err := ecdhShared(cPriv, sPub)
	if err != nil {
		t.Fatal(err)
	}
	c2s, s2c := deriveSessionKeys(shared, srv.psk, salt)
	zeroBytes(shared)
	return conn, br, c2s, s2c
}

func TestIntegrationProtoModes(t *testing.T) {
	cfg := startRealServer(t, "")
	echoHost, echoPort := startEchoServer(t)

	// proto 4 复用（no-host 认证 + OPEN 帧带目标）：DialStream 主路径。
	conn, err := DialStream(cfg, echoHost, echoPort)
	if err != nil {
		t.Fatalf("proto4 DialStream: %v", err)
	}
	echoRoundTrip(t, conn, "proto4-mux-echo")

	// proto 3 复用（no-host + OPEN）。
	srv := cfg.ServersSnapshot()[0]
	mc, readyProto, err := dialMuxServerProto(cfg, srv, 3)
	if err != nil {
		t.Fatalf("proto3 dialMux: %v", err)
	}
	defer mc.Close()
	if readyProto != 3 {
		t.Fatalf("proto3 READY proto = %d, want 3", readyProto)
	}
	stream, err := mc.openStream(echoHost, echoPort)
	if err != nil {
		t.Fatalf("proto3 openStream: %v", err)
	}
	echoRoundTrip(t, stream, "proto3-mux-echo")

	// proto 0 单连接（host 在认证里）：fallback 路径 DialTunnel。
	tun, err := DialTunnel(cfg, echoHost, echoPort)
	if err != nil {
		t.Fatalf("proto0 DialTunnel: %v", err)
	}
	echoRoundTrip(t, tun, "proto0-single-echo")

	// proto 3 + host 单连接（原始帧，无 AAD）。
	func() {
		conn, br, c2s, s2c := rawAuth(t, cfg, echoHost, echoPort, 3)
		defer conn.Close()
		fr, err := BuildDataFrame(c2s, []byte("proto3-host"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := WriteAll(conn, fr); err != nil {
			t.Fatal(err)
		}
		got, err := ReadDataFrame(br, s2c)
		if err != nil || string(got) != "proto3-host" {
			t.Fatalf("proto3+host echo = %q, err=%v", got, err)
		}
	}()

	// proto 4 + host 单连接（原始帧，AAD=totalLen）。
	func() {
		conn, br, c2s, s2c := rawAuth(t, cfg, echoHost, echoPort, 4)
		defer conn.Close()
		fr, err := BuildDataFrameV4(c2s, []byte("proto4-host"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := WriteAll(conn, fr); err != nil {
			t.Fatal(err)
		}
		got, err := ReadDataFrameV4(br, s2c)
		if err != nil || string(got) != "proto4-host" {
			t.Fatalf("proto4+host echo = %q, err=%v", got, err)
		}
	}()

	// proto 0 + no-host：无目标的单连接认证应被拒（ERROR 或断开），
	// 不能建出一条无目标连接。
	func() {
		srv := cfg.ServersSnapshot()[0]
		tlsCfg, err := srv.tlsConfig(false, "")
		if err != nil {
			t.Fatal(err)
		}
		raw, err := net.DialTimeout("tcp", net.JoinHostPort(srv.Host, strconv.Itoa(srv.Port)), 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer raw.Close()
		conn := utls.UClient(raw, tlsCfg, utls.HelloChrome_Auto)
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		if err := conn.Handshake(); err != nil {
			t.Fatal(err)
		}
		packet, authKey, _, _, err := BuildAuthPacket(srv.psk, srv.KeyID, "", 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer zeroBytes(authKey)
		if _, err := WriteAll(conn, packet); err != nil {
			t.Fatal(err)
		}
		payload, err := readFirstFrame(bufio.NewReader(conn), authKey)
		if err == nil && string(payload) != "ERROR" {
			if _, proto, _, _, perr := ParseReady(payload); perr == nil && proto == 0 {
				t.Fatal("proto0 no-host auth must not yield a usable connection")
			}
		}
	}()
}

func TestIntegrationFallbackSingleConn(t *testing.T) {
	cfg := startRealServer(t, "")
	echoHost, echoPort := startEchoServer(t)
	// 标记 v2only：DialStream 应走 fallback 单连接（proto 0）并成功。
	cfg.Pool().markV2Only(nil)
	conn, err := DialStream(cfg, echoHost, echoPort)
	if err != nil {
		t.Fatalf("fallback DialStream: %v", err)
	}
	echoRoundTrip(t, conn, "fallback-single-echo")
}

func TestIntegrationResetReasons(t *testing.T) {
	cfg := startRealServer(t, "")
	echoHost, echoPort := startEchoServer(t)

	// target-failed：目标端口无人监听 → RESET reason 0 →
	// ErrTargetConnectFailed 快速失败。
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, closedPortStr, _ := net.SplitHostPort(ln.Addr().String())
	ln.Close()
	closedPort, _ := strconv.Atoi(closedPortStr)
	if _, err := DialStream(cfg, "127.0.0.1", closedPort); !errors.Is(err, ErrTargetConnectFailed) {
		t.Fatalf("closed target err = %v, want ErrTargetConnectFailed", err)
	}

	// protocol-error：原始帧重复 OPEN 同一流 ID → RESET reason 2。
	func() {
		conn, br, c2s, s2c := rawAuth(t, cfg, "", 0, 4)
		defer conn.Close()
		openBody, _ := json.Marshal(MuxOpenData{Host: echoHost, Port: echoPort})
		for i := 0; i < 2; i++ {
			fr, err := BuildMuxFrameV4(c2s, FrameOpen, 1, openBody)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := WriteAll(conn, fr); err != nil {
				t.Fatal(err)
			}
		}
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			typ, id, body, err := ReadMuxFrameV4(br, s2c)
			if err != nil {
				t.Fatalf("read frame: %v", err)
			}
			if typ == FrameReset && id == 1 {
				if reason := ParseResetReason(body); reason != ResetReasonProtocolError {
					t.Fatalf("duplicate OPEN RESET reason = %d, want %d (protocol)", reason, ResetReasonProtocolError)
				}
				return
			}
		}
		t.Fatal("no RESET for duplicate stream ID")
	}()
}

func TestIntegrationResetBusy(t *testing.T) {
	// per-IP 流上限 1：占住一条流后，第二条 OPEN 应收 RESET busy，
	// 客户端换连接重试耗尽后返回 errOpenBusy。
	cfg := startRealServer(t, "max_streams_per_ip: 1\n")
	echoHost, echoPort := startEchoServer(t)
	held, err := DialStream(cfg, echoHost, echoPort)
	if err != nil {
		t.Fatalf("first stream: %v", err)
	}
	defer held.Close()
	if _, err := DialStream(cfg, echoHost, echoPort); !errors.Is(err, errOpenBusy) {
		t.Fatalf("second stream err = %v, want errOpenBusy", err)
	}
}

package tunnel

// stealth1 试点测试（v4.53-stealth1）：
//   - TLS 会话恢复：每节点 ClientSessionCache + spec 末尾 PSK
//     扩展 + OmitEmptyPsk，首连完整握手、次连 DidResume；
//   - PING 抖动：间隔恒在 [45,75] 秒、均值约 60 秒，存活时限
//     覆盖两个最长间隔。

import (
	"crypto/tls"
	"io"
	"net"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
)

func TestNextPingIntervalBounds(t *testing.T) {
	if pingInterval != 60*time.Second {
		t.Fatalf("pingInterval = %v, want 60s base", pingInterval)
	}
	if got := nextPingInterval(0); got != 45*time.Second {
		t.Fatalf("nextPingInterval(0) = %v, want 45s", got)
	}
	if got := nextPingInterval(0.5); got != 60*time.Second {
		t.Fatalf("nextPingInterval(0.5) = %v, want 60s", got)
	}
	if got := nextPingInterval(0.999999); got <= 74*time.Second || got > 75*time.Second {
		t.Fatalf("nextPingInterval(~1) = %v, want (74s,75s]", got)
	}
	var sum time.Duration
	const n = 1000
	for i := 0; i < n; i++ {
		d := nextPingInterval(float64(i) / n)
		if d < 45*time.Second || d > 75*time.Second {
			t.Fatalf("interval %v out of [45s,75s]", d)
		}
		sum += d
	}
	if mean := sum / n; mean < 59*time.Second || mean > 61*time.Second {
		t.Fatalf("mean interval = %v, want ~60s", mean)
	}
	// 存活时限须容忍一次 PONG 丢失：> 2 个最长间隔（150s），
	// 且小于服务端空闲超时默认 300s（黑洞不长期占池）。
	if muxLivenessTimeout <= 150*time.Second || muxLivenessTimeout >= 300*time.Second {
		t.Fatalf("muxLivenessTimeout = %v, want (150s,300s)", muxLivenessTimeout)
	}
}

func TestALPNSpecPSKLast(t *testing.T) {
	for _, enabled := range []bool{true, false} {
		spec, err := alpnSpec(enabled)
		if err != nil {
			t.Fatal(err)
		}
		last := spec.Extensions[len(spec.Extensions)-1]
		if _, ok := last.(*utls.UtlsPreSharedKeyExtension); !ok {
			t.Fatalf("enabled=%v last extension = %T, want UtlsPreSharedKeyExtension (RFC 8446: pre_shared_key last)", enabled, last)
		}
	}
}

// stealthHandshake 用 srv 的 tlsConfig（每次 Clone、共享会话
// 缓存）连一次测试 TLS 服务端，返回是否恢复会话。服务端握手后
// 写 5 字节，客户端读掉以处理 NewSessionTicket 后再关。
func stealthHandshake(t *testing.T, addr string, srv *Server) bool {
	t.Helper()
	raw, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := srv.tlsConfig(false)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ClientSessionCache == nil {
		t.Fatal("tlsConfig ClientSessionCache is nil, resumption disabled")
	}
	conn, err := newUTLSConn(raw, cfg, true)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if err := conn.Handshake(); err != nil {
		t.Fatalf("handshake: %v", err)
	}
	resumed := conn.ConnectionState().DidResume
	// 读到 EOF：TLS1.3 NewSessionTicket 在握手后异步到达，
	// 必须继续读才能让 utls 处理并存入缓存。
	if _, err := io.ReadAll(conn); err != nil {
		t.Fatalf("read server bytes: %v", err)
	}
	_ = conn.Close()
	return resumed
}

func TestTLSSessionResumption(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	// 服务端 tls.Config 必须全程同一份：每连接新建会让 session
	// ticket 密钥每次随机、ticket 永远解不开（生产服务端配置
	// 同样只建一次）。
	srvCfg := &tls.Config{
		Certificates: []tls.Certificate{alpnTestCert(t)},
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"h2", "http/1.1"},
	}
	go func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			go func(raw net.Conn) {
				srv := tls.Server(raw, srvCfg)
				_ = srv.SetDeadline(time.Now().Add(10 * time.Second))
				if err := srv.Handshake(); err != nil {
					_ = srv.Close()
					return
				}
				_, _ = srv.Write([]byte("hello"))
				_ = srv.Close()
			}(raw)
		}
	}()
	srv := &Server{Name: "lsj33", Host: "test.invalid", Port: 8443}
	if stealthHandshake(t, ln.Addr().String(), srv) {
		t.Fatal("first handshake must be full (no ticket yet)")
	}
	if !stealthHandshake(t, ln.Addr().String(), srv) {
		t.Fatal("second handshake must resume session (DidResume=false)")
	}
	// 每节点独立缓存：另一节点首连仍是完整握手。
	other := &Server{Name: "sgun", Host: "test.invalid", Port: 8443}
	if stealthHandshake(t, ln.Addr().String(), other) {
		t.Fatal("other server must not share session cache")
	}
	// 同一节点多次 tlsConfig 的 Clone 共享同一缓存实例。
	a, err := srv.tlsConfig(false)
	if err != nil {
		t.Fatal(err)
	}
	b, err := srv.tlsConfig(false)
	if err != nil {
		t.Fatal(err)
	}
	if a.ClientSessionCache != b.ClientSessionCache {
		t.Fatal("clones of same server must share ClientSessionCache")
	}
}

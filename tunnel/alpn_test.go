package tunnel

// ALPN 一致性试点（v4.47-alpn1）测试：
//   - 开（默认）offer [h2, http/1.1]：对试点服务端协商 h2，
//     对旧服务端（只宣告 http/1.1）协商 http/1.1 照常连；
//   - 关只 offer [http/1.1]：对试点服务端也协商 http/1.1；
//   - spec 的 ALPN 扩展显式设置，关时无 ALPS 扩展。

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
)

func alpnTestCert(t *testing.T) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test.invalid"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"test.invalid"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
}

// alpnHandshake 起一个宣告 serverProtos 的 TLS 服务端，用
// newUTLSConn(enabled) 握手，返回协商结果。
func alpnHandshake(t *testing.T, enabled bool, serverProtos []string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		raw, err := ln.Accept()
		if err != nil {
			return
		}
		srv := tls.Server(raw, &tls.Config{
			Certificates: []tls.Certificate{alpnTestCert(t)},
			MinVersion:   tls.VersionTLS12,
			NextProtos:   serverProtos,
		})
		_ = srv.Handshake()
		// 等客户端关连接再收尾，避免 RST 干扰客户端读协商结果。
		buf := make([]byte, 1)
		_, _ = srv.Read(buf)
		_ = srv.Close()
	}()
	raw, err := net.DialTimeout("tcp", ln.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := newUTLSConn(raw, &utls.Config{
		ServerName:         "test.invalid",
		InsecureSkipVerify: true,
		MinVersion:         utls.VersionTLS12,
	}, enabled)
	if err != nil {
		t.Fatalf("newUTLSConn(%v): %v", enabled, err)
	}
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if err := conn.Handshake(); err != nil {
		t.Fatalf("handshake enabled=%v server=%v: %v", enabled, serverProtos, err)
	}
	negotiated := conn.ConnectionState().NegotiatedProtocol
	_ = conn.Close()
	return negotiated
}

func TestALPNNegotiationMatrix(t *testing.T) {
	pilotServer := []string{"h2", "http/1.1"}
	oldServer := []string{"http/1.1"}
	if got := alpnHandshake(t, true, pilotServer); got != "h2" {
		t.Fatalf("pilot client vs pilot server = %q, want h2", got)
	}
	if got := alpnHandshake(t, true, oldServer); got != "http/1.1" {
		t.Fatalf("pilot client vs old server = %q, want http/1.1", got)
	}
	if got := alpnHandshake(t, false, pilotServer); got != "http/1.1" {
		t.Fatalf("alpn off vs pilot server = %q, want http/1.1", got)
	}
	if got := alpnHandshake(t, false, oldServer); got != "http/1.1" {
		t.Fatalf("alpn off vs old server = %q, want http/1.1", got)
	}
}

func TestALPNSpecExtensions(t *testing.T) {
	for _, tc := range []struct {
		enabled  bool
		wantALPN []string
		wantALPS bool
	}{
		{true, []string{"h2", "http/1.1"}, false}, // HelloChrome_Auto spec 无 ALPS
		{false, []string{"http/1.1"}, false},
	} {
		spec, err := alpnSpec(tc.enabled)
		if err != nil {
			t.Fatal(err)
		}
		var gotALPN []string
		gotALPS := false
		for _, e := range spec.Extensions {
			switch ext := e.(type) {
			case *utls.ALPNExtension:
				gotALPN = ext.AlpnProtocols
			case *utls.ApplicationSettingsExtension:
				gotALPS = true
			}
		}
		if len(gotALPN) != len(tc.wantALPN) {
			t.Fatalf("enabled=%v ALPN = %v, want %v", tc.enabled, gotALPN, tc.wantALPN)
		}
		for i := range tc.wantALPN {
			if gotALPN[i] != tc.wantALPN[i] {
				t.Fatalf("enabled=%v ALPN = %v, want %v", tc.enabled, gotALPN, tc.wantALPN)
			}
		}
		if gotALPS != tc.wantALPS {
			t.Fatalf("enabled=%v ALPS present = %v, want %v", tc.enabled, gotALPS, tc.wantALPS)
		}
	}
}

func TestALPNConfigDefault(t *testing.T) {
	if !(&Config{}).alpnH2() {
		t.Fatal("unset alpn_h2_enabled must default on")
	}
	off := false
	if (&Config{AlpnH2Enabled: &off}).alpnH2() {
		t.Fatal("alpn_h2_enabled: false must be off")
	}
	on := true
	if !(&Config{AlpnH2Enabled: &on}).alpnH2() {
		t.Fatal("alpn_h2_enabled: true must be on")
	}
}

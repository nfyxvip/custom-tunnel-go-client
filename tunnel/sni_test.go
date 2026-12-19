package tunnel

// sni-compat pilot 回归：标签向量与对方 v1.21.2
// client/tunnel/sni_test.go 同向量（PSK 全 0x11，仅直接测
// sniTag，不走 LoadConfig 弱 PSK 拒绝）；合并配置 dummy 导入；
// mock 服务端要求标签 SNI 时带标签通、证书按真实 host 校验。

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
)

func sniVectorPSK() []byte {
	psk := make([]byte, 32)
	for i := range psk {
		psk[i] = 0x11
	}
	return psk
}

func TestSNITagVectorCompat(t *testing.T) {
	cases := []struct {
		unix int64
		want string
	}{
		{1700000000, "dxgmdvxttb"},
		{1700000099, "dxgmdvxttb"}, // 同窗口末尾
		{1700000100, "lgbv5odd6w"}, // 下一窗口
		{1700000600, "ojaf2uq26m"},
	}
	for _, c := range cases {
		if got := sniTag(sniVectorPSK(), c.unix); got != c.want {
			t.Fatalf("sniTag(%d) = %q, want %q", c.unix, got, c.want)
		}
	}
	got, err := buildSNI("Home.Example.COM.", "", sniVectorPSK(), time.Unix(1700000000, 0))
	if err != nil {
		t.Fatal(err)
	}
	if want := "dxgmdvxttb.main.home.example.com"; got != want {
		t.Fatalf("buildSNI = %q, want %q", got, want)
	}
	if _, err := buildSNI("home.example.com", "a.b", sniVectorPSK(), time.Now()); err == nil {
		t.Fatal("key_id 含点应报错")
	}
}

func TestSNITagDefaultOff(t *testing.T) {
	srv := &Server{Host: "home.example.com", KeyID: "k2", psk: sniVectorPSK()}
	cfg := &Config{}
	name, err := cfg.sniName(srv)
	if err != nil || name != "home.example.com" {
		t.Fatalf("关时 SNI = %q, %v; want host", name, err)
	}
	off := false
	cfg.SNITag = &off
	if cfg.SNITagEnabled() {
		t.Fatal("显式 false 应关闭")
	}
	on := true
	cfg.SNITag = &on
	name, err = cfg.sniName(srv)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(name, ".")
	if len(parts) != 5 || parts[1] != "k2" || len(parts[0]) != sniTagLen {
		t.Fatalf("开时 SNI 形状不对：%q", name)
	}
}

// 对方合并配置格式 dummy（9 节点、transport/sni_tag、逗号双 DoH、
// console off）必须能导入，active=home。
func TestMergedConfigCompatImport(t *testing.T) {
	var b strings.Builder
	b.WriteString("servers:\n")
	names := []string{"home", "sanfo-new", "lax1", "sgtx", "sgun", "sanfo", "sanfo-native", "cloudcone", "lsj33"}
	for _, n := range names {
		b.WriteString("  - name: \"" + n + "\"\n    host: \"" + n + ".example.com\"\n    port: 8443\n    psk_hex: \"" + testPSKHex + "\"\n    key_id: \"main2\"\n")
	}
	b.WriteString("active_server: \"home\"\ntransport: \"auto\"\n" +
		"socks_listen: \"127.0.0.1:10808\"\nhttp_listen: \"127.0.0.1:10809\"\n" +
		"verify_peer: true\nsni_tag: true\ndefault_action: \"proxy\"\n" +
		"geoip_doh: \"https://cloudflare-dns.com/dns-query,https://dns.google/dns-query\"\n" +
		"pool_size: 4\npool_min_size: 2\npool_max_size: 8\nsystem_proxy: true\nconsole_listen: \"off\"\n")
	path := filepath.Join(t.TempDir(), "client.yaml")
	if err := writeFile(path, []byte(b.String())); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("合并配置应可导入: %v", err)
	}
	if got := cfg.ServerNames(); len(got) != 9 || got[0] != "home" {
		t.Fatalf("节点列表 = %v, want 9 个 home 在首", got)
	}
	if cfg.ActiveServerName() != "home" || !cfg.SNITagEnabled() {
		t.Fatalf("active=%s sni_tag=%v", cfg.ActiveServerName(), cfg.SNITagEnabled())
	}
	if cfg.GeoIPDoH != "https://cloudflare-dns.com/dns-query" ||
		len(cfg.GeoIPDoHFallbacks) != 1 || cfg.GeoIPDoHFallbacks[0] != "https://dns.google/dns-query" {
		t.Fatalf("geoip_doh 拆分不对: %q %v", cfg.GeoIPDoH, cfg.GeoIPDoHFallbacks)
	}
}

func TestTransportCompatValidation(t *testing.T) {
	mk := func(extra string) string {
		path := filepath.Join(t.TempDir(), "client.yaml")
		data := "servers:\n  - name: \"a\"\n    host: \"a.example.com\"\n    port: 8443\n    psk_hex: \"" + testPSKHex + "\"\n    key_id: \"main2\"\n" + extra +
			"socks_listen: \"127.0.0.1:10808\"\n"
		if err := writeFile(path, []byte(data)); err != nil {
			t.Fatal(err)
		}
		return path
	}
	cfg, err := LoadConfig(mk("transport: \"udp\"\n"))
	if err != nil {
		t.Fatalf("transport udp 应警告回落而非报错: %v", err)
	}
	if cfg.Transport != "tcp" {
		t.Fatalf("udp 回落后 Transport = %q, want tcp", cfg.Transport)
	}
	if _, err := LoadConfig(mk("transport: \"quic\"\n")); err == nil {
		t.Fatal("非法 transport 应报错")
	}
	if _, err := LoadConfig(mk("bogus_field: true\n")); err == nil {
		t.Fatal("未知字段仍应严格拒绝")
	}
}

// mock TLS 服务端：只接受带有效标签的 SNI（模拟 sni_auth=required），
// 证书签给真实 host。带标签握手成功且证书按 host 校验；
// 不带标签服务端直接断；证书域名不符必须失败。
func TestSNITagHandshakeMock(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := writeSNITestCert(t, dir, "home.example.com")
	psk := sniVectorPSK()
	addr := startSNIMockServer(t, certPath, keyPath, psk, "k2")

	on := true
	srv := &Server{Host: "home.example.com", KeyID: "k2", CAFile: certPath, psk: psk}
	cfg := &Config{SNITag: &on, VerifyPeer: true}
	name, err := cfg.sniName(srv)
	if err != nil {
		t.Fatal(err)
	}
	tlsCfg, err := srv.tlsConfig(true, name)
	if err != nil {
		t.Fatal(err)
	}
	if tlsCfg.InsecureSkipVerify {
		t.Fatal("InsecureSkipVerify 不得开启")
	}
	if tlsCfg.ServerName != name || tlsCfg.InsecureServerNameToVerify != "home.example.com" {
		t.Fatalf("SNI/校验名分离不对: ServerName=%q verify=%q", tlsCfg.ServerName, tlsCfg.InsecureServerNameToVerify)
	}
	if err := dialTLSHandshake(addr, tlsCfg); err != nil {
		t.Fatalf("带标签握手应成功: %v", err)
	}
	// 不带标签：mock 断开，握手失败。
	plainCfg, err := srv.tlsConfig(true, "home.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if err := dialTLSHandshake(addr, plainCfg); err == nil {
		t.Fatal("不带标签应被 mock 服务端断开")
	}
	// 证书不是给 host 签的：必须失败（证明真在校验，不是关校验）。
	badCert, badKey := writeSNITestCert(t, dir, "other.example.com")
	badAddr := startSNIMockServer(t, badCert, badKey, psk, "k2")
	srvBad := &Server{Host: "home.example.com", KeyID: "k2", CAFile: badCert, psk: psk}
	badCfg, err := srvBad.tlsConfig(true, name)
	if err != nil {
		t.Fatal(err)
	}
	if err := dialTLSHandshake(badAddr, badCfg); err == nil {
		t.Fatal("证书与 host 不符必须握手失败")
	}
}

func dialTLSHandshake(addr string, cfg *utls.Config) error {
	raw, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		return err
	}
	defer raw.Close()
	conn, err := newUTLSConn(raw, cfg, true)
	if err != nil {
		return err
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	return conn.Handshake()
}

func startSNIMockServer(t *testing.T, certPath, keyPath string, psk []byte, keyID string) string {
	t.Helper()
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	srvCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			// 模拟 sni_auth=required：标签须命中前后一窗。
			parts := strings.Split(hello.ServerName, ".")
			if len(parts) < 3 || parts[1] != keyID {
				return nil, errNoSNITag
			}
			now := time.Now().Unix()
			for _, off := range []int64{-sniTagWindowSec, 0, sniTagWindowSec} {
				if parts[0] == sniTag(psk, now+off) {
					return nil, nil
				}
			}
			return nil, errNoSNITag
		},
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", srvCfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.(*tls.Conn).Handshake()
			}()
		}
	}()
	return ln.Addr().String()
}

var errNoSNITag = &sniMockError{"no valid sni tag"}

type sniMockError struct{ s string }

func (e *sniMockError) Error() string { return e.s }

func writeSNITestCert(t *testing.T, dir, cn string) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		DNSNames:              []string{cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(dir, "cert-"+cn+".pem")
	keyPath := filepath.Join(dir, "key-"+cn+".pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}

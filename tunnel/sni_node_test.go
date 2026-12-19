package tunnel

// snin1 节点级 sni_tag 语义回归：显式标记模式。
// 全局开+无节点设=旧行为全发；全局开+部分节点 true=只发标记
// 节点；节点 false 覆盖全局；全局关+节点 true=只发该节点；
// 无 sni_tag 字段=正式版行为（SNI=host 逐字节一致）。
// 另用本地 TLS mock 抓 ClientHello SNI 验证三类节点实际发出值。

import (
	"crypto/tls"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func boolPtr(b bool) *bool { return &b }

func TestSNITagNodeLevelSemantics(t *testing.T) {
	mk := func(global *bool, nodes ...*bool) (*Config, []*Server) {
		cfg := &Config{SNITag: global}
		var srvs []*Server
		for i, n := range nodes {
			s := Server{Name: string(rune('a' + i)), Host: "h.example.com", SNITag: n}
			cfg.Servers = append(cfg.Servers, s)
		}
		for i := range cfg.Servers {
			srvs = append(srvs, &cfg.Servers[i])
		}
		return cfg, srvs
	}
	cases := []struct {
		name   string
		global *bool
		nodes  []*bool
		want   []bool
	}{
		{"global on, none set (sni1 old)", boolPtr(true), []*bool{nil, nil}, []bool{true, true}},
		{"global on, one true (marked mode)", boolPtr(true), []*bool{boolPtr(true), nil, nil}, []bool{true, false, false}},
		{"global on, node false overrides", boolPtr(true), []*bool{boolPtr(false), nil}, []bool{false, true}},
		{"global off, node true", boolPtr(false), []*bool{boolPtr(true), nil}, []bool{true, false}},
		{"no field anywhere (formal)", nil, []*bool{nil, nil}, []bool{false, false}},
		{"global unset, node true", nil, []*bool{nil, boolPtr(true)}, []bool{false, true}},
		{"global on, all false", boolPtr(true), []*bool{boolPtr(false), boolPtr(false)}, []bool{false, false}},
	}
	for _, c := range cases {
		cfg, srvs := mk(c.global, c.nodes...)
		for i, s := range srvs {
			if got := cfg.SNITagEnabledFor(s); got != c.want[i] {
				t.Errorf("%s: node %d = %v, want %v", c.name, i, got, c.want[i])
			}
		}
	}
	// 正式配置：sniName 必须逐字节等于 host。
	cfg, srvs := mk(nil, nil)
	name, err := cfg.sniName(srvs[0])
	if err != nil || name != "h.example.com" {
		t.Fatalf("formal sniName = %q, %v; want host", name, err)
	}
}

// 抓 ClientHello SNI：标签节点发 <tag>.<key_id>.<host>，
// 同配置未设节点与正式配置节点发真实 host。
func TestSNITagNodeLevelClientHello(t *testing.T) {
	dir := t.TempDir()
	psk := sniVectorPSK()

	capture := func(t *testing.T, cfg *Config, srv *Server) string {
		t.Helper()
		certPath, keyPath := writeSNITestCert(t, dir, srv.Host)
		srv.CAFile = certPath
		srv.tlsCached = nil // 同节点重复抓包换了证书，绕开模板缓存
		cert, err := tls.LoadX509KeyPair(certPath, keyPath)
		if err != nil {
			t.Fatal(err)
		}
		var mu sync.Mutex
		var gotSNI string
		srvCfg := &tls.Config{
			Certificates: []tls.Certificate{cert},
			GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
				mu.Lock()
				gotSNI = hello.ServerName
				mu.Unlock()
				return nil, nil
			},
		}
		ln, err := tls.Listen("tcp", "127.0.0.1:0", srvCfg)
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		go func() {
			c, err := ln.Accept()
			if err == nil {
				defer c.Close()
				_ = c.(*tls.Conn).Handshake()
			}
		}()
		name, err := cfg.sniName(srv)
		if err != nil {
			t.Fatal(err)
		}
		tlsCfg, err := srv.tlsConfig(true, name)
		if err != nil {
			t.Fatal(err)
		}
		if err := dialTLSHandshake(ln.Addr().String(), tlsCfg); err != nil {
			t.Fatalf("handshake %s: %v", srv.Name, err)
		}
		mu.Lock()
		defer mu.Unlock()
		return gotSNI
	}

	// 合并配置形态：顶层全局 true，只 home 标记 true。
	merged := &Config{SNITag: boolPtr(true), VerifyPeer: true, Servers: []Server{
		{Name: "home", Host: "home.example.com", KeyID: "k2", SNITag: boolPtr(true), psk: psk},
		{Name: "lsj33", Host: "lsj33.example.com", KeyID: "main2", psk: psk},
	}}
	if got := capture(t, merged, &merged.Servers[0]); !strings.HasSuffix(got, ".k2.home.example.com") || len(strings.Split(got, ".")[0]) != sniTagLen {
		t.Fatalf("home ClientHello SNI = %q, want <tag>.k2.home.example.com", got)
	}
	if got := capture(t, merged, &merged.Servers[1]); got != "lsj33.example.com" {
		t.Fatalf("lsj33 ClientHello SNI = %q, want plain host", got)
	}
	// 正式配置：无 sni_tag 字段。
	formal := &Config{VerifyPeer: true, Servers: []Server{
		{Name: "sgun", Host: "sgun.example.com", KeyID: "main2", psk: psk},
	}}
	if got := capture(t, formal, &formal.Servers[0]); got != "sgun.example.com" {
		t.Fatalf("formal ClientHello SNI = %q, want plain host", got)
	}
	// 手动开关关：合并配置 home 也不发标签；开关开：lsj33 也发。
	merged.SetSNITagOverride(false)
	if got := capture(t, merged, &merged.Servers[0]); got != "home.example.com" {
		t.Fatalf("switch off home ClientHello SNI = %q, want plain host", got)
	}
	merged.SetSNITagOverride(true)
	if got := capture(t, merged, &merged.Servers[1]); !strings.HasSuffix(got, ".main2.lsj33.example.com") {
		t.Fatalf("switch on lsj33 ClientHello SNI = %q, want tagged", got)
	}
}

// 合并配置加节点级标记后导入：只 home 发标签，lsj33 回真实 host。
func TestSNITagNodeLevelYAMLLoad(t *testing.T) {
	data := "servers:\n" +
		"  - name: \"home\"\n    host: \"home.example.com\"\n    port: 8443\n    psk_hex: \"" + testPSKHex + "\"\n    key_id: \"k2\"\n    sni_tag: true\n" +
		"  - name: \"lsj33\"\n    host: \"lsj33.example.com\"\n    port: 8443\n    psk_hex: \"" + testPSKHex + "\"\n    key_id: \"main2\"\n" +
		"active_server: \"home\"\nsni_tag: true\nsocks_listen: \"127.0.0.1:10808\"\n"
	path := filepath.Join(t.TempDir(), "client.yaml")
	if err := writeFile(path, []byte(data)); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("节点级 sni_tag 配置应可导入: %v", err)
	}
	if got := cfg.sniTaggedNodeNames(); len(got) != 1 || got[0] != "home" {
		t.Fatalf("tagged nodes = %v, want [home]", got)
	}
}

// 手动开关是最终决定权：开关开全发标签（哪怕配置全关），
// 开关关全不发（哪怕合并配置全局+节点都 true），撤销后回配置。
func TestSNITagOverrideSwitch(t *testing.T) {
	cfg := &Config{SNITag: boolPtr(true), Servers: []Server{
		{Name: "home", Host: "home.example.com", SNITag: boolPtr(true)},
		{Name: "lsj33", Host: "lsj33.example.com"},
	}}
	cfg.SetSNITagOverride(false)
	for i := range cfg.Servers {
		if cfg.SNITagEnabledFor(&cfg.Servers[i]) {
			t.Fatalf("开关关时 %s 不应发标签", cfg.Servers[i].Name)
		}
	}
	cfg.SetSNITagOverride(true)
	for i := range cfg.Servers {
		if !cfg.SNITagEnabledFor(&cfg.Servers[i]) {
			t.Fatalf("开关开时 %s 应发标签", cfg.Servers[i].Name)
		}
	}
	cfg.ClearSNITagOverride()
	if !cfg.SNITagEnabledFor(&cfg.Servers[0]) || cfg.SNITagEnabledFor(&cfg.Servers[1]) {
		t.Fatal("撤销开关后应回节点级标记语义")
	}
	plain := &Config{Servers: []Server{{Name: "sgun", Host: "sgun.example.com"}}}
	plain.SetSNITagOverride(true)
	if !plain.SNITagEnabledFor(&plain.Servers[0]) {
		t.Fatal("正式配置开关开应发标签")
	}
}

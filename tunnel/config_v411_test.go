// v4.11 回归测试（审计 2026-12-01）：
// H-3 verify_peer 默认 true + YAML 严格解析（未知/拼写错误字段报错）。
package tunnel

import (
	"path/filepath"
	"strings"
	"testing"
)

func writeV411Config(t *testing.T, extra string) string {
	t.Helper()
	yamlData := "servers:\n" +
		"  - name: node1\n" +
		"    host: 127.0.0.1\n" +
		"    port: 1\n" +
		"    psk_hex: " + testPSKHex + "\n" +
		"    key_id: main\n" +
		"active_server: node1\n" +
		"socks_listen: 127.0.0.1:10808\n" +
		"http_listen: 127.0.0.1:10809\n" +
		"default_action: proxy\n" +
		extra
	p := filepath.Join(t.TempDir(), "client.yaml")
	if err := writeFile(p, []byte(yamlData)); err != nil {
		t.Fatal(err)
	}
	return p
}

// H-3：verify_peer 未写时默认 true——漏写不再静默跳过证书校验；
// 显式写 false 仍可关闭（本地自签测试用）。
func TestVerifyPeerDefaultsTrue(t *testing.T) {
	cfg, err := LoadConfig(writeV411Config(t, ""))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.VerifyPeer {
		t.Fatal("verify_peer must default to true when omitted")
	}
	cfg, err = LoadConfig(writeV411Config(t, "verify_peer: false\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.VerifyPeer {
		t.Fatal("explicit verify_peer: false must stay false")
	}
	cfg, err = LoadConfig(writeV411Config(t, "verify_peer: true\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.VerifyPeer {
		t.Fatal("explicit verify_peer: true must stay true")
	}
}

// H-3：严格 YAML 解析——未知字段与拼写错误（如 verify-peer）必须
// 启动即报错，不再静默忽略。
func TestStrictYAMLRejectsUnknownFields(t *testing.T) {
	cases := map[string]string{
		"unknown top-level field": "bogus_field: 1\n",
		"typo verify-peer":        "verify-peer: true\n",
		"unknown server field":    "servers:\n  - name: node1\n    host: 127.0.0.1\n    port: 1\n    psk_hex: " + testPSKHex + "\n    key_id: main\n    bogus: 1\n",
		"unknown rule field":      "rules:\n  - pattern: '*.cn'\n    action: direct\n    bogus: 1\n",
	}
	for name, extra := range cases {
		// servers 拼写用例自带 servers 段，其余用默认段。
		var path string
		if strings.HasPrefix(extra, "servers:") {
			yamlData := extra +
				"active_server: node1\n" +
				"socks_listen: 127.0.0.1:10808\n" +
				"http_listen: 127.0.0.1:10809\n" +
				"default_action: proxy\n"
			path = filepath.Join(t.TempDir(), "client.yaml")
			if err := writeFile(path, []byte(yamlData)); err != nil {
				t.Fatal(err)
			}
		} else {
			path = writeV411Config(t, extra)
		}
		_, err := LoadConfig(path)
		if err == nil {
			t.Fatalf("%s: expected LoadConfig error, got nil", name)
		}
		if !strings.Contains(err.Error(), "not found") {
			t.Fatalf("%s: error = %q, want it to mention the unknown field", name, err)
		}
	}
}

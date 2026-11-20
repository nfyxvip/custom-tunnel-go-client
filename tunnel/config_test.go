// 多服务器配置测试：servers 列表、active_server 选择、-server 覆盖、故障转移。
package tunnel

import (
	"strings"
	"testing"
	"time"
)

const testPSKHex = "1111111111111111111111111111111111111111111111111111111111111111"
const testPSKHex2 = "2222222222222222222222222222222222222222222222222222222222222222"

func TestConfigLegacySingleServer(t *testing.T) {
	// 旧版单服务器配置：无 servers 字段，行为和原来一样。
	dir := t.TempDir()
	path := dir + "/client.yaml"
	yamlData := "server_host: example.com\n" +
		"server_port: 8443\n" +
		"psk_hex: \"" + testPSKHex + "\"\n" +
		"socks_listen: \"127.0.0.1:10808\"\n"
	if err := writeFile(path, []byte(yamlData)); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ActiveServerName() != "default" {
		t.Fatalf("ActiveServerName = %q, want default", cfg.ActiveServerName())
	}
	if names := cfg.ServerNames(); len(names) != 1 || names[0] != "default" {
		t.Fatalf("ServerNames = %v, want [default]", names)
	}
	if cfg.ServerHost != "example.com" || cfg.ServerPort != 8443 {
		t.Fatalf("server = %s:%d, want example.com:8443", cfg.ServerHost, cfg.ServerPort)
	}
	if cfg.KeyID != "main" {
		t.Fatalf("KeyID = %q, want main", cfg.KeyID)
	}
	if len(cfg.PSK()) != 32 {
		t.Fatal("PSK must decode to 32 bytes")
	}
	tlsCfg, err := cfg.TLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	if tlsCfg.ServerName != "example.com" {
		t.Fatalf("TLS ServerName = %q, want example.com", tlsCfg.ServerName)
	}
}

func TestConfigMultiServer(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/client.yaml"
	yamlData := "servers:\n" +
		"  - name: \"cloudcone\"\n" +
		"    host: \"cca1.example.com\"\n" +
		"    port: 8443\n" +
		"    psk_hex: \"" + testPSKHex + "\"\n" +
		"    key_id: \"main\"\n" +
		"  - name: \"friend-vps\"\n" +
		"    host: \"friend.example.com\"\n" +
		"    port: 8443\n" +
		"    psk_hex: \"" + testPSKHex2 + "\"\n" +
		"    key_id: \"main\"\n" +
		"active_server: \"friend-vps\"\n" +
		"socks_listen: \"127.0.0.1:10808\"\n" +
		"ca_file: \"cacert.pem\"\n"
	if err := writeFile(path, []byte(yamlData)); err != nil {
		t.Fatal(err)
	}
	// active_server 生效：当前节点是 friend-vps。
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ActiveServerName() != "friend-vps" {
		t.Fatalf("ActiveServerName = %q, want friend-vps", cfg.ActiveServerName())
	}
	if cfg.ServerHost != "friend.example.com" {
		t.Fatalf("ServerHost = %q, want friend.example.com", cfg.ServerHost)
	}
	if cfg.PSKHex != testPSKHex2 {
		t.Fatal("PSK must come from the active server")
	}
	if names := cfg.ServerNames(); len(names) != 2 || names[0] != "cloudcone" || names[1] != "friend-vps" {
		t.Fatalf("ServerNames = %v, want [cloudcone friend-vps]", names)
	}
	// 故障转移候选顺序：active 在第一位。
	if len(cfg.servers) != 2 || cfg.servers[0].Name != "friend-vps" || cfg.servers[1].Name != "cloudcone" {
		t.Fatalf("failover order wrong: %v", cfg.ServerNames())
	}
	// TLS ServerName 用当前节点的 host。
	tlsCfg, err := cfg.TLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	if tlsCfg.ServerName != "friend.example.com" {
		t.Fatalf("TLS ServerName = %q, want friend.example.com", tlsCfg.ServerName)
	}
	// -server 覆盖 active_server。
	cfg2, err := LoadConfigWithServer(path, "cloudcone")
	if err != nil {
		t.Fatal(err)
	}
	if cfg2.ActiveServerName() != "cloudcone" || cfg2.ServerHost != "cca1.example.com" {
		t.Fatalf("override failed: active=%q host=%q", cfg2.ActiveServerName(), cfg2.ServerHost)
	}
	if cfg2.PSKHex != testPSKHex {
		t.Fatal("PSK must come from the overridden server")
	}
	// active_server 为空时默认 servers[0]。
	yamlData3 := "servers:\n" +
		"  - name: \"a\"\n" +
		"    host: \"a.example.com\"\n" +
		"    psk_hex: \"" + testPSKHex + "\"\n" +
		"  - name: \"b\"\n" +
		"    host: \"b.example.com\"\n" +
		"    psk_hex: \"" + testPSKHex2 + "\"\n" +
		"socks_listen: \"127.0.0.1:10808\"\n"
	path3 := dir + "/client3.yaml"
	if err := writeFile(path3, []byte(yamlData3)); err != nil {
		t.Fatal(err)
	}
	cfg3, err := LoadConfig(path3)
	if err != nil {
		t.Fatal(err)
	}
	if cfg3.ActiveServerName() != "a" || cfg3.ServerHost != "a.example.com" {
		t.Fatalf("default active = %q (%q), want a (a.example.com)", cfg3.ActiveServerName(), cfg3.ServerHost)
	}
	// 端口和 key_id 的默认值。
	if cfg3.ServerPort != 8443 || cfg3.KeyID != "main" {
		t.Fatalf("defaults: port=%d key_id=%q, want 8443 main", cfg3.ServerPort, cfg3.KeyID)
	}
}

func TestConfigMultiServerErrors(t *testing.T) {
	cases := []struct {
		name string
		yaml string
		want string
	}{
		{
			"unknown active_server",
			"servers:\n  - name: \"a\"\n    host: \"a.example.com\"\n    psk_hex: \"" + testPSKHex + "\"\n" +
				"active_server: \"nope\"\n" +
				"socks_listen: \"127.0.0.1:10808\"\n",
			"active_server not found",
		},
		{
			"duplicate name",
			"servers:\n  - name: \"a\"\n    host: \"a.example.com\"\n    psk_hex: \"" + testPSKHex + "\"\n" +
				"  - name: \"a\"\n    host: \"b.example.com\"\n    psk_hex: \"" + testPSKHex2 + "\"\n" +
				"socks_listen: \"127.0.0.1:10808\"\n",
			"duplicate name",
		},
		{
			"missing name",
			"servers:\n  - host: \"a.example.com\"\n    psk_hex: \"" + testPSKHex + "\"\n" +
				"socks_listen: \"127.0.0.1:10808\"\n",
			"name is required",
		},
		{
			"missing host",
			"servers:\n  - name: \"a\"\n    psk_hex: \"" + testPSKHex + "\"\n" +
				"socks_listen: \"127.0.0.1:10808\"\n",
			"host is required",
		},
		{
			"bad psk_hex",
			"servers:\n  - name: \"a\"\n    host: \"a.example.com\"\n    psk_hex: \"abcd\"\n" +
				"socks_listen: \"127.0.0.1:10808\"\n",
			"psk_hex must be 64 hex chars",
		},
		{
			"unknown -server override",
			"servers:\n  - name: \"a\"\n    host: \"a.example.com\"\n    psk_hex: \"" + testPSKHex + "\"\n" +
				"socks_listen: \"127.0.0.1:10808\"\n",
			"active_server not found",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := dir + "/client.yaml"
			if err := writeFile(path, []byte(tc.yaml)); err != nil {
				t.Fatal(err)
			}
			var err error
			if tc.name == "unknown -server override" {
				_, err = LoadConfigWithServer(path, "nope")
			} else {
				_, err = LoadConfig(path)
			}
			if err == nil {
				t.Fatal("expected an error, got nil")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %q, want it to contain %q", err.Error(), tc.want)
			}
		})
	}
}

func TestDialTunnelFailoverUnreachable(t *testing.T) {
	// 两个节点都连不上（本机未监听端口）：DialTunnel 应按顺序都试一遍再报错，
	// 而不是卡住或只试第一个就返回。
	dir := t.TempDir()
	path := dir + "/client.yaml"
	yamlData := "servers:\n" +
		"  - name: \"a\"\n" +
		"    host: \"127.0.0.1\"\n" +
		"    port: 59901\n" +
		"    psk_hex: \"" + testPSKHex + "\"\n" +
		"  - name: \"b\"\n" +
		"    host: \"127.0.0.1\"\n" +
		"    port: 59902\n" +
		"    psk_hex: \"" + testPSKHex2 + "\"\n" +
		"active_server: \"a\"\n" +
		"socks_listen: \"127.0.0.1:10808\"\n" +
		"dial_timeout_sec: 2\n" +
		"setup_timeout_sec: 3\n" +
		"verify_peer: false\n"
	if err := writeFile(path, []byte(yamlData)); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_, err = DialTunnel(cfg, "example.com", 443)
	if err == nil {
		t.Fatal("expected a dial error, got nil")
	}
	if time.Since(start) > 30*time.Second {
		t.Fatalf("failover took too long: %v", time.Since(start))
	}
	// 两个节点都试过：最后的错误应来自 b（59902）。
	if !strings.Contains(err.Error(), "59902") {
		t.Fatalf("error = %q, want it to mention the last server port 59902", err.Error())
	}
	// 关掉故障转移：只试当前节点，错误应来自 a（59901）。
	cfg.SetFailover(false)
	_, err = DialTunnel(cfg, "example.com", 443)
	if err == nil {
		t.Fatal("expected a dial error, got nil")
	}
	if !strings.Contains(err.Error(), "59901") {
		t.Fatalf("error = %q, want it to mention the active server port 59901", err.Error())
	}
}

// 多服务器配置测试：servers 列表、active_server 选择、-server 覆盖、故障转移。
package tunnel

import (
	"encoding/hex"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"
)

// 测试用 PSK（不是真实密钥）：固定的随机值，字节各不相同。
// 注意：全 "11"/"22" 这类全部字节相同的 64 hex 是弱 PSK，I-2 落地后
// LoadConfig 会直接拒绝，不要再把它们写进走 LoadConfig 的测试配置里。
const testPSKHex = "715611a05de473bacbad8f5c1043a860718a01f05c238242dc2cb141b007db44"
const testPSKHex2 = "c108e0b1dfed8da472ed42ee7df9782fd0cd5bec80acec3a0a1a82eafcf945f0"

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
		// H-3（v4.11）：verify_peer 未写默认 true；本测试只测节点选择，
		// 显式写 false 保持旧行为（不读 ca_file），默认 true 另有专测。
		"verify_peer: false\n" +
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
	// key-zero pilot：PSKHex 加载后抹掉，PSK 以 []byte 持有。
	if cfg.PSKHex != "" || hex.EncodeToString(cfg.PSK()) != testPSKHex2 {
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
	if cfg2.PSKHex != "" || hex.EncodeToString(cfg2.PSK()) != testPSKHex {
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

// I-2：弱 PSK（全零或全部字节相同）加载时直接拒绝；正常随机 PSK 通过。
// v4.12 加宽：不同字节少于 4 个、短周期重复也拒绝。
func TestConfigWeakPSKRejected(t *testing.T) {
	cases := []struct {
		name string
		psk  string
		weak bool
	}{
		{"all zero", strings.Repeat("00", 32), true},
		{"repeated 0xAA", strings.Repeat("aa", 32), true},
		{"repeated 0x11", strings.Repeat("11", 32), true},
		{"period 2 ab", strings.Repeat("ab", 32), true},
		{"period 4 0123", strings.Repeat("0123", 16), true},
		{"period 8 abcdef12", strings.Repeat("abcdef12", 8), true},
		{"two bytes only", strings.Repeat("00ff", 16), true},
		{"normal random", testPSKHex, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := dir + "/client.yaml"
			yamlData := "server_host: example.com\n" +
				"server_port: 8443\n" +
				"psk_hex: \"" + tc.psk + "\"\n" +
				"socks_listen: \"127.0.0.1:10808\"\n"
			if err := writeFile(path, []byte(yamlData)); err != nil {
				t.Fatal(err)
			}
			_, err := LoadConfig(path)
			if tc.weak {
				if err == nil {
					t.Fatal("expected weak psk to be rejected, got nil error")
				}
				if !strings.Contains(err.Error(), "weak") {
					t.Fatalf("error = %q, want it to mention weak psk", err.Error())
				}
			} else if err != nil {
				t.Fatalf("normal psk must load: %v", err)
			}
		})
	}
}

// I-2：配置文件权限过松（0644）只警告、不拒绝加载；0600 不警告。
func TestConfigPermissionWarning(t *testing.T) {
	buf, restore := captureLog(t)
	defer restore()
	dir := t.TempDir()
	path := dir + "/client.yaml"
	yamlData := "server_host: example.com\n" +
		"server_port: 8443\n" +
		"psk_hex: \"" + testPSKHex + "\"\n" +
		"socks_listen: \"127.0.0.1:10808\"\n"
	if err := writeFile(path, []byte(yamlData)); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" {
		// Windows：Go 的 FileMode 不反映真实 ACL，LoadConfig 跳过权限
		// 警告；os.Chmod 在 Windows 上也改不了权限位，所以无论 Chmod
		// 成什么值，加载都不应出现 WARNING。
		if err := os.Chmod(path, 0644); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadConfig(path); err != nil {
			t.Fatalf("config must still load on windows: %v", err)
		}
		if strings.Contains(buf.String(), "WARNING") {
			t.Fatalf("windows must not emit permission WARNING, got %q", buf.String())
		}
		buf.Reset()
		if err := os.Chmod(path, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadConfig(path); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(buf.String(), "WARNING") {
			t.Fatalf("windows must not emit permission WARNING, got %q", buf.String())
		}
		return
	}
	// 0644：加载仍成功，但日志里要有 WARNING + 权限位 + chmod 600 提示。
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(path); err != nil {
		t.Fatalf("0644 config must still load (warn only): %v", err)
	}
	if !strings.Contains(buf.String(), "WARNING") || !strings.Contains(buf.String(), "0644") || !strings.Contains(buf.String(), "chmod 600") {
		t.Fatalf("expected permission WARNING in log, got %q", buf.String())
	}
	// 0600：不再警告。
	buf.Reset()
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(path); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), "WARNING") {
		t.Fatalf("0600 config must not warn, got %q", buf.String())
	}
}

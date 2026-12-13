// Batch 2 中-21：proxy_auth 配置校验。
package tunnel

import (
	"os"
	"path/filepath"
	"testing"
)

func loadConfigWithExtra(t *testing.T, extra string) (*Config, error) {
	t.Helper()
	yaml := "server_host: example.com\n" +
		"server_port: 8443\n" +
		"psk_hex: \"" + testPSKHex + "\"\n" +
		"socks_listen: \"127.0.0.1:10808\"\n" + extra
	p := filepath.Join(t.TempDir(), "client.yaml")
	if err := os.WriteFile(p, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	return LoadConfig(p)
}

func TestProxyAuthConfig(t *testing.T) {
	cfg, err := loadConfigWithExtra(t, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, ok := cfg.ProxyAuthCreds(); ok {
		t.Fatal("proxy_auth unset must mean no auth (default, unchanged behavior)")
	}

	cfg, err = loadConfigWithExtra(t, "proxy_auth: \"alice:s3cret:extra\"\n")
	if err != nil {
		t.Fatal(err)
	}
	user, pass, ok := cfg.ProxyAuthCreds()
	if !ok || user != "alice" || pass != "s3cret:extra" {
		t.Fatalf("ProxyAuthCreds = %q %q %v, want alice/s3cret:extra/true", user, pass, ok)
	}

	for _, bad := range []string{
		"proxy_auth: \"nocolon\"\n",
		"proxy_auth: \":pass\"\n",
		"proxy_auth: \"user:\"\n",
		"proxy_auth: \"us er:pass\"\n",
	} {
		if _, err := loadConfigWithExtra(t, bad); err == nil {
			t.Fatalf("config %q must be rejected", bad)
		}
	}
}

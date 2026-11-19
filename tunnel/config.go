// 自定义加密隧道 - Go 客户端：YAML 配置
// 用户只改配置文件，不改代码。真实配置文件 client.yaml 含密钥，绝不进 Git。
package tunnel

import (
	"crypto/x509"
	"encoding/hex"
	"errors"
	"os"

	utls "github.com/refraction-networking/utls"
	"gopkg.in/yaml.v3"
)

// Rule 一条分流规则：pattern 匹配目标，action 决定走直连还是走隧道。
// pattern 写法：
//   "example.com"       精确匹配域名
//   "*.example.com"     匹配 example.com 及其所有子域名
//   ".example.com"      同上（后缀匹配）
//   "192.168.0.0/16"    CIDR，只对 IP 目标生效
//   "geoip:CN"          目标 IP 在中国分配的地址段内（域名目标先用 DoH 解析）
// action: "direct"（直连）或 "proxy"（走隧道）。
type Rule struct {
	Pattern string `yaml:"pattern"`
	Action  string `yaml:"action"`
}

// Config 客户端配置。
type Config struct {
	ServerHost string `yaml:"server_host"`
	ServerPort int    `yaml:"server_port"`
	PSKHex     string `yaml:"psk_hex"`
	KeyID      string `yaml:"key_id"` // v2：PSK 的标识（服务端按它选 PSK），为空默认 "main"

	SOCKSListen string `yaml:"socks_listen"` // 如 "127.0.0.1:10808"，空表示不启用
	HTTPListen  string `yaml:"http_listen"`  // 如 "127.0.0.1:10809"，空表示不启用
	VerifyPeer  bool   `yaml:"verify_peer"`
	CAFile      string `yaml:"ca_file"` // 可选：指定 CA 包（如 cacert.pem）；为空且 verify_peer=true 时用系统根证书

	Rules         []Rule `yaml:"rules"`
	DefaultAction string `yaml:"default_action"` // "proxy" 或 "direct"，默认 proxy

	// GeoIPDoH：geoip 规则查域名 IP 用的 DoH 端点（DNS JSON API）。
	// 默认 Cloudflare https://cloudflare-dns.com/dns-query；
	// 可改成 https://dns.google/dns-query。空表示用默认值。
	GeoIPDoH string `yaml:"geoip_doh"`

	SystemProxy    bool `yaml:"system_proxy"` // Windows 才有效：设系统代理（默认关）
	DialTimeoutSec int  `yaml:"dial_timeout_sec"`
	SetupTimeoutSec int `yaml:"setup_timeout_sec"` // 建隧道总时限（TLS+认证+READY），默认 30 秒

	psk   []byte         `yaml:"-"`
	geoip *geoIPResolver `yaml:"-"`
}

// PSK 返回解码后的预共享密钥。
func (c *Config) PSK() []byte { return c.psk }

func LoadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, err
	}
	if cfg.ServerHost == "" {
		return nil, errors.New("server_host is required")
	}
	if cfg.ServerPort == 0 {
		cfg.ServerPort = 8443
	}
	if cfg.SOCKSListen == "" && cfg.HTTPListen == "" {
		return nil, errors.New("at least one of socks_listen / http_listen is required")
	}
	if cfg.DefaultAction == "" {
		cfg.DefaultAction = "proxy"
	}
	if cfg.DefaultAction != "proxy" && cfg.DefaultAction != "direct" {
		return nil, errors.New("default_action must be proxy or direct")
	}
	for i, r := range cfg.Rules {
		if r.Action != "proxy" && r.Action != "direct" {
			return nil, errors.New("rule action must be proxy or direct")
		}
		if r.Pattern == "" {
			return nil, errors.New("rule pattern must not be empty")
		}
		cfg.Rules[i].Action = r.Action
	}
	if cfg.GeoIPDoH == "" {
		cfg.GeoIPDoH = defaultGeoIPDoH
	}
	cfg.geoip = newGeoIPResolver(cfg.GeoIPDoH)
	if cfg.DialTimeoutSec <= 0 {
		cfg.DialTimeoutSec = 10
	}
	if cfg.SetupTimeoutSec <= 0 {
		cfg.SetupTimeoutSec = 30
	}
	if len(cfg.PSKHex) != 64 {
		return nil, errors.New("psk_hex must be 64 hex chars")
	}
	psk, err := hex.DecodeString(cfg.PSKHex)
	if err != nil {
		return nil, errors.New("psk_hex is not valid hex")
	}
	cfg.psk = psk
	if cfg.KeyID == "" {
		cfg.KeyID = "main"
	}
	if len(cfg.KeyID) > 64 {
		return nil, errors.New("key_id must be at most 64 chars")
	}
	return &cfg, nil
}

// TLSConfig 按配置生成 TLS 客户端配置（uTLS：外层握手模仿 Chrome 的 ClientHello，
// 见 tunnel.go 的 DialTunnel）。verify_peer=false 时跳过验证（仅本地自签测试用）。
// verify_peer=true 且 ca_file 指定时，用该 CA 包做根证书；
// ca_file 为空时用系统根证书。
func (c *Config) TLSConfig() (*utls.Config, error) {
	t := &utls.Config{
		ServerName: c.ServerHost,
		MinVersion: utls.VersionTLS12,
	}
	if !c.VerifyPeer {
		t.InsecureSkipVerify = true
		return t, nil
	}
	if c.CAFile != "" {
		pem, err := os.ReadFile(c.CAFile)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("ca_file has no valid certificates")
		}
		t.RootCAs = pool
	}
	return t, nil
}

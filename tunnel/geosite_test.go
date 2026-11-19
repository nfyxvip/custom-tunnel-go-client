package tunnel

import (
	"testing"
	"time"
)

func TestGeositeDataLoaded(t *testing.T) {
	nSuffix, nFull, nRegexp := GeositeCounts()
	if nSuffix == 0 || nFull == 0 || nRegexp == 0 {
		t.Fatalf("geosite data not loaded: suffix=%d full=%d regexp=%d", nSuffix, nFull, nRegexp)
	}
	t.Logf("CN geosite: suffix=%d full=%d regexp=%d", nSuffix, nFull, nRegexp)
	// 与数据源（v2fly dlc.dat_plain.yml release 20261118141523 的 cn 分类）一致
	if nSuffix != 6713 || nFull != 44 || nRegexp != 3 {
		t.Errorf("geosite counts = (%d,%d,%d), want (6713,44,3)", nSuffix, nFull, nRegexp)
	}
}

func TestMatchGeositeCN(t *testing.T) {
	cases := []struct {
		host string
		want bool
	}{
		// suffix 命中：本身 + 子域名
		{"www.baidu.com", true},
		{"baidu.com", true},
		{"sub.baidu.com", true},
		{"qq.com", true},
		{"mail.qq.com", true},
		{"taobao.com", true},
		{"www.taobao.com", true},
		{"weibo.com", true},
		{"zhihu.com", true},
		// cn 后缀条目：所有 .cn 域名都命中
		{"example.cn", true},
		{"www.example.cn", true},
		// 单标签 TLD 条目（如 alibaba）
		{"foo.alibaba", true},
		// full 精确命中：只命中它自己
		{"api.alibabacloud.com", true},
		// regexp 命中（.com/.net 域名，suffix 里没有这些后缀，只能是 regexp 命中）
		{"x.awsdns-cn-12.com", true},
		{"foo-mihayo.akamaized.net", true},
		// .cn 域名一律走 cn 后缀条目命中（regexp 的 .cn 那条无法单独验证，
		// 但 TestGeositeDataLoaded 已确认 3 条 regexp 都加载且编译通过）
		{"abc.awsdns-cn-1a.cn", true},
		{"x.awsdns-cn-1z.cn", true},
		// 不命中：国外域名
		{"google.com", false},
		{"www.google.com", false},
		{"youtube.com", false},
		{"github.com", false},
		{"facebook.com", false},
		// 标签边界：notbaidu.com 不是 baidu.com 的子域名
		{"notbaidu.com", false},
		{"baidu.com.evil.com", false},
		// full 是精确匹配：子域名不命中（且 alibabacloud.com 本身不是 suffix 条目）
		{"sub.api.alibabacloud.com", false},
		// regexp 不命中：位数/字符不对
		{"x.awsdns-cn-123.com", false},  // 只要 2 位数字
		{"mihayo.akamaized.net", false}, // 缺少 "-mihayo" 前的字符
		// IP 字面量：GeoSite 只管域名
		{"223.5.5.5", false},
		{"2400:3200::1", false},
		// 空
		{"", false},
	}
	for _, c := range cases {
		if got := MatchGeositeCN(c.host); got != c.want {
			t.Errorf("MatchGeositeCN(%q) = %v, want %v", c.host, got, c.want)
		}
	}
	// 大小写不敏感
	for _, h := range []string{"WWW.BAIDU.COM", "Www.QQ.com", "API.Alibabacloud.COM", "Www.Taobao.COM"} {
		if !MatchGeositeCN(h) {
			t.Errorf("MatchGeositeCN(%q) = false, want true (case-insensitive)", h)
		}
	}
}

func TestRouteGeosite(t *testing.T) {
	cfg := &Config{
		Rules: []Rule{
			{Pattern: "geosite:CN", Action: "direct"},
		},
		DefaultAction: "proxy",
	}
	for _, h := range []string{"www.baidu.com", "baidu.com", "qq.com", "taobao.com", "sub.baidu.com"} {
		if got := cfg.Route(h); got != "direct" {
			t.Errorf("Route %s = %q, want direct", h, got)
		}
	}
	for _, h := range []string{"google.com", "youtube.com", "github.com", "www.google.com"} {
		if got := cfg.Route(h); got != "proxy" {
			t.Errorf("Route %s = %q, want proxy", h, got)
		}
	}
	// IP 目标不走 GeoSite
	if got := cfg.Route("223.5.5.5"); got != "proxy" {
		t.Errorf("Route 223.5.5.5 = %q, want proxy (geosite is domain-only)", got)
	}
	// 没有 CN 以外国家的数据：geosite:US 永远不匹配，落到默认
	cfgUS := &Config{
		Rules:         []Rule{{Pattern: "geosite:US", Action: "direct"}},
		DefaultAction: "proxy",
	}
	if got := cfgUS.Route("www.baidu.com"); got != "proxy" {
		t.Errorf("Route geosite:US www.baidu.com = %q, want proxy (no US data)", got)
	}
	// 大小写不敏感
	cfgLower := &Config{
		Rules:         []Rule{{Pattern: "geosite:cn", Action: "direct"}},
		DefaultAction: "proxy",
	}
	if got := cfgLower.Route("www.baidu.com"); got != "direct" {
		t.Errorf("Route geosite:cn www.baidu.com = %q, want direct", got)
	}
}

// TestGeositeNoDoH：geosite 规则不解析、不走 DoH。即使 DoH 挂了，
// 清单里的域名照样命中；不在清单里的域名落到后面的 geoip 规则，DoH 失败
// 时再落到默认动作，连接不被阻塞。
func TestGeositeNoDoH(t *testing.T) {
	cfg := &Config{
		Rules: []Rule{
			{Pattern: "geosite:CN", Action: "direct"},
			{Pattern: "geoip:CN", Action: "direct"},
		},
		DefaultAction: "proxy",
	}
	cfg.geoip = newGeoIPResolver("https://10.255.255.1/dns-query") // 不可达
	cfg.geoip.timeout = 200 * time.Millisecond
	start := time.Now()
	if got := cfg.Route("www.baidu.com"); got != "direct" {
		t.Errorf("Route www.baidu.com with dead DoH = %q, want direct (geosite, no DoH)", got)
	}
	if got := cfg.Route("www.example.com"); got != "proxy" {
		t.Errorf("Route www.example.com with dead DoH = %q, want proxy (fall through)", got)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("Route with dead DoH took %v, want < 2s", elapsed)
	}
}

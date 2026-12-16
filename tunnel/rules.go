// 自定义加密隧道 - Go 客户端：分流规则
// 规则按顺序匹配，第一条命中即生效；都不命中用 default_action。
// DNS 策略（用户确认）：
//
//	走隧道（proxy）的目标：域名原样发进隧道，由服务端解析，本地不解析，不泄漏；
//	走直连（direct）的目标：用本机系统 DNS 解析（net.Dialer 默认行为）。
//
// Batch A（v4.21）：proxy 规则可指定节点（server: "sgun"），命中后
// 经该节点的独立连接池出站，与当前节点（active_server）互不影响；
// 指定节点连不上时故障转移到当前节点及其余节点。未指定 server 的
// 规则与旧版行为完全一致（走当前节点）。
package tunnel

import (
	"net"
	"strings"
)

// RouteDecision 一次分流决策：动作 + 指定节点 + 命中来源。
type RouteDecision struct {
	Action  string // "proxy" 或 "direct"
	Server  string // 规则指定的节点名；空 = 当前节点（仅 proxy 有意义）
	Pattern string // 命中的规则 pattern；默认动作时为空
	// Source 命中来源："rule"（显式域名/CIDR 规则）、"geosite"、
	// "geoip" 或 "default"。安卓 TUN 靠它区分：IP 目标反查出域名时
	// 只采信显式规则的决策，geo/default 仍按 IP 判（见安卓 netstack）。
	Source string
	// Bulk 规则 bulk: true 标记（v4.25）：命中流建流即预判
	// 大流、立即条带化。仅 proxy 动作有意义。
	Bulk bool
	// BulkHint Bulk 仅为预判 hint（安卓 TUN 反查域名，
	// v4.44）：预判大流但条带升级走延迟门；视频域名
	// hint 不置此位（立即条带）。规则决策恒 false。
	BulkHint bool
}

// Route 返回目标 host 的路由动作："proxy" 或 "direct"（兼容旧调用方）。
func (c *Config) Route(host string) string {
	return c.RouteDecision(host).Action
}

// RouteDecision 返回目标 host 的完整分流决策。
// host 可能是域名或 IP 字面量（不带方括号）。
// geosite:CN 规则：直接按域名查内置中国域名清单，不解析、不走 DoH，
// 不命中就落到下一条规则；geoip:CN 规则：IP 目标直接查内置 CN 段；域名目标
// 先用 DoH 解析（有缓存），DoH 失败/超时时该规则视为不匹配，落到下一条
// 规则/默认动作，绝不阻塞连接。
// hasVideoPin youtube 与 googlevideo 是否都已有指定节点规则。
// v4.33 审计 Batch3：此前子串匹配，*.notyoutube.com、
// youtube.evil.example 这类根本不覆盖视频域名的 pattern 也被
// 当成已指定，启动警告被误关。现按 pattern 实际匹配判定：
// 须命中视频域名本身或其典型子域，且为 proxy 指定节点规则
// （direct 规则不是 pin）。v4.36 外部审计第二轮：只指定其中
// 一个域名（如只有 googlevideo）时另一个仍跟当前节点，警告
// 不应被关——须两组探针都被覆盖才算已指定。注意这只影响
// 启动警告：bulk_pin_default 本身逐域名兜底（见 RouteDecision，
// 显式规则命中哪个域名就只覆盖哪个，未命中的视频域名仍走
// bulk_pin_default），不依赖本函数。
func (c *Config) hasVideoPin() bool {
	groups := [][]string{
		{"youtube.com", "www.youtube.com"},
		{"googlevideo.com", "rr1---sn.example.googlevideo.com"},
	}
	for _, probes := range groups {
		covered := false
		for _, r := range c.Rules {
			if r.Server == "" || r.Action == "direct" {
				continue
			}
			for _, probe := range probes {
				if matchPattern(r.Pattern, probe) {
					covered = true
				}
			}
		}
		if !covered {
			return false
		}
	}
	return true
}

// isBulkPinHost bulk_pin_default 覆盖的视频域名。
func isBulkPinHost(h string) bool {
	return matchPattern("*.youtube.com", h) || matchPattern("*.googlevideo.com", h)
}

func (c *Config) RouteDecision(host string) RouteDecision {
	// Batch 4：尾随点归一化——example.com. 与 example.com 是同一目标，
	// 不归一则绕过 *.example.com / geosite / geoip 全部规则落默认动作。
	h := NormalizeTargetHost(host)
	// v4.33 审计 Batch3：显式规则（包括 direct、geosite/geoip
	// 命中）优先于 bulk_pin_default。此前 bulk_pin 在规则循环
	// 之前判定，用户写了 *.youtube.com direct 或指定别的节点
	// 仍被 bulk_pin 覆盖。bulk_pin 只填补"没有任何规则命中"
	// 的空缺（仍覆盖 default_action，那是它 opt-in 的用途）。
	for _, r := range c.Rules {
		if cc, ok := parseGeoSitePattern(r.Pattern); ok {
			if c.matchGeoSite(cc, h) {
				return RouteDecision{Action: r.Action, Server: r.Server, Pattern: r.Pattern, Source: "geosite", Bulk: r.Bulk}
			}
			continue
		}
		if cc, ok := parseGeoIPPattern(r.Pattern); ok {
			if c.matchGeoIP(cc, h) {
				return RouteDecision{Action: r.Action, Server: r.Server, Pattern: r.Pattern, Source: "geoip", Bulk: r.Bulk}
			}
			continue
		}
		if matchPattern(r.Pattern, h) {
			return RouteDecision{Action: r.Action, Server: r.Server, Pattern: r.Pattern, Source: "rule", Bulk: r.Bulk}
		}
	}
	if c.BulkPinDefault != "" && isBulkPinHost(h) {
		return RouteDecision{Action: "proxy", Server: c.BulkPinDefault, Pattern: "bulk_pin_default", Source: "bulk-pin-default", Bulk: true}
	}
	return RouteDecision{Action: c.DefaultAction, Source: "default"}
}

// RuleNodeMapping 一条指定了节点的规则（控制台展示用）。
type RuleNodeMapping struct {
	Pattern string `json:"pattern"`
	Action  string `json:"action"`
	Server  string `json:"server"`
}

// RuleNodeMappings 返回全部指定了节点的规则（按配置顺序）。
func (c *Config) RuleNodeMappings() []RuleNodeMapping {
	out := []RuleNodeMapping{}
	for _, r := range c.Rules {
		if r.Server != "" {
			out = append(out, RuleNodeMapping{Pattern: r.Pattern, Action: r.Action, Server: r.Server})
		}
	}
	return out
}

// parseGeoSitePattern 解析 "geosite:CN" 形式的规则，返回国家代码（大写）。
// 不是 geosite 规则时返回 ok=false。
func parseGeoSitePattern(pattern string) (string, bool) {
	p := strings.ToLower(strings.TrimSpace(pattern))
	if !strings.HasPrefix(p, "geosite:") {
		return "", false
	}
	cc := strings.ToUpper(strings.TrimSpace(p[len("geosite:"):]))
	if cc == "" {
		return "", false
	}
	return cc, true
}

// matchGeoSite 判断域名是否属于指定国家的域名清单。
// 目前只内置了 CN 数据；其他国家无数据，一律视为不匹配。
// 直接按域名匹配，不解析、不走 DoH；IP 目标一律不匹配（GeoSite 只管域名）。
func (c *Config) matchGeoSite(cc, host string) bool {
	if cc != "CN" {
		return false
	}
	return MatchGeositeCN(host)
}

// parseGeoIPPattern 解析 "geoip:CN" 形式的规则，返回国家代码（大写）。
// 不是 geoip 规则时返回 ok=false。
func parseGeoIPPattern(pattern string) (string, bool) {
	p := strings.ToLower(strings.TrimSpace(pattern))
	if !strings.HasPrefix(p, "geoip:") {
		return "", false
	}
	cc := strings.ToUpper(strings.TrimSpace(p[len("geoip:"):]))
	if cc == "" {
		return "", false
	}
	return cc, true
}

// matchGeoIP 判断 host 是否属于指定国家的 IP 段。
// 目前只内置了 CN 数据；其他国家无数据，一律视为不匹配。
// 域名目标走 DoH 解析（缓存 5 分钟），DoH 失败返回 false（不阻塞）。
func (c *Config) matchGeoIP(cc, host string) bool {
	if cc != "CN" {
		return false
	}
	if ip := net.ParseIP(host); ip != nil {
		return IsCNIP(ip)
	}
	if c.geoip == nil {
		return false
	}
	ips, err := c.geoip.resolveIPs(host)
	if err != nil || len(ips) == 0 {
		return false
	}
	for _, ip := range ips {
		if IsCNIP(ip) {
			return true
		}
	}
	return false
}

// matchPattern 判断 pattern 是否匹配 host（域名比较不区分大小写）。
// pattern 形式：精确域名、"*.example.com"、".example.com"、CIDR。
func matchPattern(pattern, host string) bool {
	p := strings.TrimRight(strings.ToLower(strings.TrimSpace(pattern)), ".")
	h := NormalizeTargetHost(host)
	if p == "" {
		return false
	}
	// CIDR：只对 IP 目标生效
	if strings.Contains(p, "/") {
		_, ipnet, err := net.ParseCIDR(p)
		if err != nil {
			return false
		}
		ip := net.ParseIP(h)
		if ip == nil {
			return false
		}
		return ipnet.Contains(ip)
	}
	// "*.example.com"：匹配 example.com 本身及其子域名
	if strings.HasPrefix(p, "*.") {
		suffix := p[1:] // ".example.com"
		return h == suffix[1:] || strings.HasSuffix(h, suffix)
	}
	// ".example.com"：后缀匹配
	if strings.HasPrefix(p, ".") {
		return h == p[1:] || strings.HasSuffix(h, p)
	}
	// 精确匹配（域名或 IP 字面量）
	return h == p
}

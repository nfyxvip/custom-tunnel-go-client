// 自定义加密隧道 - Go 客户端：分流规则
// 规则按顺序匹配，第一条命中即生效；都不命中用 default_action。
// DNS 策略（用户确认）：
//
//	走隧道（proxy）的目标：域名原样发进隧道，由服务端解析，本地不解析，不泄漏；
//	走直连（direct）的目标：用本机系统 DNS 解析（net.Dialer 默认行为）。
package tunnel

import (
	"net"
	"strings"
)

// Route 返回目标 host 的路由动作："proxy" 或 "direct"。
// host 可能是域名或 IP 字面量（不带方括号）。
// geosite:CN 规则：直接按域名查内置中国域名清单，不解析、不走 DoH，
// 不命中就落到下一条规则；geoip:CN 规则：IP 目标直接查内置 CN 段；域名目标
// 先用 DoH 解析（有缓存），DoH 失败/超时时该规则视为不匹配，落到下一条
// 规则/默认动作，绝不阻塞连接。
func (c *Config) Route(host string) string {
	// Batch 4：尾随点归一化——example.com. 与 example.com 是同一目标，
	// 不归一则绕过 *.example.com / geosite / geoip 全部规则落默认动作。
	h := NormalizeTargetHost(host)
	for _, r := range c.Rules {
		if cc, ok := parseGeoSitePattern(r.Pattern); ok {
			if c.matchGeoSite(cc, h) {
				return r.Action
			}
			continue
		}
		if cc, ok := parseGeoIPPattern(r.Pattern); ok {
			if c.matchGeoIP(cc, h) {
				return r.Action
			}
			continue
		}
		if matchPattern(r.Pattern, h) {
			return r.Action
		}
	}
	return c.DefaultAction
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

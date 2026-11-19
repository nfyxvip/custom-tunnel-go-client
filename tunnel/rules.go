// 自定义加密隧道 - Go 客户端：分流规则
// 规则按顺序匹配，第一条命中即生效；都不命中用 default_action。
// DNS 策略（用户确认）：
//   走隧道（proxy）的目标：域名原样发进隧道，由服务端解析，本地不解析，不泄漏；
//   走直连（direct）的目标：用本机系统 DNS 解析（net.Dialer 默认行为）。
package tunnel

import (
	"net"
	"strings"
)

// Route 返回目标 host 的路由动作："proxy" 或 "direct"。
// host 可能是域名或 IP 字面量（不带方括号）。
func (c *Config) Route(host string) string {
	h := strings.ToLower(strings.TrimSpace(host))
	for _, r := range c.Rules {
		if matchPattern(r.Pattern, h) {
			return r.Action
		}
	}
	return c.DefaultAction
}

// matchPattern 判断 pattern 是否匹配 host（域名比较不区分大小写）。
// pattern 形式：精确域名、"*.example.com"、".example.com"、CIDR。
func matchPattern(pattern, host string) bool {
	p := strings.ToLower(strings.TrimSpace(pattern))
	h := strings.ToLower(strings.TrimSpace(host))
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

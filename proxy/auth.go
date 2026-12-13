// 自定义加密隧道 - Go 客户端：本地代理认证（中-21，opt-in）。
//
// 默认无认证（proxy_auth 未配置），行为与旧版一致：本机系统代理、
// 浏览器直连不受影响。配置 proxy_auth: "user:pass" 后：
//   - SOCKS5 要求用户名/密码认证（RFC 1929，方法 0x02）；
//   - HTTP 代理（CONNECT 与明文）要求 Proxy-Authorization: Basic，
//     缺失/错误回 407 + Proxy-Authenticate。
//
// 监听局域网地址时靠它挡住同网段主机的白用；凭据是明文 Basic，
// 只防顺手白用，不防局域网窃听——不要用重要密码。
package proxy

import (
	"crypto/subtle"
	"encoding/base64"
	"strings"

	"tunnel-client/tunnel"
)

// checkProxyCreds 校验一组凭据是否与配置一致（常量时间比对）。
// 未配置认证时恒为 true。
func checkProxyCreds(cfg *tunnel.Config, user, pass string) bool {
	wantUser, wantPass, ok := cfg.ProxyAuthCreds()
	if !ok {
		return true
	}
	// 两段都比完再合并结果，避免从耗时上泄漏是哪一段错。
	u := subtle.ConstantTimeCompare([]byte(user), []byte(wantUser))
	p := subtle.ConstantTimeCompare([]byte(pass), []byte(wantPass))
	return u == 1 && p == 1
}

// proxyAuthRequired 配置了 proxy_auth 时为 true。
func proxyAuthRequired(cfg *tunnel.Config) bool {
	_, _, ok := cfg.ProxyAuthCreds()
	return ok
}

// checkProxyAuthorization 校验 HTTP Proxy-Authorization 头值
// （"Basic base64(user:pass)"）。未配置认证时恒为 true。
func checkProxyAuthorization(cfg *tunnel.Config, headerVal string) bool {
	if !proxyAuthRequired(cfg) {
		return true
	}
	scheme, encoded, ok := strings.Cut(strings.TrimSpace(headerVal), " ")
	if !ok || !strings.EqualFold(scheme, "Basic") {
		return false
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
	if err != nil {
		return false
	}
	user, pass, ok := strings.Cut(string(raw), ":")
	if !ok {
		return false
	}
	return checkProxyCreds(cfg, user, pass)
}

// 自定义加密隧道 - Go 客户端：HTTP/HTTPS 代理
// 监听一个端口，同时处理两种请求：
//
//	CONNECT host:port   -> HTTPS：回 200 后双向转发原始字节
//	METHOD http://host[:port]/path ... -> 明文 HTTP：改写请求行为 origin-form 后发进隧道/直连
//
// 路由按分流规则决定（与 SOCKS5 相同）。
package proxy

import (
	"bufio"
	"fmt"
	"io"
	"log"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"tunnel-client/tunnel"
)

// dialStreamViaBulk 隧道建流入口（变量供测试断言 Bulk 标记
// 从路由决策传到建流；生产即 tunnel.DialStreamViaBulk）。
var dialStreamViaBulk = tunnel.DialStreamViaBulk

// ServeHTTPProxy 在 addr 上监听 HTTP 代理（accept 退避与 handler
// panic 恢复见 proxy/accept.go，中-22）。
func ServeHTTPProxy(cfg *tunnel.Config, addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	log.Printf("HTTP proxy listening on %s", addr)
	return serveAcceptLoop(ln, "http", func(c net.Conn) { handleHTTPProxy(cfg, c) })
}

// HTTP-1：头部读取上限——单行最多 8192 字节、最多 64 个头、
// 头部总共最多 32KB；读头部设 30 秒时限，防慢速占用 goroutine。
const (
	maxProxyHeaderLine  = 8192
	maxProxyHeaders     = 64
	maxProxyHeaderTotal = 32 * 1024
	proxyHeaderTimeout  = 30 * time.Second
)

// readProxyLine 读一行（不含换行），行超长时报错，不做无界分配。
func readProxyLine(br *bufio.Reader) (string, error) {
	var sb strings.Builder
	for {
		frag, err := br.ReadSlice('\n')
		sb.Write(frag)
		if sb.Len() > maxProxyHeaderLine {
			return "", fmt.Errorf("header line too long")
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		if err != nil {
			return "", err
		}
		return strings.TrimRight(sb.String(), "\r\n"), nil
	}
}

func handleHTTPProxy(cfg *tunnel.Config, c net.Conn) {
	defer c.Close()
	// 读头部阶段设时限；上游拨通、进转发前清掉（长连接不受限）。
	_ = c.SetReadDeadline(time.Now().Add(proxyHeaderTimeout))
	br := bufio.NewReader(c)
	// 请求行：METHOD SP TARGET SP VERSION
	line, err := readProxyLine(br)
	if err != nil {
		return
	}
	line = strings.TrimRight(line, "\r\n")
	parts := strings.SplitN(line, " ", 3)
	if len(parts) != 3 {
		return
	}
	method, target, version := parts[0], parts[1], parts[2]
	// Batch 4：请求行基本校验（方法 token、HTTP 版本），畸形直接断开，
	// 不把垃圾转发给上游。
	if !isValidMethodToken(method) || (version != "HTTP/1.1" && version != "HTTP/1.0") {
		_, _ = fmt.Fprintf(c, "HTTP/1.1 400 Bad Request\r\n\r\n")
		return
	}

	timeout := time.Duration(cfg.DialTimeoutSec) * time.Second

	// 先把请求头读完（到空行）再拨号：CONNECT 的残留头行会漏进隧道
	// 被目标当成请求正文、响应错位；明文分支也要先读头才能做认证
	// 校验（中-21），未认证的请求不该先触发上游拨号。
	// 数量与总大小都设上限（HTTP-1）。
	var headers []string
	headerTotal := 0
	proxyAuth := ""
	for {
		if len(headers) >= maxProxyHeaders || headerTotal > maxProxyHeaderTotal {
			return
		}
		l, err := readProxyLine(br)
		if err != nil {
			return
		}
		if l == "" {
			break
		}
		// Batch 4：拒绝 obs-fold 续行（行首空白）与无冒号的畸形头行，
		// 防请求走私式的头解析分歧。
		if l[0] == ' ' || l[0] == '\t' || !strings.Contains(l, ":") {
			_, _ = fmt.Fprintf(c, "HTTP/1.1 400 Bad Request\r\n\r\n")
			return
		}
		headerTotal += len(l)
		headers = append(headers, l)
		if name, val, ok := strings.Cut(l, ":"); ok && strings.EqualFold(strings.TrimSpace(name), "Proxy-Authorization") {
			proxyAuth = strings.TrimSpace(val)
		}
	}
	// 中-21：配置 proxy_auth 后 CONNECT 与明文都要求 Basic 凭据。
	if !checkProxyAuthorization(cfg, proxyAuth) {
		log.Printf("[http] %s auth rejected from %s", method, c.RemoteAddr()) // M-7：不记完整目标
		_, _ = fmt.Fprintf(c, "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"tunnel\"\r\nContent-Length: 0\r\n\r\n")
		return
	}

	// ---- HTTPS：CONNECT host:port ----
	if strings.EqualFold(method, "CONNECT") {
		host, portStr, err := net.SplitHostPort(target)
		if err != nil {
			return
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			_, _ = fmt.Fprintf(c, "HTTP/1.1 400 Bad Request\r\n\r\n")
			return
		}
		up, route, label, err := dialByRoute(cfg, host, port, timeout)
		tunnel.NoteDialResult(route, err == nil)
		if err != nil {
			log.Printf("[http] CONNECT %s via %s failed: %s", tunnel.TargetTag(host, port), label, tunnel.DialErrorCategory(err))
			_, _ = fmt.Fprintf(c, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
			return
		}
		defer up.Close()
		log.Printf("[http] CONNECT %s via %s", tunnel.TargetTag(host, port), label)
		if _, err := fmt.Fprintf(c, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			return
		}
		_ = c.SetReadDeadline(time.Time{})
		tunnel.Relay(&bufConn{Conn: c, br: br}, up)
		return
	}

	// ---- 明文 HTTP：TARGET 是绝对 URI，如 http://example.com:8080/path?q=1 ----
	u, err := url.Parse(target)
	// Batch 4：明文分支只接受 http:// 绝对 URI；https:// 绝对形式
	// （无 CONNECT）会把明文发到 443，必须拒绝而不是照常转发。
	if err != nil || u.Host == "" || !strings.EqualFold(u.Scheme, "http") {
		_, _ = fmt.Fprintf(c, "HTTP/1.1 400 Bad Request\r\n\r\n")
		return
	}
	host := u.Hostname()
	port := 80
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			_, _ = fmt.Fprintf(c, "HTTP/1.1 400 Bad Request\r\n\r\n")
			return
		}
		port = n
	}
	up, route, label, err := dialByRoute(cfg, host, port, timeout)
	tunnel.NoteDialResult(route, err == nil)
	if err != nil {
		log.Printf("[http] %s %s via %s failed: %s", method, tunnel.TargetTag(host, port), label, tunnel.DialErrorCategory(err))
		_, _ = fmt.Fprintf(c, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
		return
	}
	defer up.Close()
	// Batch 4：日志不记 host:port（浏览历史），只记方法+匿名标签+路由。
	log.Printf("[http] %s %s via %s", method, tunnel.TargetTag(host, port), label)

	// 改写请求行：绝对 URI -> origin-form（path + query），其余头原样转发。
	path := u.RequestURI()
	if path == "" {
		path = "/"
	}
	var sb strings.Builder
	sb.WriteString(method + " " + path + " " + version + "\r\n")
	for _, h := range stripHopByHopHeaders(headers) {
		sb.WriteString(h + "\r\n")
	}
	sb.WriteString("\r\n")
	if _, err := tunnel.WriteAll(up, []byte(sb.String())); err != nil {
		return
	}
	// 之后双向转发：请求体（br 里可能已缓冲一部分）-> 上游；响应 -> 浏览器
	_ = c.SetReadDeadline(time.Time{})
	tunnel.Relay(&bufConn{Conn: c, br: br}, up)
}

// hopByHopHeaders 逐跳头（RFC 9110 §7.6.1）：只对本跳连接有意义，
// 代理转发时必须剥离。Transfer-Encoding 不在此列：本代理是原始字节
// 转发、不解 chunk，剥掉会让源站无法解析请求体分块；TE 只声明
// trailers 接受能力，剥离无害。Upgrade 同理保留——剥掉会破坏
// WebSocket 等协议升级（且 Connection: Upgrade 一并保留时才成立，
// 见 stripHopByHopHeaders 的例外）。
var hopByHopHeaders = map[string]bool{
	"connection":          true,
	"proxy-connection":    true,
	"keep-alive":          true,
	"proxy-authorization": true, // L-21：代理凭据不能发给目标站
	"proxy-authenticate":  true,
	"te":                  true,
	"trailer":             true,
}

// stripHopByHopHeaders 剥离逐跳头，包括 Connection 头里点名的头
// （如 "Connection: X-Foo" 时 X-Foo 一并剥离）。例外：Connection
// 点名 Upgrade 且请求带 Upgrade 头时（WebSocket 握手），两者保留，
// 否则升级被破坏；其余 Connection 点名头照常剥离。
func stripHopByHopHeaders(headers []string) []string {
	named := map[string]bool{}
	hasUpgrade := false
	for _, h := range headers {
		name, val, ok := strings.Cut(h, ":")
		if !ok {
			continue
		}
		name = strings.ToLower(strings.TrimSpace(name))
		if name == "upgrade" {
			hasUpgrade = true
		}
		if name == "connection" || name == "proxy-connection" {
			for _, tok := range strings.Split(val, ",") {
				if tok = strings.ToLower(strings.TrimSpace(tok)); tok != "" {
					named[tok] = true
				}
			}
		}
	}
	keepUpgrade := hasUpgrade && named["upgrade"]
	out := headers[:0:0]
	for _, h := range headers {
		name, _, ok := strings.Cut(h, ":")
		if !ok {
			continue
		}
		name = strings.ToLower(strings.TrimSpace(name))
		if keepUpgrade && (name == "upgrade" || name == "connection") {
			out = append(out, h)
			continue
		}
		if hopByHopHeaders[name] || named[name] {
			continue
		}
		out = append(out, h)
	}
	return out
}

// isValidMethodToken 方法须为 RFC 9110 token（大写字母为主，容忍
// 常见扩展方法的连字符等字符）。
func isValidMethodToken(m string) bool {
	if m == "" || len(m) > 32 {
		return false
	}
	for i := 0; i < len(m); i++ {
		c := m[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' ||
			strings.ContainsRune("!#$%&'*+-.^_`|~", rune(c))) {
			return false
		}
	}
	return true
}

// dialByRoute 按分流规则拨号，返回上游连接与路由标签（Batch A：
// 标签含实际走的节点，如 "proxy node=sgun"；规则指定节点故障
// 转移时标注）。route 动作本身（proxy/direct）供计数用，另行返回。
// ipv6FallbackLogAt IPv6 直连回落日志限频（60 秒一条）。
var ipv6FallbackLogAt atomic.Int64

// dialIPv6LiteralFallback 纯 IPv6 字面量 + proxy 路由时直连
// 回落（v4.28）：服务端只出站 tcp4，隧道内注定失败，旧行为
// 直接 502（用户日志 POST ipv6-unsupported）。直连暴露本机
// 出口 IP，日志限频明示；ipv6_direct_fallback: false 可关。
func dialIPv6LiteralFallback(cfg *tunnel.Config, host string, port int, timeout time.Duration) (io.ReadWriteCloser, bool, error) {
	if !tunnel.IsIPv6Literal(host) || !cfg.IPv6DirectFallbackEnabled() {
		return nil, false, nil
	}
	// v4.31 审计修复：回落只服务公网 IPv6。回环/ULA/链路
	// 本地/组播目标拒绝（防网页借本地代理访问局域网与
	// 本机服务）；显式 direct 规则不经此路径、不受影响。
	if tunnel.IsNonPublicIPv6Literal(host) {
		return nil, true, fmt.Errorf("tunnel: non-public IPv6 literal %s rejected for direct fallback", tunnel.TargetTag(host, port))
	}
	if last := ipv6FallbackLogAt.Load(); last == 0 ||
		time.Since(time.Unix(0, last)) >= 60*time.Second {
		if ipv6FallbackLogAt.CompareAndSwap(last, time.Now().UnixNano()) {
			log.Printf("[proxy] IPv6 literal %s via direct fallback (tunnel is IPv4-only; set ipv6_direct_fallback: false to disable)",
				tunnel.TargetTag(host, port))
		}
	}
	c, err := cfg.DialDirect(host, port, timeout)
	return c, true, err
}

func dialByRoute(cfg *tunnel.Config, host string, port int, timeout time.Duration) (io.ReadWriteCloser, string, string, error) {
	dec := cfg.RouteDecision(host)
	if dec.Action != "direct" {
		if c, handled, err := dialIPv6LiteralFallback(cfg, host, port, timeout); handled {
			return c, "direct", "direct(ipv6-fallback)", err
		}
	}
	if dec.Action == "direct" {
		c, err := cfg.DialDirect(host, port, timeout)
		return c, dec.Action, "direct", err
	}
	tun, err := dialStreamViaBulk(cfg, dec.Server, host, port, dec.Bulk)
	if err != nil {
		return nil, dec.Action, routeLabel(dec, nil), err
	}
	return tun, dec.Action, routeLabel(dec, tun), nil
}

// routeLabel 生成日志用的路由标签：实际节点 + 规则指定节点
// （两者不同 = 发生了故障转移，明确标注）。
func routeLabel(dec tunnel.RouteDecision, conn io.ReadWriteCloser) string {
	if dec.Action == "direct" {
		return "direct"
	}
	node := tunnel.NodeNameOf(conn)
	label := "proxy"
	if node != "" {
		label += " node=" + node
	}
	if dec.Server != "" && node != "" && dec.Server != node {
		label += " (rule node " + dec.Server + ", failed over)"
	} else if dec.Server != "" && node == "" {
		label += " (rule node " + dec.Server + ")"
	}
	return label
}

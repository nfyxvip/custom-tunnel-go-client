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
	"time"

	"tunnel-client/tunnel"
)

// ServeHTTPProxy 在 addr 上监听 HTTP 代理。
func ServeHTTPProxy(cfg *tunnel.Config, addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	log.Printf("HTTP proxy listening on %s", addr)
	for {
		c, err := ln.Accept()
		if err != nil {
			log.Printf("http accept error: %v", err)
			continue
		}
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.SetNoDelay(true)
		}
		go handleHTTPProxy(cfg, c)
	}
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

	timeout := time.Duration(cfg.DialTimeoutSec) * time.Second

	// ---- HTTPS：CONNECT host:port ----
	if strings.EqualFold(method, "CONNECT") {
		// 必须先把 CONNECT 的请求头读完（到空行），否则残留的头行会漏进隧道，
		// 被目标当成请求正文，响应就错位了。
		for count := 0; ; count++ {
			if count >= maxProxyHeaders {
				return
			}
			l, err := readProxyLine(br)
			if err != nil {
				return
			}
			if l == "" {
				break
			}
		}
		host, portStr, err := net.SplitHostPort(target)
		if err != nil {
			return
		}
		port, err := strconv.Atoi(portStr)
		if err != nil {
			return
		}
		up, route, err := dialByRoute(cfg, host, port, timeout)
		if err != nil {
			log.Printf("[http] CONNECT %s:%d via %s failed: %v", host, port, route, err)
			_, _ = fmt.Fprintf(c, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
			return
		}
		defer up.Close()
		log.Printf("[http] CONNECT %s:%d via %s", host, port, route)
		if _, err := fmt.Fprintf(c, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			return
		}
		_ = c.SetReadDeadline(time.Time{})
		tunnel.Relay(&bufConn{Conn: c, br: br}, up)
		return
	}

	// ---- 明文 HTTP：TARGET 是绝对 URI，如 http://example.com:8080/path?q=1 ----
	u, err := url.Parse(target)
	if err != nil || u.Host == "" {
		_, _ = fmt.Fprintf(c, "HTTP/1.1 400 Bad Request\r\n\r\n")
		return
	}
	host := u.Hostname()
	port := 80
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err == nil {
			port = n
		}
	} else if strings.EqualFold(u.Scheme, "https") {
		port = 443
	}
	up, route, err := dialByRoute(cfg, host, port, timeout)
	if err != nil {
		log.Printf("[http] %s %s:%d via %s failed: %v", method, host, port, route, err)
		_, _ = fmt.Fprintf(c, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
		return
	}
	defer up.Close()
	// M-7（v4.12）：日志只记方法与 host:port，不记完整请求目标（含查询串）。
	log.Printf("[http] %s %s:%d via %s", method, host, port, route)

	// 读完请求头（数量与总大小都设上限，见 HTTP-1）。
	var headers []string
	headerTotal := 0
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
		headerTotal += len(l)
		headers = append(headers, l)
	}
	// 改写请求行：绝对 URI -> origin-form（path + query），其余头原样转发。
	path := u.RequestURI()
	if path == "" {
		path = "/"
	}
	var sb strings.Builder
	sb.WriteString(method + " " + path + " " + version + "\r\n")
	for _, h := range headers {
		// Proxy-Connection 不是标准头，去掉；Proxy-Authorization 也去掉（L-21）：
		// 明文 HTTP 分支不能把浏览器填的代理凭据原样发给目标站。
		if strings.HasPrefix(strings.ToLower(h), "proxy-connection:") {
			continue
		}
		if strings.HasPrefix(strings.ToLower(h), "proxy-authorization:") {
			continue
		}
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

// dialByRoute 按分流规则拨号，返回上游连接与路由动作。
func dialByRoute(cfg *tunnel.Config, host string, port int, timeout time.Duration) (io.ReadWriteCloser, string, error) {
	route := cfg.Route(host)
	if route == "direct" {
		c, err := tunnel.DialDirect(host, port, timeout)
		return c, route, err
	}
	tun, err := tunnel.DialStream(cfg, host, port)
	if err != nil {
		return nil, route, err
	}
	return tun, route, nil
}

// 自定义加密隧道 - Go 客户端：SOCKS5 代理
// 只支持 CONNECT。认证默认无；配置 proxy_auth 后要求用户名/密码
// （RFC 1929，见 proxy/auth.go）。目标可能是域名或 IP；
// 路由按分流规则决定：proxy 走隧道（域名原样发给服务端解析，本地不解析），
// direct 走本机直连（系统 DNS）。
package proxy

import (
	"bufio"
	"encoding/binary"
	"io"
	"log"
	"net"
	"time"

	"tunnel-client/tunnel"
)

// ServeSOCKS5 在 addr 上监听 SOCKS5。每个连接一个 goroutine
// （accept 退避与 handler panic 恢复见 proxy/accept.go，中-22）。
func ServeSOCKS5(cfg *tunnel.Config, addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	log.Printf("SOCKS5 listening on %s", addr)
	return serveAcceptLoop(ln, "socks", func(c net.Conn) { handleSOCKS5(cfg, c) })
}

func handleSOCKS5(cfg *tunnel.Config, c net.Conn) {
	defer c.Close()
	// HTTP-1 同理：握手阶段设 30 秒读时限，进转发前清掉。
	_ = c.SetReadDeadline(time.Now().Add(proxyHeaderTimeout))
	br := bufio.NewReader(c)
	// 问候：VER(5) NMETHODS 方法列表
	var hdr [2]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return
	}
	if hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	if proxyAuthRequired(cfg) {
		// 中-21：配置了 proxy_auth 时只接受用户名/密码方法（0x02）。
		offered := false
		for _, m := range methods {
			if m == 0x02 {
				offered = true
				break
			}
		}
		if !offered {
			_, _ = c.Write([]byte{0x05, 0xFF}) // 无可接受的方法
			return
		}
		if _, err := c.Write([]byte{0x05, 0x02}); err != nil {
			return
		}
		if !socks5Auth(cfg, c, br) {
			return
		}
	} else {
		// 无需认证（默认，与旧行为一致）
		if _, err := c.Write([]byte{0x05, 0x00}); err != nil {
			return
		}
	}
	// 请求：VER CMD RSV ATYP 地址 端口
	var req [4]byte
	if _, err := io.ReadFull(br, req[:]); err != nil {
		return
	}
	if req[0] != 0x05 || req[1] != 0x01 { // 只支持 CONNECT
		_, _ = c.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	var host string
	switch req[3] {
	case 0x01: // IPv4
		var b [4]byte
		if _, err := io.ReadFull(br, b[:]); err != nil {
			return
		}
		host = net.IP(b[:]).String()
	case 0x03: // 域名
		var l [1]byte
		if _, err := io.ReadFull(br, l[:]); err != nil {
			return
		}
		name := make([]byte, int(l[0]))
		if _, err := io.ReadFull(br, name); err != nil {
			return
		}
		host = string(name)
	case 0x04: // IPv6
		var b [16]byte
		if _, err := io.ReadFull(br, b[:]); err != nil {
			return
		}
		host = net.IP(b[:]).String()
	default:
		_, _ = c.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	var portb [2]byte
	if _, err := io.ReadFull(br, portb[:]); err != nil {
		return
	}
	port := int(binary.BigEndian.Uint16(portb[:]))

	dec := cfg.RouteDecision(host)
	route := dec.Action
	timeout := time.Duration(cfg.DialTimeoutSec) * time.Second
	var target io.ReadWriteCloser
	if route == "direct" {
		tc, err := cfg.DialDirect(host, port, timeout)
		tunnel.NoteDialResult(route, err == nil)
		if err != nil {
			log.Printf("[socks] %s direct failed: %s", tunnel.TargetTag(host, port), tunnel.DialErrorCategory(err))
			_, _ = c.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return
		}
		target = tc
	} else if fc, handled, ferr := dialIPv6LiteralFallback(cfg, host, port, timeout); handled {
		tunnel.NoteDialResult("direct", ferr == nil)
		if ferr != nil {
			log.Printf("[socks] %s direct(ipv6-fallback) failed: %s", tunnel.TargetTag(host, port), tunnel.DialErrorCategory(ferr))
			_, _ = c.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return
		}
		target = fc
		route = "direct"
	} else {
		tun, err := dialStreamViaBulk(cfg, dec.Server, host, port, dec.Bulk)
		tunnel.NoteDialResult(route, err == nil)
		if err != nil {
			log.Printf("[socks] %s proxy failed: %s", tunnel.TargetTag(host, port), tunnel.DialErrorCategory(err))
			_, _ = c.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return
		}
		target = tun
	}
	log.Printf("[socks] %s via %s", tunnel.TargetTag(host, port), routeLabel(dec, target)) // Batch 4：不记 host:port；Batch A：标注实际节点
	// 成功回复：VER REP RSV ATYP BND.ADDR BND.PORT
	if _, err := c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		_ = target.Close()
		return
	}
	// 转发：br 里可能已缓冲了浏览器后续数据，用它做读源
	_ = c.SetReadDeadline(time.Time{})
	tunnel.Relay(&bufConn{Conn: c, br: br}, target)
}

// socks5Auth 做 RFC 1929 用户名/密码子协商：VER(1) ULEN UNAME
// PLEN PASSWD，回复 VER(1) STATUS（0 成功、1 失败）。
func socks5Auth(cfg *tunnel.Config, c net.Conn, br *bufio.Reader) bool {
	var hdr [2]byte // VER, ULEN
	if _, err := io.ReadFull(br, hdr[:]); err != nil || hdr[0] != 0x01 {
		return false
	}
	user := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(br, user); err != nil {
		return false
	}
	var plen [1]byte
	if _, err := io.ReadFull(br, plen[:]); err != nil {
		return false
	}
	pass := make([]byte, int(plen[0]))
	if _, err := io.ReadFull(br, pass); err != nil {
		return false
	}
	if !checkProxyCreds(cfg, string(user), string(pass)) {
		log.Printf("[socks] auth failed from %s", c.RemoteAddr()) // Batch 4：不记用户名
		_, _ = c.Write([]byte{0x01, 0x01})
		return false
	}
	if _, err := c.Write([]byte{0x01, 0x00}); err != nil {
		return false
	}
	return true
}

// bufConn 把 net.Conn 和已读入的 bufio.Reader 拼成一个连接，
// 转发时先把 Reader 里缓冲的数据发出去，再读底层连接。
type bufConn struct {
	net.Conn
	br *bufio.Reader
}

func (b *bufConn) Read(p []byte) (int, error) { return b.br.Read(p) }

// CloseWrite 透传底层连接的半关闭（half-close pilot）：Relay 靠它
// 把上游 EOF 传播给本地应用（应用见 EOF 但仍可发送）。底层不
// 支持半关闭时返回错误，Relay 据此回落双关旧行为。注意 br 里
// 已缓冲的未读数据不影响写方向半关闭。
func (b *bufConn) CloseWrite() error {
	cw, ok := b.Conn.(interface{ CloseWrite() error })
	if !ok {
		return io.ErrClosedPipe
	}
	return cw.CloseWrite()
}

var _ io.ReadWriteCloser = (*bufConn)(nil)

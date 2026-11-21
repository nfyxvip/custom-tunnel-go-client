// 自定义加密隧道 - Go 客户端：SOCKS5 代理
// 只支持 CONNECT（无认证）。目标可能是域名或 IP；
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

// ServeSOCKS5 在 addr 上监听 SOCKS5。每个连接一个 goroutine。
func ServeSOCKS5(cfg *tunnel.Config, addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	log.Printf("SOCKS5 listening on %s", addr)
	for {
		c, err := ln.Accept()
		if err != nil {
			log.Printf("socks accept error: %v", err)
			continue
		}
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.SetNoDelay(true)
		}
		go handleSOCKS5(cfg, c)
	}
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
	// 无需认证
	if _, err := c.Write([]byte{0x05, 0x00}); err != nil {
		return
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

	route := cfg.Route(host)
	timeout := time.Duration(cfg.DialTimeoutSec) * time.Second
	var target io.ReadWriteCloser
	if route == "direct" {
		tc, err := tunnel.DialDirect(host, port, timeout)
		if err != nil {
			log.Printf("[socks] %s:%d direct failed: %v", host, port, err)
			_, _ = c.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return
		}
		target = tc
	} else {
		tun, err := tunnel.DialStream(cfg, host, port)
		if err != nil {
			log.Printf("[socks] %s:%d proxy failed: %v", host, port, err)
			_, _ = c.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return
		}
		target = tun
	}
	log.Printf("[socks] %s:%d via %s", host, port, route)
	// 成功回复：VER REP RSV ATYP BND.ADDR BND.PORT
	if _, err := c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		_ = target.Close()
		return
	}
	// 转发：br 里可能已缓冲了浏览器后续数据，用它做读源
	_ = c.SetReadDeadline(time.Time{})
	tunnel.Relay(&bufConn{Conn: c, br: br}, target)
}

// bufConn 把 net.Conn 和已读入的 bufio.Reader 拼成一个连接，
// 转发时先把 Reader 里缓冲的数据发出去，再读底层连接。
type bufConn struct {
	net.Conn
	br *bufio.Reader
}

func (b *bufConn) Read(p []byte) (int, error) { return b.br.Read(p) }

var _ io.ReadWriteCloser = (*bufConn)(nil)

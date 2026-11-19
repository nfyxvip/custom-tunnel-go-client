// 自定义加密隧道 - Go 客户端：隧道连接
// DialTunnel 建立一条到目标的隧道连接：TLS -> 认证 -> 等 READY。
// 返回的 TunnelConn 实现 io.ReadWriteCloser：Write 把数据打包成帧发走，
// Read 返回解密后的载荷。背压靠阻塞写天然实现：对端慢，写就堵住，
// 快的一方随即停下来，内存不会无限增长（PHP 版曾因此爆内存）。
package tunnel

import (
	"bufio"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"time"
)

// TunnelConn 一条已建立的隧道连接。
type TunnelConn struct {
	conn   net.Conn
	br     *bufio.Reader
	keyC2S []byte // 客户端->服务端
	keyS2C []byte // 服务端->客户端
	pending []byte // 上一帧解密后还没读完的载荷
	Host   string
	Port   int
}

// DialTunnel 拨通隧道。host 可以是域名或 IP 字面量（不带方括号）。
// 域名原样发给服务端解析，本地不解析（防 DNS 泄漏）。
func DialTunnel(cfg *Config, host string, port int) (*TunnelConn, error) {
	tlsCfg, err := cfg.TLSConfig()
	if err != nil {
		return nil, err
	}
	d := &net.Dialer{Timeout: time.Duration(cfg.DialTimeoutSec) * time.Second}
	raw, err := d.Dial("tcp", net.JoinHostPort(cfg.ServerHost, strconv.Itoa(cfg.ServerPort)))
	if err != nil {
		return nil, fmt.Errorf("tcp connect: %w", err)
	}
	if tc, ok := raw.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(30 * time.Second)
	}
	conn := tls.Client(raw, tlsCfg)
	deadline := time.Now().Add(time.Duration(cfg.SetupTimeoutSec) * time.Second)
	_ = conn.SetDeadline(deadline)
	if err := conn.Handshake(); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("tls handshake: %w", err)
	}
	packet, c2s, s2c, err := BuildAuthPacket(cfg.PSK(), host, port)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	if _, err := WriteAll(conn, packet); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("send auth: %w", err)
	}
	br := bufio.NewReader(conn)
	payload, err := ReadDataFrame(br, s2c)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("read READY: %w", err)
	}
	if string(payload) == "ERROR" {
		_ = conn.Close()
		return nil, errors.New("server: target connect failed")
	}
	if string(payload) != "READY" {
		_ = conn.Close()
		return nil, fmt.Errorf("server: unexpected reply %q", payload)
	}
	// 建连完成：清掉时限，进转发阶段
	_ = conn.SetDeadline(time.Time{})
	return &TunnelConn{conn: conn, br: br, keyC2S: c2s, keyS2C: s2c, Host: host, Port: port}, nil
}

// Read 返回解密后的载荷。上一帧没读完时先返回剩余部分。
func (t *TunnelConn) Read(p []byte) (int, error) {
	for len(t.pending) == 0 {
		payload, err := ReadDataFrame(t.br, t.keyS2C)
		if err != nil {
			return 0, err
		}
		if len(payload) == 0 {
			continue
		}
		t.pending = payload
	}
	n := copy(p, t.pending)
	t.pending = t.pending[n:]
	return n, nil
}

// Write 把数据分片打包成帧发往服务端。
func (t *TunnelConn) Write(p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		n := len(p)
		if n > RelayChunk {
			n = RelayChunk
		}
		fr, err := BuildDataFrame(t.keyC2S, p[:n])
		if err != nil {
			return total, err
		}
		if _, err := WriteAll(t.conn, fr); err != nil {
			return total, err
		}
		total += n
		p = p[n:]
	}
	return total, nil
}

func (t *TunnelConn) Close() error { return t.conn.Close() }

// LocalAddr / RemoteAddr 供日志与调试用。
func (t *TunnelConn) LocalAddr() net.Addr  { return t.conn.LocalAddr() }
func (t *TunnelConn) RemoteAddr() net.Addr { return t.conn.RemoteAddr() }

// DialDirect 直连目标（走本机系统 DNS 解析域名）。
func DialDirect(host string, port int, timeout time.Duration) (net.Conn, error) {
	d := &net.Dialer{Timeout: timeout}
	c, err := d.Dial("tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return nil, err
	}
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	return c, nil
}

// Relay 双向转发 a <-> b（任意一侧是原始连接或隧道连接）。
// 每方向一个 goroutine + 32KB 缓冲；写阻塞即背压，内存有界。
// 一方向结束就关闭两端，另一方向随即退出。
func Relay(a, b io.ReadWriteCloser) {
	done := make(chan struct{}, 2)
	copyOne := func(dst io.Writer, src io.Reader) {
		_, _ = io.Copy(dst, src)
		done <- struct{}{}
	}
	go copyOne(a, b)
	go copyOne(b, a)
	<-done
	_ = a.Close()
	_ = b.Close()
	<-done
}

var _ io.ReadWriteCloser = (*TunnelConn)(nil)

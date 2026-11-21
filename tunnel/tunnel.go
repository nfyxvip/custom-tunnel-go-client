// 自定义加密隧道 - Go 客户端：隧道连接
// DialTunnel 建立一条到目标的隧道连接：TLS -> 认证 -> 等 READY。
// 返回的 TunnelConn 实现 io.ReadWriteCloser：Write 把数据打包成帧发走，
// Read 返回解密后的载荷。背压靠阻塞写天然实现：对端慢，写就堵住，
// 快的一方随即停下来，内存不会无限增长（PHP 版曾因此爆内存）。
package tunnel

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"time"

	utls "github.com/refraction-networking/utls"
)

// TunnelConn 一条已建立的隧道连接。
type TunnelConn struct {
	conn    net.Conn
	br      *bufio.Reader
	keyC2S  []byte // 客户端->服务端
	keyS2C  []byte // 服务端->客户端
	pending []byte // 上一帧解密后还没读完的载荷
	Host    string
	Port    int
}

// ErrTargetConnectFailed 服务端回 ERROR：节点通了，但目标连不上。
// 这是目标的问题，不是节点的问题，DialTunnel 遇到它不做故障转移。
var ErrTargetConnectFailed = errors.New("server: target connect failed")

// DialTunnel 拨通隧道（协议 v2）：uTLS 外层（模仿 Chrome ClientHello）-> 认证
// （X25519 临时密钥交换，前向保密）-> 等 READY。
// 多服务器时带基础故障转移：先试当前节点，连不上（TCP/TLS/认证失败）就按
// 列表顺序试下一个节点；都连不上才报错。目标连接失败（ErrTargetConnectFailed）
// 不转移——节点是通的，换节点也没用。故障转移关掉时（bench 压测）只试当前节点。
// 返回的 TunnelConn 实现 io.ReadWriteCloser：Write 把数据打包成帧发走，
// Read 返回解密后的载荷。背压靠阻塞写天然实现：对端慢，写就堵住，
// 快的一方随即停下来，内存不会无限增长（PHP 版曾因此爆内存）。
func DialTunnel(cfg *Config, host string, port int) (*TunnelConn, error) {
	servers := cfg.ServersSnapshot()
	if !cfg.FailoverEnabled() || len(servers) <= 1 {
		return dialTunnelServer(cfg, servers[0], host, port)
	}
	var lastErr error
	for _, srv := range servers {
		tun, err := dialTunnelServer(cfg, srv, host, port)
		if err == nil {
			return tun, nil
		}
		if errors.Is(err, ErrTargetConnectFailed) {
			return nil, err
		}
		lastErr = err
	}
	return nil, lastErr
}

// dialTunnelServer 对指定节点拨通一条隧道（DialTunnel 的单节点实现）。
func dialTunnelServer(cfg *Config, srv *Server, host string, port int) (*TunnelConn, error) {
	tlsCfg, err := srv.tlsConfig(cfg.VerifyPeer)
	if err != nil {
		return nil, err
	}
	d := &net.Dialer{Timeout: time.Duration(cfg.DialTimeoutSec) * time.Second}
	raw, err := d.Dial("tcp", net.JoinHostPort(srv.Host, strconv.Itoa(srv.Port)))
	if err != nil {
		return nil, fmt.Errorf("tcp connect: %w", err)
	}
	if tc, ok := raw.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(30 * time.Second)
	}
	// 外层 TLS 用 uTLS，ClientHello 模仿 Chrome（HelloChrome_Auto），
	// 证书校验行为与原来一致（verify_peer / ca_file 在 TLSConfig 里）。
	conn := utls.UClient(raw, tlsCfg, utls.HelloChrome_Auto)
	deadline := time.Now().Add(time.Duration(cfg.SetupTimeoutSec) * time.Second)
	_ = conn.SetDeadline(deadline)
	if err := conn.Handshake(); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("tls handshake: %w", err)
	}
	packet, authKey, cPriv, salt, err := BuildAuthPacket(srv.psk, srv.KeyID, host, port, 0)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	// CRY-1：认证密钥只用于解密 READY，派生完会话密钥即清。
	defer zeroBytes(authKey)
	if _, err := WriteAll(conn, packet); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("send auth: %w", err)
	}
	br := bufio.NewReader(conn)
	// 第一帧（READY 或 ERROR）用认证密钥解密——客户端还没算出会话密钥。
	payload, err := ReadDataFrame(br, authKey)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("read READY: %w", err)
	}
	if string(payload) == "ERROR" {
		_ = conn.Close()
		return nil, ErrTargetConnectFailed
	}
	sPub, _, err := ParseReady(payload)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("server: unexpected reply %q", payload)
	}
	// 前向保密：用临时私钥 + 服务端临时公钥算共享秘密，派生会话密钥，然后丢掉临时私钥。
	shared, err := ecdhShared(cPriv, sPub)
	cPriv = nil // 临时私钥已用完，立即丢弃
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("ecdh: %w", err)
	}
	c2s, s2c := deriveSessionKeys(shared, srv.psk, salt)
	zeroBytes(shared) // CRY-1：共享秘密已派生进会话密钥，用完即清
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

// SetDeadline 设置底层连接的读写时限（控制台测连通性时防卡住）。
func (t *TunnelConn) SetDeadline(d time.Time) error { return t.conn.SetDeadline(d) }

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

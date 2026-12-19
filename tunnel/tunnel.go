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
	"log"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// TunnelConn 一条已建立的隧道连接。
type TunnelConn struct {
	conn   net.Conn
	br     *bufio.Reader
	keyMu  sync.RWMutex // 保护 keyC2S/keyS2C：Close 清零时与读写帧并发（M-24）
	keyC2S []byte       // 客户端->服务端
	keyS2C []byte       // 服务端->客户端
	// Batch 4：AEAD codec 缓存（每方向一个，懒建）。旧实现每帧拷贝
	// 密钥 + 新建 AEAD；现在帧热路径零拷贝。Close 时摘除引用，
	// 在途帧持有自己的引用正常完成，不与密钥清零竞态。
	codecC2S atomic.Pointer[frameCodec]
	codecS2C atomic.Pointer[frameCodec]
	proto    int    // 帧协议版本：单连接回落恒 0（v2 无 AAD 帧）；复用连接的 tc 记 READY 的 3/4，帧格式以 MuxConn.proto 为准
	pending  []byte // 上一帧解密后还没读完的载荷
	// 坏帧降级计数（只由 Read 的调用方 goroutine 访问，与 pending 同理）：
	// 连续坏帧数与上次坏帧日志时刻，好帧清零。
	badFrames  int
	lastBadLog time.Time
	Host       string
	Port       int
	// ServerName 本连接实际走的节点名（Batch A，日志/控制台用）。
	ServerName string
	cfg        *Config // Batch B 节点质量钩子（可为 nil）
}

// NodeName 返回本连接实际走的节点名。
func (t *TunnelConn) NodeName() string { return t.ServerName }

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
	host = NormalizeTargetHost(host)
	if err := validateTargetPort(port); err != nil {
		return nil, err
	}
	if IsIPv6Literal(host) {
		stats.ipv6Rejected.Add(1)
		return nil, ErrIPv6TargetUnsupported
	}
	servers := cfg.ServersSnapshot()
	// L-22：取首节点前判空（Config 被绕开 LoadConfig 手工构造且列表为空时
	// 直接取 [0] 会 panic），返回明确错误。
	if len(servers) == 0 {
		return nil, errors.New("tunnel: no servers configured")
	}
	if !cfg.FailoverEnabled() || len(servers) <= 1 {
		return dialTunnelServer(cfg, servers[0], host, port)
	}
	return dialTunnelOrder(cfg, servers, host, port)
}

// dialTunnelOrder 按给定顺序逐个节点试 v2 单连接（Batch A 规则
// 节点故障转移用）：目标连接失败立即返回（节点是通的，换节点
// 没用）；节点级失败标记 down 并试下一个；成功清 down 标记。
func dialTunnelOrder(cfg *Config, servers []*Server, host string, port int) (*TunnelConn, error) {
	if len(servers) == 0 {
		return nil, errors.New("tunnel: no servers configured")
	}
	var lastErr error
	for i, srv := range servers {
		tun, err := dialTunnelServer(cfg, srv, host, port)
		if err == nil {
			cfg.markNodeUp(srv.Name)
			return tun, nil
		}
		if errors.Is(err, ErrTargetConnectFailed) {
			return nil, err
		}
		cfg.markNodeDown(srv.Name, err)
		// M-26：跨节点故障转移记一条日志（含节点名）。
		if i+1 < len(servers) {
			log.Printf("tunnel: node %s failed (%v), trying next node %s", srv.Name, err, servers[i+1].Name)
		}
		lastErr = err
	}
	return nil, lastErr
}

// dialTunnelServer 对指定节点拨通一条隧道（DialTunnel 的单节点实现）。
// Batch B：记录节点质量（拨号成败/握手耗时；目标连不上不算节点失败）。
func dialTunnelServer(cfg *Config, srv *Server, host string, port int) (*TunnelConn, error) {
	start := time.Now()
	tun, err := dialTunnelServerInner(cfg, srv, host, port)
	if err == nil {
		cfg.noteNodeDialResult(srv.Name, true, time.Since(start), nil)
	} else if !errors.Is(err, ErrTargetConnectFailed) {
		cfg.noteNodeDialResult(srv.Name, false, 0, err)
	}
	return tun, err
}

func dialTunnelServerInner(cfg *Config, srv *Server, host string, port int) (*TunnelConn, error) {
	sni, err := cfg.sniName(srv)
	if err != nil {
		return nil, err
	}
	tlsCfg, err := srv.tlsConfig(cfg.VerifyPeer, sni)
	if err != nil {
		return nil, err
	}
	raw, err := dialNodeTCP(cfg, srv, time.Duration(cfg.DialTimeoutSec)*time.Second)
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
	conn, err := newUTLSConn(raw, tlsCfg, cfg.alpnH2())
	if err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("utls spec: %w", err)
	}
	deadline := time.Now().Add(time.Duration(cfg.SetupTimeoutSec) * time.Second)
	_ = conn.SetDeadline(deadline)
	if err := conn.Handshake(); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("tls handshake: %w", err)
	}
	// 单连接回落认证：proto=0（纯 v2，带 host/port），不要发 proto=4。
	// 根因教训：曾假设服务端见到 proto=4+host/port 就走单连接 AAD 模式，
	// 但未升级的服务端把 proto=4 无条件当复用连接处理——首帧按复用帧
	// 格式解读、解密必失败（每条连接一个坏帧），等满超时后重试成风暴。
	// proto=0 是已验证可用的 v2 路径，与新旧服务端都兼容；代价只是回落
	// 连接没有 AAD（复用主路径仍是 proto=4，不受影响）。服务端单连接
	// v4 实现落地后如需恢复 AAD，须先确认所有节点都已升级再改这里。
	packet, authKey, cPriv, salt, err := BuildAuthPacket(srv.psk, srv.KeyID, host, port, 0)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	// CRY-1：认证密钥只用于解密 READY，派生完会话密钥即清。
	defer zeroBytes(authKey)
	// key-zero pilot：临时私钥在 ecdhShared 里消费清零；若握手
	// 在此之前失败（READY 读不到/绑定校验不过），靠这行兜底清。
	// salt 是明文发送的（非秘密），用完一并清掉副本。
	defer zeroBytes(cPriv)
	defer zeroBytes(salt)
	if _, err := WriteAll(conn, packet); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("send auth: %w", err)
	}
	br := bufio.NewReader(conn)
	// 第一帧（READY 或 ERROR）用认证密钥解密——客户端还没算出会话密钥。
	// v4 服务端可能用 AAD 加密它，v3/v2 服务端不用——readFirstFrame 两种都试。
	payload, err := readFirstFrame(br, authKey)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("read READY: %w", err)
	}
	if string(payload) == "ERROR" {
		_ = conn.Close()
		return nil, ErrTargetConnectFailed
	}
	sPub, readyProto, readySalt, readyKeyID, err := ParseReady(payload)
	defer zeroBytes(payload)
	defer zeroBytes(readySalt)
	defer zeroBytes(sPub)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("server: unexpected reply %q", payload)
	}
	// M-17：READY 回显的 salt/key_id 须与发送的认证一致（proto 4 强制，proto 3 有则校验；v2 忽略）。
	if err := validateReadyBinding(readyProto, readySalt, readyKeyID, srv.KeyID, salt); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("ready binding: %w", err)
	}
	// 前向保密：用临时私钥 + 服务端临时公钥算共享秘密，派生会话密钥，然后丢掉临时私钥。
	shared, err := ecdhShared(cPriv, sPub)
	// cPriv 已被 ecdhShared 消费清零（key-zero pilot）。
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("ecdh: %w", err)
	}
	c2s, s2c := deriveSessionKeys(shared, srv.psk, salt)
	zeroBytes(shared) // CRY-1：共享秘密已派生进会话密钥，用完即清
	// 建连完成：清掉时限，进转发阶段
	_ = conn.SetDeadline(time.Time{})
	// 帧格式只跟随本端发出的认证 proto（0），不被 READY 单方面升级：
	// 我们没发 proto=4，服务端回 READY proto:4 也不走 AAD 单连接帧
	// （它若真按复用帧/AAD 帧发数据，本端按 v2 帧读会解密失败并走
	// 坏帧降级——但守约的服务端对 proto=0 认证只会回 v2 帧）。
	// TunnelConn.proto 恒为 0，Read/Write 恒走无 AAD 的 v2 帧，与上面
	// 发出的认证保持一致。READY 的 salt/key_id 绑定校验（M-17）仍按
	// 服务端声称的 proto 从严执行，见 validateReadyBinding 调用处。
	if readyProto == 4 {
		log.Printf("tunnel: server %s replied READY proto=4 to proto=0 single-conn auth, staying on plain v2 frames", srv.Name)
	}
	return &TunnelConn{conn: conn, br: br, keyC2S: c2s, keyS2C: s2c, proto: 0, Host: host, Port: port, ServerName: srv.Name, cfg: cfg}, nil
}

// c2sCodec/s2cCodec 返回本连接缓存的帧 codec（懒建，Batch 4）。
// 手工构造的 TunnelConn（测试只填 keyC2S/keyS2C）同样可用；
// Close 已清零密钥时返回错误。建 codec 与 Close 清零同持 keyMu 写锁，
// 不会读到清了一半的密钥。
func (t *TunnelConn) c2sCodec() (*frameCodec, error) {
	if c := t.codecC2S.Load(); c != nil {
		return c, nil
	}
	t.keyMu.Lock()
	defer t.keyMu.Unlock()
	if c := t.codecC2S.Load(); c != nil {
		return c, nil
	}
	if len(t.keyC2S) == 0 {
		return nil, errors.New("tunnel: connection closed")
	}
	c, err := newFrameCodec(t.keyC2S)
	if err != nil {
		return nil, err
	}
	t.codecC2S.Store(c)
	return c, nil
}

func (t *TunnelConn) s2cCodec() (*frameCodec, error) {
	if c := t.codecS2C.Load(); c != nil {
		return c, nil
	}
	t.keyMu.Lock()
	defer t.keyMu.Unlock()
	if c := t.codecS2C.Load(); c != nil {
		return c, nil
	}
	if len(t.keyS2C) == 0 {
		return nil, errors.New("tunnel: connection closed")
	}
	c, err := newFrameCodec(t.keyS2C)
	if err != nil {
		return nil, err
	}
	t.codecS2C.Store(c)
	return c, nil
}

// Read 返回解密后的载荷。上一帧没读完时先返回剩余部分。
// 坏帧降级（与服务端 H-6 / mux readLoop 同口径）：解密失败的下行帧
// 已完整消费、边界还在，只丢弃该帧继续读下一帧；连续坏帧超过
// maxConsecutiveBadFrames 才报错断开，好帧把计数清零。长度非法/IO
// 错误时帧边界已丢，仍直接报错。
func (t *TunnelConn) Read(p []byte) (int, error) {
	for len(t.pending) == 0 {
		codec, cerr := t.s2cCodec()
		if cerr != nil {
			return 0, cerr
		}
		payload, err := codec.readData(t.br, t.proto == 4)
		if err != nil {
			if errors.Is(err, errFrameCorrupt) {
				t.badFrames++
				if t.cfg != nil {
					t.cfg.noteNodeBadFrame(t.ServerName)
				}
				if t.badFrames > maxConsecutiveBadFrames {
					log.Printf("tunnel: too many consecutive bad frames (%d), closing connection", t.badFrames)
					return 0, err
				}
				if time.Since(t.lastBadLog) >= time.Minute {
					t.lastBadLog = time.Now()
					log.Printf("tunnel: bad frame dropped (consecutive %d): %v", t.badFrames, err)
				}
				continue
			}
			return 0, err
		}
		t.badFrames = 0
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
// M-4：每次写都设 30 秒写时限（与 mux writeFrame 同理），超时即返回错误。
func (t *TunnelConn) Write(p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		n := len(p)
		if n > RelayChunk {
			n = RelayChunk
		}
		codec, cerr := t.c2sCodec()
		if cerr != nil {
			return total, cerr
		}
		var fr []byte
		var err error
		if t.proto == 4 {
			fr, err = codec.buildDataV4(p[:n])
		} else {
			fr, err = codec.buildData(p[:n])
		}
		if err != nil {
			return total, err
		}
		_ = t.conn.SetWriteDeadline(time.Now().Add(muxWriteTimeout))
		_, werr := WriteAll(t.conn, fr)
		_ = t.conn.SetWriteDeadline(time.Time{})
		if werr != nil {
			return total, werr
		}
		total += n
		p = p[n:]
	}
	return total, nil
}

// Close 关闭连接。M-24：先 zeroBytes 两把会话密钥（持写锁，只清存储的那份，
// 在途帧用的副本不受影响、不产生竞态）再关连接。
func (t *TunnelConn) Close() error {
	// Batch 4：先摘 codec 引用（在途帧持有引用自行完成，AEAD 内部
	// 密钥副本随 codec 被 GC 回收），再清零存储的会话密钥。
	t.codecC2S.Store(nil)
	t.codecS2C.Store(nil)
	t.keyMu.Lock()
	zeroBytes(t.keyC2S)
	zeroBytes(t.keyS2C)
	t.keyC2S = nil
	t.keyS2C = nil
	t.keyMu.Unlock()
	return t.conn.Close()
}

// SetDeadline 设置底层连接的读写时限（控制台测连通性时防卡住）。
func (t *TunnelConn) SetDeadline(d time.Time) error { return t.conn.SetDeadline(d) }

// LocalAddr / RemoteAddr 供日志与调试用。
func (t *TunnelConn) LocalAddr() net.Addr  { return t.conn.LocalAddr() }
func (t *TunnelConn) RemoteAddr() net.Addr { return t.conn.RemoteAddr() }

// DefaultDirectDialConcurrency 直连拨号的全局并发上限（M-28）：
// 信号量，超限快速失败，不让直连路径绕过池上限无限起 goroutine/连接。
// 128 条并发直连已远超正常浏览器用量。
const DefaultDirectDialConcurrency = 128

// directDialSem 直连拨号信号量（var，供测试调小）。
var directDialSem = make(chan struct{}, DefaultDirectDialConcurrency)

// DialDirect 直连目标（走本机系统 DNS 解析域名）。
func DialDirect(host string, port int, timeout time.Duration) (net.Conn, error) {
	host = NormalizeTargetHost(host) // 尾随点/映射形式归一；纯 IPv6 直连照常支持
	if err := validateTargetPort(port); err != nil {
		return nil, err
	}
	select {
	case directDialSem <- struct{}{}:
		defer func() { <-directDialSem }()
	default:
		return nil, errors.New("direct dial concurrency limit reached")
	}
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

// relayBufPool Relay 转发缓冲池（Batch 4）：16KB 与 RelayChunk 对齐，
// 一次 Read 恰好一帧，不再 32KB 切两帧串行等写完；池化复用免反复分配。
var relayBufPool = sync.Pool{New: func() any {
	b := make([]byte, RelayChunk)
	return &b
}}

// closeWriter 可半关闭写方向的连接（*net.TCPConn、回授 "half1"
// 的 *Stream、proxy 的 bufConn 等）。
type closeWriter interface{ CloseWrite() error }

// relayHalfClose 尝试把一方向的 EOF 以半关闭传播到 dst
// （half-close pilot）：dst 真支持半关闭且 CloseWrite 成功才返回
// true。未回授/条带 *Stream 在此直接判不支持（不走它回落 Close
// 的路径），Relay 随即按旧行为双关；无 CloseWrite 的连接
// （v2 TunnelConn 等）同理。
func relayHalfClose(dst io.ReadWriteCloser) bool {
	if s, ok := dst.(*Stream); ok && !s.halfCloseSupported() {
		return false
	}
	cw, ok := dst.(closeWriter)
	if !ok {
		return false
	}
	return cw.CloseWrite() == nil
}

// Relay 双向转发 a <-> b（任意一侧是原始连接或隧道连接）。
// 每方向一个 goroutine + 16KB 池化缓冲；写阻塞即背压，内存有界。
// half-close pilot：一方向干净 EOF 且 dst 支持半关闭时，只
// CloseWrite(dst) 并等另一方向走完（尾部数据不丢；等待受既有
// 空闲时限约束，如 Stream 的 streamIdleTimeout），另一方向结束
// 后同样传播半关闭再双关。任一方向出错、或 dst 不支持半关闭
// （旧服务端未回授、条带流、v2 单连接），保持旧行为：立即双关。
func Relay(a, b io.ReadWriteCloser) {
	type result struct {
		dst io.ReadWriteCloser // 本方向的写入端，EOF 向它传播
		err error              // nil = 源端干净 EOF
	}
	done := make(chan result, 2)
	copyOne := func(dst io.ReadWriteCloser, src io.Reader) {
		res := result{dst: dst}
		// 中-22：转发 goroutine 的 panic 不能拖死整个进程
		// （调用方 handler 的 recover 管不到这里）；恢复后照常
		// 发 done（err 非 nil），Relay 关两端收尾。
		defer func() {
			if r := recover(); r != nil {
				log.Printf("relay copy panic (connection closed, process kept alive): %v", r)
				res.err = io.ErrClosedPipe
			}
			done <- res
		}()
		bufp := relayBufPool.Get().(*[]byte)
		_, res.err = io.CopyBuffer(dst, src, *bufp)
		relayBufPool.Put(bufp)
	}
	go copyOne(a, b)
	go copyOne(b, a)
	first := <-done
	if first.err == nil && relayHalfClose(first.dst) {
		// 已半关闭一端：等另一方向自然结束，不提前双关丢尾部。
		second := <-done
		if second.err == nil {
			_ = relayHalfClose(second.dst)
		}
		_ = a.Close()
		_ = b.Close()
		return
	}
	_ = a.Close()
	_ = b.Close()
	<-done
}

var _ io.ReadWriteCloser = (*TunnelConn)(nil)

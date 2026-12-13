// 自定义加密隧道 - Go 客户端：协议 v3 多路复用
// 一条 TLS 连接上跑多条流（连接池），每条流对应一个目标连接。
// 目标：把每天成百上千条 TLS 连接降到几条长连接，削弱 NDSS 聚合判断的输入。
//
//	DialStream(cfg, host, port)：开一条流（io.ReadWriteCloser）。
//	服务端支持 v3（READY 带 proto:3）时走池；旧 v2 服务端回落到 DialTunnel
//	（v2 单连接），行为与原来一致。
//	建流时等 OPEN-ACK（目标已拨通）或 RESET（目标连不上 → ErrTargetConnectFailed，
//	不做故障转移，与 v2 的 ERROR 帧等价）。
//	池连接断了时它上面的流全部报错关闭，池在后台自动重建。
package tunnel

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	randv2 "math/rand/v2"
	"net"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	utls "github.com/refraction-networking/utls"
)

const (
	// DefaultPoolSize 连接池默认大小（配置 pool_size 可改，范围 1-16）。
	// v4.5 从 4 改成 8：流摊到更多条 TLS 连接上，每条带更少的流量、
	// 更慢被限速，队头阻塞也更小。
	DefaultPoolSize = 8
	// DefaultPoolMaxAgeSec 池连接默认最长存活时间（秒，配置 pool_max_age_sec 可改）。
	// v4.5 轮换：长连接跑大流量久了会被越压越慢，到时自动换新连接。
	DefaultPoolMaxAgeSec = 300
	// DefaultPoolMinSize / DefaultPoolMaxSize 自适应池的下限/上限
	// （配置 pool_min_size / pool_max_size 可改）。
	DefaultPoolMinSize = 4
	DefaultPoolMaxSize = 16
	// pingInterval 池连接保活间隔（PING 帧，防 NAT/防火墙丢弃，也刷新服务端空闲计时）。
	pingInterval = 60 * time.Second
	// poolRefillInterval 池后台补连接的检查间隔。
	poolRefillInterval = 5 * time.Second
	// maxConsecutiveBadFrames 连续坏帧上限（与服务端 H-6 同口径）：
	// 解密失败的下行帧只丢弃不重连，但连续超过这个数说明对端已损坏
	// 或在故意发垃圾，断开整条池连接。好帧把计数清零，偶发单帧损坏
	// （链路丢包/坏帧）不会误杀整条连接上的全部流。
	maxConsecutiveBadFrames = 32
	// streamRecvBufferFrames 每条流的下行接收缓冲（帧数）。
	// 服务端下行帧已改小到 8KB 量级，16 帧只够约 128KB 在途，
	// readLoop 容易被慢读流顶住投递超时；64 帧约 512KB，与旧
	// 16 帧 × 32KB 的字节上限相同，不放大单流内存上限。
	// 上行帧大小（RelayChunk）不变。
	streamRecvBufferFrames = 64
)

// 以下时限是 var 而非 const，供测试调小以快速触发超时路径；生产用默认值。
var (
	// openTimeout 等 OPEN-ACK 的总时限（全部 OPEN 重试尝试共用，
	// 重试不延长总时限）。
	openTimeout = 15 * time.Second
	// openAckRetryTimeout 首个 OPEN 尝试等 OPEN-ACK 的时限：超时未
	// 收到 ACK（OPEN 或 ACK 帧可能被坏帧降级丢弃）即换新流 ID 重发
	// OPEN。后续尝试的等待逐次翻倍（2s、4s），最后一次尝试用完
	// openTimeout 的剩余时间，给慢目标留足单次拨号窗口，避免慢目标
	// 被反复重置、永远拨不通。
	openAckRetryTimeout = 2 * time.Second
	// openMaxAttempts OPEN 尝试次数上限（含首次），即最多重试 2 次。
	openMaxAttempts = 3
	// poolRefillBackoffBase / poolRefillBackoffMax 池补连接拨号失败
	// 后的退避：连续失败时等待按 base、2×base、4×base… 指数增长
	// （±20% 抖动），封顶 max；拨号成功即清零。防止节点不可达时
	// refill 与 DialStream 轮番紧重试、把拨号风暴打向服务端。
	poolRefillBackoffBase = 1 * time.Second
	poolRefillBackoffMax  = 60 * time.Second
	// muxWriteTimeout 隧道写方向的写时限（M-4）：超时则标记连接死亡并重建。
	muxWriteTimeout = 30 * time.Second
	// recvDeliverTimeout readLoop 向流投递 DATA 的超时（M-29）：超时后 fail 本流并发 RESET。
	recvDeliverTimeout = 5 * time.Second
	// slowOpenLogThreshold OPEN 等待超过该值即记一条慢目标日志（M-7）。
	slowOpenLogThreshold = 5 * time.Second
	// poolCloseWaitTimeout Pool.Close 等 refillLoop 退出的时限（L-23）。
	poolCloseWaitTimeout = 35 * time.Second
	// poolDialWaitTimeout DialStream 等池子空位的最长时限：池满时不再现拨
	// 新 TLS 连接，而是等流位释放；超时后回落 v2 单连接（兜底）。
	poolDialWaitTimeout = 10 * time.Second
	// poolPickRetryInterval DialStream 等池子空位时两次 pick 的间隔。
	poolPickRetryInterval = 10 * time.Millisecond
	// poolGrowWaitTimeout 等在途的池扩容拨号完成的最长时限。
	// M-1（v4.11）：旧值 15 秒短于单次拨号最长耗时（DialTimeoutSec 默认
	// 10 秒 + SetupTimeoutSec 默认 30 秒 ≈ 40 秒），等待者会在领头拨号
	// 完成前超时、各自再拨；现对齐到 45 秒（40 秒 + 余量）。
	poolGrowWaitTimeout = 45 * time.Second
	// dialStreamTotalTimeout DialStream 从开始到回落完成的最长总时限
	// （H-2，v4.11）：池等待（poolDialWaitTimeout）+ 回落 DialTunnel
	// 都计入，超时即报错，不再让代理 handler 被拖住数十秒至两分钟。
	dialStreamTotalTimeout = 120 * time.Second
	// fallbackDialMaxConcurrency 回落 DialTunnel 的并发上限（H-2，v4.11）：
	// 池满/拨号失败时每条等待的流各开一条 v2 TLS 连接，无上限会撞上
	// 服务端单 IP 上限；超限的回落直接快速失败。
	fallbackDialMaxConcurrency = 16
)

// errStreamDeadline 流的 SetDeadline 到期（M-20）。
var errStreamDeadline = errors.New("mux: stream deadline exceeded")

// ErrMuxNotSupported 服务端不支持 v3 复用（认证被拒或 READY 无 proto）。
// 注意 dialMuxServer 把读 READY 的任何错误（含瞬时 EOF/重置）都包装成
// 它，所以它只是“疑似不支持”：本条流据此回落 v2 单连接，但是否标记
// v2only（10 分钟后再试复用）须经 noteMuxNotSupported 门控判定。
var ErrMuxNotSupported = errors.New("server does not support mux (v3)")

// errTooManyStreams 一条连接上的流已到上限（MaxStreamsPerConn），
// 调用方据此判断需求超过容量（自适应扩池的信号之一）。
var errTooManyStreams = errors.New("mux: too many streams on this connection")

// errPoolRefillBackoff 池补连接正处于失败退避期：本次不拨号。
// DialStream 见到它回落 v2（与拨号失败同处理），refill 等下一轮。
var errPoolRefillBackoff = errors.New("mux: pool refill backing off after dial failures")

// poolRefillBackoffDelay 连续 failures 次拨号失败后的退避时长：
// base 起指数翻倍、封顶 poolRefillBackoffMax，再叠加 ±20% 抖动
// （jitter 取 [0,1]，0.5 时恰为名义值）。纯函数，供测试直接校验。
func poolRefillBackoffDelay(failures int, jitter float64) time.Duration {
	if failures <= 0 {
		return 0
	}
	d := poolRefillBackoffBase
	for i := 1; i < failures && d < poolRefillBackoffMax; i++ {
		d *= 2
	}
	if d > poolRefillBackoffMax {
		d = poolRefillBackoffMax
	}
	if jitter < 0 {
		jitter = 0
	}
	if jitter > 1 {
		jitter = 1
	}
	// ±20%：jitter=0 → 0.8d，jitter=1 → 1.2d。
	return time.Duration(float64(d) * (0.8 + 0.4*jitter))
}

// noteRefillFailure 记一次补连接拨号失败并设定退避截止时刻，
// 返回本次退避时长与连续失败次数（供日志）。
func (p *Pool) noteRefillFailure() (time.Duration, int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.refillFailures++
	delay := poolRefillBackoffDelay(p.refillFailures, randv2.Float64())
	p.refillRetryAt = time.Now().Add(delay)
	return delay, p.refillFailures
}

// resetRefillBackoff 拨号成功后清零退避状态，下次失败从 base 重新算。
func (p *Pool) resetRefillBackoff() {
	p.mu.Lock()
	p.refillFailures = 0
	p.refillRetryAt = time.Time{}
	p.mu.Unlock()
}

// refillBackoffRemaining 退避还剩多久（<=0 表示可拨号）。
func (p *Pool) refillBackoffRemaining() time.Duration {
	p.mu.Lock()
	defer p.mu.Unlock()
	return time.Until(p.refillRetryAt)
}

// Stream 一条复用流，实现 io.ReadWriteCloser。
// Read 返回目标的数据；Write 发 DATA 帧；Close 发 CLOSE 帧。
type Stream struct {
	mc        *MuxConn
	id        uint32
	recv      chan []byte // 收到的 DATA 载荷（带缓冲）
	pending   []byte      // 上一帧没读完的剩余部分
	openDone  chan error  // 建流确认：OPEN-ACK → nil，RESET → ErrTargetConnectFailed
	done      chan struct{}
	closeOnce sync.Once
	closed    atomic.Bool
	// M-32：timer 与 deadline 由 dlMu 保护，SetDeadline/Close/fail 都经它停 timer。
	dlMu     sync.Mutex
	timer    *time.Timer // SetDeadline 的定时器，干净关闭时停掉（MUX-7）
	deadline time.Time   // 最近一次 SetDeadline 设的值，零值表示未设
}

// Read 返回解密后的载荷。流关闭/RESET/池连接断开时返回错误。
func (s *Stream) Read(p []byte) (int, error) {
	for len(s.pending) == 0 {
		select {
		case <-s.done:
			return 0, io.EOF
		case payload, ok := <-s.recv:
			if !ok {
				return 0, io.EOF
			}
			if len(payload) == 0 {
				continue
			}
			s.pending = payload
		}
	}
	n := copy(p, s.pending)
	s.pending = s.pending[n:]
	return n, nil
}

// Write 把数据分片打包成 DATA 帧发往服务端。
// M-20：分片循环每片之前都检查 deadline，超时则 fail 本流，不再只依赖
// 底层连接 deadline（建连后它已被清零，写阻塞时不会触发）。
func (s *Stream) Write(p []byte) (int, error) {
	if s.closed.Load() {
		return 0, io.ErrClosedPipe
	}
	total := 0
	for len(p) > 0 {
		if err := s.checkDeadline(); err != nil {
			s.fail(err)
			return total, err
		}
		n := len(p)
		if n > RelayChunk {
			n = RelayChunk
		}
		if err := s.mc.writeFrameDeadline(FrameData, s.id, p[:n], s.deadlineValue()); err != nil {
			if errors.Is(err, errStreamDeadline) {
				s.fail(err)
			}
			return total, err
		}
		total += n
		p = p[n:]
	}
	return total, nil
}

// deadlineValue 返回当前 deadline（dlMu 保护，零值表示未设）。
func (s *Stream) deadlineValue() time.Time {
	s.dlMu.Lock()
	defer s.dlMu.Unlock()
	return s.deadline
}

// checkDeadline 检查 deadline 是否已过。
func (s *Stream) checkDeadline() error {
	d := s.deadlineValue()
	if !d.IsZero() && time.Now().After(d) {
		return errStreamDeadline
	}
	return nil
}

// LocalAddr / RemoteAddr（M-21）：透传底层 MuxConn.tc.conn 的地址。
func (s *Stream) LocalAddr() net.Addr {
	if s.mc == nil || s.mc.tc == nil || s.mc.tc.conn == nil {
		return nil
	}
	return s.mc.tc.conn.LocalAddr()
}

// RemoteAddr 透传底层 MuxConn.tc.conn 的地址。
func (s *Stream) RemoteAddr() net.Addr {
	if s.mc == nil || s.mc.tc == nil || s.mc.tc.conn == nil {
		return nil
	}
	return s.mc.tc.conn.RemoteAddr()
}

// Close 发 CLOSE 帧并清理本流（幂等）。
func (s *Stream) Close() error {
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		s.dlMu.Lock()
		if s.timer != nil {
			s.timer.Stop() // MUX-7：干净关闭后定时器不再触发 fail
			s.timer = nil
		}
		s.dlMu.Unlock()
		_ = s.mc.writeFrame(FrameClose, s.id, nil)
		s.mc.removeStream(s.id)
		close(s.done)
	})
	return nil
}

// SetDeadline 设置读写时限（控制台测连通性时防卡住）：
// 到时即关闭本流（只影响本流，不影响池里其他流）。
// 用 time.AfterFunc 实现，流正常结束后定时器触发也是空操作（fail 幂等）。
// M-32：每次设新 deadline 前先停掉旧 timer；零值 deadline 明确停掉已有
// timer；timer/deadline 字段由 dlMu 保护。
func (s *Stream) SetDeadline(d time.Time) error {
	s.dlMu.Lock()
	if s.timer != nil {
		s.timer.Stop()
		s.timer = nil
	}
	s.deadline = d
	if d.IsZero() {
		s.dlMu.Unlock()
		return nil
	}
	delay := time.Until(d)
	if delay <= 0 {
		s.dlMu.Unlock()
		s.fail(io.EOF)
		return nil
	}
	s.timer = time.AfterFunc(delay, func() { s.fail(io.EOF) })
	s.dlMu.Unlock()
	return nil
}

// fail 池连接断开或收到 RESET 时调用：标记关闭，唤醒正在 Read 的调用方，
// 并从池 map 里删掉本流（MUX-7：否则过期条目一直撑大 streamCount()）。
func (s *Stream) fail(err error) {
	s.dlMu.Lock()
	if s.timer != nil {
		s.timer.Stop()
		s.timer = nil
	}
	s.dlMu.Unlock()
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		if err != nil {
			select {
			case s.openDone <- err:
			default:
			}
		}
		close(s.done)
	})
	// 在 closeOnce 之外删 map：closeAll 先换 map 再调 fail，删空 map 是空操作。
	s.mc.removeStream(s.id)
}

// MuxConn 一条复用隧道连接：底层是一条已认证的 TunnelConn（TLS + 会话密钥），
// 上面跑多条流。写帧加锁（多 goroutine 并发写），读循环单 goroutine 分发。
// createdAt：连接建成的时间（轮换用）；drainingAt：开始排水的时刻
// （零值表示未排水），由 Pool.mu 保护，pick/refill 在持 Pool.mu 时读写。
type MuxConn struct {
	tc         *TunnelConn
	proto      int    // 协商出的协议版本：4（v4 AAD 帧）或 3（v3 无 AAD 帧）
	serverName string // 节点名（日志用）
	writeMu    sync.Mutex
	mu         sync.Mutex
	streams    map[uint32]*Stream
	nextID     uint32
	done       chan struct{}
	once       sync.Once
	dead       atomic.Bool
	createdAt  time.Time
	drainingAt time.Time
}

// dialMuxServer 对指定节点拨通一条复用连接：TLS -> 认证（proto=4）-> 等 READY。
// 返回 MuxConn 和服务端协议版本（v2 服务端为 0，调用方据此决定是否回落）。
func dialMuxServer(cfg *Config, srv *Server) (*MuxConn, int, error) {
	return dialMuxServerProto(cfg, srv, 4)
}

// dialMuxServerProto 同 dialMuxServer，但认证 proto 可指定（测试 3↔4 协商用）。
func dialMuxServerProto(cfg *Config, srv *Server, proto int) (*MuxConn, int, error) {
	tlsCfg, err := srv.tlsConfig(cfg.VerifyPeer)
	if err != nil {
		return nil, 0, err
	}
	d := &net.Dialer{Timeout: time.Duration(cfg.DialTimeoutSec) * time.Second}
	raw, err := d.Dial("tcp", net.JoinHostPort(srv.Host, strconv.Itoa(srv.Port)))
	if err != nil {
		return nil, 0, fmt.Errorf("tcp connect: %w", err)
	}
	if tc, ok := raw.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(30 * time.Second)
	}
	conn := utls.UClient(raw, tlsCfg, utls.HelloChrome_Auto)
	deadline := time.Now().Add(time.Duration(cfg.SetupTimeoutSec) * time.Second)
	_ = conn.SetDeadline(deadline)
	if err := conn.Handshake(); err != nil {
		_ = conn.Close()
		return nil, 0, fmt.Errorf("tls handshake: %w", err)
	}
	// v4 认证：proto=4，host/port 为空（目标由 OPEN 帧携带）。
	packet, authKey, cPriv, salt, err := BuildAuthPacket(srv.psk, srv.KeyID, "", 0, proto)
	if err != nil {
		_ = conn.Close()
		return nil, 0, err
	}
	// CRY-1：认证密钥只用于解密 READY，派生完会话密钥即清。
	defer zeroBytes(authKey)
	if _, err := WriteAll(conn, packet); err != nil {
		_ = conn.Close()
		return nil, 0, fmt.Errorf("send auth: %w", err)
	}
	br := bufio.NewReader(conn)
	// 第一帧（READY 或 ERROR）用认证密钥解密：v4 服务端可能用 AAD 加密它，
	// v3/v2 服务端不用——readFirstFrame 两种都试。
	payload, err := readFirstFrame(br, authKey)
	if err != nil {
		// 认证被拒（v2 服务端不认 proto=4 的空 host 认证）或中途断开：
		// 视为服务端不支持 v3/v4，调用方回落 v2。TCP/TLS 阶段的错误在前面
		// 已返回，不会走到这里。
		_ = conn.Close()
		return nil, 0, fmt.Errorf("%w: read READY: %v", ErrMuxNotSupported, err)
	}
	if string(payload) == "ERROR" {
		_ = conn.Close()
		return nil, 0, ErrTargetConnectFailed
	}
	sPub, readyProto, readySalt, readyKeyID, err := ParseReady(payload)
	if err != nil {
		_ = conn.Close()
		return nil, 0, fmt.Errorf("server: unexpected reply %q", payload)
	}
	// M-17：READY 回显的 salt/key_id 须与发送的认证一致（proto 4 强制，proto 3 有则校验）。
	if err := validateReadyBinding(readyProto, readySalt, readyKeyID, srv.KeyID, salt); err != nil {
		_ = conn.Close()
		return nil, 0, fmt.Errorf("ready binding: %w", err)
	}
	if readyProto < 3 {
		// 服务端接受了认证但 READY 里没有 proto：不支持 v3/v4。
		_ = conn.Close()
		return nil, 0, ErrMuxNotSupported
	}
	shared, err := ecdhShared(cPriv, sPub)
	cPriv = nil
	if err != nil {
		_ = conn.Close()
		return nil, 0, fmt.Errorf("ecdh: %w", err)
	}
	c2s, s2c := deriveSessionKeys(shared, srv.psk, salt)
	zeroBytes(shared) // CRY-1：共享秘密已派生进会话密钥，用完即清
	_ = conn.SetDeadline(time.Time{})
	tc := &TunnelConn{conn: conn, br: br, keyC2S: c2s, keyS2C: s2c, proto: readyProto}
	mc := &MuxConn{
		tc: tc, proto: readyProto, serverName: srv.Name, streams: make(map[uint32]*Stream),
		done: make(chan struct{}), createdAt: time.Now(),
	}
	go mc.readLoop()
	go mc.pingLoop()
	return mc, readyProto, nil
}

// writeFrame 加密打包一帧并写给隧道（加写锁，防多 goroutine 交错）。
func (m *MuxConn) writeFrame(typ byte, streamID uint32, body []byte) error {
	return m.writeFrameDeadline(typ, streamID, body, time.Time{})
}

// writeFrameDeadline 同 writeFrame，但带流的 deadline（M-20）：
// 发之前与拿到 writeMu 之后各检查一次，超时则 fail 本流（由调用方执行），
// 不再只依赖底层连接 deadline。
// M-4：每次写都设 30 秒写时限，超时则标记连接死亡（closeAll，池后台重建）。
func (m *MuxConn) writeFrameDeadline(typ byte, streamID uint32, body []byte, deadline time.Time) error {
	if m.dead.Load() {
		return io.ErrClosedPipe
	}
	if !deadline.IsZero() && time.Now().After(deadline) {
		return errStreamDeadline
	}
	var fr []byte
	var err error
	// L-3（v4.12）：每帧用的会话密钥副本写完即清，不留在内存里。
	key := m.tc.keyC2SCopy()
	if m.proto == 4 {
		fr, err = BuildMuxFrameV4(key, typ, streamID, body)
	} else {
		payload := BuildMuxPayload(typ, streamID, body)
		fr, err = BuildDataFrame(key, payload)
	}
	zeroBytes(key)
	if err != nil {
		return err
	}
	m.writeMu.Lock()
	defer m.writeMu.Unlock()
	if m.dead.Load() {
		return io.ErrClosedPipe
	}
	if !deadline.IsZero() && time.Now().After(deadline) {
		return errStreamDeadline
	}
	_ = m.tc.conn.SetWriteDeadline(time.Now().Add(muxWriteTimeout))
	_, werr := WriteAll(m.tc.conn, fr)
	_ = m.tc.conn.SetWriteDeadline(time.Time{})
	if werr != nil {
		if errors.Is(werr, os.ErrDeadlineExceeded) {
			log.Printf("mux: write timeout to server %s, marking conn dead", m.serverName)
			m.closeAll()
		} else if ne, ok := werr.(net.Error); ok && ne.Timeout() {
			log.Printf("mux: write timeout to server %s, marking conn dead", m.serverName)
			m.closeAll()
		}
		return werr
	}
	return nil
}

// 回落原因（日志 reason= 字段，固定取值供排查/检索）：
// 每条走回落的流都记一条含原因的日志，区分是已知 v2only、扩容拨号
// 失败、池满等空位超时，还是补连接退避期内不拨号。
const (
	fallbackReasonV2Only          = "v2only"
	fallbackReasonGrowError       = "grow-error"
	fallbackReasonPoolFullTimeout = "pool-full-timeout"
	fallbackReasonBackoff         = "backoff"
)

// fallbackDialSem 回落 DialTunnel 的并发信号量（H-2，var 供测试调小）。
var fallbackDialSem = make(chan struct{}, fallbackDialMaxConcurrency)

// dialTunnelFallback 池满/复用失败时回落到 v2 单连接（H-2，v4.11）：
//   - 并发上限：信号量满时直接快速失败，不再无界新开 TLS 连接；
//   - 总时限：超过 deadline 未建好即报错；DialTunnel 本身无 context，
//     超时后返回，迟到的连接在 goroutine 里直接关掉，不留孤儿。
//
// 入口必记一条日志（reason 见 fallbackReason*，cause 为触发回落的
// 底层错误、v2only/池满时可为 nil）：回落是慢路径/异常路径，没有
// 日志时用户只看到“慢”，无从分辨是池满、退避还是节点不支持复用。
func dialTunnelFallback(cfg *Config, host string, port int, deadline time.Time, reason string, cause error) (*TunnelConn, error) {
	if cause != nil {
		log.Printf("mux: falling back to v2 single-conn for %s:%d (reason=%s): %v", host, port, reason, cause)
	} else {
		log.Printf("mux: falling back to v2 single-conn for %s:%d (reason=%s)", host, port, reason)
	}
	select {
	case fallbackDialSem <- struct{}{}:
		defer func() { <-fallbackDialSem }()
	default:
		return nil, errors.New("tunnel: too many fallback dials in flight")
	}
	type result struct {
		tun *TunnelConn
		err error
	}
	// H-2 回归教训：res 必须带 1 个缓冲。无缓冲 + 发送端 select/default
	// 是竞态：DialTunnel 瞬间失败（如连接被拒）时，发送 goroutine 可能
	// 在主 goroutine 进入接收 select 之前就走到发送——无接收者即走
	// default 丢弃结果、goroutine 退出，主 goroutine 随后等满整个总时限
	// 才返回（实测 120 秒），还顺带拖垮调用方的限流窗口。
	// 缓冲保证发送永不丢；超时后迟到的连接由 cleanup goroutine 关掉。
	res := make(chan result, 1)
	go func() {
		tun, err := DialTunnel(cfg, host, port)
		res <- result{tun, err}
	}()
	timeout := time.Until(deadline)
	if timeout <= 0 {
		return nil, errors.New("tunnel: fallback dial timed out")
	}
	select {
	case r := <-res:
		return r.tun, r.err
	case <-time.After(timeout):
		go func() {
			// 调用方已超时返回：迟到的连接直接关掉，不留孤儿。
			if r := <-res; r.tun != nil {
				_ = r.tun.Close()
			}
		}()
		return nil, errors.New("tunnel: fallback dial timed out")
	}
}

// readLoop 单 goroutine 读帧，按流 ID 分发到各 Stream 的 recv 通道。
// 隧道断开时关闭全部流并标记死亡。坏帧降级（与服务端 H-6 同口径）：
// 解密/去填充失败的帧已按长度头完整消费、边界还在，只丢弃该帧继续读，
// 不再一帧坏就杀掉整条池连接上的全部流；连续坏帧超过
// maxConsecutiveBadFrames 才断连接，好帧把计数清零。长度非法/IO 错误
// 时帧边界已丢，仍直接断连接。
// proto 4 时读 v4 复用帧（流头在密文外做 AAD），proto 3 时读 v3 帧。
func (m *MuxConn) readLoop() {
	defer m.closeAll()
	// badFrame 处理：帧损坏只丢弃该帧，连续坏帧超限才断连接；
	// 日志格式与服务端一致，每分钟最多一条（首条必记，用户可见）。
	badFrames := 0
	var lastBadLog time.Time
	badFrame := func(err error) bool {
		badFrames++
		if badFrames > maxConsecutiveBadFrames {
			log.Printf("mux %s: too many consecutive bad frames (%d), closing connection", m.serverName, badFrames)
			return false // 断连接
		}
		if time.Since(lastBadLog) >= time.Minute {
			lastBadLog = time.Now()
			log.Printf("mux %s: bad frame dropped (consecutive %d): %v", m.serverName, badFrames, err)
		}
		return true // 只丢弃该帧，继续读
	}
	for {
		var typ byte
		var id uint32
		var body []byte
		var err error
		// L-3（v4.12）：每帧用的会话密钥副本读完即清，不留在内存里。
		key := m.tc.keyS2CCopy()
		if m.proto == 4 {
			typ, id, body, err = ReadMuxFrameV4(m.tc.br, key)
		} else {
			var payload []byte
			payload, err = ReadDataFrame(m.tc.br, key)
			if err == nil {
				typ, id, body, err = ParseMuxPayload(payload)
				if err != nil {
					// 载荷已解密、只是格式畸形：帧已消费，按坏帧丢弃。
					zeroBytes(key)
					if badFrame(err) {
						continue
					}
					return
				}
			}
		}
		zeroBytes(key)
		if err != nil {
			if errors.Is(err, errFrameCorrupt) && badFrame(err) {
				continue
			}
			return // 隧道断了、帧边界已丢或坏帧超限：关闭全部流
		}
		badFrames = 0
		switch typ {
		case FrameData:
			m.mu.Lock()
			s, ok := m.streams[id]
			m.mu.Unlock()
			if !ok || s == nil {
				continue
			}
			// M-29：recv 投递加超时——某条存活慢流的 recv 一满，readLoop
			// 不能无限堵住（否则整条池连接上所有流都被头堵）；超时后
			// fail 本流并发 RESET，让其他流继续走。
			select {
			case s.recv <- body:
			case <-s.done:
			case <-time.After(recvDeliverTimeout):
				log.Printf("mux: stream %d slow reader, resetting (server %s)", id, m.serverName)
				m.failStream(id)
			}
		case FrameOpenAck:
			m.mu.Lock()
			s, ok := m.streams[id]
			m.mu.Unlock()
			if ok && s != nil {
				select {
				case s.openDone <- nil:
				default:
				}
			}
		case FrameReset:
			m.mu.Lock()
			s, ok := m.streams[id]
			m.mu.Unlock()
			if ok && s != nil {
				s.fail(ErrTargetConnectFailed)
				m.removeStream(id)
			}
		case FrameClose:
			m.mu.Lock()
			s, ok := m.streams[id]
			m.mu.Unlock()
			if ok && s != nil {
				s.fail(nil)
				m.removeStream(id)
			}
		case FramePong:
			// 保活回复，无事可做
		case FramePing:
			// 服务端不应发 PING，忽略
		default:
			// M-5（v4.11）：未知帧只 RESET 出问题的流，不再断整条连接。
			// 解密失败仍在上面 err 分支断连接；这里帧已解密成功、只是
			// 类型未知，错只在本流，整连接上其他流继续走。
			log.Printf("mux: unknown frame type %d for stream %d (server %s), resetting stream only", typ, id, m.serverName)
			if id != 0 {
				m.failStream(id)
			}
		}
	}
}

// failStream 因本端原因中止一条流（M-29 慢读超时）：fail 它、从表里删除，
// 再发 RESET 告诉对端（发 RESET 不阻塞 readLoop，writeMu 可能正被
// 慢写占住，M-4 的写时限会兜底）。
func (m *MuxConn) failStream(id uint32) {
	m.mu.Lock()
	s, ok := m.streams[id]
	m.mu.Unlock()
	if !ok || s == nil {
		return
	}
	s.fail(ErrTargetConnectFailed)
	m.removeStream(id)
	go func() { _ = m.writeFrame(FrameReset, id, nil) }()
}

// pingLoop 每 60 秒发一个 PING（流 ID 0，不对应任何流），保活并刷新服务端空闲计时。
func (m *MuxConn) pingLoop() {
	t := time.NewTicker(pingInterval)
	defer t.Stop()
	for {
		select {
		case <-m.done:
			return
		case <-t.C:
			if err := m.writeFrame(FramePing, 0, nil); err != nil {
				return
			}
		}
	}
}

// removeStream 从表里删掉一条流（不关闭它本身）。
func (m *MuxConn) removeStream(id uint32) {
	m.mu.Lock()
	delete(m.streams, id)
	m.mu.Unlock()
}

// streamCount 返回当前活动流数（供池选最闲的连接用）。
func (m *MuxConn) streamCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.streams)
}

// isDead 返回连接是否已断。
func (m *MuxConn) isDead() bool { return m.dead.Load() }

// closeAll 关闭全部流并标记死亡（只执行一次）。
// M-24：tc.Close() 会先 zeroBytes 两把会话密钥再关连接。
func (m *MuxConn) closeAll() {
	m.once.Do(func() {
		m.dead.Store(true)
		close(m.done)
		_ = m.tc.Close()
	})
	m.mu.Lock()
	streams := m.streams
	m.streams = make(map[uint32]*Stream)
	m.mu.Unlock()
	for _, s := range streams {
		if s != nil {
			s.fail(io.EOF)
		}
	}
}

// Close 关闭本连接及其全部流。
func (m *MuxConn) Close() error {
	m.closeAll()
	return nil
}

// openStream 开一条流：分配流 ID、发 OPEN、等 OPEN-ACK 或 RESET。
// 总时限 openTimeout（15 秒）不变，但单个尝试等 ACK 超过
// openAckRetryTimeout（首试 2 秒，之后逐次翻倍）仍无 ACK 时，换新
// 流 ID 重发 OPEN——OPEN 或 OPEN-ACK 帧可能被坏帧降级丢弃，干等满
// 15 秒再失败不如早重试。尝试次数上限 openMaxAttempts，最后一次
// 尝试用完总时限的剩余时间（慢目标的单次拨号窗口不被切碎）。
// 重试安全：openStream 返回前调用方还没写过任何 DATA，OPEN 只携带
// 目标地址，重发不会造成数据重复；旧流先从表里删除（迟到的旧
// ACK/DATA 按未知流丢弃），再发 RESET 让服务端关掉旧流可能已拨通
// 的目标连接，不留孤儿流。
// M-7：OPEN-ACK 等得久（目标拨号慢）时记一条含目标与耗时的日志——
// 流槽位在等待期间一直被占用，慢目标占位要有可见性。
func (m *MuxConn) openStream(host string, port int) (*Stream, error) {
	if m.dead.Load() {
		return nil, io.ErrClosedPipe
	}
	openBody, err := json.Marshal(MuxOpenData{Host: host, Port: port})
	if err != nil {
		return nil, err
	}
	openStart := time.Now()
	deadline := openStart.Add(openTimeout)
	wait := openAckRetryTimeout
	for attempt := 1; ; attempt++ {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			log.Printf("mux: open stream to %s:%d timed out after %v (slow target holding a stream slot)", host, port, openTimeout)
			return nil, errors.New("mux: open stream timeout")
		}
		m.mu.Lock()
		if len(m.streams) >= MaxStreamsPerConn {
			m.mu.Unlock()
			return nil, errTooManyStreams
		}
		m.nextID++
		id := m.nextID
		s := &Stream{
			mc: m, id: id,
			recv:     make(chan []byte, streamRecvBufferFrames),
			openDone: make(chan error, 1),
			done:     make(chan struct{}),
		}
		m.streams[id] = s
		m.mu.Unlock()

		if err := m.writeFrame(FrameOpen, id, openBody); err != nil {
			m.removeStream(id)
			return nil, err
		}
		// 本次尝试的等待：wait 与剩余总时限取小；最后一次尝试
		// 直接用完剩余时间。
		attemptWait := wait
		if attempt >= openMaxAttempts || attemptWait > remaining {
			attemptWait = remaining
		}
		timer := time.NewTimer(attemptWait)
		select {
		case err := <-s.openDone:
			timer.Stop()
			if err != nil {
				m.removeStream(id)
				return nil, err
			}
			if d := time.Since(openStart); d > slowOpenLogThreshold {
				log.Printf("mux: open stream to %s:%d slow: %v (target dial slow, stream slot held)", host, port, d.Round(time.Millisecond))
			}
			return s, nil
		case <-timer.C:
			// 先删表再 RESET：迟到的旧 ACK/DATA 从此按未知流丢弃，
			// 服务端收到 RESET 后关掉旧流的目标连接（还在拨号的
			// 占位流同样被清掉，拨号 goroutine 随后自弃目标）。
			// RESET 异步发，不让写锁/慢写拖住重试（M-4 写时限兜底）。
			m.removeStream(id)
			s.fail(errors.New("mux: open stream attempt timed out"))
			go func() { _ = m.writeFrame(FrameReset, id, nil) }()
			if attempt >= openMaxAttempts || time.Until(deadline) <= 0 {
				log.Printf("mux: open stream to %s:%d timed out after %v (slow target holding a stream slot)", host, port, openTimeout)
				return nil, errors.New("mux: open stream timeout")
			}
			log.Printf("mux: open stream to %s:%d no OPEN-ACK within %v, retrying with new stream id (attempt %d/%d, server %s)", host, port, attemptWait.Round(time.Millisecond), attempt+1, openMaxAttempts, m.serverName)
			wait *= 2
		case <-m.done:
			timer.Stop()
			m.removeStream(id)
			return nil, io.ErrClosedPipe
		}
	}
}

// Pool 连接池：维持若干条复用连接到当前节点，新流走最闲的那条。
// 服务端不支持 v3 时 v2only 置位，DialStream 回落到 DialTunnel（v2 单连接）。
// v2only 10 分钟后自动清除，再试一次复用（以便服务端升级后能切回 v3）。
type Pool struct {
	cfg     *Config
	size    int
	minSize int           // v4.5 自适应下限（默认 4）
	maxSize int           // v4.5 自适应上限（默认 16）
	maxAge  time.Duration // v4.5：池连接最长存活时间，0 表示不轮换
	mu      sync.Mutex
	conns   []*MuxConn
	v2only  bool
	v2since time.Time
	// muxGrowFailures 连续扩容拨号收到 ErrMuxNotSupported 的次数
	// （由 mu 保护）：池里还有健康连接时，单次失败（多为扩容撞上
	// 服务端单 IP 上限/连接重置的瞬时 EOF 被包装成 ErrMuxNotSupported）
	// 不足以判定服务端不支持复用，累计到 v2OnlyMarkFailureThreshold
	// 才置 v2only；拨号成功或 v2only 过期清除时清零。
	muxGrowFailures int
	stop            chan struct{}
	once            sync.Once
	closed          bool          // Close() 后为 true，在途 refill / DialStream 不再往池里加连接
	refillDone      chan struct{} // refillLoop 退出时关闭，Close() 等它（MUX-6）
	// v4.5 自适应信号（都由 mu 保护）：
	latEMA       time.Duration // 最近拨号 + 建流延迟的 EMA（alpha 0.2）
	lastDialFail time.Time     // 最近一次拨号失败的时间
	// 补连接退避（由 mu 保护）：连续拨号失败次数与下次允许拨号的
	// 时刻。退避期内 growOneWait 直接返回 errPoolRefillBackoff，
	// refill 本轮跳过、DialStream 回落 v2，不再紧重试打服务端。
	refillFailures int
	refillRetryAt  time.Time
	lastWait       time.Time // 最近一次新流等过空位的时间
	idleTicks      int       // 连续空闲的自适应 tick 数
	tickCount      int       // refill 轮数（自适应每 2 轮跑一次，即 10 秒）
	// v4.10 严格复用：池扩容拨号单飞（由 growMu 保护），突发不再各自现拨
	// TLS 连接。growing 为 true 表示已有 goroutine 正在拨号扩容，
	// growDone 在该次拨号完成时关闭，等它的调用方重拾 pick()。
	growMu   sync.Mutex
	growing  bool
	growDone chan struct{}
	// closedCh：Pool.Close() 时关闭（M-12，v4.11），唤醒正在等 growDone
	// 的 growOne 调用方与 DialStream 循环；在途 DialStream 不再对着
	// 已关闭的池紧循环（C-1）。
	closedCh chan struct{}
}

// v2RetryInterval v2only 标记多久后重试图复用（服务端可能已升级）。
const v2RetryInterval = 10 * time.Minute

// newPool 新建池并启动后台补连接 goroutine。
func newPool(cfg *Config, size int) *Pool {
	if size < 1 {
		size = 1
	}
	if size > 16 {
		size = 16
	}
	minSize, maxSize := cfg.PoolMinSize, cfg.PoolMaxSize
	if minSize < 1 {
		minSize = DefaultPoolMinSize
	}
	if maxSize < 1 {
		maxSize = DefaultPoolMaxSize
	}
	if minSize > size {
		minSize = size
	}
	if maxSize < size {
		maxSize = size
	}
	p := &Pool{cfg: cfg, size: size, minSize: minSize, maxSize: maxSize, maxAge: cfg.PoolMaxAge(), stop: make(chan struct{}), refillDone: make(chan struct{}), closedCh: make(chan struct{})}
	go p.refillLoop()
	return p
}

// isClosed 池是否已关闭（Close() 后为 true）。无锁读 closedCh，
// 手工构造的 Pool（closedCh 为 nil）恒为 false。
func (p *Pool) isClosed() bool {
	select {
	case <-p.closedCh:
		return true
	default:
		return false
	}
}

// adaptTickInterval 自适应每隔几轮 refill 跑一次（refill 每 5 秒一轮，
// 每 2 轮即 10 秒做一次扩/缩决策）。
const adaptTickInterval = 2

// adaptIdleTicks 缩池需要的连续空闲 tick 数（3 个 tick = 30 秒）。
const adaptIdleTicks = 3

// adaptDecision 纯函数：根据当前池状态决定目标大小。
// healthyConns：健康连接数；totalStreams：健康连接上的总流数；
// minStreams：健康连接中最少流数（无健康连接时传 -1）；
// idleTicks：已连续空闲的 tick 数；waitedRecently：最近有新流等过空位；
// serverSlow：服务端压力大（拨号/建流延迟 EMA 超 2 秒或最近拨号失败）。
// 返回 (newSize, newIdleTicks, reason)，reason 为 "" 表示大小不变。
func adaptDecision(size, minSize, maxSize, healthyConns, totalStreams, minStreams, idleTicks int, waitedRecently, serverSlow bool) (int, int, string) {
	if healthyConns <= 0 {
		return size, 0, ""
	}
	// 需求高：有流等过空位，或所有连接都用到 75% 以上（64 流上限）。
	if waitedRecently || minStreams >= MaxStreamsPerConn*3/4 {
		if !serverSlow && size < maxSize {
			return size + 1, 0, "demand high"
		}
		return size, 0, ""
	}
	// 空闲：总流数不到容量 25%，连续 3 个 tick 才缩。
	if totalStreams < size*MaxStreamsPerConn/4 {
		idleTicks++
		if idleTicks >= adaptIdleTicks && size > minSize {
			return size - 1, 0, "idle"
		}
		return size, idleTicks, ""
	}
	return size, 0, ""
}

// noteLatency 记一次拨号/建流延迟样本，进 EMA（alpha 0.2）。
func (p *Pool) noteLatency(d time.Duration) {
	if d <= 0 {
		return
	}
	p.mu.Lock()
	if p.latEMA == 0 {
		p.latEMA = d
	} else {
		p.latEMA = (p.latEMA*4 + d) / 5
	}
	p.mu.Unlock()
}

// noteDialFail 记一次拨号失败（自适应扩池的刹车信号之一）。
func (p *Pool) noteDialFail() {
	p.mu.Lock()
	p.lastDialFail = time.Now()
	p.mu.Unlock()
}

// noteWait 记一次新流等过空位（自适应扩池的信号之一）。
func (p *Pool) noteWait() {
	p.mu.Lock()
	p.lastWait = time.Now()
	p.mu.Unlock()
}

// serverSlowLocked 服务端是否压力大（拨号/建流延迟 EMA 超 2 秒，
// 或 30 秒内拨号失败过），调用方须持 p.mu。
func (p *Pool) serverSlowLocked() bool {
	if p.latEMA > 2*time.Second {
		return true
	}
	if !p.lastDialFail.IsZero() && time.Since(p.lastDialFail) < 30*time.Second {
		return true
	}
	return false
}

// refillLoop 后台每 5 秒检查一次：死掉的连接清掉，不够数的补上。
func (p *Pool) refillLoop() {
	t := time.NewTicker(poolRefillInterval)
	defer t.Stop()
	defer close(p.refillDone)
	for {
		select {
		case <-p.stop:
			return
		case <-t.C:
			p.refill()
		}
	}
}

// refill 清掉死连接，轮换超龄连接，补到池大小。服务端不支持 v3（v2only）时不再补，
// 10 分钟后清除标记再试（服务端可能已升级）。
// v4.5 轮换（每 5 秒一轮，随 refill 跑）：超龄的连接先标记 draining，
// 不再接新流；只在流数为 0 时才关闭并移出池——正在跑的视频绝不因年龄
// 被掐断。补连接只按新鲜（未排水）连接数算：整池都超龄也有流时，
// 仍会主动拨新连接顶上，排水中的只是额外暂留，不占池大小名额，
// 也不参与自适应扩/缩的统计。
func (p *Pool) refill() {
	p.mu.Lock()
	if p.v2only {
		if time.Since(p.v2since) < v2RetryInterval {
			p.mu.Unlock()
			return
		}
		p.clearV2OnlyLocked()
	}
	now := time.Now()
	var healthy, draining []*MuxConn
	for _, mc := range p.conns {
		if mc == nil || mc.isDead() {
			continue
		}
		if p.maxAge > 0 && mc.drainingAt.IsZero() && now.Sub(mc.createdAt) >= p.maxAge {
			mc.drainingAt = now
			log.Printf("pool: rotating conn age=%ds streams=%d", int(now.Sub(mc.createdAt).Seconds()), mc.streamCount())
		}
		if !mc.drainingAt.IsZero() {
			// 修正：排水连接只在流走完时退役，永不因年龄强行掐断；
			// 卡住的流由已有的空闲超时和流时限清理，不另设强关路径。
			if mc.streamCount() == 0 {
				log.Printf("pool: retired conn age=%ds", int(now.Sub(mc.createdAt).Seconds()))
				go mc.Close()
				continue
			}
			draining = append(draining, mc)
			continue
		}
		healthy = append(healthy, mc)
	}
	// MUX-6：健康连接永不超过 pool_size；多余的改标记排水（不断流），
	// 由轮换在流走完后关闭，而不是直接掐掉。
	for len(healthy) > p.size {
		excess := healthy[len(healthy)-1]
		healthy = healthy[:len(healthy)-1]
		excess.drainingAt = now
		draining = append(draining, excess)
	}
	// v4.5 自适应：每 2 轮（10 秒）做一次扩/缩决策，每次最多变 1。
	p.tickCount++
	if p.tickCount%adaptTickInterval == 0 {
		totalStreams, minStreams := 0, -1
		for _, mc := range healthy {
			n := mc.streamCount()
			totalStreams += n
			if minStreams < 0 || n < minStreams {
				minStreams = n
			}
		}
		waitedRecently := !p.lastWait.IsZero() && time.Since(p.lastWait) <= 10*time.Second
		newSize, newIdleTicks, reason := adaptDecision(p.size, p.minSize, p.maxSize, len(healthy), totalStreams, minStreams, p.idleTicks, waitedRecently, p.serverSlowLocked())
		p.idleTicks = newIdleTicks
		if reason != "" && newSize != p.size {
			if newSize < p.size {
				// 缩池：挑最闲的健康连接（流最少，相同取最老的）标记排水，
				// 它上面的流走完后由轮换关掉，不直接掐断正在跑的流。
				victim := -1
				for i := range healthy {
					if victim < 0 || healthy[i].streamCount() < healthy[victim].streamCount() ||
						(healthy[i].streamCount() == healthy[victim].streamCount() && healthy[i].createdAt.Before(healthy[victim].createdAt)) {
						victim = i
					}
				}
				if victim >= 0 {
					healthy[victim].drainingAt = now
					draining = append(draining, healthy[victim])
					healthy = append(healthy[:victim], healthy[victim+1:]...)
				}
			}
			log.Printf("pool: size %d -> %d (%s)", p.size, newSize, reason)
			p.size = newSize
		}
	}
	need := p.size - len(healthy)
	// 修正：总连接数（新鲜 + 排水）松上限为 maxSize + size，防止排水连接
	// 长时间有流时越攒越多。到上限这轮少补或不补，只记日志。
	if capLeft := p.maxSize + p.size - (len(healthy) + len(draining)); capLeft < need {
		if capLeft <= 0 {
			log.Printf("pool: conn cap reached (%d), skip refill", p.maxSize+p.size)
			need = 0
		} else {
			need = capLeft
		}
	}
	p.conns = append(healthy, draining...)
	p.mu.Unlock()
	// H-1（v4.11）：补连接也走单飞 growOne，不再直接调 dialOne()——
	// 旧 refill 每 5 秒自行拨号，与 DialStream 的 growOne 并发、口径还
	// 不一致（健康数 vs 可用数），可同时建好两条连接都入池。
	// growOne 失败（拨不通/v2）即等下一轮；返回 (false, nil) 表示已有
	// 扩容在途、池已满或已关闭，本轮不再补。
	for i := 0; i < need; i++ {
		grew, err := p.growOneWait(false)
		if err != nil {
			if errors.Is(err, ErrMuxNotSupported) {
				// 与 DialStream 同门控：池里还有健康连接时单次瞬时
				// 失败不置 v2only，否则 refill 会在后台把健康池子
				// 误杀、全部流绕开复用回落（见 noteMuxNotSupported）。
				p.noteMuxNotSupported(err)
			}
			// 拨不通：等下一轮再试，不阻塞调用方
			return
		}
		if !grew {
			return
		}
	}
}

// v2OnlyMarkFailureThreshold 池里还有健康连接时，连续多少次扩容拨号
// 收到 ErrMuxNotSupported 才置 v2only（见 noteMuxNotSupported）。
const v2OnlyMarkFailureThreshold = 3

// markV2Only 无条件标记当前节点不支持 v3/v4（记录时间，供 10 分钟后
// 重试），err 为触发标记的底层错误（可为 nil）。
// M-25：记一条明确日志（含节点名、模式与底层错误），用户能从日志
// 分辨当前走 mux 还是 v2、以及为什么切过去。
// 生产路径不要直接调它——扩容失败须经 noteMuxNotSupported 门控，
// 否则一次瞬时 EOF 就让全部流绕开健康池子回落 10 分钟。
func (p *Pool) markV2Only(err error) {
	p.mu.Lock()
	p.v2only = true
	p.v2since = time.Now()
	failures, healthy := p.muxGrowFailures, p.usableCountLocked()
	p.mu.Unlock()
	p.logV2Only(err, failures, healthy)
}

// logV2Only 记置位 v2only 的日志（含底层错误与判定依据）。
func (p *Pool) logV2Only(err error, failures, healthy int) {
	if err != nil {
		log.Printf("pool: server %s does not support mux (v3/v4), falling back to v2 single-conn (retry mux in 10m, consecutive mux grow failures=%d, healthy conns=%d): %v",
			p.cfg.ActiveServerName(), failures, healthy, err)
	} else {
		log.Printf("pool: server %s does not support mux (v3/v4), falling back to v2 single-conn (retry mux in 10m)",
			p.cfg.ActiveServerName())
	}
}

// noteMuxNotSupported 扩容拨号收到 ErrMuxNotSupported 时的门控判定：
// 是否置 v2only，返回是否已置位。
//
// 背景：dialMuxServer 把读 READY 的任何错误都包装成
// ErrMuxNotSupported，包括扩容时撞上服务端单 IP 上限/连接重置的
// 瞬时 EOF。旧逻辑见一次就置 v2only，随后 10 分钟全部流绕开池里
// 明明健康的复用连接、逐条回落单连接。门控后：
//   - 池里没有可用连接（usableCountLocked()==0，等价 pick()==nil）：
//     无健康池子可绕开，立即置位——真·旧服务端（池空、握手被拒）
//     行为不变，首条流回落后后续直接走 v2；
//   - 池里还有健康连接：只累计连续失败次数，达到
//     v2OnlyMarkFailureThreshold 才置位（服务端真降级/持续拒绝时
//     仍能切过去，只是慢几次扩容尝试；退避会拉开这些尝试的间隔）。
//
// 未置位时也记一条日志（含底层错误与计数），瞬时失败可见但不误杀。
func (p *Pool) noteMuxNotSupported(err error) bool {
	p.mu.Lock()
	p.muxGrowFailures++
	failures, healthy := p.muxGrowFailures, p.usableCountLocked()
	mark := healthy == 0 || failures >= v2OnlyMarkFailureThreshold
	if mark {
		p.v2only = true
		p.v2since = time.Now()
	}
	p.mu.Unlock()
	if mark {
		p.logV2Only(err, failures, healthy)
	} else {
		log.Printf("pool: mux grow failed on server %s but pool still has %d healthy conn(s), not marking v2only yet (consecutive mux grow failures=%d/%d): %v",
			p.cfg.ActiveServerName(), healthy, failures, v2OnlyMarkFailureThreshold, err)
	}
	return mark
}

// resetMuxGrowFailures 复用拨号成功后清零连续失败计数：节点已证明
// 支持复用，之前的失败不再累计。
func (p *Pool) resetMuxGrowFailures() {
	p.mu.Lock()
	p.muxGrowFailures = 0
	p.mu.Unlock()
}

// clearV2OnlyLocked 清除 v2only 标记并记一条重回 mux 的日志（M-26）；
// 调用方须持 p.mu。连续失败计数一并清零，重试期后的判定重新累计。
func (p *Pool) clearV2OnlyLocked() {
	if !p.v2only {
		return
	}
	p.v2only = false
	p.muxGrowFailures = 0
	log.Printf("pool: server %s v2only expired, retrying mux", p.cfg.ActiveServerName())
}

// isV2Only 当前节点是否已知不支持 v3/v4 且重试期未到（MUX-5：
// DialStream 用它直接走 v2，不再每次先付一次复用握手）。
// 重试期已过时清标记、返回 false，让调用方再试一次复用。
func (p *Pool) isV2Only() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.v2only {
		return false
	}
	if time.Since(p.v2since) >= v2RetryInterval {
		p.clearV2OnlyLocked()
		return false
	}
	return true
}

// dialOne 对当前节点拨一条复用连接。
// 只拨活动节点（候选列表第一位），不做跨节点故障转移：池是按活动节点建的，
// 活动节点不通或不支持 v3 时，DialStream 会回落到 DialTunnel（v2），
// 由 DialTunnel 做跨节点故障转移。跨节点复用会违背用户显式切的节点。
func (p *Pool) dialOne() (*MuxConn, int, error) {
	servers := p.cfg.ServersSnapshot()
	// L-22：取首节点前判空（Config 被绕开 LoadConfig 手工构造且列表为空时
	// 直接取 [0] 会 panic），返回明确错误。
	if len(servers) == 0 {
		return nil, 0, errors.New("mux: no servers configured")
	}
	start := time.Now()
	mc, proto, err := dialMuxServer(p.cfg, servers[0])
	if err != nil {
		// v4.5：拨号失败是服务端压力信号，30 秒内不扩池。
		p.noteDialFail()
		return nil, 0, err
	}
	// v4.5：拨号延迟进 EMA，超 2 秒不扩池。
	p.noteLatency(time.Since(start))
	// 拨通即证明节点支持复用：清零 ErrMuxNotSupported 连续失败计数，
	// 之前的瞬时失败不再累计到 v2only 门控阈值。
	p.resetMuxGrowFailures()
	return mc, proto, nil
}

func serverNames(servers []*Server) []string {
	names := make([]string, 0, len(servers))
	for _, s := range servers {
		names = append(names, s.Name)
	}
	return names
}

// healthyCountLocked 返回池里健康（未排水、未断）连接数，调用方须持 p.mu。
func (p *Pool) healthyCountLocked() int {
	n := 0
	for _, mc := range p.conns {
		if mc != nil && !mc.isDead() && mc.drainingAt.IsZero() {
			n++
		}
	}
	return n
}

// usableCountLocked 返回池里 pick() 能选中的连接数（未断、未排水、未超龄），
// 调用方须持 p.mu。
// healthyCountLocked 把“超龄但还没被轮换标成 draining”的连接也算健康，
// 但 pick() 会跳过它们——用健康数判断“池满还是缺连接”会在超龄池上
// 误判为满员、让 DialStream 空等下去。扩容/等空位的决策一律用可用数。
func (p *Pool) usableCountLocked() int {
	n := 0
	now := time.Now()
	for _, mc := range p.conns {
		if mc == nil || mc.isDead() || !mc.drainingAt.IsZero() {
			continue
		}
		if p.maxAge > 0 && now.Sub(mc.createdAt) >= p.maxAge {
			continue
		}
		n++
	}
	return n
}

// poolState 一次取回（可用连接数，目标池大小），调用方无需持锁。
// DialStream 用它判断池子是“需要扩容”还是“已满员等空位”。
// 可用数 = pick() 能选中的连接数（未断、未排水、未超龄），不是健康数。
func (p *Pool) poolState() (usable, size int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.usableCountLocked(), p.size
}

// growOne 池扩容拨号（单飞）：只在池子低于目标大小时拨一条新连接。
// 返回 (true, nil) 表示本次调用把一条新连接放进了池；
// 返回 (false, nil) 表示已有其他 goroutine 在扩容、或池子已被填满，
// 调用方应重拾 pick() 而不是自己再拨一条；
// 返回 (false, err) 表示拨号失败（调用方回落 v2）。
// 服务端是 v2（proto 不是 3/4）或读 READY 失败时返回
// ErrMuxNotSupported，调用方回落 v2，并经 noteMuxNotSupported
// 门控判定是否标记 v2only。
// v4.10：修复突发超开——旧 DialStream 里每个并发调用在池为空时各自调
// dialOne()，30 条并发流就开 30 条 TLS 连接；现在同一时刻最多一个
// 扩容拨号在途，其余调用方等它完成、复用新连接。
// v4.11：refill 也走本函数（H-1），见 growOneWait。
func (p *Pool) growOne() (bool, error) {
	return p.growOneWait(true)
}

// growOneWait 同 growOne，但 wait=false 时已有扩容在途即立即返回
// (false, nil)，不等它完成——供后台 refill 用：refill 不应被一次
// 漫长的扩容拨号（最长约 40 秒）拖住整轮，也不必等，下一轮再看。
func (p *Pool) growOneWait(wait bool) (bool, error) {
	p.growMu.Lock()
	if p.growing {
		done := p.growDone
		p.growMu.Unlock()
		if !wait {
			return false, nil
		}
		select {
		case <-done:
		case <-p.closedCh:
			// M-12（v4.11）：池关闭即唤醒等待者，不再等满
			// poolGrowWaitTimeout；调用方重拾 pick() 后由 DialStream
			// 的关闭检查返回错误，不紧循环（C-1）。
		case <-time.After(poolGrowWaitTimeout):
		}
		return false, nil
	}
	// 复核池子仍需扩容（refill 或其他扩容可能刚把它填满）。
	// 锁顺序固定为 growMu -> mu，不存在反向加锁，不会死锁。
	// 用可用数（不含超龄连接）判断：超龄连接 pick() 选不中，池子
	// 实际已无可用连接，必须补新连接顶上。
	p.mu.Lock()
	needGrow := !p.closed && p.usableCountLocked() < p.size
	backoff := time.Until(p.refillRetryAt)
	p.mu.Unlock()
	if !needGrow {
		p.growMu.Unlock()
		return false, nil
	}
	if backoff > 0 {
		// 退避期内不拨号：refill 本轮跳过，DialStream 回落 v2。
		// 退避截止后由 refill 下一轮或新的 DialStream 再试。
		p.growMu.Unlock()
		return false, errPoolRefillBackoff
	}
	p.growing = true
	p.growDone = make(chan struct{})
	p.growMu.Unlock()

	mc, proto, err := p.dialOne()

	p.growMu.Lock()
	p.growing = false
	close(p.growDone)
	p.growMu.Unlock()

	if err != nil {
		delay, failures := p.noteRefillFailure()
		log.Printf("pool: refill dial failed (%d consecutive), backing off %v before next attempt", failures, delay.Round(time.Millisecond))
		return false, err
	}
	if proto != 3 && proto != 4 {
		// 服务端是 v2：不支持复用，关掉这条连接，调用方回落 v2。
		// v2only 标记另有 10 分钟门控，这里同样记退避不冲突。
		_ = mc.Close()
		_, _ = p.noteRefillFailure()
		return false, ErrMuxNotSupported
	}
	// 拨号成功：退避清零（哪怕下面发现池已被填满、这条连接被关掉，
	// 也说明节点可达，不该继续退避）。
	p.resetRefillBackoff()
	p.mu.Lock()
	if !p.closed && p.usableCountLocked() < p.size {
		p.conns = append(p.conns, mc)
		p.mu.Unlock()
		return true, nil
	}
	// 池在拨号期间已被 refill 填满：多余连接直接关掉，不留孤儿。
	p.mu.Unlock()
	_ = mc.Close()
	return false, nil
}

// pick 选活动流最少的那条健康连接，没有则返回 nil。
// v4.5：排水中的连接和超龄的连接不再接新流。
func (p *Pool) pick() *MuxConn {
	p.mu.Lock()
	defer p.mu.Unlock()
	var best *MuxConn
	bestN := -1
	for _, mc := range p.conns {
		if mc == nil || mc.isDead() {
			continue
		}
		if !mc.drainingAt.IsZero() {
			continue
		}
		if p.maxAge > 0 && time.Since(mc.createdAt) >= p.maxAge {
			continue
		}
		if n := mc.streamCount(); best == nil || n < bestN {
			best, bestN = mc, n
		}
	}
	return best
}

// Close 关闭池及全部连接（只执行一次）。
// MUX-6：先等 refillLoop 退出（在途的 refill 拨号完成后才退出），
// 再取连接列表关闭，避免 refill 在 Close 之后又往旧池里加新连接。
// L-23：等 refill 设 35 秒时限——在途拨号最长约 DialTimeoutSec+SetupTimeoutSec，
// 超时后不再等，直接关池，避免 Close 无限期卡住。
// v4.11（C-1/M-12）：先置 closed 并关闭 closedCh、唤醒 growOne 等待者，
// 再等 refill——在途 DialStream/growOne 立即看到关闭并返回，不再对着
// 已关闭的池紧循环；refill 看到 closed 也不再往池里加连接。
func (p *Pool) Close() {
	p.once.Do(func() {
		close(p.stop)
		if p.closedCh != nil {
			close(p.closedCh)
		}
	})
	p.mu.Lock()
	p.closed = true
	p.mu.Unlock()
	select {
	case <-p.refillDone:
	case <-time.After(poolCloseWaitTimeout):
		log.Printf("pool: close timed out waiting for refill after %v, closing anyway", poolCloseWaitTimeout)
	}
	p.mu.Lock()
	conns := p.conns
	p.conns = nil
	p.mu.Unlock()
	for _, mc := range conns {
		if mc != nil {
			_ = mc.Close()
		}
	}
}

// DialStream 开一条到目标的流（复用模式；服务端不支持 v3 时回落 v2 单连接）。
// 返回 io.ReadWriteCloser，代理层直接当普通连接用。
// v4.10 严格复用：流只走池子里的连接。
//   - 池子低于目标大小时才扩容，且扩容拨号单飞（growOne），突发并发不再
//     各自现拨 TLS 连接；
//   - 池子已满员时等流位释放（短间隔重拾 pick），不再现拨超出池子上限的
//     连接；等满 poolDialWaitTimeout 仍无空位才回落 v2（兜底）。
//
// 自适应扩/缩仍由后台 refillLoop 负责，本函数不改池大小。
// v4.11（C-1）：循环每次都查池关闭与总时限，growOne 未扩容且仍无可用
// 连接时睡一小会再重拾——池关闭后 pick() 恒为 nil、growOne 恒返回
// (false, nil)，旧循环无睡眠无时限地空转、占满一个 CPU 核；
// 回落 DialTunnel 走 dialTunnelFallback（H-2：并发上限 + 总时限）。
func DialStream(cfg *Config, host string, port int) (io.ReadWriteCloser, error) {
	pool := cfg.Pool()
	// MUX-5：已知当前节点不支持 v3 且重试期未到，直接走 v2，
	// 不再每次先拨一次复用连接（TCP+uTLS+认证）再回落。
	start := time.Now()
	overallDeadline := start.Add(dialStreamTotalTimeout)
	if pool.isV2Only() {
		return dialTunnelFallback(cfg, host, port, overallDeadline, fallbackReasonV2Only, nil)
	}
	deadline := start.Add(poolDialWaitTimeout)
	for {
		// C-1：池已关闭（切节点/断开丢弃旧池）时立即返回，不再紧循环。
		if pool.isClosed() {
			return nil, io.ErrClosedPipe
		}
		// C-1：总时限兜底——无论在哪一分支，超时都不再循环。
		if time.Now().After(overallDeadline) {
			return nil, errors.New("mux: dial stream timed out")
		}
		// 先看池里有没有可用的复用连接
		if mc := pool.pick(); mc != nil {
			start := time.Now()
			if s, err := mc.openStream(host, port); err == nil {
				// v4.5：建流延迟进 EMA，超 2 秒不扩池。
				pool.noteLatency(time.Since(start))
				return s, nil
			} else if errors.Is(err, ErrTargetConnectFailed) {
				return nil, err
			} else if errors.Is(err, errTooManyStreams) {
				// v4.5：流已满是需求超过容量的信号，记一次等待。
				pool.noteWait()
			}
			// 其他错误（连接刚死等）：往下走，看是扩容还是等空位。
		} else {
			// 池里没有可用连接，但可用连接已满员，说明需求超过容量。
			if usable, size := pool.poolState(); usable >= size {
				pool.noteWait()
			}
		}
		// 池子低于目标大小：单飞扩容拨号；已有扩容在途或池已被填满时
		// growOne 返回 (false, nil)，直接重拾 pick()。
		if usable, size := pool.poolState(); usable < size {
			grew, err := pool.growOne()
			if err != nil {
				if errors.Is(err, ErrMuxNotSupported) {
					// 门控判定是否置 v2only：池空立即置（真·旧服务端
					// 下次直接走 v2）；池里还有健康连接时单次瞬时
					// 失败不置，连续失败达阈值才置——本条流仍回落，
					// 后续流继续用健康池子（见 noteMuxNotSupported）。
					pool.noteMuxNotSupported(err)
				}
				// 复用连接拨不通（或补连接退避期内不拨号）：回落 v2
				// 单连接（DialTunnel 自带故障转移），不紧重试 mux 拨号。
				reason := fallbackReasonGrowError
				if errors.Is(err, errPoolRefillBackoff) {
					reason = fallbackReasonBackoff
				}
				return dialTunnelFallback(cfg, host, port, overallDeadline, reason, err)
			}
			_ = grew // 无论是否由本次调用扩容，都重拾 pick() 再试
			// C-1：growOne 未扩容且池里仍无可用连接时睡一小会再重拾，
			// 避免无进展时高频空转。
			if pool.pick() == nil {
				time.Sleep(poolPickRetryInterval)
			}
			continue
		}
		// 池子已满员：等流位释放，不再现拨新 TLS 连接。
		if time.Now().After(deadline) {
			// 等太久仍无空位：回落 v2 单连接兜底，不让调用方无限等下去。
			return dialTunnelFallback(cfg, host, port, overallDeadline, fallbackReasonPoolFullTimeout, nil)
		}
		time.Sleep(poolPickRetryInterval)
	}
}

// pruneDeadLocked 从池里删掉已死的连接（调用方须持 p.mu）。
// 只删引用，不 Close——死连接的 closeAll 早已执行过（幂等）。
func (p *Pool) pruneDeadLocked() {
	live := p.conns[:0]
	for _, mc := range p.conns {
		if mc != nil && !mc.isDead() {
			live = append(live, mc)
		}
	}
	// 清掉尾部残留引用，避免已死连接被切片尾部继续引用。
	for i := len(live); i < len(p.conns); i++ {
		p.conns[i] = nil
	}
	p.conns = live
}

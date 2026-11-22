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
	"net"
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
	// openTimeout 等 OPEN-ACK 的时限。
	openTimeout = 15 * time.Second
	// poolRefillInterval 池后台补连接的检查间隔。
	poolRefillInterval = 5 * time.Second
)

// ErrMuxNotSupported 服务端不支持 v3 复用（认证被拒或 READY 无 proto）。
// 客户端据此回落到 v2 单连接，并标记该节点为 v2only，10 分钟后再试复用
// （以便服务端升级后能自动切回 v3）。
var ErrMuxNotSupported = errors.New("server does not support mux (v3)")

// errTooManyStreams 一条连接上的流已到上限（MaxStreamsPerConn），
// 调用方据此判断需求超过容量（自适应扩池的信号之一）。
var errTooManyStreams = errors.New("mux: too many streams on this connection")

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
	timer     *time.Timer // SetDeadline 的定时器，干净关闭时停掉（MUX-7）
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
func (s *Stream) Write(p []byte) (int, error) {
	if s.closed.Load() {
		return 0, io.ErrClosedPipe
	}
	total := 0
	for len(p) > 0 {
		n := len(p)
		if n > RelayChunk {
			n = RelayChunk
		}
		if err := s.mc.writeFrame(FrameData, s.id, p[:n]); err != nil {
			return total, err
		}
		total += n
		p = p[n:]
	}
	return total, nil
}

// Close 发 CLOSE 帧并清理本流（幂等）。
func (s *Stream) Close() error {
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		if s.timer != nil {
			s.timer.Stop() // MUX-7：干净关闭后定时器不再触发 fail
		}
		_ = s.mc.writeFrame(FrameClose, s.id, nil)
		s.mc.removeStream(s.id)
		close(s.done)
	})
	return nil
}

// SetDeadline 设置读写时限（控制台测连通性时防卡住）：
// 到时即关闭本流（只影响本流，不影响池里其他流）。
// 用 time.AfterFunc 实现，流正常结束后定时器触发也是空操作（fail 幂等）。
func (s *Stream) SetDeadline(d time.Time) error {
	if d.IsZero() {
		return nil
	}
	delay := time.Until(d)
	if delay <= 0 {
		s.fail(io.EOF)
		return nil
	}
	s.timer = time.AfterFunc(delay, func() { s.fail(io.EOF) })
	return nil
}

// fail 池连接断开或收到 RESET 时调用：标记关闭，唤醒正在 Read 的调用方，
// 并从池 map 里删掉本流（MUX-7：否则过期条目一直撑大 streamCount()）。
func (s *Stream) fail(err error) {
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

// dialMuxServer 对指定节点拨通一条复用连接：TLS -> 认证（proto=3）-> 等 READY。
// 返回 MuxConn 和服务端协议版本（v2 服务端为 0，调用方据此决定是否回落）。
func dialMuxServer(cfg *Config, srv *Server) (*MuxConn, int, error) {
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
	// v3 认证：proto=3，host/port 为空（目标由 OPEN 帧携带）。
	packet, authKey, cPriv, salt, err := BuildAuthPacket(srv.psk, srv.KeyID, "", 0, 3)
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
	payload, err := ReadDataFrame(br, authKey)
	if err != nil {
		// 认证被拒（v2 服务端不认 proto=3 的空 host 认证）或中途断开：
		// 视为服务端不支持 v3，调用方回落 v2。TCP/TLS 阶段的错误在前面
		// 已返回，不会走到这里。
		_ = conn.Close()
		return nil, 0, fmt.Errorf("%w: read READY: %v", ErrMuxNotSupported, err)
	}
	if string(payload) == "ERROR" {
		_ = conn.Close()
		return nil, 0, ErrTargetConnectFailed
	}
	sPub, proto, err := ParseReady(payload)
	if err != nil {
		_ = conn.Close()
		return nil, 0, fmt.Errorf("server: unexpected reply %q", payload)
	}
	if proto < 3 {
		// 服务端接受了认证但 READY 里没有 proto：不支持 v3。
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
	tc := &TunnelConn{conn: conn, br: br, keyC2S: c2s, keyS2C: s2c}
	mc := &MuxConn{
		tc: tc, streams: make(map[uint32]*Stream),
		done: make(chan struct{}), createdAt: time.Now(),
	}
	go mc.readLoop()
	go mc.pingLoop()
	return mc, proto, nil
}

// writeFrame 加密打包一帧并写给隧道（加写锁，防多 goroutine 交错）。
func (m *MuxConn) writeFrame(typ byte, streamID uint32, body []byte) error {
	if m.dead.Load() {
		return io.ErrClosedPipe
	}
	payload := BuildMuxPayload(typ, streamID, body)
	fr, err := BuildDataFrame(m.tc.keyC2S, payload)
	if err != nil {
		return err
	}
	m.writeMu.Lock()
	defer m.writeMu.Unlock()
	_, err = WriteAll(m.tc.conn, fr)
	return err
}

// readLoop 单 goroutine 读帧，按流 ID 分发到各 Stream 的 recv 通道。
// 隧道断开/解密失败时关闭全部流并标记死亡。
func (m *MuxConn) readLoop() {
	defer m.closeAll()
	for {
		payload, err := ReadDataFrame(m.tc.br, m.tc.keyS2C)
		if err != nil {
			return
		}
		typ, id, body, err := ParseMuxPayload(payload)
		if err != nil {
			return
		}
		switch typ {
		case FrameData:
			m.mu.Lock()
			s, ok := m.streams[id]
			m.mu.Unlock()
			if !ok || s == nil {
				continue
			}
			select {
			case s.recv <- body:
			case <-s.done:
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
			return
		}
	}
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

// openStream 开一条流：分配流 ID、发 OPEN、等 OPEN-ACK 或 RESET（15 秒超时）。
func (m *MuxConn) openStream(host string, port int) (*Stream, error) {
	if m.dead.Load() {
		return nil, io.ErrClosedPipe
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
		recv:     make(chan []byte, 16),
		openDone: make(chan error, 1),
		done:     make(chan struct{}),
	}
	m.streams[id] = s
	m.mu.Unlock()

	openBody, err := json.Marshal(MuxOpenData{Host: host, Port: port})
	if err != nil {
		m.removeStream(id)
		return nil, err
	}
	if err := m.writeFrame(FrameOpen, id, openBody); err != nil {
		m.removeStream(id)
		return nil, err
	}
	select {
	case err := <-s.openDone:
		if err != nil {
			m.removeStream(id)
			return nil, err
		}
		return s, nil
	case <-time.After(openTimeout):
		m.removeStream(id)
		s.fail(errors.New("mux: open stream timeout"))
		return nil, errors.New("mux: open stream timeout")
	case <-m.done:
		m.removeStream(id)
		return nil, io.ErrClosedPipe
	}
}

// Pool 连接池：维持若干条复用连接到当前节点，新流走最闲的那条。
// 服务端不支持 v3 时 v2only 置位，DialStream 回落到 DialTunnel（v2 单连接）。
// v2only 10 分钟后自动清除，再试一次复用（以便服务端升级后能切回 v3）。
type Pool struct {
	cfg        *Config
	size       int
	minSize    int           // v4.5 自适应下限（默认 4）
	maxSize    int           // v4.5 自适应上限（默认 16）
	maxAge     time.Duration // v4.5：池连接最长存活时间，0 表示不轮换
	mu         sync.Mutex
	conns      []*MuxConn
	v2only     bool
	v2since    time.Time
	stop       chan struct{}
	once       sync.Once
	closed     bool          // Close() 后为 true，在途 refill / DialStream 不再往池里加连接
	refillDone chan struct{} // refillLoop 退出时关闭，Close() 等它（MUX-6）
	// v4.5 自适应信号（都由 mu 保护）：
	latEMA       time.Duration // 最近拨号 + 建流延迟的 EMA（alpha 0.2）
	lastDialFail time.Time     // 最近一次拨号失败的时间
	lastWait     time.Time     // 最近一次新流等过空位的时间
	idleTicks    int           // 连续空闲的自适应 tick 数
	tickCount    int           // refill 轮数（自适应每 2 轮跑一次，即 10 秒）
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
	p := &Pool{cfg: cfg, size: size, minSize: minSize, maxSize: maxSize, maxAge: cfg.PoolMaxAge(), stop: make(chan struct{}), refillDone: make(chan struct{})}
	go p.refillLoop()
	return p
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
		p.v2only = false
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
	for i := 0; i < need; i++ {
		if mc, proto, err := p.dialOne(); err == nil {
			if proto < 3 {
				// 服务端是 v2：不支持复用，标记回落并关闭这条连接
				_ = mc.Close()
				p.markV2Only()
				return
			}
			p.mu.Lock()
			// v4.5：按健康连接数算名额（排水中的不占名额），否则新连接会被误关。
			if !p.closed && p.healthyCountLocked() < p.size {
				p.conns = append(p.conns, mc)
				p.mu.Unlock()
			} else {
				// 池已关闭或并发补连接已把池填满：多余的关掉，不超上限。
				p.mu.Unlock()
				_ = mc.Close()
			}
		} else {
			if errors.Is(err, ErrMuxNotSupported) {
				p.markV2Only()
			}
			// 拨不通：等下一轮再试，不阻塞调用方
			return
		}
	}
}

// markV2Only 标记当前节点不支持 v3（记录时间，供 10 分钟后重试）。
func (p *Pool) markV2Only() {
	p.mu.Lock()
	p.v2only = true
	p.v2since = time.Now()
	p.mu.Unlock()
}

// isV2Only 当前节点是否已知不支持 v3 且重试期未到（MUX-5：
// DialStream 用它直接走 v2，不再每次先付一次复用握手）。
// 重试期已过时清标记、返回 false，让调用方再试一次复用。
func (p *Pool) isV2Only() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.v2only {
		return false
	}
	if time.Since(p.v2since) >= v2RetryInterval {
		p.v2only = false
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
	start := time.Now()
	mc, proto, err := dialMuxServer(p.cfg, servers[0])
	if err != nil {
		// v4.5：拨号失败是服务端压力信号，30 秒内不扩池。
		p.noteDialFail()
		return nil, 0, err
	}
	// v4.5：拨号延迟进 EMA，超 2 秒不扩池。
	p.noteLatency(time.Since(start))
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
func (p *Pool) Close() {
	p.once.Do(func() { close(p.stop) })
	<-p.refillDone
	p.mu.Lock()
	p.closed = true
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
func DialStream(cfg *Config, host string, port int) (io.ReadWriteCloser, error) {
	pool := cfg.Pool()
	// MUX-5：已知当前节点不支持 v3 且重试期未到，直接走 v2，
	// 不再每次先拨一次复用连接（TCP+uTLS+认证）再回落。
	if pool.isV2Only() {
		return DialTunnel(cfg, host, port)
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
		// 其他错误（连接刚死等）：继续往下走，现拨一条
	} else {
		// v4.5：池里没有可用连接，但健康连接已满员，说明需求超过容量。
		pool.mu.Lock()
		full := pool.healthyCountLocked() >= pool.size
		pool.mu.Unlock()
		if full {
			pool.noteWait()
		}
	}
	// 池里没有可用连接：现拨一条（失败则回落 v2）
	mc, proto, err := pool.dialOne()
	if err != nil {
		if errors.Is(err, ErrTargetConnectFailed) {
			return nil, err
		}
		if errors.Is(err, ErrMuxNotSupported) {
			// 当前节点不支持 v3：标记回落，下次直接走 v2
			pool.markV2Only()
		}
		// 复用连接拨不通：回落 v2 单连接（DialTunnel 自带故障转移）
		return DialTunnel(cfg, host, port)
	}
	if proto < 3 {
		// 服务端是 v2：标记回落，关闭这条连接，走 v2 单连接
		_ = mc.Close()
		pool.markV2Only()
		return DialTunnel(cfg, host, port)
	}
	// 把新连接放进池里，再开流。先清掉已死的连接再算名额：池死后 conns 里
	// 仍占着死连接，旧代码按健康数算满时新连接进不了池、用完一次就成
	// 孤儿——孤儿的 pingLoop 永远跑下去，服务端永不回收，2026-11-22
	// 安卓手机就是这样占满 CloudCone 85 个名额的。实在进不了池
	// （池已关或全是活连接）时，用完即关，不留孤儿。
	pool.mu.Lock()
	pool.pruneDeadLocked()
	pooled := false
	// v4.5：按健康连接数算名额（排水中的不占名额）。
	if !pool.closed && pool.healthyCountLocked() < pool.size {
		pool.conns = append(pool.conns, mc)
		pooled = true
	}
	pool.mu.Unlock()
	// v4.5：建流延迟进 EMA，超 2 秒不扩池。
	start := time.Now()
	s, err := mc.openStream(host, port)
	if err != nil {
		// 开流失败：这条连接没进池也不会再被用，立即关掉。
		_ = mc.Close()
		return nil, err
	}
	pool.noteLatency(time.Since(start))
	if pooled {
		return s, nil
	}
	return &ownedStream{Stream: s, mc: mc}, nil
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

// ownedStream 没进池的连接只为本流服务：流关闭时连同连接一起关闭，
// 不留孤儿连接（DialStream 孤儿泄漏修复，2026-11-23）。
type ownedStream struct {
	*Stream
	mc   *MuxConn
	once sync.Once
}

func (s *ownedStream) Close() error {
	err := s.Stream.Close()
	s.once.Do(func() { _ = s.mc.Close() })
	return err
}

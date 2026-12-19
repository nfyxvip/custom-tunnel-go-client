// 自定义加密隧道 - Go 客户端：协议 v3 多路复用
// 一条 TLS 连接上跑多条流（连接池），每条流对应一个目标连接。
// 目标：把每天成百上千条 TLS 连接降到几条长连接，削弱 NDSS 聚合判断的输入。
//
//	DialStream(cfg, host, port)：开一条流（io.ReadWriteCloser）。
//	服务端支持 v3（READY 带 proto:3）时走池；旧 v2 服务端回落到 DialTunnel
//	（v2 单连接），行为与原来一致。
//	建流时等 OPEN-ACK（目标已拨通）或 RESET（按帧体原因分类：
//	目标连不上 → ErrTargetConnectFailed 快速失败；busy → 换连接
//	退避重试；协议错误 → 快速失败。旧服务端无帧体 RESET 按
//	目标连不上处理）。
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
	"sync"
	"sync/atomic"
	"time"
)

const (
	// DefaultPoolSize 连接池默认大小（配置 pool_size 可改，范围 1-64）。
	// v4.49 连接数收敛正式版：默认 4/2/8（lsj33 真机试点下行
	// 130/160、loaded 471ms，不低于同段 8/4/16），减少长连接特征；
	// 大流仍可在上限内扩池。显式配置可恢复更大池。
	DefaultPoolSize = 4
	// DefaultPoolMaxAgeSec 池连接默认最长存活时间（秒，配置 pool_max_age_sec 可改）。
	// v4.5 轮换：长连接跑大流量久了会被越压越慢，到时自动换新连接。
	DefaultPoolMaxAgeSec = 300
	// DefaultPoolMinSize / DefaultPoolMaxSize 自适应池的下限/上限
	// （配置 pool_min_size / pool_max_size 可改）。
	DefaultPoolMinSize = 2
	DefaultPoolMaxSize = 8
	// poolRefillInterval 池后台补连接的检查间隔。
	poolRefillInterval = 5 * time.Second
	// maxConsecutiveBadFrames 连续坏帧上限（与服务端 H-6 同口径）：
	// 解密失败的下行帧只丢弃不重连，但连续超过这个数说明对端已损坏
	// 或在故意发垃圾，断开整条池连接。好帧把计数清零，偶发单帧损坏
	// （链路丢包/坏帧）不会误杀整条连接上的全部流。
	maxConsecutiveBadFrames = 32
	// streamRecvBufferFrames 每条流的下行接收缓冲（帧数）。
	// Batch 4 评估（64→16？）：服务端下行帧现 16000B，64 帧=约 1MB/流，
	// 16 帧=约 256KB/流。队列只在本地读者（Relay→浏览器 socket）跟不上
	// 时才填充；256KB 在 190Mbps 下约 10ms 缓冲，够吸收 goroutine 调度
	// 抖动，理论上 16 帧可降慢读场景的排队延迟与内存上限。但用户尚在
	// 做节点基线复测（参数冻结约定），且 16 帧让 readLoop 更早被单条
	// 慢流顶住、连累同连接其他流（投递超时才 RESET）。本批保持 64，
	// 基线测完后建议 A/B 16 与 64 再定。
	streamRecvBufferFrames = 64
)

// 以下时限是 var 而非 const，供测试调小以快速触发超时路径；生产用默认值。
var (
	// pingInterval 池连接保活间隔（PING 帧，防 NAT/防火墙丢弃，也刷新服务端空闲计时）。
	pingInterval = 60 * time.Second
	// muxLivenessTimeout 入站存活时限（严-3）：距上次收到任何入站帧
	// （含 PONG）超过它即判定连接已被 NAT/防火墙黑洞，pingLoop 主动
	// 关连接、pick 不再选它、readLoop 读时限也以它为界。取 2.5 个
	// ping 周期：容忍一次 PONG 丢失/延迟，又不让黑洞连接长期接新流。
	muxLivenessTimeout = 150 * time.Second
	// streamIdleTimeout 流空闲时限（严-3）：任一方向（读到 DATA 或
	// 写出 DATA）有活动即刷新；双向都空闲超过它，Read 返回
	// errStreamIdleTimeout 并中止本流，不再无限阻塞。取 30 分钟：
	// 正常长下载持续有数据、不会被误杀；长轮询/SSH 类空闲流在
	// 30 分钟内也不受影响，超过则按死流清理（排水连接靠它退役）。
	streamIdleTimeout = 30 * time.Minute
	// openTimeout 等 OPEN-ACK 的总时限（全部 OPEN 重试尝试共用，
	// 重试不延长总时限）。严-2：与服务端目标拨号时限 30 秒对齐——
	// 旧值 15 秒（单次窗口最大 9 秒）让拨号 9-30 秒的慢目标永远
	// 连不上。
	openTimeout = 30 * time.Second
	// openAckRetryTimeout 首个 OPEN 尝试等 OPEN-ACK 的时限：超时未
	// 收到 ACK（OPEN 或 ACK 帧可能被坏帧降级丢弃）即换新流 ID 重发
	// OPEN。严-2：首试占总预算大头（20/30 秒），给慢目标留足单次
	// 拨号窗口；后续尝试等待逐次翻倍并以剩余总时限为界（生产下
	// 第二次用完剩余约 10 秒），慢目标不再被反复重置。
	openAckRetryTimeout = 20 * time.Second
	// openMaxAttempts OPEN 尝试次数上限（含首次）。
	openMaxAttempts = 3
	// busyOpenMaxAttempts RESET 原因=busy 时 DialStream 换连接重试
	// OPEN 的总尝试上限（含首次，严-1），且受 DialStream 总时限约束。
	busyOpenMaxAttempts = 4
	// busyOpenBackoffBase busy 重试退避基数：base、2×base… 封顶
	// busyOpenBackoffMax，叠加 ±20% 抖动。
	busyOpenBackoffBase = 200 * time.Millisecond
	busyOpenBackoffMax  = 2 * time.Second
	// poolRefillBackoffBase / poolRefillBackoffMax 池补连接拨号失败
	// 后的退避：连续失败时等待按 base、2×base、4×base… 指数增长
	// （±20% 抖动），封顶 max；拨号成功即清零。防止节点不可达时
	// refill 与 DialStream 轮番紧重试、把拨号风暴打向服务端。
	poolRefillBackoffBase = 1 * time.Second
	poolRefillBackoffMax  = 60 * time.Second
	// muxWriteTimeout 隧道写方向的写时限（M-4）：超时则标记连接死亡并重建。
	muxWriteTimeout = 30 * time.Second
	// writeQueueMaxData 每条连接写队列里排队 DATA 帧的上限（中-13）：
	// 写调用方同步等待自己的帧写完（背压不变），队列只吸收并发
	// 写者；控制帧（OPEN/CLOSE/RESET/PING）不受此限、且优先于
	// 排队的 DATA 写出。超限的 DATA 写者等空位（受流 deadline 约束）。
	writeQueueMaxData = 512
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
	// 完成前超时、各自再拨；现对齐到 45 秒（40 秒 + 余量）。DialStream
	// 调用时另以其总时限为界（严-2），不会等满 45 秒。
	poolGrowWaitTimeout = 45 * time.Second
	// poolGrowMaxConcurrency 同时在途的池扩容拨号上限（中-10）：
	// refill 补多条连接时有限并行（不再串行逐条拨），DialStream
	// 突发扩容也以它为界、不会各自现拨。v4.27：3→6，配合启动
	// 预热把 pool_size 条连接尽快建满（池上限仍受每 IP 上限 16
	// 钳制，拨号失败有退避，不会打成风暴）。
	poolGrowMaxConcurrency = 6
	// dialStreamTotalTimeout DialStream 总时限（H-2，v4.11；严-2
	// 从 120 秒收紧）：池等待、扩容拨号、OPEN（含 busy 重试）与
	// 回落 DialTunnel 全部计入。取 35 秒 ≈ openTimeout 30 秒 +
	// 扩容/回落握手余量；OPEN 超时直接失败、不再整轮重开。
	dialStreamTotalTimeout = 35 * time.Second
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

// OPEN 失败分类（严-1/严-2）：DialStream 据此决定换连接重试、
// 快速失败还是走扩容/等待，不再把所有失败都当连接故障整轮重开。
var (
	// errOpenBusy RESET 原因=busy：服务端忙，换一条连接退避重试。
	errOpenBusy = errors.New("mux: server busy, retry open on another connection")
	// errOpenProtocol RESET 原因=protocol error（或未知原因）：快速失败。
	errOpenProtocol = errors.New("mux: server protocol error on open")
	// errOpenTimeout OPEN 等 ACK 超过总时限：慢目标，快速失败，
	// 不再触发 DialStream 整轮重开/回落重拨。
	errOpenTimeout = errors.New("mux: open stream timeout")
	// errStreamIdleTimeout 流双向空闲超过 streamIdleTimeout（严-3）。
	errStreamIdleTimeout = errors.New("mux: stream idle timeout")
)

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
	openDone  chan error  // 建流确认：OPEN-ACK → nil，RESET → 按原因分类的错误
	done      chan struct{}
	closeOnce sync.Once
	closed    atomic.Bool
	// cleanClose 对端发来 CLOSE 优雅关闭（中-4）：Read 先排空 recv
	// 里已排队的尾部 DATA 再返回 EOF；RESET/连接断开不置位，
	// 尾部数据可丢弃。置位必须在 close(done) 之前。
	cleanClose atomic.Bool
	// 半关闭（half-close pilot）：writeClosed=本端已发 HalfClose
	// （此后 Write 失败、Read 照常）；readEOF=对端已发 HalfClose
	// （Read 排空 recv 尾部 DATA 后 EOF、Write 照常，流不摘表，
	// 存活到 Close/fail）。readDone 在 readEOF 置位时关闭，唤醒
	// 阻塞中的 Read（手工构造的流可为 nil，靠 readEOF 兜底）。
	writeClosed atomic.Bool
	readEOF     atomic.Bool
	readDone    chan struct{}
	readEOFOnce sync.Once
	// lastActivity 最近一次双向活动（UnixNano，严-3 空闲超时用）：
	// 读到 DATA、写出 DATA 都刷新。零值（手工构造的流）按首次
	// Read 时刻处理。
	lastActivity atomic.Int64
	// M-32：timer 与 deadline 由 dlMu 保护，SetDeadline/Close/fail 都经它停 timer。
	dlMu     sync.Mutex
	timer    *time.Timer // SetDeadline 的定时器，干净关闭时停掉（MUX-7）
	deadline time.Time   // 最近一次 SetDeadline 设的值，零值表示未设
	// Batch B 流分类：目标与字节计数。累计达到阈值即 bulk，
	// 所在连接随之标记为 bulk 连接，后续交互流避开它。
	host       string
	port       int
	openedAt   time.Time
	likelyBulk bool // 建流时预判大流（域名后缀/同 host 历史）
	bulk       atomic.Bool
	bytesUp    atomic.Int64
	bytesDown  atomic.Int64
	bulkNoted  atomic.Bool // 已计入 mc.bulkStreams（防重复增减）
	rateNoted  atomic.Bool // 已上报大流吞吐样本
	// Batch C 条带化：stripePtr 非 nil 表示已升级/升级中（主条目）
	// 或本条目是辅助成员占位（stripeAux=true）。writeMu 串行化
	// 普通 Write 与 BEGIN 切换点（设计 §5.2）。stripeTried/
	// stripeLastTry 控制升级尝试并发与失败冷却。
	stripePtr     atomic.Pointer[stripeSession]
	stripeAux     bool
	stripeTried   atomic.Bool
	stripeLastTry atomic.Int64
	// v4.28 名额拒绝退避：下次允许尝试时刻、连续拒绝次数、
	// 本流生命周期内放弃条带化标记。
	stripeNextTry atomic.Int64
	stripeDenials atomic.Int32
	stripeGiveUp  atomic.Bool
	writeMu       sync.Mutex
}

// noteBytes 记录流字节并做动态分类（Batch B）：累计上下行达到
// 阈值时把本流标记为大流、所在连接标记为 bulk 连接，并把
// host 记入预判缓存。分配关闭时只计数不分类。
func (s *Stream) noteBytes(up bool, n int) {
	if n <= 0 {
		return
	}
	if up {
		s.bytesUp.Add(int64(n))
	} else {
		s.bytesDown.Add(int64(n))
	}
	cfg := s.mc.cfgOrNil()
	if cfg != nil {
		f := cfg.ensureFlow()
		if s.bulk.Load() || s.likelyBulk {
			f.bytesBulk.Add(int64(n))
		} else {
			f.bytesInteractive.Add(int64(n))
		}
	}
	if cfg != nil && cfg.FlowAllocationEnabled() && !s.bulk.Load() &&
		s.bytesUp.Load()+s.bytesDown.Load() >= cfg.bulkThresholdBytes() &&
		s.bulk.CompareAndSwap(false, true) {
		s.markBulkOnConn()
		cfg.ensureFlow().classifiedBulk.Add(1)
		cfg.noteBulkHost(s.host)
	}
	// Batch C：条带激活判定（预判大流/达阈值），与流分配开关无关。
	s.maybeTriggerStripe()
}

// markBulkOnConn 把本流计入所在连接的 bulk 流数（幂等）。
// 预判大流建流成功时也调用：它从一开始就占 bulk 名额，
// 交互流立刻避开这条连接，不等它跑满阈值。
func (s *Stream) markBulkOnConn() {
	if s.mc != nil && s.bulkNoted.CompareAndSwap(false, true) {
		s.mc.bulkStreams.Add(1)
	}
}

// unmarkBulkOnConn 流结束时释放 bulk 名额（幂等，与 mark 配对）。
func (s *Stream) unmarkBulkOnConn() {
	if s.mc != nil && s.bulkNoted.CompareAndSwap(true, false) {
		s.mc.bulkStreams.Add(-1)
	}
	// 大流吞吐样本（节点质量）：只报已确认大流且字节够多
	// （>=256KiB，防预判大流实际是小流时低速率污染 EWMA）。
	if s.bulk.Load() && s.bytesUp.Load()+s.bytesDown.Load() >= 256<<10 &&
		s.rateNoted.CompareAndSwap(false, true) && s.mc != nil {
		if cfg := s.mc.cfgOrNil(); cfg != nil && !s.openedAt.IsZero() {
			cfg.noteNodeBulkRate(s.mc.serverName,
				s.bytesUp.Load()+s.bytesDown.Load(), time.Since(s.openedAt))
		}
	}
}

// isBulkForWrite 写队列分级用：已确认或预判大流都按大流排队。
func (s *Stream) isBulkForWrite() bool {
	return s.bulk.Load() || s.likelyBulk
}

// NodeName 返回本流实际走的节点名（Batch A：控制台/日志展示
// 规则流量到底落到了哪个节点，含故障转移后的实际节点）。
func (s *Stream) NodeName() string {
	if s.mc == nil {
		return ""
	}
	return s.mc.serverName
}

// touchActivity 刷新流的最近活动时刻（严-3）。
func (s *Stream) touchActivity() {
	s.lastActivity.Store(time.Now().UnixNano())
}

// idleDeadline 返回当前空闲超时截止时刻；lastActivity 未初始化时
// 先以当前时刻初始化（手工构造的流不被立即判空闲）。
func (s *Stream) idleDeadline() time.Time {
	last := s.lastActivity.Load()
	if last == 0 {
		s.touchActivity()
		last = s.lastActivity.Load()
	}
	return time.Unix(0, last).Add(streamIdleTimeout)
}

// drainCleanTail 干净关闭/对端半关闭后非阻塞排空 recv 里一帧尾部
// DATA（中-4）：取到非空载荷放进 pending 返回 true，队列已空返回
// false。DATA 帧在 CLOSE/HalfClose 之前到达且 readLoop 顺序投递，
// 调用时尾部数据已全部在 recv 里，非阻塞排空即完整。
func (s *Stream) drainCleanTail() bool {
	for {
		select {
		case payload := <-s.recv:
			if len(payload) > 0 {
				s.pending = payload
				return true
			}
		default:
			return false
		}
	}
}

// Read 返回解密后的载荷。流关闭/RESET/池连接断开时返回错误。
// 中-4：对端 CLOSE 优雅关闭时先排空已排队的尾部 DATA 再 EOF——
// DATA 帧在 CLOSE 之前到达且 readLoop 顺序投递，done 关闭时尾部
// 数据已全部在 recv 里；旧实现 done/recv 同时就绪时 select 随机
// 选，done 先中则尾部数据被丢弃。RESET/断开路径仍可丢弃尾部。
// 严-3：双向空闲超过 streamIdleTimeout 返回 errStreamIdleTimeout
// 并中止本流，Read 不再无限阻塞；等待期间写方向有活动则顺延。
// 对端半关闭（FrameHalfClose）时同干净关闭排空尾部 DATA 后 EOF，
// 但流不关闭、Write 照常（half-close pilot）。
func (s *Stream) Read(p []byte) (int, error) {
	for len(s.pending) == 0 {
		// 中-4：done 已关闭时先定性——干净关闭排空尾部 DATA，
		// RESET/断开确定性丢弃尾部，不靠 select 随机选。
		select {
		case <-s.done:
			if s.cleanClose.Load() && s.drainCleanTail() {
				continue
			}
			return 0, io.EOF
		default:
		}
		// 对端半关闭：排空尾部 DATA 后 EOF；流本身未关闭，
		// Write 仍可用（half-close pilot）。
		if s.readEOF.Load() {
			if s.drainCleanTail() {
				continue
			}
			return 0, io.EOF
		}
		// streamIdleTimeout<=0 表示禁用空闲超时（idleC 为 nil 永不触发）。
		var idle *time.Timer
		var idleC <-chan time.Time
		if streamIdleTimeout > 0 {
			idle = time.NewTimer(time.Until(s.idleDeadline()))
			idleC = idle.C
		}
		stopIdle := func() {
			if idle != nil {
				idle.Stop()
			}
		}
		select {
		case <-s.done:
			stopIdle()
			// 排空尾部 DATA（非阻塞：数据已全部排队，见上）。
			if s.cleanClose.Load() && s.drainCleanTail() {
				continue
			}
			return 0, io.EOF
		case <-s.readDone:
			stopIdle()
			// 对端半关闭：同上排空尾部 DATA 后 EOF，Write 不受影响。
			if s.drainCleanTail() {
				continue
			}
			return 0, io.EOF
		case payload, ok := <-s.recv:
			stopIdle()
			if !ok {
				return 0, io.EOF
			}
			// 与 RESET/断开竞态时同样丢弃尾部（干净关闭不丢）。
			select {
			case <-s.done:
				if !s.cleanClose.Load() {
					return 0, io.EOF
				}
			default:
			}
			if len(payload) == 0 {
				continue
			}
			s.touchActivity()
			s.pending = payload
		case <-idleC:
			if time.Now().Before(s.idleDeadline()) {
				continue // 等待期间写方向有活动，顺延再等
			}
			if sess := s.stripePtr.Load(); sess != nil && !s.stripeAux {
				sess.sendResetAll()
			} else if s.mc != nil {
				s.mc.removeStream(s.id)
				go func() { _ = s.mc.writeFrame(FrameReset, s.id, nil) }()
			}
			s.fail(errStreamIdleTimeout)
			return 0, errStreamIdleTimeout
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
	if s.closed.Load() || s.writeClosed.Load() {
		// writeClosed：本端已半关闭，HalfClose 之后不许再发 DATA。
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
		// Batch C：writeMu 与 BEGIN 切换互斥——BEGIN 发出后只发
		// 分片，之前只发普通 DATA，切换点无交错（设计 §5.2）。
		s.writeMu.Lock()
		if s.writeClosed.Load() {
			// 与 CloseWrite 竞态：HalfClose 已在 writeMu 内发出，
			// 本片不得再排到它后面（DATA 顺序不破）。
			s.writeMu.Unlock()
			return total, io.ErrClosedPipe
		}
		var err error
		if sess := s.stripePtr.Load(); sess != nil && sess.isBeginSent() {
			err = sess.writeChunk(p[:n], s.deadlineValue())
		} else {
			err = s.mc.writeFrameClass(FrameData, s.id, p[:n], s.deadlineValue(), s.isBulkForWrite())
		}
		s.writeMu.Unlock()
		if err != nil {
			if errors.Is(err, errStreamDeadline) {
				s.fail(err)
			}
			return total, err
		}
		s.noteBytes(true, n) // Batch B：字节计数与大流分类
		s.touchActivity()    // 严-3：写出算活动，顺延空闲超时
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

// halfCloseSupported 本流能否真半关闭（half-close pilot）：连接已
// 获 READY "half1" 回授且本流未条带化。旧服务端未回授、条带流
// （含升级中/辅助占位）一律不支持，CloseWrite 回落整流 Close、
// Relay 回落双关，行为与旧版一致，永不向旧服务端发 HalfClose。
func (s *Stream) halfCloseSupported() bool {
	return s.mc != nil && s.mc.halfCap && !s.stripeAux &&
		s.stripePtr.Load() == nil
}

// CloseWrite 半关闭写方向（half-close pilot）：回授连接上发一帧
// FrameHalfClose（只发一次，重复调用为空操作），此后 Write 失败、
// Read 照常收尾部数据，流存活到 Close/fail。未回授/条带流回落
// Close() 整流关闭。持 writeMu 发帧，与 Write 分片/BEGIN 切换
// 互斥：已排队的同流 DATA 先于 HalfClose 写出（写队列同流保序），
// HalfClose 之后不再有 DATA 入队。
func (s *Stream) CloseWrite() error {
	if s.closed.Load() {
		return io.ErrClosedPipe
	}
	if !s.halfCloseSupported() {
		return s.Close()
	}
	s.writeMu.Lock()
	if s.closed.Load() {
		s.writeMu.Unlock()
		return io.ErrClosedPipe
	}
	if s.stripePtr.Load() != nil {
		// 与条带升级竞态：升级已占位，本流按条带旧行为整流关闭。
		s.writeMu.Unlock()
		return s.Close()
	}
	if !s.writeClosed.CompareAndSwap(false, true) {
		s.writeMu.Unlock()
		return nil // 已发过，只发一次
	}
	err := s.mc.writeFrame(FrameHalfClose, s.id, nil)
	s.writeMu.Unlock()
	if err == nil {
		s.touchActivity() // 严-3：半关闭算活动，顺延空闲超时
	}
	// 发帧失败（连接已死等）不回滚 writeClosed：帧可能已部分写出，
	// 此后 Write 必须继续失败，Read 侧由连接断开收尾。
	return err
}

// noteRemoteHalfClose 对端发来 FrameHalfClose（half-close pilot）：
// 只置 readEOF 并唤醒 Read 排空尾部 DATA 后 EOF，不关 done、不摘
// 表、不动 Write——流存活到本端 Close 或 fail 为止。重复帧幂等。
func (s *Stream) noteRemoteHalfClose() {
	s.readEOFOnce.Do(func() {
		s.readEOF.Store(true)
		if s.readDone != nil {
			close(s.readDone)
		}
		s.touchActivity()
	})
}

// Close 发 CLOSE 帧并清理本流（幂等）。
// 中-13：CLOSE 是控制帧，走写队列优先通道，不再排在批量 DATA
// 后面等满 muxWriteTimeout；队列里同流先排队的 DATA 仍先于
// CLOSE 写出（顺序不破）。
func (s *Stream) Close() error {
	s.unmarkBulkOnConn() // Batch B：释放 bulk 名额+上报吞吐（幂等）
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		s.stopDeadlineTimer()
		if sess := s.stripePtr.Load(); sess != nil && !s.stripeAux {
			// Batch C：发 END 保证上行尾部完整送达，后台排空清理；
			// 主条目从表移除，辅助占位由会话收尾时移除。
			sess.clientClose()
			if s.mc != nil {
				s.mc.removeStream(s.id)
			}
		} else if s.mc != nil {
			_ = s.mc.writeFrame(FrameClose, s.id, nil)
			s.mc.removeStream(s.id)
		}
		if s.done != nil {
			close(s.done)
		}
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

// stopDeadlineTimer 停掉 SetDeadline 的定时器（MUX-7/M-32）。
func (s *Stream) stopDeadlineTimer() {
	s.dlMu.Lock()
	if s.timer != nil {
		s.timer.Stop()
		s.timer = nil
	}
	s.dlMu.Unlock()
}

// fail 池连接断开或收到 RESET 时调用：标记关闭，唤醒正在 Read 的调用方，
// 并从池 map 里删掉本流（MUX-7：否则过期条目一直撑大 streamCount()）。
func (s *Stream) fail(err error) {
	s.unmarkBulkOnConn() // Batch B：释放 bulk 名额+上报吞吐（幂等）
	// Batch C：主条目失败时清理条带会话占位（辅助占位自身 fail
	// 不触发整会话清理，由 detachMember 负责）。
	if sess := s.stripePtr.Load(); sess != nil && !s.stripeAux {
		sess.abortLocal()
	}
	s.stopDeadlineTimer()
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		if err != nil {
			select {
			case s.openDone <- err:
			default:
			}
		}
		if s.done != nil {
			close(s.done)
		}
	})
	// 在 closeOnce 之外删 map：closeAll 先换 map 再调 fail，删空 map 是空操作。
	if s.mc != nil {
		s.mc.removeStream(s.id)
	}
}

// failClean 对端 CLOSE 优雅关闭时调用（中-4）：先置 cleanClose 再
// 关闭 done，Read 据此排空 recv 尾部 DATA 后才返回 EOF。
func (s *Stream) failClean() {
	s.cleanClose.Store(true)
	s.fail(nil)
}

// MuxConn 一条复用隧道连接：底层是一条已认证的 TunnelConn（TLS + 会话密钥），
// 上面跑多条流。写帧经单 writer goroutine 的优先队列串行写出
// （中-13，见 writeFrameDeadline），读循环单 goroutine 分发。
// createdAt：连接建成的时间（轮换用）；drainingAt：开始排水的时刻
// （零值表示未排水），由 Pool.mu 保护，pick/refill 在持 Pool.mu 时读写。
type MuxConn struct {
	tc         *TunnelConn
	proto      int     // 协商出的协议版本：4（v4 AAD 帧）或 3（v3 无 AAD 帧）
	serverName string  // 节点名（日志用）
	cfg        *Config // Batch B：流分类/节点质量钩子（手工构造可为 nil）
	// Batch C 条带化：pool 是所属连接池（选辅助成员用，手工构造
	// 连接为 nil 即不条带化）；stripeCap 表示服务端已回授条带能力，
	// stripeMaxWidth/DownWin/UpWin 是回授上限。
	pool *Pool
	// halfCap 服务端已在 READY 回授 "half1"（half-close pilot，
	// 按连接记）：false（旧服务端）时本连接永不发 FrameHalfClose，
	// Stream.CloseWrite 回落 Close。
	halfCap        bool
	compat         bool // 对方兼容模式连接（proto3）：接受对端 FrameHalfClose 按半关闭处理
	stripeCap      bool
	stripeMaxWidth int
	stripeDownWin  int
	stripeUpWin    int
	// bulkStreams 本连接上已确认/预判大流数（Batch B）：>0 即
	// bulk 连接，新交互流避开它；流结束时递减，归零恢复干净。
	bulkStreams atomic.Int32
	// sinceBulkWrite 写队列防饿死计数（writeQMu 保护）：连续
	// 放行的交互 DATA 帧数，达到上限先放大流一帧。
	sinceBulkWrite int
	// intentionalClose 主动关闭（轮换/缩池/池关闭）标记：
	// 节点质量只把非主动的连接死亡记为负面信号。
	intentionalClose atomic.Bool
	// bytesDownPending 下行字节聚合（Batch B）：攒满 1MiB 才
	// 上报节点质量，避免每帧抢 quality 锁。
	bytesDownPending atomic.Int64
	// v4.32 per-conn 吞吐贡献（帧字节，控制台 NodePoolStat）：
	// 下行在 readLoop 按到达连接计（条带分片归实际成员连接），
	// 上行在 writerLoop 写出成功后计。
	bytesDownTotal atomic.Int64
	bytesUpTotal   atomic.Int64
	mu             sync.Mutex
	streams        map[uint32]*Stream
	nextID         uint32
	done           chan struct{}
	// readDone/pingDone 在 readLoop/pingLoop 退出时关闭（非 nil 时），
	// 供测试 join 后再恢复全局时限变量，避免 -race 误报/真竞态。
	readDone   chan struct{}
	pingDone   chan struct{}
	once       sync.Once
	dead       atomic.Bool
	createdAt  time.Time
	drainingAt time.Time
	// lastInbound 最近一次收到入站帧的时刻（UnixNano，严-3）：
	// readLoop 每收到一帧好帧刷新；pingLoop/pick 据此判黑洞连接。
	// 零值（手工构造）按 createdAt 处理，两者皆零按刚建成处理。
	lastInbound atomic.Int64
	// pendingOpens 已被 pick 选中、但流还没进 streams 表的在途
	// 建流数（中-9）：pick 时预留，流进表或建流失败时释放，
	// 并发 pick 据此分散到不同连接，不再全挤最闲的那条。
	pendingOpens atomic.Int32
	// maxAgeFactor 本连接轮换年龄抖动系数（中-10）：建成时取
	// [0.8,1.2]，实际轮换年龄 = pool maxAge × 系数，整池连接
	// 不再同一 tick 齐龄。零值（手工构造）按 1.0 处理。
	maxAgeFactor float64
	// 写队列（中-13）：writeQ 由 writeQMu 保护；writer goroutine
	// 单独串行写帧，控制帧优先于排队的 DATA。字段零值可用，
	// writer 首次写时懒启动（手工构造的连接也能写）。
	writeQMu     sync.Mutex
	writeQ       []*writeRequest
	writeQClosed bool
	writeNotify  chan struct{} // 有新帧入队（缓冲 1）
	writeDataSem chan struct{} // 排队 DATA 上限信号量（writeQueueMaxData）
	writerOnce   sync.Once
}

// cfgOrNil 返回本连接的 Config（手工构造的连接可为 nil）。
func (m *MuxConn) cfgOrNil() *Config {
	if m == nil {
		return nil
	}
	return m.cfg
}

// isBulkConn 本连接是否已有大流（Batch B 分配用）。
func (m *MuxConn) isBulkConn() bool { return m.bulkStreams.Load() > 0 }

// noteInbound 刷新最近入站帧时刻（严-3）。
func (m *MuxConn) noteInbound() {
	m.lastInbound.Store(time.Now().UnixNano())
}

// lastInboundTime 返回最近入站帧时刻（零值回退见字段注释）。
func (m *MuxConn) lastInboundTime() time.Time {
	if v := m.lastInbound.Load(); v != 0 {
		return time.Unix(0, v)
	}
	if !m.createdAt.IsZero() {
		return m.createdAt
	}
	return time.Now()
}

// inboundStale 连接是否已被判定黑洞：距上次入站帧超过
// muxLivenessTimeout（严-3）。muxLivenessTimeout<=0 时禁用判定。
func (m *MuxConn) inboundStale(now time.Time) bool {
	return muxLivenessTimeout > 0 && now.Sub(m.lastInboundTime()) > muxLivenessTimeout
}

// reservePendingOpen pick 选中本连接时预留一个建流名额（中-9）。
func (m *MuxConn) reservePendingOpen() {
	m.pendingOpens.Add(1)
}

// releasePendingOpen 释放一个建流预留（流已进表或建流失败时）。
// openStream 未经 pick 直接调用时无预留可放，钳在 0 不变负。
func (m *MuxConn) releasePendingOpen() {
	for {
		n := m.pendingOpens.Load()
		if n <= 0 {
			return
		}
		if m.pendingOpens.CompareAndSwap(n, n-1) {
			return
		}
	}
}

// loadCount 本连接当前负载：活动流 + 在途建流预留（pick 选最闲用）。
func (m *MuxConn) loadCount() int {
	return m.streamCount() + int(m.pendingOpens.Load())
}

// effectiveMaxAge 本连接的实际轮换年龄（pool maxAge × 抖动系数，中-10）。
func (m *MuxConn) effectiveMaxAge(base time.Duration) time.Duration {
	if base <= 0 || m.maxAgeFactor <= 0 {
		return base
	}
	return time.Duration(float64(base) * m.maxAgeFactor)
}

// overAge 本连接是否已超过实际轮换年龄（base<=0 表示不轮换）。
func (m *MuxConn) overAge(base time.Duration, now time.Time) bool {
	return base > 0 && now.Sub(m.createdAt) >= m.effectiveMaxAge(base)
}

// newMaxAgeFactor 取一个 [0.8,1.2] 的轮换年龄抖动系数（中-10）。
func newMaxAgeFactor() float64 {
	return 0.8 + 0.4*randv2.Float64()
}

// recoverConn 连接级 panic 兜底（中-22）：readLoop/pingLoop/
// writerLoop 任一 panic 只关本连接并记日志，不拖死整个进程；
// 池后台会重建连接。用法：defer m.recoverConn("readLoop")。
func (m *MuxConn) recoverConn(where string) {
	if r := recover(); r != nil {
		log.Printf("mux %s: panic in %s: %v, closing connection", m.serverName, where, r)
		m.closeAll()
	}
}

// dialMuxServer 对指定节点拨通一条复用连接：TLS -> 认证（proto=4）-> 等 READY。
// 返回 MuxConn 和服务端协议版本（v2 服务端为 0，调用方据此决定是否回落）。
func dialMuxServer(cfg *Config, srv *Server) (*MuxConn, int, error) {
	return dialMuxServerProto(cfg, srv, 4)
}

// dialMuxServerProto 同 dialMuxServer，但认证 proto 可指定（测试 3↔4 协商用）。
func dialMuxServerProto(cfg *Config, srv *Server, proto int) (*MuxConn, int, error) {
	return dialMuxServerGroup(cfg, srv, proto, "")
}

// dialMuxServerGroup 同 dialMuxServerProto：proto=4 认证恒声明
// "half1"、stripeGroup 非空时另声明条带能力（Batch C）；READY
// 回授 caps 才置 mc.halfCap / mc.stripeCap。
func dialMuxServerGroup(cfg *Config, srv *Server, proto int, stripeGroup string) (*MuxConn, int, error) {
	if cfg.Proto3Mode() {
		// proto=3 模式：认证 proto=3、不声明 caps/sg（buildAuthPacketCaps
		// 对 proto!=4 本就不发），帧走 v3 无 AAD（mc.proto=READY 的 3）。
		proto, stripeGroup = 3, ""
	}
	sni, err := cfg.sniName(srv)
	if err != nil {
		return nil, 0, err
	}
	tlsCfg, err := srv.tlsConfig(cfg.VerifyPeer, sni)
	if err != nil {
		return nil, 0, err
	}
	raw, err := dialNodeTCP(cfg, srv, time.Duration(cfg.DialTimeoutSec)*time.Second)
	if err != nil {
		return nil, 0, fmt.Errorf("tcp connect: %w", err)
	}
	if tc, ok := raw.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(30 * time.Second)
	}
	conn, err := newUTLSConn(raw, tlsCfg, cfg.alpnH2())
	if err != nil {
		_ = raw.Close()
		return nil, 0, fmt.Errorf("utls spec: %w", err)
	}
	deadline := time.Now().Add(time.Duration(cfg.SetupTimeoutSec) * time.Second)
	_ = conn.SetDeadline(deadline)
	if err := conn.Handshake(); err != nil {
		_ = conn.Close()
		return nil, 0, fmt.Errorf("tls handshake: %w", err)
	}
	// v4 认证：proto=4，host/port 为空（目标由 OPEN 帧携带）。
	packet, authKey, cPriv, salt, err := buildAuthPacketCaps(srv.psk, srv.KeyID, "", 0, proto, stripeGroup)
	if err != nil {
		_ = conn.Close()
		return nil, 0, err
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
	sPub, readyProto, readySalt, readyKeyID, stripeGrant, halfGrant, peerVer, err := parseReadyFullVer(payload)
	defer zeroBytes(payload)   // READY 明文用完即清（key-zero pilot）
	defer zeroBytes(readySalt) // salt 回显副本
	defer zeroBytes(sPub)      // 服务端临时公钥（公开值，顺手清）
	if err != nil {
		_ = conn.Close()
		return nil, 0, fmt.Errorf("server: unexpected reply %q", payload)
	}
	// M-17：READY 回显的 salt/key_id 须与发送的认证一致（proto 4 强制，proto 3 有则校验）。
	if err := validateReadyBinding(readyProto, readySalt, readyKeyID, srv.KeyID, salt); err != nil {
		_ = conn.Close()
		return nil, 0, fmt.Errorf("ready binding: %w", err)
	}
	notePeerVersion(srv.Name, peerVer)
	if readyProto < 3 {
		// 服务端接受了认证但 READY 里没有 proto：不支持 v3/v4。
		_ = conn.Close()
		return nil, 0, ErrMuxNotSupported
	}
	shared, err := ecdhShared(cPriv, sPub)
	// cPriv 已被 ecdhShared 消费清零（key-zero pilot）。
	if err != nil {
		_ = conn.Close()
		return nil, 0, fmt.Errorf("ecdh: %w", err)
	}
	c2s, s2c := deriveSessionKeys(shared, srv.psk, salt)
	zeroBytes(shared) // CRY-1：共享秘密已派生进会话密钥，用完即清
	_ = conn.SetDeadline(time.Time{})
	tc := &TunnelConn{conn: conn, br: br, keyC2S: c2s, keyS2C: s2c, proto: readyProto, ServerName: srv.Name, cfg: cfg}
	mc := &MuxConn{
		tc: tc, proto: readyProto, serverName: srv.Name, cfg: cfg, streams: make(map[uint32]*Stream),
		done: make(chan struct{}), createdAt: time.Now(), maxAgeFactor: newMaxAgeFactor(),
		readDone: make(chan struct{}), pingDone: make(chan struct{}),
	}
	// 半关闭回授只认本端声明过的 proto 4 认证（parse 已要求
	// READY proto=4 + caps 含 "half1"）；旧服务端不回授即 false。
	if halfGrant && proto == 4 {
		mc.halfCap = true
	}
	mc.compat = cfg.Proto3Mode()
	if stripeGrant != nil && stripeGroup != "" {
		mc.stripeCap = true
		mc.stripeMaxWidth = stripeGrant.maxWidth
		mc.stripeDownWin = stripeGrant.downWin
		mc.stripeUpWin = stripeGrant.upWin
	}
	mc.noteInbound() // READY 刚收到，入站存活计时从建成起算
	mc.ensureWriter()
	go mc.readLoop()
	go mc.pingLoop()
	return mc, readyProto, nil
}

// writeRequest 写队列里的一帧（中-13）：fr 已加密打包，done 在
// writer 写完（或连接关闭清队）后收到结果，缓冲 1 不阻塞 writer。
type writeRequest struct {
	fr       []byte
	typ      byte
	streamID uint32
	done     chan error
	bulk     bool      // Batch B：大流 DATA（写队列分级，交互优先）
	enqueued time.Time // 入队时刻（写等待计量）
}

// isControlFrame 控制帧（OPEN/CLOSE/RESET/PING）优先于排队的 DATA
// 写出（中-13）：批量 DATA 不再把 Close/保活堵满 muxWriteTimeout。
func isControlFrame(typ byte) bool {
	// STRIPE_DATA 与普通 DATA 同为 bulk 数据帧（写队列分级/排队上限
	// 同口径）；其余条带控制帧（JOIN/BEGIN/WINDOW/END）优先。
	return typ != FrameData && typ != FrameStripeData
}

// isDataFrame 写队列分级认定的数据帧（普通 DATA 与条带分片）。
func isDataFrame(typ byte) bool {
	return typ == FrameData || typ == FrameStripeData
}

// ensureWriter 懒启动 writer goroutine 并初始化写队列通道。
func (m *MuxConn) ensureWriter() {
	m.writerOnce.Do(func() {
		m.writeQMu.Lock()
		m.writeNotify = make(chan struct{}, 1)
		m.writeDataSem = make(chan struct{}, writeQueueMaxData)
		m.writeQMu.Unlock()
		go m.writerLoop()
	})
}

// writerLoop 单 goroutine 串行写帧（中-13）：帧原子性由单写者
// 保证（不再需要 writeMu）；每轮从队列挑下一帧——控制帧优先，
// 但不得越过同流更早排队的 DATA（DATA→CLOSE/RESET 顺序不破），
// DATA 之间、控制帧之间保持 FIFO。
// 残余队头阻塞：一帧正在写时（对端不读）仍要等它写完或
// muxWriteTimeout 到期，控制帧只能跳过排队帧、不能抢占在写帧；
// 写超时即 closeAll，队列里其余帧全部以 ErrClosedPipe 唤醒。
func (m *MuxConn) writerLoop() {
	var cur *writeRequest
	defer func() {
		if r := recover(); r != nil {
			log.Printf("mux %s: panic in writerLoop: %v, closing connection", m.serverName, r)
			if cur != nil {
				select {
				case cur.done <- io.ErrClosedPipe:
				default:
				}
			}
			m.closeAll()
		}
	}()
	for {
		req := m.popWriteRequest()
		if req == nil {
			return // 连接已关闭且队列已清
		}
		cur = req
		err := m.writeRawFrame(req.fr)
		if err == nil {
			m.bytesUpTotal.Add(int64(len(req.fr)))
		}
		if err != nil && isWriteTimeout(err) {
			log.Printf("mux: write timeout to server %s, marking conn dead", m.serverName)
			m.closeAll()
		}
		req.done <- err
		cur = nil
	}
}

// isWriteTimeout 写错误是否为写时限到期（M-4）。
func isWriteTimeout(err error) bool {
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	ne, ok := err.(net.Error)
	return ok && ne.Timeout()
}

// writeRawFrame 把一帧已打包的字节写给隧道（仅 writerLoop 调用）。
// M-4：每次写设 muxWriteTimeout 写时限。
func (m *MuxConn) writeRawFrame(fr []byte) error {
	_ = m.tc.conn.SetWriteDeadline(time.Now().Add(muxWriteTimeout))
	_, err := WriteAll(m.tc.conn, fr)
	_ = m.tc.conn.SetWriteDeadline(time.Time{})
	return err
}

// popWriteRequest 从写队列取下一帧；队列空则等入队通知或连接关闭。
// 返回 nil 表示连接已关闭、writer 应退出。
func (m *MuxConn) popWriteRequest() *writeRequest {
	for {
		m.writeQMu.Lock()
		if len(m.writeQ) > 0 {
			idx, since := pickWriteIndexClass(m.writeQ, m.sinceBulkWrite)
			m.sinceBulkWrite = since
			req := m.writeQ[idx]
			m.writeQ = append(m.writeQ[:idx], m.writeQ[idx+1:]...)
			m.writeQMu.Unlock()
			// Batch B：写等待计量（入队→开始写），按流类别分开；
			// 节点质量 EWMA 每 32 帧采样一次，避免热路径锁竞争。
			if isDataFrame(req.typ) && !req.enqueued.IsZero() && m.cfg != nil {
				wait := time.Since(req.enqueued)
				m.cfg.noteWriteWait(req.bulk, wait)
				if req.enqueued.UnixNano()%32 == 0 {
					m.cfg.noteNodeWriteWait(m.serverName, wait)
				}
			}
			return req
		}
		if m.writeQClosed || m.dead.Load() {
			m.writeQMu.Unlock()
			return nil
		}
		notify := m.writeNotify
		m.writeQMu.Unlock()
		select {
		case <-notify:
		case <-m.done:
		}
	}
}

// pickWriteIndex 挑下一帧的下标（中-13）：第一个不被同流更早
// DATA 挡住的控制帧优先；没有可优先的控制帧则取队首（FIFO）。
// Batch B 分级版见 pickWriteIndexClass；本函数保留给旧测试/基准。
func pickWriteIndex(q []*writeRequest) int {
	idx, _ := pickWriteIndexClass(q, 0)
	return idx
}

// pickWriteIndexClass 写队列分级挑选（Batch B）：
// 控制帧 > 交互流 DATA > 大流 DATA；同级 FIFO；任何帧不得
// 越过同流更早排队的帧（顺序不破）。防饿死：连续放行
// writeBulkStarveLimit 帧交互 DATA 后，若大流在等，下一帧
// 先放大流。sinceBulk 为连续交互放行计数，返回更新后的值。
// 分配关闭时 bulk 恒为 false，退化为旧的控制优先+FIFO。
func pickWriteIndexClass(q []*writeRequest, sinceBulk int) (int, int) {
	// 单遍扫描（v4.34，旧版 blockedByEarlier 对每帧回扫队列，
	// 过载时队列 512 帧即 O(n^2) 且持 writeQMu）：维护"已有更早
	// DATA 排队"的流集合，帧不被挡 <=> 其流不在集合中；扫过
	// DATA 帧后把其流加入集合。控制帧优先：第一个不被挡的
	// 控制帧立即返回（与旧语义一致）。同级 FIFO 取第一个。
	blocked := make(map[uint32]bool, 16)
	firstInter, firstBulk := -1, -1
	for i, req := range q {
		isData := isDataFrame(req.typ)
		if !blocked[req.streamID] {
			if isControlFrame(req.typ) {
				return i, sinceBulk
			}
			if isData {
				if req.bulk {
					if firstBulk < 0 {
						firstBulk = i
					}
				} else if firstInter < 0 {
					firstInter = i
				}
			}
		}
		if isData {
			blocked[req.streamID] = true
		}
	}
	switch {
	case firstInter >= 0 && firstBulk >= 0:
		if sinceBulk >= writeBulkStarveLimit {
			return firstBulk, 0
		}
		if sinceBulk < writeBulkStarveLimit {
			sinceBulk++
		}
		return firstInter, sinceBulk
	case firstBulk >= 0:
		return firstBulk, 0
	case firstInter >= 0:
		if sinceBulk < writeBulkStarveLimit {
			sinceBulk++
		}
		return firstInter, sinceBulk
	default:
		return 0, sinceBulk
	}
}

// drainWriteQueue 连接关闭时清队：排队帧全部以 ErrClosedPipe 唤醒
// 等待的写者，后续入队直接失败。closeAll 调用，幂等。
func (m *MuxConn) drainWriteQueue() {
	m.writeQMu.Lock()
	queued := m.writeQ
	m.writeQ = nil
	m.writeQClosed = true
	m.writeQMu.Unlock()
	for _, req := range queued {
		select {
		case req.done <- io.ErrClosedPipe:
		default:
		}
	}
}

// removeWriteRequest 把一帧从队列摘掉（写者 deadline 到期放弃时）；
// 已被 writer 取走（正在写）则返回 false，该帧仍会写出。
func (m *MuxConn) removeWriteRequest(req *writeRequest) bool {
	m.writeQMu.Lock()
	defer m.writeQMu.Unlock()
	for i, q := range m.writeQ {
		if q == req {
			m.writeQ = append(m.writeQ[:i], m.writeQ[i+1:]...)
			return true
		}
	}
	return false
}

// writeFrame 加密打包一帧并写给隧道（经写队列串行写出）。
func (m *MuxConn) writeFrame(typ byte, streamID uint32, body []byte) error {
	return m.writeFrameDeadline(typ, streamID, body, time.Time{})
}

// writeFrameDeadline 同 writeFrame，但带流的 deadline（M-20）：
// 入队前与等待写完时都受 deadline 约束，超时返回
// errStreamDeadline（由调用方 fail 本流）；帧若已被 writer 取走
// 正在写，仍会写完（不半途截断帧），调用方先行返回。
// 中-13：同步等待自己的帧写完，背压语义与旧 writeMu 版一致；
// 区别是控制帧可越过排队的 DATA，Close 不再被批量数据堵住。
// DATA 排队数以 writeQueueMaxData 为界，控制帧不受此限。
func (m *MuxConn) writeFrameDeadline(typ byte, streamID uint32, body []byte, deadline time.Time) error {
	return m.writeFrameClass(typ, streamID, body, deadline, false)
}

// writeFrameClass 同 writeFrameDeadline，bulk 标记大流 DATA
// （Batch B 写队列分级：交互 DATA 优先于大流 DATA）。
func (m *MuxConn) writeFrameClass(typ byte, streamID uint32, body []byte, deadline time.Time, bulk bool) error {
	if m.dead.Load() {
		return io.ErrClosedPipe
	}
	if !deadline.IsZero() && time.Now().After(deadline) {
		return errStreamDeadline
	}
	codec, cerr := m.tc.c2sCodec() // Batch 4：缓存 AEAD，零密钥拷贝
	if cerr != nil {
		return cerr
	}
	var fr []byte
	var err error
	if m.proto == 4 {
		fr, err = codec.buildMuxV4(typ, streamID, body)
	} else {
		fr, err = codec.buildMuxV3(typ, streamID, body)
	}
	if err != nil {
		return err
	}
	m.ensureWriter()
	if !isControlFrame(typ) {
		// DATA 排队上限：满则等空位（受 deadline/连接关闭约束）。
		var deadlineC <-chan time.Time
		if !deadline.IsZero() {
			t := time.NewTimer(time.Until(deadline))
			defer t.Stop()
			deadlineC = t.C
		}
		select {
		case m.writeDataSem <- struct{}{}:
			defer func() { <-m.writeDataSem }()
		case <-deadlineC:
			return errStreamDeadline
		case <-m.done:
			return io.ErrClosedPipe
		}
	}
	req := &writeRequest{fr: fr, typ: typ, streamID: streamID, done: make(chan error, 1), bulk: bulk && isDataFrame(typ), enqueued: time.Now()}
	m.writeQMu.Lock()
	if m.writeQClosed || m.dead.Load() {
		m.writeQMu.Unlock()
		return io.ErrClosedPipe
	}
	if !deadline.IsZero() && time.Now().After(deadline) {
		m.writeQMu.Unlock()
		return errStreamDeadline
	}
	m.writeQ = append(m.writeQ, req)
	notify := m.writeNotify
	m.writeQMu.Unlock()
	select {
	case notify <- struct{}{}:
	default:
	}
	if deadline.IsZero() {
		return <-req.done
	}
	t := time.NewTimer(time.Until(deadline))
	defer t.Stop()
	select {
	case err := <-req.done:
		return err
	case <-t.C:
		m.removeWriteRequest(req)
		return errStreamDeadline
	}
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

// fallbackLogAgg 回落日志聚合（compat1）：兼容模式认证失败时
// 每条流回落+并发上限失败刷屏（local-concurrency-limit）。
// 同 reason 全局 10 秒最多一条，带抑制计数。
var fallbackLogAgg = struct {
	sync.Mutex
	at         map[string]time.Time
	suppressed map[string]int64
}{at: map[string]time.Time{}, suppressed: map[string]int64{}}

func logFallback(cfg *Config, host string, port int, reason string, cause error) {
	if !cfg.Proto3Mode() {
		// 我方模式日志与正式版一致，逐条记（回落本就罕见）。
		if cause != nil {
			log.Printf("mux: falling back to v2 single-conn for %s (reason=%s): %v", TargetTag(host, port), reason, cause)
		} else {
			log.Printf("mux: falling back to v2 single-conn for %s (reason=%s)", TargetTag(host, port), reason)
		}
		return
	}
	fallbackLogAgg.Lock()
	now := time.Now()
	if last, ok := fallbackLogAgg.at[reason]; ok && now.Sub(last) < 10*time.Second {
		fallbackLogAgg.suppressed[reason]++
		fallbackLogAgg.Unlock()
		return
	}
	sup := fallbackLogAgg.suppressed[reason]
	fallbackLogAgg.suppressed[reason] = 0
	fallbackLogAgg.at[reason] = now
	fallbackLogAgg.Unlock()
	// Batch 4：日志不记目标 host:port，用匿名标签关联。
	suffix := ""
	if sup > 0 {
		suffix = fmt.Sprintf(" (+%d similar suppressed)", sup)
	}
	if cause != nil {
		log.Printf("mux: falling back to v2 single-conn for %s (reason=%s): %v%s", TargetTag(host, port), reason, cause, suffix)
	} else {
		log.Printf("mux: falling back to v2 single-conn for %s (reason=%s)%s", TargetTag(host, port), reason, suffix)
	}
}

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
	return dialTunnelFallbackOrder(cfg, nil, host, port, deadline, reason, cause)
}

// dialTunnelFallbackOrder 同 dialTunnelFallback，但 v2 拨号按 order
// 顺序试节点（Batch A 规则节点故障转移）；order 为 nil 时用默认
// 候选顺序（当前节点优先，见 DialTunnel）。
func dialTunnelFallbackOrder(cfg *Config, order []*Server, host string, port int, deadline time.Time, reason string, cause error) (*TunnelConn, error) {
	stats.fallback.Add(1)
	logFallback(cfg, host, port, reason, cause)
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
		var tun *TunnelConn
		var err error
		if order != nil {
			tun, err = dialTunnelOrder(cfg, order, host, port)
		} else {
			tun, err = DialTunnel(cfg, host, port)
		}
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
// 严-3：每帧读设 muxLivenessTimeout 读时限——入站黑洞（NAT 静默
// 丢弃）时读不再无限阻塞，到期断连接；正常连接靠 PONG/DATA
// 持续刷新。每收到一帧好帧刷新 lastInbound（pingLoop/pick 判活）。
// 中-22：panic 只关本连接，不拖死进程。
func (m *MuxConn) readLoop() {
	if m.readDone != nil {
		defer close(m.readDone)
	}
	defer m.recoverConn("readLoop")
	defer m.closeAll()
	// badFrame 处理：帧损坏只丢弃该帧，连续坏帧超限才断连接；
	// 日志格式与服务端一致，每分钟最多一条（首条必记，用户可见）。
	badFrames := 0
	var lastBadLog time.Time
	badFrame := func(err error) bool {
		badFrames++
		if m.cfg != nil { // Batch B 节点质量：坏帧率信号
			m.cfg.noteNodeBadFrame(m.serverName)
		}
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
		if muxLivenessTimeout > 0 {
			_ = m.tc.conn.SetReadDeadline(time.Now().Add(muxLivenessTimeout))
		}
		var typ byte
		var id uint32
		var body []byte
		var err error
		codec, cerr := m.tc.s2cCodec() // Batch 4：缓存 AEAD
		if cerr != nil {
			return
		}
		if m.proto == 4 {
			typ, id, body, err = codec.readMuxV4(m.tc.br)
		} else {
			var payload []byte
			payload, err = codec.readData(m.tc.br, false)
			if err == nil {
				typ, id, body, err = ParseMuxPayload(payload)
				if err != nil {
					// 载荷已解密、只是格式畸形：帧已消费，按坏帧丢弃。
					if badFrame(err) {
						continue
					}
					return
				}
			}
		}
		if err != nil {
			if errors.Is(err, errFrameCorrupt) && badFrame(err) {
				continue
			}
			if isWriteTimeout(err) { // 读时限到期同为 net timeout
				log.Printf("mux %s: no inbound frame for %v, closing blackholed connection", m.serverName, muxLivenessTimeout)
			}
			return // 隧道断了、帧边界已丢、坏帧超限或入站黑洞：关闭全部流
		}
		badFrames = 0
		m.noteInbound()
		switch typ {
		case FrameData:
			m.bytesDownTotal.Add(int64(len(body)))
			m.mu.Lock()
			s, ok := m.streams[id]
			m.mu.Unlock()
			if !ok || s == nil || s.stripeAux {
				continue // 辅助占位不收普通 DATA
			}
			if s.readEOF.Load() {
				continue // 对端已半关闭：其后 DATA 属协议违例，丢弃保 EOF 顺序
			}
			// Batch C：BEGIN-ACK 已到后普通 DATA 不应再出现（服务端
			// 已切换分片），丢弃保字节序；ACK 前普通 DATA 照常交付。
			if sess := s.stripePtr.Load(); sess != nil && sess.isAckReceived() {
				continue
			}
			// M-29：recv 投递加超时——某条存活慢流的 recv 一满，readLoop
			// 不能无限堵住（否则整条池连接上所有流都被头堵）；超时后
			// fail 本流并发 RESET，让其他流继续走。
			s.noteBytes(false, len(body)) // Batch B：字节计数与大流分类
			if m.cfg != nil && m.bytesDownPending.Add(int64(len(body))) >= 1<<20 {
				m.cfg.noteNodeBytesDown(m.serverName, int(m.bytesDownPending.Swap(0)))
			}
			s.touchActivity() // 严-3：下行数据算流活动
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
		case FrameStripeAck:
			m.mu.Lock()
			s, ok := m.streams[id]
			m.mu.Unlock()
			if ok && s != nil {
				if s.stripeAux {
					select {
					case s.openDone <- nil: // JOIN 确认
					default:
					}
				} else if sess := s.stripePtr.Load(); sess != nil {
					sess.onBeginAck()
				}
			}
		case FrameStripeData, FrameStripeWindow, FrameStripeEnd:
			m.mu.Lock()
			s, ok := m.streams[id]
			m.mu.Unlock()
			if !ok || s == nil {
				continue
			}
			sess := s.stripePtr.Load()
			if sess == nil {
				continue
			}
			switch typ {
			case FrameStripeData:
				m.bytesDownTotal.Add(int64(len(body)))
				if len(body) >= 5 {
					seq := uint32(body[0])<<24 | uint32(body[1])<<16 | uint32(body[2])<<8 | uint32(body[3])
					if m.cfg != nil && m.bytesDownPending.Add(int64(len(body)-4)) >= 1<<20 {
						m.cfg.noteNodeBytesDown(m.serverName, int(m.bytesDownPending.Swap(0)))
					}
					sess.downReceive(seq, body[4:])
				}
			case FrameStripeWindow:
				if ackNext, delivered, nack, ok := decodeStripeWindow(body); ok {
					sess.upWindow(ackNext, delivered, nack)
				}
			case FrameStripeEnd:
				if len(body) >= 4 {
					total := uint32(body[0])<<24 | uint32(body[1])<<16 | uint32(body[2])<<8 | uint32(body[3])
					sess.downEnd(total)
				}
			}
		case FrameReset:
			// 严-1：按帧体原因字节分类（无帧体=目标连不上，兼容
			// 旧服务端）；建流期 openStream 据此决定重试/快速失败。
			// Batch C：任意条带成员 RESET = 整会话中止；辅助占位
			// 在 JOIN 期收到 RESET 则只失败占位（openDone 报错）。
			m.mu.Lock()
			s, ok := m.streams[id]
			m.mu.Unlock()
			if ok && s != nil {
				if sess := s.stripePtr.Load(); sess != nil && !s.stripeAux {
					s.fail(resetError(body))
					m.removeStream(id)
				} else if s.stripeAux {
					if sess := s.stripePtr.Load(); sess != nil && sess.isBeginSent() {
						sess.stream.fail(resetError(body))
					} else {
						s.fail(resetError(body))
						m.removeStream(id)
					}
				} else {
					s.fail(resetError(body))
					m.removeStream(id)
				}
			}
		case FrameHalfClose:
			// 对端半关闭（half-close pilot）：只让本流 Read 排空
			// 尾部 DATA 后 EOF，流留在表里、Write 照常，存活到
			// Close/RESET/连接断开。未回授连接上出现此帧、或
			// 条带流（旧行为）收到此帧，均按未知帧只重置本流。
			m.mu.Lock()
			s, ok := m.streams[id]
			m.mu.Unlock()
			if ok && s != nil {
				if (m.halfCap || m.compat) && !s.stripeAux && s.stripePtr.Load() == nil {
					s.noteRemoteHalfClose()
				} else {
					log.Printf("mux: unexpected HalfClose for stream %d (server %s), resetting stream only", id, m.serverName)
					m.failStream(id)
				}
			}
		case FrameClose:
			m.mu.Lock()
			s, ok := m.streams[id]
			m.mu.Unlock()
			if ok && s != nil {
				if s.stripeAux {
					// 服务端摘除辅助成员：会话以剩余宽度继续。
					if sess := s.stripePtr.Load(); sess != nil {
						sess.detachMember(m, false)
					} else {
						s.failClean()
						m.removeStream(id)
					}
				} else if sess := s.stripePtr.Load(); sess != nil && sess.isBeginSent() {
					// 服务端结束条带会话（上行 END 收齐等）：下行
					// 已收齐按干净 EOF，否则按断开处理。
					// 例外：ACK 未到说明服务端未激活条带（目标 EOF
					// 的普通 CLOSE 与 BEGIN 在途相撞，ACK 与 CLOSE
					// 同走 bulk 队列保序，CLOSE 先到即未激活）——
					// 这是普通干净 EOF，排空尾部 DATA，不丢数据。
					if sess.downDrained() || !sess.isAckReceived() {
						s.failClean()
						sess.abortLocal()
					} else {
						s.fail(io.EOF)
					}
					m.removeStream(id)
				} else {
					s.failClean() // 中-4：Read 先排空尾部 DATA 再 EOF
					m.removeStream(id)
				}
			}
		case FramePong:
			// 保活回复：lastInbound 已在上面刷新（严-3 判活依据）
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

// resetError 把 RESET 帧体原因字节映射为建流错误（严-1）：
// busy 可换连接重试，protocol/未知原因快速失败，目标连不上
// （含旧服务端无帧体）与旧行为一致。
func resetError(body []byte) error {
	switch ParseResetReason(body) {
	case ResetReasonBusy:
		return errOpenBusy
	case ResetReasonTargetFailed:
		return ErrTargetConnectFailed
	default: // ResetReasonProtocolError 及未知原因
		return errOpenProtocol
	}
}

// failStream 因本端原因中止一条流（M-29 慢读超时）：fail 它、从表里删除，
// 再发 RESET 告诉对端（异步发，不阻塞 readLoop；RESET 是控制帧，
// 写队列优先通道会让它越过排队的 DATA）。
func (m *MuxConn) failStream(id uint32) {
	m.mu.Lock()
	s, ok := m.streams[id]
	m.mu.Unlock()
	if !ok || s == nil {
		return
	}
	if sess := s.stripePtr.Load(); sess != nil && !s.stripeAux {
		sess.sendResetAll()
		s.fail(ErrTargetConnectFailed)
		m.removeStream(id)
		return
	}
	s.fail(ErrTargetConnectFailed)
	m.removeStream(id)
	go func() { _ = m.writeFrame(FrameReset, id, nil) }()
}

// pingLoop 每 pingInterval 发一个 PING（流 ID 0，不对应任何流），
// 保活并刷新服务端空闲计时。严-3：发 PING 前先验入站存活——距
// 上次入站帧（含 PONG）超过 muxLivenessTimeout（2.5 个周期）
// 判定连接已被 NAT 黑洞，主动关连接让池重建，不再只看写错误
// （黑洞时写进内核缓冲照样“成功”）。中-22：panic 只关本连接。
func (m *MuxConn) pingLoop() {
	if m.pingDone != nil {
		defer close(m.pingDone)
	}
	defer m.recoverConn("pingLoop")
	t := time.NewTicker(pingInterval)
	defer t.Stop()
	for {
		select {
		case <-m.done:
			return
		case <-t.C:
			if m.inboundStale(time.Now()) {
				log.Printf("mux %s: no inbound frame (incl. PONG) for %v, closing blackholed connection", m.serverName, time.Since(m.lastInboundTime()).Round(time.Second))
				m.closeAll()
				return
			}
			if err := m.writeFrame(FramePing, 0, nil); err != nil {
				m.closeAll()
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
		if !m.intentionalClose.Load() && m.cfg != nil {
			m.cfg.noteNodeConnDeath(m.serverName)
		}
		if m.done != nil {
			close(m.done)
		}
		if m.tc != nil && m.tc.conn != nil {
			_ = m.tc.Close()
		}
	})
	m.drainWriteQueue() // 中-13：排队帧全部唤醒，不让写者等满写时限
	m.mu.Lock()
	streams := m.streams
	m.streams = make(map[uint32]*Stream)
	m.mu.Unlock()
	for _, s := range streams {
		if s == nil {
			continue
		}
		// Batch C：条带成员随连接死亡摘除（分片回队重传）；主条目
		// 有存活成员且已 ACK 时流继续，不 fail。辅助占位由
		// detachMember 清理。detachMember 内部判定整流失败情形。
		if sess := s.stripePtr.Load(); sess != nil {
			sess.detachMember(m, true)
			continue
		}
		s.fail(io.EOF)
	}
}

// Close 关闭本连接及其全部流（主动关闭，不记节点质量负面信号）。
func (m *MuxConn) Close() error {
	m.intentionalClose.Store(true)
	m.closeAll()
	return nil
}

// allocStreamIDLocked 分配下一个流 ID（调用方持 m.mu）。Batch 4
// 回绕守卫：跳过 0（PING 保留）与仍在 streams 表里的 ID——nextID
//
//	uint32 回绕（单连接 42 亿条流，轮换下实际不可达）时不与存活流
//
// 撞 ID。表上限 64，循环至多多走 65 步。
func (m *MuxConn) allocStreamIDLocked() uint32 {
	for {
		m.nextID++
		if m.nextID == 0 {
			continue
		}
		if _, inUse := m.streams[m.nextID]; !inUse {
			return m.nextID
		}
	}
}

// slowOpenLogAgg 慢建流日志聚合（v4.30）：晚高峰目标拨号慢时
// 每条流一条 slow/timeout 日志刷屏（实测一分钟数十条）。
// 同类日志全局 10 秒最多一条，带被抑制计数；计数器 stats 不受影响。
var slowOpenLogAgg = struct {
	sync.Mutex
	at         map[string]time.Time
	suppressed map[string]int64
}{at: map[string]time.Time{}, suppressed: map[string]int64{}}

func logSlowOpen(kind, host string, port int, d time.Duration) {
	key := kind + "|" + TargetTag(host, port)
	slowOpenLogAgg.Lock()
	now := time.Now()
	if last, ok := slowOpenLogAgg.at[key]; ok && now.Sub(last) < 10*time.Second {
		slowOpenLogAgg.suppressed[key]++
		slowOpenLogAgg.Unlock()
		return
	}
	sup := slowOpenLogAgg.suppressed[key]
	slowOpenLogAgg.suppressed[key] = 0
	slowOpenLogAgg.at[key] = now
	slowOpenLogAgg.Unlock()
	msg := "mux: open stream " + kind + " to %s after %v"
	if kind == "no-ack-retry" {
		msg = "mux: open stream to %s no OPEN-ACK within %v, retrying with new stream id"
	}
	if sup > 0 {
		log.Printf(msg+" (+%d similar suppressed)", TargetTag(host, port), d.Round(time.Millisecond), sup)
	} else {
		log.Printf(msg, TargetTag(host, port), d.Round(time.Millisecond))
	}
}

// openStream 开一条流：分配流 ID、发 OPEN、等 OPEN-ACK 或 RESET。
// 总时限 openTimeout（30 秒，与服务端目标拨号时限对齐，严-2）；
// 首个尝试占 openAckRetryTimeout（20 秒）大头窗口，超时未收到
// ACK（OPEN 或 ACK 帧可能被坏帧降级丢弃）才换新流 ID 重发 OPEN，
// 后续尝试用完剩余总时限——拨号 9-30 秒的慢目标不再被切碎的
// 小窗口反复重置。尝试次数上限 openMaxAttempts。
// RESET 按原因分类返回（严-1）：errOpenBusy / errOpenProtocol /
// ErrTargetConnectFailed；等 ACK 总超时返回 errOpenTimeout。
// 中-9：本函数消费 pick 预留的 pendingOpens 名额——流进表时
// 释放（此后 streamCount 计入），建流提前失败时由 defer 释放。
// 重试安全：openStream 返回前调用方还没写过任何 DATA，OPEN 只携带
// 目标地址，重发不会造成数据重复；旧流先从表里删除（迟到的旧
// ACK/DATA 按未知流丢弃），再发 RESET 让服务端关掉旧流可能已拨通
// 的目标连接，不留孤儿流。
// M-7：OPEN-ACK 等得久（目标拨号慢）时记一条含目标与耗时的日志——
// 流槽位在等待期间一直被占用，慢目标占位要有可见性。
func (m *MuxConn) openStream(host string, port int) (*Stream, error) {
	return m.openStreamDeadline(host, port, time.Time{})
}

// openStreamClass 同 openStreamDeadline，另带建流时预判的流
// 类别（Batch B）：预判大流建流成功即占 bulk 名额。
func (m *MuxConn) openStreamClass(host string, port int, deadline time.Time, class int) (*Stream, error) {
	return m.openStreamDeadlineClass(host, port, deadline, class)
}

// openStreamDeadline 同 openStream，但另受调用方总时限约束
// （DialStream 的 dialStreamTotalTimeout，严-1/严-2）：实际
// 截止取 openTimeout 与调用方时限的较早者，busy 重试与慢目标
// 等待都不越过总预算。deadline 零值表示只用 openTimeout。
func (m *MuxConn) openStreamDeadline(host string, port int, deadline time.Time) (*Stream, error) {
	return m.openStreamDeadlineClass(host, port, deadline, flowClassInteractive)
}

func (m *MuxConn) openStreamDeadlineClass(host string, port int, deadline time.Time, class int) (*Stream, error) {
	reservationHeld := true
	defer func() {
		if reservationHeld {
			m.releasePendingOpen()
		}
	}()
	if m.dead.Load() {
		return nil, io.ErrClosedPipe
	}
	openBody, err := json.Marshal(MuxOpenData{Host: host, Port: port})
	if err != nil {
		return nil, err
	}
	openStart := time.Now()
	if d := openStart.Add(openTimeout); deadline.IsZero() || d.Before(deadline) {
		deadline = d
	}
	wait := openAckRetryTimeout
	for attempt := 1; ; attempt++ {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			logSlowOpen("timeout", host, port, time.Since(openStart))
			return nil, errOpenTimeout
		}
		m.mu.Lock()
		if len(m.streams) >= MaxStreamsPerConn {
			m.mu.Unlock()
			return nil, errTooManyStreams
		}
		id := m.allocStreamIDLocked()
		s := &Stream{
			mc: m, id: id,
			recv:       make(chan []byte, streamRecvBufferFrames),
			openDone:   make(chan error, 1),
			done:       make(chan struct{}),
			readDone:   make(chan struct{}),
			host:       host,
			port:       port,
			openedAt:   time.Now(),
			likelyBulk: class == flowClassBulk,
		}
		m.streams[id] = s
		m.mu.Unlock()
		s.touchActivity()
		if reservationHeld {
			// 流已进表、streamCount 开始计入，释放 pick 预留（中-9），
			// 避免同一在途建流被双重计数。
			reservationHeld = false
			m.releasePendingOpen()
		}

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
				stats.openSlow.Add(1)
				logSlowOpen("slow", host, port, d)
			}
			if s.likelyBulk {
				if m.cfg != nil && m.cfg.FlowAllocationEnabled() {
					s.markBulkOnConn() // Batch B：预判大流立即占 bulk 名额
				}
				s.maybeTriggerStripe() // Batch C/v4.25：预判大流立即条带化（与流分配开关无关）
			}
			return s, nil
		case <-timer.C:
			// 先删表再 RESET：迟到的旧 ACK/DATA 从此按未知流丢弃，
			// 服务端收到 RESET 后关掉旧流的目标连接（还在拨号的
			// 占位流同样被清掉，拨号 goroutine 随后自弃目标）。
			// RESET 异步发，不让慢写拖住重试（控制帧优先通道兜底）。
			m.removeStream(id)
			s.fail(errors.New("mux: open stream attempt timed out"))
			go func() { _ = m.writeFrame(FrameReset, id, nil) }()
			if attempt >= openMaxAttempts || time.Until(deadline) <= 0 {
				logSlowOpen("timeout", host, port, time.Since(openStart))
				return nil, errOpenTimeout
			}
			logSlowOpen("no-ack-retry", host, port, attemptWait)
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
	cfg *Config
	// stripeGroup 本池的条带池组 ID（Batch C，base64 16 字节随机）：
	// 池内全部连接认证时共用，服务端靠它认同一客户端的池。池重建
	// 即换新组，旧会话自然隔离。
	stripeGroup string
	// server 本池绑定的节点（Batch A：每节点独立池）。为 nil 时
	// 拨号取候选列表第一位（手工构造 Pool 的测试兜底）。
	server  *Server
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
	// Pool-supply pilot: byte-throughput expansion signal (mu).
	lastBytesTotal     int64
	lastBytesAt        time.Time
	lastThroughputMbps float64
	tickCount          int // refill 轮数（自适应每 2 轮跑一次，即 10 秒）
	// v4.10 严格复用：池扩容拨号限并发（由 growMu 保护），突发不再
	// 各自现拨 TLS 连接。中-10：同时在途上限 poolGrowMaxConcurrency
	// （refill 补多条时有限并行）；growing 表示有扩容在途，
	// growDone 在任一扩容完成时关闭并重建，唤醒等待者重拾 pick()。
	growMu       sync.Mutex
	growing      bool
	growInFlight int
	growDone     chan struct{}
	// closedCh：Pool.Close() 时关闭（M-12，v4.11），唤醒正在等 growDone
	// 的 growOne 调用方与 DialStream 循环；在途 DialStream 不再对着
	// 已关闭的池紧循环（C-1）。
	closedCh chan struct{}
	// v4.26 条带风暴防护（stripe_guard.go，由 mu 保护）：
	// 并发条带会话数、重传熔断状态与分片/重传滑动计数。
	stripeActiveSessions int
	stripeBreakerUntil   time.Time // 熔断冷却截止（期间不新升级）
	stripeProbeActive    bool      // 冷却后单会话探针进行中
	stripeBypassActive   int       // v4.30 熔断期预判大流窄宽旁路会话数（上限 2）
	stripeProbeSince     time.Time
	stripeWinShards      int64 // 当前评估窗分片数
	stripeWinRetx        int64 // 当前评估窗重传/重复分片数
	stripeWinStart       time.Time
	// v4.33 审计 Batch3 探针/旁路隔离计数（mu 保护）：探针会话
	// 的分片只进探针计数、旁路会话只进旁路计数，都不进池级
	// 评估窗——旁路的重传不能把干净探针判脏再熔断，旁路的
	// 干净分片也不能稀释探针的重传率。clean 累计跨多个短命
	// 探针会话累计干净证据，凑够即解除，不再无限串行探针。
	stripeProbeShards     int64
	stripeProbeRetx       int64
	stripeProbeCleanShard int64
	stripeProbeCleanDur   time.Duration
	stripeBypassShards    int64
	stripeBypassRetx      int64
	// v4.28 名额拒绝日志聚合（按原因分别计数，mu 保护）。
	stripeDenyLogAt      map[string]time.Time
	stripeDenySuppressed map[string]int64
	// v4.29 上行共享 BBR 估计器（每池/每节点一份，懒创建，
	// bbrSharedMu 保护指针本身；估计状态由 bbrShared.mu 保护）。
	bbrSharedMu sync.Mutex
	bbrUp       *bbrShared
}

// bbrSharedUp 取本池上行共享估计器（懒创建）。capGain 仅首次
// 创建时生效（配置热改不追溯，重启客户端生效）。
func (p *Pool) bbrSharedUp(capGain float64) *bbrShared {
	p.bbrSharedMu.Lock()
	defer p.bbrSharedMu.Unlock()
	if p.bbrUp == nil {
		p.bbrUp = newBBRShared(capGain, time.Now())
	}
	return p.bbrUp
}

// v2RetryInterval v2only 标记多久后重试图复用（服务端可能已升级）。
const v2RetryInterval = 10 * time.Minute

// newPool 新建当前节点池（兼容旧调用/测试）。
func newPool(cfg *Config, size int) *Pool {
	return newPoolForServer(cfg, size, nil)
}

// serverName 本池节点名（日志用）；未绑定时取当前节点名。
func (p *Pool) serverName() string {
	if p.server != nil {
		return p.server.Name
	}
	return p.cfg.ActiveServerName()
}

// newPoolForServer 新建绑定指定节点的池并启动后台补连接 goroutine。
func newPoolForServer(cfg *Config, size int, srv *Server) *Pool {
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
	// v4.26：池上限不超过服务端每 IP 连接上限认知（默认 16），
	// 扩池拨号撞上限被拒只会空转+触发退避。服务端调高上限后
	// 配置 server_conn_cap_per_ip 同步调高即可放开。
	if capIP := cfg.serverConnCapPerIP(); maxSize > capIP {
		maxSize = capIP
	}
	if size > maxSize {
		size = maxSize
	}
	if minSize > size {
		minSize = size
	}
	p := &Pool{cfg: cfg, server: srv, size: size, minSize: minSize, maxSize: maxSize, maxAge: cfg.PoolMaxAge(), stop: make(chan struct{}), refillDone: make(chan struct{}), closedCh: make(chan struct{}), stripeGroup: randomTokenB64()}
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

// bulkSupplyGrow pool-supply pilot pure decision: sustained byte
// throughput on bulk conns expands the pool toward max even when
// stream counts look idle (few bulk flows, many bytes). Per-bulk-conn
// rate must be material so a fast single flow on an already-wide
// pool does not grow it further.
func bulkSupplyGrow(size, maxSize, bulkConns int, rateMbps float64, serverSlow bool) bool {
	if serverSlow || bulkConns < 1 || size >= maxSize {
		return false
	}
	if rateMbps < 30 {
		return false
	}
	return rateMbps/float64(bulkConns) >= 15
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
	// v4.27 池预热：启动立即补满 pool_size（旧行为首个 tick 在
	// 5 秒后，冷启动/切节点后条带升级常因无辅助连接失败或降宽）。
	select {
	case <-p.stop:
		return
	default:
	}
	func() {
		defer func() {
			if r := recover(); r != nil {
				log.Printf("pool: panic in refill: %v", r)
			}
		}()
		p.refill()
	}()
	for {
		select {
		case <-p.stop:
			return
		case <-t.C:
			func() {
				// 中-22：单轮 refill panic 只记日志，循环继续。
				defer func() {
					if r := recover(); r != nil {
						log.Printf("pool: panic in refill: %v", r)
					}
				}()
				p.refill()
			}()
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
	rotated := 0 // 中-10：每轮最多轮换 1 条，整池不再同 tick 齐退
	for _, mc := range p.conns {
		if mc == nil || mc.isDead() {
			continue
		}
		// 中-10：实际轮换年龄带每连接 ±20% 抖动（maxAgeFactor），
		// 且每轮最多标记 1 条 draining；其余超龄连接本轮仍留在
		// healthy 计数里（pick 照样跳过它们），下一轮再轮换，
		// 替代连接照常按可用数补齐（见下方 need 计算）。
		if mc.drainingAt.IsZero() && rotated < 1 && mc.overAge(p.maxAge, now) {
			mc.drainingAt = now
			rotated++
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
	// Pool-supply pilot: sample aggregate byte throughput each
	// refill tick (5s) from healthy conns.
	{
		var total int64
		for _, mc := range healthy {
			total += mc.bytesUpTotal.Load() + mc.bytesDownTotal.Load()
		}
		if !p.lastBytesAt.IsZero() && total >= p.lastBytesTotal {
			if dt := now.Sub(p.lastBytesAt).Seconds(); dt >= 2 && dt <= 30 {
				p.lastThroughputMbps = float64(total-p.lastBytesTotal) * 8 / dt / 1e6
			}
		}
		p.lastBytesTotal, p.lastBytesAt = total, now
	}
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
		// Pool-supply pilot: byte throughput vetoes idle shrink
		// (few bulk streams look idle by stream count alone).
		if reason == "idle" && p.lastThroughputMbps >= 10 {
			newSize, reason = p.size, ""
			p.idleTicks = 0
		}
		// Batch B 缩池下限：池里有大流时不缩到 bulk 连接数 +
		// 交互预留以下，否则刚扩出的干净连接又被缩掉、来回抖动，
		// 交互流重新落回 bulk 连接。大流结束后 floor 自然消失。
		if reason != "" && newSize < p.size && p.cfg != nil && p.cfg.FlowAllocationEnabled() {
			bulkN := 0
			for _, mc := range healthy {
				if mc.isBulkConn() {
					bulkN++
				}
			}
			if bulkN > 0 && newSize < bulkN+p.cfg.interactiveReserve(p.size) {
				newSize, reason = p.size, ""
			}
		}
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
	// need 按可用连接数算（未超龄、入站未黑洞）：超龄未轮换的与
	// 黑洞连接 pick 选不中，替代连接要先补上，不等它们退役。
	usableHealthy := 0
	cleanHealthy, bulkHealthy := 0, 0
	for _, mc := range healthy {
		if !mc.overAge(p.maxAge, now) && !mc.inboundStale(now) {
			usableHealthy++
			if mc.isBulkConn() {
				bulkHealthy++
			} else {
				cleanHealthy++
			}
		}
	}
	// Batch B：干净连接不足预留数且池里有大流时扩池补干净
	// 连接（上限 pool_max_size，服务端慢时不扩）；反之缩池
	// 已在上面决策，这里只做扩。空闲缩池的下限保护在 adapt
	// 决策处（见下方 shrinkFloor 注释逻辑的等价实现：本轮
	// 若刚缩过且会跌破 bulk+预留，下一轮扩回来会抖动，故
	// 缩池决策前先算 floor）。
	// Pool-supply pilot: throughput-driven expansion, one conn per
	// refill tick toward max, so bulk supply is not capped at the
	// starting size minus reserve during a sustained download.
	if bulkSupplyGrow(p.size, p.maxSize, bulkHealthy, p.lastThroughputMbps, p.serverSlowLocked()) && usableHealthy >= p.size {
		p.size++
		log.Printf("pool: size -> %d (bulk throughput %.0fMbps on %d bulk conn(s), server %s)", p.size, p.lastThroughputMbps, bulkHealthy, p.serverName())
	}
	if p.cfg != nil && p.cfg.FlowAllocationEnabled() && bulkHealthy > 0 &&
		cleanHealthy < p.cfg.interactiveReserve(p.size) &&
		p.size < p.maxSize && usableHealthy >= p.size && !p.serverSlowLocked() {
		p.size++
		p.cfg.ensureFlow().poolGrewForClean.Add(1)
		log.Printf("pool: size -> %d (clean conns %d < reserve %d with %d bulk conn(s), server %s)",
			p.size, cleanHealthy, p.cfg.interactiveReserve(p.size), bulkHealthy, p.serverName())
	}
	need := p.size - usableHealthy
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
	// H-1（v4.11）：补连接也走 growOne，不再直接调 dialOne()——
	// 旧 refill 每 5 秒自行拨号，与 DialStream 的 growOne 并发、口径还
	// 不一致（健康数 vs 可用数），可同时建好两条连接都入池。
	// 中-10：补多条时有限并行（每批至多 poolGrowMaxConcurrency
	// 条同时拨），不再串行逐条等握手；任一批拨号失败即停本轮
	// （退避已记），ErrMuxNotSupported 只门控判定一次、不因并行
	// 失败把连续失败计数一轮打满。返回 (false, nil) 表示扩容
	// 已达并发上限、池已满或已关闭，本轮不再补。
	for need > 0 {
		batch := poolGrowMaxConcurrency
		if batch < 1 {
			batch = 1
		}
		if batch > need {
			batch = need
		}
		var wg sync.WaitGroup
		var batchMu sync.Mutex
		grew := 0
		var batchErr error
		for i := 0; i < batch; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer func() {
					if r := recover(); r != nil { // 中-22
						log.Printf("pool: panic in refill dial: %v", r)
					}
				}()
				ok, err := p.growOneWait(false)
				batchMu.Lock()
				if ok {
					grew++
				}
				if err != nil && batchErr == nil {
					batchErr = err
				}
				batchMu.Unlock()
			}()
		}
		wg.Wait()
		if batchErr != nil {
			if errors.Is(batchErr, ErrMuxNotSupported) {
				// 与 DialStream 同门控：池里还有健康连接时单次瞬时
				// 失败不置 v2only，否则 refill 会在后台把健康池子
				// 误杀、全部流绕开复用回落（见 noteMuxNotSupported）。
				p.noteMuxNotSupported(batchErr)
			}
			return // 拨不通：等下一轮再试，不阻塞调用方
		}
		if grew == 0 {
			return
		}
		need -= grew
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
			p.serverName(), failures, healthy, err)
	} else {
		log.Printf("pool: server %s does not support mux (v3/v4), falling back to v2 single-conn (retry mux in 10m)",
			p.serverName())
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
			p.serverName(), healthy, failures, v2OnlyMarkFailureThreshold, err)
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
	log.Printf("pool: server %s v2only expired, retrying mux", p.serverName())
}

// clearV2Only 清除 v2only 标记（切开关/切节点时调用，compat1）：
// 旧模式/旧节点的失败标记不污染新模式复测。无标记时静默。
func (p *Pool) clearV2Only(reason string) {
	p.mu.Lock()
	was := p.v2only
	p.v2only = false
	p.muxGrowFailures = 0
	p.mu.Unlock()
	if was {
		log.Printf("pool: server %s v2only cleared (%s), retrying mux", p.serverName(), reason)
	}
}

// clearV2OnlyFor 清指定节点池的 v2only（池不存在不建池，
// 切节点后 PoolStats 仍应为未建状态）。
func (c *Config) clearV2OnlyFor(name, reason string) {
	if c == nil || c.poolMu == nil {
		return
	}
	c.poolMu.Lock()
	p := c.pools[name]
	c.poolMu.Unlock()
	if p != nil {
		p.clearV2Only(reason)
	}
}

// clearAllV2Only 清全部池的 v2only 标记（兼容开关切换时）。
func (c *Config) clearAllV2Only(reason string) {
	if c == nil || c.poolMu == nil {
		return
	}
	c.poolMu.Lock()
	pools := make([]*Pool, 0, len(c.pools))
	for _, p := range c.pools {
		pools = append(pools, p)
	}
	c.poolMu.Unlock()
	for _, p := range pools {
		p.clearV2Only(reason)
	}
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

// dialOne 对本池绑定的节点拨一条复用连接（Batch A：规则指定节点
// 有自己的池；未绑定时拨当前节点）。
// 只拨本池节点，不做跨节点故障转移：本节点不通或不支持 v3 时，
// DialStream 会回落到 DialTunnel（v2）按故障转移顺序试其余节点。
func (p *Pool) dialOne() (*MuxConn, int, error) {
	srv := p.server
	if srv == nil {
		servers := p.cfg.ServersSnapshot()
		// L-22：取首节点前判空（Config 被绕开 LoadConfig 手工构造且列表为空时
		// 直接取 [0] 会 panic），返回明确错误。
		if len(servers) == 0 {
			return nil, 0, errors.New("mux: no servers configured")
		}
		srv = servers[0]
	}
	start := time.Now()
	group := ""
	if p.cfg.stripeEnabled() {
		group = p.stripeGroup
	}
	mc, proto, err := dialMuxServerGroup(p.cfg, srv, 4, group)
	if err == nil && mc != nil {
		mc.pool = p
	}
	// Batch B 节点质量：拨号成败与握手耗时。不支持复用
	// （ErrMuxNotSupported）是协议问题不是节点质量，不记失败。
	if err == nil {
		p.cfg.noteNodeDialResult(srv.Name, true, time.Since(start), nil)
	} else if !errors.Is(err, ErrMuxNotSupported) && !errors.Is(err, ErrTargetConnectFailed) {
		p.cfg.noteNodeDialResult(srv.Name, false, 0, err)
	}
	if err != nil {
		// v4.5：拨号失败是服务端压力信号，30 秒内不扩池。
		p.noteDialFail()
		// Batch A：节点级失败（TCP/TLS/认证）标记 down，规则流量
		// 短期内直接故障转移，不再每条连接先等它超时。不支持复用
		// （v2 服务端）不是节点坏，不标记——v2 回落照常走它。
		if !errors.Is(err, ErrMuxNotSupported) && !errors.Is(err, ErrTargetConnectFailed) {
			p.cfg.markNodeDown(srv.Name, err)
		}
		return nil, 0, err
	}
	p.cfg.markNodeUp(srv.Name)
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

// usableCountLocked 返回池里 pick() 能选中的连接数（未断、未排水、
// 未超实际轮换年龄、入站未黑洞），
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
		if mc.overAge(p.maxAge, now) || mc.inboundStale(now) {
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

// growOne 池扩容拨号（限并发）：只在池子低于目标大小时拨一条新连接。
// 返回 (true, nil) 表示本次调用把一条新连接放进了池；
// 返回 (false, nil) 表示扩容已达并发上限、或池子已被填满，
// 调用方应重拾 pick() 而不是自己再拨一条；
// 返回 (false, err) 表示拨号失败（调用方回落 v2）。
// 服务端是 v2（proto 不是 3/4）或读 READY 失败时返回
// ErrMuxNotSupported，调用方回落 v2，并经 noteMuxNotSupported
// 门控判定是否标记 v2only。
// v4.10：修复突发超开——旧 DialStream 里每个并发调用在池为空时各自调
// dialOne()，30 条并发流就开 30 条 TLS 连接。中-10：同时在途上限
// poolGrowMaxConcurrency（3），且在途数计入 need 判断、总连接
// 不超池大小；其余调用方等任一扩容完成、复用新连接。
// v4.11：refill 也走本函数（H-1），见 growOneWait。
func (p *Pool) growOne() (bool, error) {
	return p.growOneWait(true)
}

// growOneWait 同 growOne，但 wait=false 时扩容已达并发上限即立即
// 返回 (false, nil)，不等它完成——供后台 refill 用：refill 不应被
// 一次漫长的扩容拨号（最长约 40 秒）拖住整轮，也不必等。
func (p *Pool) growOneWait(wait bool) (bool, error) {
	return p.growOneWaitDeadline(wait, time.Time{})
}

// growOneWaitDeadline 同 growOneWait，但等待扩容完成另受调用方
// 总时限约束（DialStream，严-2）：等待取 poolGrowWaitTimeout 与
// 距 deadline 的较短者。deadline 零值表示只用 poolGrowWaitTimeout。
func (p *Pool) growOneWaitDeadline(wait bool, deadline time.Time) (bool, error) {
	maxConc := poolGrowMaxConcurrency
	if maxConc < 1 {
		maxConc = 1
	}
	p.growMu.Lock()
	if p.growInFlight >= maxConc {
		done := p.growDone
		p.growMu.Unlock()
		if !wait {
			return false, nil
		}
		waitFor := poolGrowWaitTimeout
		if !deadline.IsZero() {
			if d := time.Until(deadline); d < waitFor {
				waitFor = d
			}
		}
		if waitFor <= 0 {
			return false, nil
		}
		select {
		case <-done:
		case <-p.closedCh:
			// M-12（v4.11）：池关闭即唤醒等待者，不再等满
			// poolGrowWaitTimeout；调用方重拾 pick() 后由 DialStream
			// 的关闭检查返回错误，不紧循环（C-1）。
		case <-time.After(waitFor):
		}
		return false, nil
	}
	// 复核池子仍需扩容（refill 或其他扩容可能刚把它填满）。
	// 锁顺序固定为 growMu -> mu，不存在反向加锁，不会死锁。
	// 用可用数（不含超龄连接）判断：超龄连接 pick() 选不中，池子
	// 实际已无可用连接，必须补新连接顶上。
	p.mu.Lock()
	// 在途扩容计入 need：并行拨号总和不超池大小（中-10）。
	needGrow := !p.closed && p.usableCountLocked()+p.growInFlight < p.size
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
	p.growInFlight++
	p.growing = true
	if p.growDone == nil {
		p.growDone = make(chan struct{})
	}
	p.growMu.Unlock()

	mc, proto, err := p.dialOne()

	p.growMu.Lock()
	p.growInFlight--
	p.growing = p.growInFlight > 0
	close(p.growDone) // 广播唤醒等待者，随即重建供下一批等待
	p.growDone = make(chan struct{})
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

// pick 选负载（活动流 + 在途建流预留）最少的那条可用连接，
// 没有则返回 nil。选中即预留 pendingOpens 名额（中-9）：并发
// pick 在流进表前就已分散，不再全挤同一条最闲连接把它的
// MaxStreamsPerConn 槽位打爆。调用方必须随后 openStream
// （流进表/失败时释放预留）；只探活不建流的调用方须自行
// releasePendingOpen。
// 跳过：已断、排水、超实际轮换年龄（中-10 抖动）、入站黑洞
// （严-3）、负载已达 MaxStreamsPerConn 的连接。
func (p *Pool) pick() *MuxConn {
	return p.pickExcluding(nil)
}

// pickExcluding 同 pick，但跳过 exclude 里的连接（busy 重试换
// 连接用，严-1）。exclude 为 nil 时等价 pick。
func (p *Pool) pickExcluding(exclude map[*MuxConn]bool) *MuxConn {
	return p.pickForClass(exclude, flowClassInteractive)
}

// pickForClass 按流类别选连接（Batch B 流分配）：
//   - 交互流：优先无大流的干净连接（最少负载）；全是 bulk
//     连接时选大流最少的那条（被迫暴露队头阻塞，计数可见）；
//   - 预判大流：优先已有 bulk 连接（大流数未达软上限者，
//     大流最少优先），不去污染干净连接；bulk 连接都满时，
//     在保留交互预留的前提下新开一条 bulk 连接（落干净连接）；
//   - 分配关闭：旧行为（最少负载）。
//
// 选中即预留 pendingOpens（中-9），语义与 pick 相同。
func (p *Pool) pickForClass(exclude map[*MuxConn]bool, class int) *MuxConn {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	var usable []*MuxConn
	cleanCount := 0
	for _, mc := range p.conns {
		if mc == nil || mc.isDead() || exclude[mc] {
			continue
		}
		if !mc.drainingAt.IsZero() {
			continue
		}
		if mc.overAge(p.maxAge, now) || mc.inboundStale(now) {
			continue
		}
		if mc.loadCount() >= MaxStreamsPerConn {
			continue
		}
		usable = append(usable, mc)
		if !mc.isBulkConn() {
			cleanCount++
		}
	}
	if len(usable) == 0 {
		return nil
	}
	leastLoad := func(cands []*MuxConn) *MuxConn {
		var best *MuxConn
		bestN := -1
		for _, mc := range cands {
			if n := mc.loadCount(); best == nil || n < bestN {
				best, bestN = mc, n
			}
		}
		return best
	}
	leastBulk := func(cands []*MuxConn) *MuxConn {
		var best *MuxConn
		bestB, bestN := -1, -1
		for _, mc := range cands {
			b, n := int(mc.bulkStreams.Load()), mc.loadCount()
			if best == nil || b < bestB || (b == bestB && n < bestN) {
				best, bestB, bestN = mc, b, n
			}
		}
		return best
	}
	var clean, bulk []*MuxConn
	for _, mc := range usable {
		if mc.isBulkConn() {
			bulk = append(bulk, mc)
		} else {
			clean = append(clean, mc)
		}
	}
	var best *MuxConn
	switch {
	case p.cfg == nil || !p.cfg.FlowAllocationEnabled():
		best = leastLoad(usable)
	case class == flowClassBulk && !p.cfg.stripeEnabled():
		// mux-pilot 纯 mux：大流摊到不同连接（least-bulk），不像
		// 条带模式那样堆到已有 bulk 连接等升级。候选 = 已有 bulk
		// 连接 + 超出交互预留的干净连接；预留内的干净连接不动。
		var cands []*MuxConn
		cands = append(cands, bulk...)
		if extra := len(clean) - p.cfg.interactiveReserve(p.size); extra > 0 {
			// 干净连接按负载升序取 extra 条，避免总挑同一条。
			sorted := append([]*MuxConn(nil), clean...)
			for i := 0; i < len(sorted); i++ {
				for j := i + 1; j < len(sorted); j++ {
					if sorted[j].loadCount() < sorted[i].loadCount() {
						sorted[i], sorted[j] = sorted[j], sorted[i]
					}
				}
			}
			cands = append(cands, sorted[:extra]...)
		}
		if len(cands) == 0 {
			if len(usable) > 1 {
				return nil // 只剩交互预留：扩池/等待，不污染
			}
			best = leastLoad(usable)
		} else {
			best = leastBulk(cands)
		}
	case class == flowClassBulk:
		capPerConn := p.cfg.bulkMaxStreamsPerConn()
		var roomy []*MuxConn
		for _, mc := range bulk {
			if int(mc.bulkStreams.Load()) < capPerConn {
				roomy = append(roomy, mc)
			}
		}
		switch {
		case len(roomy) > 0:
			best = leastBulk(roomy)
		case len(clean) > p.cfg.interactiveReserve(p.size):
			best = leastLoad(clean) // 新开一条 bulk 连接，保留交互预留
		case len(bulk) > 0:
			best = leastBulk(bulk) // 软上限可超，不动最后的干净连接
		default:
			// v4.26 硬预留：无 bulk 连接且干净连接只剩预留数时，
			// bulk 主流也不许污染最后的干净连接。返回 nil 让
			// DialStream 扩池/等待；扩不出来时其总时限兜底回落。
			// 池里只有 1 条连接时例外（否则无流可建）。
			if len(usable) > 1 && len(clean) <= p.cfg.interactiveReserve(p.size) {
				return nil
			}
			best = leastLoad(clean)
		}
	default: // 交互流
		if len(clean) > 0 {
			best = leastLoad(clean)
		} else {
			best = leastBulk(bulk)
		}
	}
	if best != nil {
		best.reservePendingOpen()
	}
	return best
}

// connClassCounts 返回池内（干净连接数，bulk 连接数）——只数
// pick 能选中的可用连接。供扩池/缩池决策与控制台展示。
func (p *Pool) connClassCounts() (clean, bulk int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	for _, mc := range p.conns {
		if mc == nil || mc.isDead() || !mc.drainingAt.IsZero() {
			continue
		}
		if mc.overAge(p.maxAge, now) || mc.inboundStale(now) {
			continue
		}
		if mc.isBulkConn() {
			bulk++
		} else {
			clean++
		}
	}
	return clean, bulk
}

// bumpSizeForClean 干净连接不足时把目标池大小 +1（Batch B）：
// 池里有大流、干净连接少于预留数、且未达 pool_max_size、
// 服务端不慢时才扩。返回是否扩了。扩出的连接由 growOne/refill
// 拨号补上；空闲后自适应缩池会缩回去（缩池下限见 refill）。
func (p *Pool) bumpSizeForClean() bool {
	if p.cfg == nil || !p.cfg.FlowAllocationEnabled() {
		return false
	}
	clean, bulk := p.connClassCounts()
	if bulk == 0 {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || p.size >= p.maxSize || p.serverSlowLocked() {
		return false
	}
	if clean >= p.cfg.interactiveReserve(p.size) {
		return false
	}
	// 只在池已满员时扩：还没补满目标大小时先补满再说。
	if p.usableCountLocked() < p.size {
		return false
	}
	p.size++
	p.cfg.ensureFlow().poolGrewForClean.Add(1)
	log.Printf("pool: size -> %d (clean conns %d < reserve %d with %d bulk conn(s), server %s)",
		p.size, clean, p.cfg.interactiveReserve(p.size), bulk, p.serverName())
	return true
}

// bumpSizeForStripe 条带辅助候选不足时把目标池大小 +1（Batch C，
// 至 pool_max_size）：辅助不吃交互预留的干净连接，靠扩池补宽度。
// 只在池已满员时扩（未满员先补满）。返回是否扩了。
func (p *Pool) bumpSizeForStripe() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || p.size >= p.maxSize || p.serverSlowLocked() {
		return false
	}
	if p.usableCountLocked() < p.size {
		return false
	}
	p.size++
	log.Printf("pool: size -> %d (stripe aux candidates, server %s)", p.size, p.serverName())
	return true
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

// busyBackoffDelay 第 failures 次 busy 后的重试退避（严-1）：
// busyOpenBackoffBase 起指数翻倍、封顶 busyOpenBackoffMax，
// 叠加 ±20% 抖动（jitter 取 [0,1]）。纯函数，供测试校验。
func busyBackoffDelay(failures int, jitter float64) time.Duration {
	if failures <= 0 {
		return 0
	}
	d := busyOpenBackoffBase
	for i := 1; i < failures && d < busyOpenBackoffMax; i++ {
		d *= 2
	}
	if d > busyOpenBackoffMax {
		d = busyOpenBackoffMax
	}
	if jitter < 0 {
		jitter = 0
	}
	if jitter > 1 {
		jitter = 1
	}
	return time.Duration(float64(d) * (0.8 + 0.4*jitter))
}

// DialStream 开一条到目标的流（复用模式；服务端不支持 v3 时回落 v2 单连接）。
// 返回 io.ReadWriteCloser，代理层直接当普通连接用。
// v4.10 严格复用：流只走池子里的连接。
//   - 池子低于目标大小时才扩容，且扩容拨号限并发（growOne），突发并发
//     不再各自现拨 TLS 连接；
//   - 池子已满员时等流位释放（短间隔重拾 pick），不再现拨超出池子上限的
//     连接；等满 poolDialWaitTimeout 仍无空位才回落 v2（兜底）。
//
// 自适应扩/缩仍由后台 refillLoop 负责，本函数不改池大小。
// v4.11（C-1）：循环每次都查池关闭与总时限，growOne 未扩容且仍无可用
// 连接时睡一小会再重拾——池关闭后 pick() 恒为 nil、growOne 恒返回
// (false, nil)，旧循环无睡眠无时限地空转、占满一个 CPU 核；
// 回落 DialTunnel 走 dialTunnelFallback（H-2：并发上限 + 总时限）。
// 严-1/严-2：OPEN 失败按类处理——目标连不上/协议错误/等 ACK
// 总超时直接快速失败（不再整轮重开或回落重拨慢目标）；busy
// 换一条连接退避重试（上限 busyOpenMaxAttempts）；其余连接
// 故障有限次重试。全部受 dialStreamTotalTimeout 总预算约束，
// OPEN 与扩容等待都以总时限为界。
func DialStream(cfg *Config, host string, port int) (io.ReadWriteCloser, error) {
	return dialStreamRouted(cfg, "", host, port, dialOpts{negCache: true, dohRetry: true})
}

// DialStreamVia 同 DialStream，但优先经规则指定的节点出站
// （Batch A：server 为 servers 里的节点名，空 = 当前节点）。
// 指定节点有独立连接池；它连不上（或近期已标记 down）时自动
// 故障转移到当前节点及其余节点，日志与计数可见（见 nodehealth.go）。
func DialStreamVia(cfg *Config, server, host string, port int) (io.ReadWriteCloser, error) {
	return dialStreamRouted(cfg, server, host, port, dialOpts{negCache: true, dohRetry: true})
}

// DialStreamViaBulk 同 DialStreamVia，bulk 为规则 bulk: true
// 标记（v4.25）：命中流建流即预判大流、立即条带化。
func DialStreamViaBulk(cfg *Config, server, host string, port int, bulk bool) (io.ReadWriteCloser, error) {
	return dialStreamRouted(cfg, server, host, port, dialOpts{negCache: true, dohRetry: true, bulk: bulk})
}

// dialOpts dialStreamRouted 的开关。DoH 隧道回落拨端点域名时
// 两者都关：负缓存不能把 DoH 端点本身挡住，DoH IPv4 重试更不能
// 反过来查 DoH 解析端点域名（与在飞查询 singleflight 死锁）。
type dialOpts struct {
	negCache bool
	dohRetry bool
	bulk     bool // 规则 bulk: true（v4.25 预判大流）
}

// dialStreamRouted DialStream/DialStreamVia 的共同实现。
func dialStreamRouted(cfg *Config, server, host string, port int, opts dialOpts) (io.ReadWriteCloser, error) {
	useNegCache := opts.negCache
	host = NormalizeTargetHost(host)
	if err := validateTargetPort(port); err != nil {
		return nil, err
	}
	if IsIPv6Literal(host) {
		stats.ipv6Rejected.Add(1)
		return nil, ErrIPv6TargetUnsupported
	}
	// Batch A 死边缘负缓存：近期失败过的目标立即快速失败，
	// 逼播放器换边缘节点，不再反复等服务端拨号超时。
	if useNegCache && cfg.NegCacheHit(host, port) {
		return nil, ErrNegativeCached
	}
	start := time.Now()
	conn, err := dialStreamOnce(cfg, server, host, port, opts.bulk)
	// 首试耗时已很长（服务端拨号超时类）说明目标大概率真不可达，
	// 不再叠加一轮 DoH+OPEN 把失败拖到分钟级；快速 RESET 才重试。
	if err == nil || !opts.dohRetry || !errors.Is(err, ErrTargetConnectFailed) || !IsDomainHost(host) ||
		time.Since(start) > 5*time.Second {
		noteRoutedResult(cfg, server, host, port, conn, err, useNegCache)
		return conn, err
	}
	// Batch 4 IPv6/RESET 回落：域名目标被服务端 RESET（目标连不上）时，
	// 可能是服务端解析只拿到 AAAA/解析失败/本地 DNS 污染。客户端用
	// DoH（加密、已有缓存与熔断）查 A 记录，拿到 IPv4 后以 IP 字面量
	// 重试一次 OPEN——服务端仍做私网封禁校验，TLS SNI 在浏览器侧
	// 不受影响。DoH 无 A 记录或重试仍失败则返回原始错误。
	// 纯 IPv6 字面量无域名可查，上面已快速失败（不静默直连，见
	// ErrIPv6TargetUnsupported 注释）。
	if cfg.geoip == nil {
		noteRoutedResult(cfg, server, host, port, nil, err, useNegCache)
		return nil, err
	}
	ips, derr := cfg.geoip.resolveIPs(host)
	if derr != nil {
		noteRoutedResult(cfg, server, host, port, nil, err, useNegCache)
		return nil, err
	}
	for _, ip := range ips {
		ip4 := ip.To4()
		if ip4 == nil {
			continue
		}
		stats.dohRetry.Add(1)
		log.Printf("mux: open %s reset by server, retrying via DoH-resolved IPv4 %s", TargetTag(host, port), TargetTag(ip4.String(), port))
		conn, rerr := dialStreamOnce(cfg, server, ip4.String(), port, opts.bulk)
		if rerr == nil {
			stats.dohRetryOK.Add(1)
			noteRoutedResult(cfg, server, host, port, conn, nil, useNegCache)
			return conn, nil
		}
		noteRoutedResult(cfg, server, host, port, nil, err, useNegCache)
		return nil, err // 重试失败：报原始 RESET，不掩盖首因
	}
	noteRoutedResult(cfg, server, host, port, nil, err, useNegCache)
	return nil, err
}

// noteRoutedResult 记录一次路由拨号的结果（Batch A）：
// 成功清负缓存并按实际节点计数（含故障转移识别）；目标连接失败
// 记负缓存；指定节点最终失败记节点 fail 计数。
func noteRoutedResult(cfg *Config, server, host string, port int, conn io.ReadWriteCloser, err error, useNegCache bool) {
	if err == nil && conn != nil {
		if useNegCache {
			cfg.ClearNegCache(host, port)
		}
		cfg.noteNodeDial(server, NodeNameOf(conn))
		return
	}
	if err != nil && errors.Is(err, ErrTargetConnectFailed) && useNegCache {
		cfg.RecordNegCache(host, port, "target-connect-failed")
	}
	if err != nil && server != "" && !errors.Is(err, ErrTargetConnectFailed) {
		cfg.noteNodeFail(server)
	}
}

// fallbackOrder 计算 v2 回落的节点尝试顺序（Batch A）：
// 指定节点优先（若 includePreferred），其后当前节点，再其余节点
// 按配置顺序去重。故障转移关掉时只试指定节点（bench 语义不变）。
func (c *Config) fallbackOrder(preferred string, includePreferred bool) []*Server {
	snapshot := c.ServersSnapshot()
	if preferred == "" {
		return snapshot
	}
	pref := c.serverByName(preferred)
	if pref == nil {
		return snapshot
	}
	if !c.FailoverEnabled() {
		return []*Server{pref}
	}
	var order []*Server
	seen := make(map[string]bool)
	add := func(srv *Server) {
		if srv != nil && !seen[srv.Name] {
			seen[srv.Name] = true
			order = append(order, srv)
		}
	}
	if includePreferred {
		add(pref)
	}
	for _, srv := range snapshot {
		if !includePreferred && srv.Name == preferred {
			continue // 刚失败的指定节点不在原位重试，末尾兜底（见下）
		}
		add(srv)
	}
	if !includePreferred {
		// 指定节点刚拨号失败：本轮不再重试它（down 标记已记），
		// 但仍留在顺序末尾兜底——其余节点全挂时再试它一次。
		add(pref)
	}
	return order
}

// dialStreamOnce DialStream 的单次实现（不含 DoH IPv4 重试）。
// server 为规则指定节点（空 = 当前节点，Batch A）：指定节点用它
// 自己的池；它近期 down 时直接用当前节点池（快速故障转移，不等
// 超时）；池拨号失败回落 v2 时按 fallbackOrder 试其余节点。
func dialStreamOnce(cfg *Config, server, host string, port int, ruleBulk bool) (io.ReadWriteCloser, error) {
	activeName := cfg.ActiveServerName()
	preferred := server
	orderPreferred := preferred
	if preferred != "" && preferred != activeName && cfg.nodeDown(preferred) {
		// 指定节点近期拨号失败：本条直接走当前节点（计数在
		// noteRoutedResult 里按 preferred != 实际节点识别转移），
		// v2 回落顺序里也不再把它排前面（排末尾兜底）。
		server = ""
		orderPreferred = ""
	}
	var pool *Pool
	if server != "" && server != activeName {
		if srv := cfg.serverByName(server); srv != nil {
			pool = cfg.poolForServer(srv)
		}
	}
	if pool == nil {
		pool = cfg.Pool()
		server = ""
	}
	// MUX-5：已知本节点不支持 v3 且重试期未到，直接走 v2，
	// 不再每次先拨一次复用连接（TCP+uTLS+认证）再回落。
	start := time.Now()
	overallDeadline := start.Add(dialStreamTotalTimeout)
	if pool.isV2Only() {
		return dialTunnelFallbackOrder(cfg, cfg.fallbackOrder(orderPreferred, true), host, port, overallDeadline, fallbackReasonV2Only, nil)
	}
	deadline := start.Add(poolDialWaitTimeout)
	if deadline.After(overallDeadline) {
		deadline = overallDeadline
	}
	busyAttempts := 0
	triedBusy := make(map[*MuxConn]bool)
	genericFailures := 0
	// Batch B：建流时预判流类别（大流域名/同 host 历史），
	// pick 按类别选连接；交互流无干净连接可用时先扩池一次。
	flowClass := cfg.classifyFlowAtOpenBulk(host, ruleBulk)
	grewForClean := false
	cleanGrowAttempts := 0
	for {
		// C-1：池已关闭（切节点/断开丢弃旧池）时立即返回，不再紧循环。
		if pool.isClosed() {
			return nil, io.ErrClosedPipe
		}
		// C-1：总时限兜底——无论在哪一分支，超时都不再循环。
		if time.Now().After(overallDeadline) {
			return nil, errors.New("mux: dial stream timed out")
		}
		// Batch B：交互流且池里一条干净连接都没有（全被大流
		// 占了）时，先扩池补一条干净连接再落流——等一次握手
		// （约 1-3 个 RTT）远好于落进 bulk 连接排队几秒。
		// 只扩一次且受 pool_max_size/服务端慢刹车约束；扩不
		// 出来（已达上限）照常落 bulk 连接，不卡死。
		if flowClass == flowClassInteractive && !grewForClean && len(triedBusy) == 0 {
			if clean, bulk := pool.connClassCounts(); clean == 0 && bulk > 0 {
				// 池未填满目标大小时直接补一条（refill 本来也会
				// 补）；已满员则先 bump 目标大小再补。
				usable, size := pool.poolState()
				if usable < size || pool.bumpSizeForClean() {
					grew, err := pool.growOneWaitDeadline(true, overallDeadline)
					if err == nil && grew {
						grewForClean = true
						continue // 新干净连接已入池，重拾 pick
					}
					if err == nil && cleanGrowAttempts < 20 {
						// 没扩成多半是别人（条带升级/refill）的扩池
						// 在途占了名额：等它入池后重试，而不是直接
						// 落 bulk 连接（Batch C 交互回归）。
						cleanGrowAttempts++
						time.Sleep(50 * time.Millisecond)
						continue
					}
					grewForClean = true
					// 扩容拨号失败：落回原有路径（pick bulk 连接
					// 或回落 v2），不因扩池失败丢掉这条流。
				} else {
					grewForClean = true
				}
			}
		}
		// 先看池里有没有可用的复用连接（busy 过的连接本轮跳过，严-1）
		if mc := pool.pickForClass(triedBusy, flowClass); mc != nil {
			wasBulkConn := mc.isBulkConn()
			openStart := time.Now()
			s, err := mc.openStreamClass(host, port, overallDeadline, flowClass)
			// Batch B 节点质量：建流成败/耗时（busy/target-failed
			// 在 noteNodeOpenResult 内分开记）。
			cfg.noteNodeOpenResult(mc.serverName, err, time.Since(openStart))
			if err == nil {
				// v4.5：建流延迟进 EMA，超 2 秒不扩池。
				pool.noteLatency(time.Since(openStart))
				// Batch B 落点计数：交互流落干净/bulk、预判大流
				// 落 bulk/新连接，控制台可见分配是否生效。
				if cfg.FlowAllocationEnabled() {
					f := cfg.ensureFlow()
					switch {
					case flowClass == flowClassBulk && wasBulkConn:
						f.likelyBulkPlaced.Add(1)
					case flowClass == flowClassBulk:
						f.likelyBulkNewConn.Add(1)
					case wasBulkConn:
						f.interactiveOnBulk.Add(1)
					default:
						f.interactiveClean.Add(1)
					}
				}
				return s, nil
			}
			switch {
			case errors.Is(err, ErrTargetConnectFailed),
				errors.Is(err, errOpenProtocol),
				errors.Is(err, errOpenTimeout):
				// 严-2：慢目标超时/目标失败/协议错误快速失败，
				// 不再整轮重开（旧行为最坏约 24 次拨号拖满 120 秒），
				// 也不回落 v2 重拨同一慢目标。
				return nil, err
			case errors.Is(err, errOpenBusy):
				// 严-1：服务端忙，换一条连接退避重试（有界）。
				busyAttempts++
				triedBusy[mc] = true
				if busyAttempts >= busyOpenMaxAttempts {
					return nil, err
				}
				delay := busyBackoffDelay(busyAttempts, randv2.Float64())
				if d := time.Until(overallDeadline); delay > d {
					delay = d
				}
				stats.busyRetry.Add(1)
				log.Printf("mux: open stream to %s busy on server %s, retrying on another connection in %v (attempt %d/%d)",
					TargetTag(host, port), mc.serverName, delay.Round(time.Millisecond), busyAttempts+1, busyOpenMaxAttempts)
				if delay > 0 {
					select {
					case <-time.After(delay):
					case <-pool.closedCh:
						return nil, io.ErrClosedPipe
					}
				}
				continue
			case errors.Is(err, errTooManyStreams):
				// v4.5：流已满是需求超过容量的信号，记一次等待。
				pool.noteWait()
			default:
				// 连接刚死等瞬时故障：有限次重试，间隔一小会防紧循环。
				genericFailures++
				if genericFailures > 8 {
					return nil, err
				}
				time.Sleep(50 * time.Millisecond)
			}
			// 往下走，看是扩容还是等空位。
		} else {
			// 池里没有可选中连接，但可用连接已满员，说明需求超过容量。
			if usable, size := pool.poolState(); usable >= size {
				pool.noteWait()
				if len(triedBusy) > 0 {
					// 严-1：可用连接都 busy 过且池已满员（无新连接
					// 可换）：退避已睡过，清掉排除集在原连接上重试，
					// 总尝试仍受 busyOpenMaxAttempts 约束。
					triedBusy = make(map[*MuxConn]bool)
					continue
				}
			}
		}
		// 池子低于目标大小：限并发扩容拨号；扩容已达上限或池已被
		// 填满时 growOne 返回 (false, nil)，直接重拾 pick()。
		if usable, size := pool.poolState(); usable < size {
			grew, err := pool.growOneWaitDeadline(true, overallDeadline)
			if err != nil {
				if errors.Is(err, ErrMuxNotSupported) {
					// 门控判定是否置 v2only：池空立即置（真·旧服务端
					// 下次直接走 v2）；池里还有健康连接时单次瞬时
					// 失败不置，连续失败达阈值才置——本条流仍回落，
					// 后续流继续用健康池子（见 noteMuxNotSupported）。
					pool.noteMuxNotSupported(err)
				}
				// 复用连接拨不通（或补连接退避期内不拨号）：回落 v2
				// 单连接按故障转移顺序试节点，不紧重试 mux 拨号。
				// Batch A：指定节点刚节点级失败（或在退避期）时，
				// 本轮顺序把它排到末尾，先试当前节点——不再在坏
				// 节点上叠加一轮 v2 拨号超时；只是不支持复用
				// （ErrMuxNotSupported）时仍先试它自己的 v2。
				reason := fallbackReasonGrowError
				includePreferred := errors.Is(err, ErrMuxNotSupported)
				if errors.Is(err, errPoolRefillBackoff) {
					reason = fallbackReasonBackoff
					includePreferred = false
				}
				return dialTunnelFallbackOrder(cfg, cfg.fallbackOrder(orderPreferred, includePreferred), host, port, overallDeadline, reason, err)
			}
			_ = grew // 无论是否由本次调用扩容，都重拾 pick() 再试
			// C-1：扩容未果且池里仍无可用连接时睡一小会再重拾，
			// 避免无进展时高频空转。（不用 pick() 探活：pick 会
			// 预留 pendingOpens 名额，中-9。）
			if usable, _ := pool.poolState(); usable == 0 {
				time.Sleep(poolPickRetryInterval)
			}
			continue
		}
		// 池子已满员：等流位释放，不再现拨新 TLS 连接。
		if time.Now().After(deadline) {
			// 等太久仍无空位：回落 v2 单连接兜底，不让调用方无限等下去。
			return dialTunnelFallbackOrder(cfg, cfg.fallbackOrder(orderPreferred, true), host, port, overallDeadline, fallbackReasonPoolFullTimeout, nil)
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

// 自定义加密隧道 - Go 客户端：单流多连接条带化（Batch C，中-15）
// 设计见服务端仓库 docs/striping-design.md。要点：
//   - 流先普通 OPEN，预判大流立即 / 累计达阈值后原地升级：从同节点
//     池选辅助连接 JOIN，主连接 BEGIN，之后上下行分片并行传输。
//   - 下行分片在 BEGIN-ACK 到达前只缓冲不交付（ACK 在主连接上排在
//     普通 DATA 尾巴之后，保字节序）；重组按 seq 去重/补缺口 NACK。
//   - 双向流控窗口：发送上界 = 对端累计已交付 + 窗口，WINDOW 广告
//     绝对量。未确认分片保留副本，成员死亡/NACK 时经存活成员重传。
//   - 升级任何一步失败都留在单连接继续跑（BEGIN 已发出后除外：
//     服务端可能已切换，此时坚持重试 BEGIN 直到 ACK，不回退普通帧）。
package tunnel

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// StripeEnabled 条带化是否启用（默认开，stripe_enabled: false 关闭）。
func (c *Config) stripeEnabled() bool {
	if c == nil || c.StripeEnabled == nil {
		return true
	}
	return *c.StripeEnabled
}

// stripeBBREnabled BBR 自适应流控开关（v4.27，默认开）。
func (c *Config) stripeBBREnabled() bool {
	if c == nil || c.StripeBBREnabled == nil {
		return true
	}
	return *c.StripeBBREnabled
}

// stripePacingEnabled 分片 pacing 开关（v4.27，默认开）。
func (c *Config) stripePacingEnabled() bool {
	if c == nil || c.StripePacingEnabled == nil {
		return true
	}
	return *c.StripePacingEnabled
}

// stripeBBRCapGain 聚合 cap 系数（v4.29，默认 1.5）。
func (c *Config) stripeBBRCapGain() float64 {
	if c != nil && c.StripeBBRCapGain >= 1.0 && c.StripeBBRCapGain <= 2.5 {
		return c.StripeBBRCapGain
	}
	return bbrCapGain
}

func (c *Config) stripeWidth() int {
	if c != nil && c.StripeWidth >= 2 {
		return c.StripeWidth
	}
	return 4
}

// stripeMaxWidth 自适应扩宽上限（v4.25，默认 8）。
func (c *Config) stripeMaxWidth() int {
	if c != nil && c.StripeMaxWidth >= 2 {
		return c.StripeMaxWidth
	}
	return 8
}

func (c *Config) stripeThresholdBytes() int64 {
	kb := 1024
	if c != nil && c.StripeThresholdKB > 0 {
		kb = c.StripeThresholdKB
	}
	return int64(kb) << 10
}

func (c *Config) stripeDownWindow() int64 {
	kb := 8192 // v4.45: 4MiB/250ms=134Mbps ceiling too low; BBR cap still binds
	if c != nil && c.StripeWindowKB > 0 {
		kb = c.StripeWindowKB
	}
	return int64(kb) << 10
}

func (c *Config) stripeUpWindow() int64 {
	kb := 4096 // v4.45: 2MiB/250ms=67Mbps ceiling
	if c != nil && c.StripeUplinkWindowKB > 0 {
		kb = c.StripeUplinkWindowKB
	}
	return int64(kb) << 10
}

const (
	// v4.25 持续速率触发：累计达 256KiB 且平均速率够高即升级，
	// 不等 1MiB 绝对阈值（下载/测速起步更快）；慢速涓流不触发。
	stripeSustainedBytes   = 256 << 10
	stripeSustainedRateBps = 512 << 10 // 512KiB/s ≈ 4Mbps
	// v4.25 自适应宽度采样间隔与扩宽步长。
	stripeAdaptInterval   = 500 * time.Millisecond
	stripeGrowStep        = 2
	stripeJoinTimeout     = 5 * time.Second
	stripeBeginRetryEvery = time.Second
	stripeUpgradeCooldown = 10 * time.Second
	// v4.26：缺口 NACK 基础等待 75ms→300ms。乱序路径分片迟到
	// 常超 75ms，旧值误判丢失发 NACK 引发重传风暴（A/B 实锤）。
	// 实际等待按观测缺口填补时长自适应（gapNackDelayLocked），
	// 上限 1.2s；真丢包恢复慢几百 ms，换聚合吞吐不塌。
	stripeGapNackAfter = 300 * time.Millisecond
	stripeGapNackMax   = 1200 * time.Millisecond
	// v4.27：信用批处理 128KiB→32KiB，BBR 交付速率/RTT 采样
	// 更细，服务端等信用的粒度也更小（WINDOW 帧小、控制优先）。
	stripeWindowUpdateBytes = 16 << 10
	// stripeWindowResendInterval WINDOW 信用周期重发间隔
	// （v4.32，见 tickLocked）。
	stripeWindowResendInterval = time.Second
	stripeCloseDrainTimeout    = 10 * time.Second
	// stripeRecvGateFrames deliveryLoop 投递深度门（v4.27，见
	// deliveryLoop 注释）：16 帧约 256KB 窗口外缓冲上限。
	stripeRecvGateFrames = 32
	// stripeMaxBufferedShards 下行重组缓冲条目上限（v4.31
	// 审计 M5）：字节上限挡不住小分片——4MiB 窗口塞 1 字节
	// 分片可达数百万 map 条目。服务端分片 16000B、窗口内
	// 在途约 256 片；4096 条容忍尾片，条目堆约 0.4MB 封顶。
	// 序号窗同限：seq 超出 downNext+4096 的远未来分片丢弃，
	// 缺口 NACK 会让服务端在推进后重传，不丢数据。
	stripeMaxBufferedShards = 4096
)

// stripeMember 会话的一条成员连接。
type stripeMember struct {
	mc          *MuxConn
	id          uint32
	aux         bool
	placeholder *Stream // 辅助成员占位流（主成员为 nil）
	inflight    int64   // 上行已发送未确认字节（sess.mu 保护）
	dead        bool
	// v4.27 成员交付速率（ack 归因 EWMA，成员 cap 权重用）。
	ackedAccum int64
	rateEWMA   float64
}

type cliShard struct {
	data            []byte // = body[4:]
	body            []byte // 含序号头的完整帧体，发送零拷贝
	assigned        []*stripeMember
	lastRequeue     time.Time
	lastSentAt      time.Time // 最近发送时刻（年龄门）
	firstSentAt     time.Time // 首发时刻（RTT/BBR 边界采样，重传不覆盖防 RTprop 中毒）
	deliveredAtSend int64     // v4.27：首发时已交付量（BBR 交付速率采样）
	retransmitCt    int       // v4.39：重传次数退避（服务端镜像）
}

type stripeSession struct {
	stream  *Stream
	tok     string
	width   int // 初始宽度（空闲缩宽的目标）
	maxW    int // 自适应扩宽上限（已与服务端 grant 取小）
	downWin int64
	upWin   int64
	// v4.25 自适应宽度采样状态（adaptLoop 独占，无锁）。
	adaptLastBytes  int64
	adaptLastAt     time.Time
	adaptLastRate   float64
	adaptIdleRounds int
	adaptLastRetx   int64
	// v4.26 扩宽迟滞：连续压力采样数与上次扩宽时刻。
	adaptPressureRounds int
	adaptLastGrowAt     time.Time
	adaptDeliveryRounds int       // 交付积压持续轮数（慢应用读抑制扩宽）
	startedAt           time.Time // 升级发起时刻（单流吞吐口径）
	// v4.26 会话名额（池级上限/熔断探针，abortLocal 释放）。
	slotProbe  bool
	slotBypass bool
	slotHeld   bool
	// v4.26 缺口填补时长 EMA（乱序程度），驱动 NACK 等待。
	gapFillEMA time.Duration
	// v4.27 BBR：上行发送估计器 + 下行到达速率（扩宽判定）+
	// 成员速率采样时刻。均 sess.mu 保护（adaptLoop 读经锁）。
	bbrOn        bool
	upEst        *bbrEstimator
	downArrival  arrivalRate
	lastMemberAt time.Time

	mu      sync.Mutex
	notify  chan struct{}
	members map[*MuxConn]*stripeMember
	primary *stripeMember
	closed  bool
	// beginSent 后上行只发分片（服务端可能已切换，不回退普通帧）；
	// ackReceived 后下行分片才交付（保普通 DATA 尾巴顺序）。
	beginSent     bool
	ackReceived   bool
	closing       bool // 客户端 Close 后尾部排空
	closeDeadline time.Time

	// 下行接收
	downNext       uint32
	downBuf        map[uint32][]byte
	downBufBytes   int64
	deliverQ       [][]byte
	deliverBytes   int64
	downDelivered  int64
	downEndTotal   *uint32
	downEOFDone    bool
	lastWindowSent int64
	lastWindowAt   time.Time
	gapSince       time.Time
	lastNackAt     time.Time
	windowInFlight atomic.Bool
	windowFlightAt atomic.Int64 // WINDOW 在途起始（看门狗防单飞卡死）

	// 上行发送
	upNextSeq      uint32
	upSentBytes    int64
	upAckNext      uint32
	upDelivered    int64
	upUnacked      map[uint32]*cliShard
	reQ            []uint32
	newQ           []uint32
	queued         map[uint32]bool
	upEndTotal     *uint32
	lastUpProgress time.Time
}

func newStripeSession(s *Stream, tok string, width, maxW int, downWin, upWin int64) *stripeSession {
	if maxW < width {
		maxW = width
	}
	cfg := s.mc.cfgOrNil()
	bbrOn := cfg.stripeBBREnabled()
	// v4.29：上行估计器挂本池（每节点）共享聚合，4 会话不再
	// 各自按 1.75×BDP 灌同一瓶颈。无池（测试手工构造）自建。
	var shared *bbrShared
	if s.mc.pool != nil {
		shared = s.mc.pool.bbrSharedUp(cfg.stripeBBRCapGain())
	}
	return &stripeSession{
		stream: s, tok: tok, width: width, maxW: maxW, downWin: downWin, upWin: upWin,
		startedAt:      time.Now(),
		bbrOn:          bbrOn,
		upEst:          newBBREstimatorIn(shared, bbrOn, cfg.stripePacingEnabled(), upWin, time.Now()),
		notify:         make(chan struct{}),
		members:        make(map[*MuxConn]*stripeMember),
		downBuf:        make(map[uint32][]byte),
		upUnacked:      make(map[uint32]*cliShard),
		queued:         make(map[uint32]bool),
		lastUpProgress: time.Now(),
	}
}

func (sess *stripeSession) broadcastLocked() {
	close(sess.notify)
	sess.notify = make(chan struct{})
}

func (sess *stripeSession) waitTimeoutLocked(d time.Duration) bool {
	ch := sess.notify
	sess.mu.Unlock()
	t := time.NewTimer(d)
	select {
	case <-ch:
		t.Stop()
		sess.mu.Lock()
		return false
	case <-t.C:
		sess.mu.Lock()
		return true
	}
}

func (sess *stripeSession) aliveCountLocked() int {
	n := 0
	for _, m := range sess.members {
		if !m.dead {
			n++
		}
	}
	return n
}

func (sess *stripeSession) anyMemberLocked() *stripeMember {
	if sess.primary != nil && !sess.primary.dead {
		return sess.primary
	}
	for _, m := range sess.members {
		if !m.dead {
			return m
		}
	}
	return nil
}

// maybeTriggerStripe 激活判定（noteBytes / 建流成功时调用）：预判大流
// 立即、其余累计达阈值触发；只并发跑一个升级尝试，失败后冷却重试。
func (s *Stream) maybeTriggerStripe() {
	if s.mc == nil || s.closed.Load() {
		return
	}
	cfg := s.mc.cfgOrNil()
	if cfg == nil || !cfg.stripeEnabled() || s.mc.pool == nil || !s.mc.stripeCap {
		return
	}
	if s.stripePtr.Load() != nil {
		return
	}
	// v4.44 条带升级延迟门：非视频大流（测速/CDN 预判、
	// TUN hint、通用大流）须持续满 stripeUpgradeDelay 且
	// 累计 >=stripeUpgradeMinBytes、升级时并发大流 <3。
	// 测速多流 2s 内齐集计数进聚合、全程 plain，不再有
	// 早期条带会话 carried 四成下行；单下载满门照常升级。
	// immediate（规则 bulk/视频）与 hybrid 关闭走旧触发。
	if !s.stripeImmediate() && cfg.hybridEnabled() {
		total := s.bytesUp.Load() + s.bytesDown.Load()
		age := time.Since(s.openedAt)
		if s.openedAt.IsZero() {
			age = 0
		}
		activeBulk := 0
		if total >= stripeUpgradeMinBytes && age >= stripeUpgradeDelay {
			activeBulk, _, _ = s.mc.pool.bulkFlowCounts()
		}
		ok, wait := stripeDelayEligible(false, true, age, total, activeBulk)
		if !ok {
			if wait > 0 && s.stripeDelayTimer.CompareAndSwap(false, true) {
				// 字节已够只差年龄：流可能恰在此时停顿
				// （noteBytes 不再触发），排一次定时复查。
				time.AfterFunc(wait+10*time.Millisecond, func() {
					s.stripeDelayTimer.Store(false)
					s.maybeTriggerStripe()
				})
			}
			// 延迟期间也要推进聚合状态机：本流已计入大流
			// 数时评估，>=3 即进聚合（plain 落点摊开、存量
			// 会话降宽、决策日志都依赖模式真进入，不能等
			// 某条流满延迟门才发现聚合）。聚合中记一次
			// plain 决策（与 hybridAllowStripe 同口径）。
			if s.countsAsBulk(cfg) && s.mc.pool.hybridEvaluate(0) &&
				s.hybridPlainLogged.CompareAndSwap(false, true) {
				cfg.ensureFlow().hybridPlainHeld.Add(1)
				bulk, plain, striped := s.mc.pool.bulkFlowCounts()
				log.Printf("hybrid: plain mux flow (aggregate, stripe delayed) host=%s server=%s active_bulk=%d plain=%d striped=%d",
					TargetTag(s.host, s.port), s.mc.serverName, bulk, plain, striped)
			}
			if total >= stripeSustainedBytes && s.stripeDelayLogged.CompareAndSwap(false, true) {
				cfg.ensureFlow().hybridStripeDelayed.Add(1)
				log.Printf("hybrid: stripe upgrade delayed (non-video bulk, need %s+%dKiB, bulk<%d) host=%s server=%s age=%s bytes=%d",
					stripeUpgradeDelay, stripeUpgradeMinBytes>>10, hybridEnterBulkFlows,
					TargetTag(s.host, s.port), s.mc.serverName, age.Round(time.Millisecond), total)
			}
			return
		}
	} else if !s.likelyBulk {
		total := s.bytesUp.Load() + s.bytesDown.Load()
		if total < cfg.stripeThresholdBytes() && !s.sustainedBulkRate(total) {
			return
		}
	}
	if s.stripeGiveUp.Load() {
		return
	}
	// v4.42 混合模式门控：池内并发大流 >=3 时本流走普通 mux
	// （无条带/BBR/pacing），每 hybridPlainRecheck 复查——聚合
	// 退出后长流仍可升级。plain 决策每流只打一条日志。
	if cfg.hybridEnabled() {
		if next := s.hybridRecheck.Load(); next != 0 && time.Now().UnixNano() < next {
			return
		}
		if !s.mc.pool.hybridAllowStripe(s) {
			s.hybridRecheck.Store(time.Now().Add(hybridPlainRecheck).UnixNano())
			if s.hybridPlainLogged.CompareAndSwap(false, true) {
				bulk, plain, striped := s.mc.pool.bulkFlowCounts()
				log.Printf("hybrid: plain mux flow (aggregate) host=%s server=%s active_bulk=%d plain=%d striped=%d",
					TargetTag(s.host, s.port), s.mc.serverName, bulk, plain, striped)
			}
			return
		}
		s.hybridPlainLogged.Store(false)
	}
	// v4.28：名额拒绝指数退避（stripeNextTry），不再每 2 秒重试。
	if next := s.stripeNextTry.Load(); next != 0 && time.Now().UnixNano() < next {
		return
	}
	cooldown := stripeUpgradeCooldown
	if s.likelyBulk {
		cooldown = 2 * time.Second // 预判大流失败多为池未热，尽快重试
	}
	if last := s.stripeLastTry.Load(); last != 0 &&
		time.Since(time.Unix(0, last)) < cooldown {
		return
	}
	if !s.stripeTried.CompareAndSwap(false, true) {
		return
	}
	go s.upgradeStripe()
}

// noteStripeDenial 名额拒绝退避（v4.28）：5s 起指数退避至
// 30s 封顶 + 抖动；单连接已跑出足够速率（>=8MiB/s 平均）
// 且拒绝 >=3 次、或累计拒绝 >=8 次，本流生命周期内放弃
// 条带化——名额被占时反复重试只刷日志不增速度。
func (s *Stream) noteStripeDenial(reason string) {
	n := s.stripeDenials.Add(1)
	total := s.bytesUp.Load() + s.bytesDown.Load()
	adequate := false
	if !s.openedAt.IsZero() {
		if el := time.Since(s.openedAt).Seconds(); el > 0 && float64(total)/el >= 8<<20 {
			adequate = true
		}
	}
	if n >= 8 || (adequate && n >= 3) {
		s.stripeGiveUp.Store(true)
		return
	}
	backoff := 5 * time.Second << (n - 1)
	if backoff > 30*time.Second || backoff <= 0 {
		backoff = 30 * time.Second
	}
	jitter := time.Duration(time.Now().UnixNano() % int64(backoff/4+1))
	s.stripeNextTry.Store(time.Now().Add(backoff + jitter).UnixNano())
}

// sustainedBulkRate 持续速率判定（v4.25）：累计字节达
// 256KiB 且自建流平均速率 >=512KiB/s，视为下载/测速类持续
// 大流，提前升级不等 1MiB。CONNECT 阶段看不到响应头
// （Content-Length 在 TLS 内），域名预判 + 本速率判定是
// 可行的最早信号。
func (s *Stream) sustainedBulkRate(total int64) bool {
	if total < stripeSustainedBytes || s.openedAt.IsZero() {
		return false
	}
	elapsed := time.Since(s.openedAt).Seconds()
	if elapsed <= 0 {
		return false
	}
	return float64(total)/elapsed >= stripeSustainedRateBps
}

// stripeCandidates 从池里选辅助成员：优先已有 bulk 连接（不污染干净
// 连接），其次最闲；软性保留 interactive 预留的干净连接（已选够
// 1 条辅助后不再吃最后的干净连接）。只选已协商条带能力的连接。
func (p *Pool) stripeCandidates(primary *MuxConn, maxAux int) []*MuxConn {
	return p.stripeCandidatesExcluding(primary, maxAux, nil)
}

// stripeCandidatesExcluding 同 stripeCandidates，另排除已是
// 条带成员的连接（自适应扩宽时用）。
func (p *Pool) stripeCandidatesExcluding(primary *MuxConn, maxAux int, exclude map[*MuxConn]bool) []*MuxConn {
	if maxAux <= 0 {
		return nil
	}
	p.mu.Lock()
	now := time.Now()
	var usable []*MuxConn
	cleanCount := 0
	for _, mc := range p.conns {
		if mc == nil || mc == primary || exclude[mc] || mc.isDead() || !mc.stripeCap {
			continue
		}
		if !mc.drainingAt.IsZero() || mc.overAge(p.maxAge, now) || mc.inboundStale(now) {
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
	canGrow := !p.closed && p.size < p.maxSize && !p.serverSlowLocked()
	p.mu.Unlock()
	// v4.43 修复 B（反向守卫）：混合模式下辅助成员不落到载有
	// 真实 plain 大流（>=256KiB 且达计数口径）的连接——plain
	// 流摊开独占连接，条带分片叠上去同样是队头阻塞（集成
	// 测试实测 JOIN 落到 plain 连接）。无其它候选且池还能扩
	// 时返回空让 upgradeStripe 扩池；扩无望才回落 plain 连接
	// 保宽度。hybrid 关闭时行为不变。
	var plainHeavy map[*MuxConn]bool
	if p.cfg != nil && p.cfg.hybridEnabled() {
		plainHeavy = make(map[*MuxConn]bool)
		for _, mc := range usable {
			mc.mu.Lock()
			for _, s := range mc.streams {
				if s.stripeAux || s.closed.Load() || s.stripePtr.Load() != nil {
					continue
				}
				if s.bytesUp.Load()+s.bytesDown.Load() >= stripeSustainedBytes &&
					s.countsAsBulk(p.cfg) {
					plainHeavy[mc] = true
					break
				}
			}
			mc.mu.Unlock()
		}
	}
	sort.Slice(usable, func(i, j int) bool {
		bi, bj := usable[i].isBulkConn(), usable[j].isBulkConn()
		if bi != bj {
			return bi // bulk 优先
		}
		return usable[i].loadCount() < usable[j].loadCount()
	})
	reserve := 0
	if p.cfg != nil {
		reserve = p.cfg.interactiveReserve(p.size)
	}
	selectFrom := func(cands []*MuxConn, cleanLeft int) []*MuxConn {
		var out []*MuxConn
		for _, mc := range cands {
			if len(out) >= maxAux {
				break
			}
			if !mc.isBulkConn() {
				// 严格保留交互预留的干净连接（Batch B 保证优先于条带
				// 宽度）：小池时宁可宽度降为 1/2，也不让交互流落到
				// bulk 连接。候选不足时 upgradeStripe 会扩池补连接。
				if cleanLeft-1 < reserve {
					continue
				}
				cleanLeft--
			}
			out = append(out, mc)
		}
		return out
	}
	if len(plainHeavy) == 0 {
		return selectFrom(usable, cleanCount)
	}
	var preferred, heavy []*MuxConn
	for _, mc := range usable {
		if plainHeavy[mc] {
			heavy = append(heavy, mc)
		} else {
			preferred = append(preferred, mc)
		}
	}
	if out := selectFrom(preferred, cleanCount); len(out) > 0 || canGrow {
		return out
	}
	return selectFrom(heavy, cleanCount)
}

func randomTokenB64() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return ""
	}
	return base64.StdEncoding.EncodeToString(b[:])
}

// upgradeStripe 升级流程（独立 goroutine）：JOIN 辅助 → BEGIN → 等 ACK
// （后台重试）。BEGIN 发出前失败则清理并回落单连接（冷却后可重试）。
func (s *Stream) upgradeStripe() {
	cfg := s.mc.cfgOrNil()
	fail := func(reason string) {
		s.stripeLastTry.Store(time.Now().UnixNano())
		s.stripeTried.Store(false)
		if cfg != nil {
			cfg.ensureFlow().stripeUpgradeFailed.Add(1)
		}
		log.Printf("stripe: upgrade aborted (%s) host=%s server=%s", reason, TargetTag(s.host, s.port), s.mc.serverName)
	}
	// v4.42 混合模式复查（升级 goroutine 启动时池内大流数可能
	// 已涨到聚合阈值）：走普通 mux，不占条带名额。
	if cfg != nil && cfg.hybridEnabled() && !s.mc.pool.hybridAllowStripe(s) {
		s.hybridRecheck.Store(time.Now().Add(hybridPlainRecheck).UnixNano())
		if s.hybridPlainLogged.CompareAndSwap(false, true) {
			log.Printf("hybrid: plain mux flow (aggregate, upgrade skipped) host=%s server=%s",
				TargetTag(s.host, s.port), s.mc.serverName)
		}
		s.stripeTried.Store(false)
		return
	}
	// v4.26：并发会话上限 + 重传熔断。名额满/熔断冷却中不升级，
	// 流留在单连接 bulk 连接（测速多流不再全员扩宽抢池）。
	probe, bypass, slotOK, denyReason := s.mc.pool.acquireStripeSlotPriority(s.likelyBulk)
	if !slotOK {
		cfg.ensureFlow().stripeSlotDenied.Add(1)
		s.noteStripeDenial(denyReason)
		s.mc.pool.logStripeDenial(denyReason, TargetTag(s.host, s.port), s.mc.serverName)
		s.stripeLastTry.Store(time.Now().UnixNano())
		s.stripeTried.Store(false)
		return
	}
	s.stripeDenials.Store(0)
	// 名额所有权显式跟踪（v4.31 审计修复）：旧逻辑以
	// stripePtr==nil 判断是否释放——all-joins-failed 路径
	// abortLocal 已释放又把 stripePtr 置 nil，defer 二次释放
	// （会话计数/探针互斥被打穿）；CAS 失败路径 stripePtr
	// 指向他人会话，defer 不释放且本会话从未 abortLocal，
	// 名额永久泄漏。改为：CAS 成功即所有权转交会话
	// （abortLocal 释放），其余路径 defer 释放，恰好一次。
	slotHold := &stripeSlotHold{pool: s.mc.pool, probe: probe, bypass: bypass}
	defer slotHold.releaseIfHeld()
	// 探针/旁路/服务端上限的宽度钳制见 stripeSlotWidth
	// （旁路窄宽 2 不扩宽，v4.30）。
	width, maxW := stripeSlotWidth(cfg, probe, bypass, s.mc.stripeMaxWidth)
	// v4.25 快速 BEGIN：有至少 1 条辅助就立即升级，不等满初始
	// 宽度（旧行为冷池最多等 3 秒，前段全程单连接）；缺的成员
	// 由自适应扩宽在后台补。零候选时才短等扩池（上限 1 秒）。
	candidates := s.mc.pool.stripeCandidates(s.mc, width-1)
	if len(candidates) > 0 && len(candidates) < width-1 {
		// v4.45: partial aux (pool shrunk to min) - start now but
		// grow pool in background so adaptLoop restore can reach
		// nominal width; previously no bump, stuck at width 2.
		s.mc.pool.bumpSizeForStripe()
		go func() { _, _ = s.mc.pool.growOneWait(false) }()
	}
	waitDeadline := time.Now().Add(time.Second)
	for len(candidates) == 0 && time.Now().Before(waitDeadline) && !s.closed.Load() {
		// 候选被交互预留挡住时扩池补连接（至 pool_max_size），
		// 而不是吃预留；扩出的连接空闲后自适应缩池回收。
		s.mc.pool.bumpSizeForStripe()
		_, _ = s.mc.pool.growOneWait(false)
		time.Sleep(100 * time.Millisecond)
		candidates = s.mc.pool.stripeCandidates(s.mc, width-1)
	}
	if len(candidates) == 0 {
		fail("no aux conns")
		return
	}
	tok := randomTokenB64()
	if tok == "" {
		fail("rand")
		return
	}
	downWin := cfg.stripeDownWindow()
	if s.mc.stripeDownWin > 0 && int64(s.mc.stripeDownWin) < downWin {
		downWin = int64(s.mc.stripeDownWin)
	}
	upWin := cfg.stripeUpWindow()
	if s.mc.stripeUpWin > 0 && int64(s.mc.stripeUpWin) < upWin {
		upWin = int64(s.mc.stripeUpWin)
	}
	sess := newStripeSession(s, tok, width, maxW, downWin, upWin)
	sess.slotProbe = probe
	sess.slotBypass = bypass
	sess.slotHeld = true
	if !s.stripePtr.CompareAndSwap(nil, sess) {
		return // defer 释放名额（所有权未转交）
	}
	slotHold.transfer()
	primary := &stripeMember{mc: s.mc, id: s.id}
	sess.mu.Lock()
	sess.members[s.mc] = primary
	sess.primary = primary
	sess.mu.Unlock()
	go sess.deliveryLoop()
	go sess.memberSender(primary)

	// JOIN 辅助连接（并行等 ACK，超时/拒绝的剔除）。
	type joinResult struct {
		member *stripeMember
		ok     bool
	}
	results := make(chan joinResult, len(candidates))
	for _, mc := range candidates {
		go func(mc *MuxConn) {
			member, ok := sess.joinAux(mc)
			results <- joinResult{member, ok}
		}(mc)
	}
	joined := 0
	for range candidates {
		if r := <-results; r.ok {
			joined++
		}
	}
	if s.closed.Load() {
		sess.closeAuxBeforeAbort()
		sess.abortLocal()
		return
	}
	if joined == 0 {
		sess.closeAuxBeforeAbort()
		sess.abortLocal()
		s.stripePtr.Store(nil)
		fail("all joins failed")
		return
	}
	// v4.42 混合模式 BEGIN 前最后复查：JOIN 期间并发大流涨到
	// 聚合阈值则放弃升级走普通 mux——BEGIN 未发出，放弃安全
	// （普通帧字节序未动），辅助占位先发 FrameClose 通知服务
	// 端回收 pending 会话（v4.43 修复 C）再 abortLocal 清理、
	// 名额随会话释放。已 BEGIN 的存量会话不杀，adaptLoop 降宽。
	if cfg != nil && cfg.hybridEnabled() && !s.mc.pool.hybridAllowStripe(s) {
		sess.closeAuxBeforeAbort()
		sess.abortLocal()
		s.stripePtr.Store(nil)
		s.hybridRecheck.Store(time.Now().Add(hybridPlainRecheck).UnixNano())
		if s.hybridPlainLogged.CompareAndSwap(false, true) {
			log.Printf("hybrid: plain mux flow (aggregate, upgrade aborted before BEGIN) host=%s server=%s",
				TargetTag(s.host, s.port), s.mc.serverName)
		}
		s.stripeTried.Store(false)
		return
	}
	// BEGIN 必须与普通 Write 互斥：持 writeMu 发出并置 beginSent，
	// 此后 Write 只走分片路径（设计 §5.2）。
	s.writeMu.Lock()
	if s.closed.Load() {
		s.writeMu.Unlock()
		sess.closeAuxBeforeAbort()
		sess.abortLocal()
		return
	}
	sess.mu.Lock()
	sess.beginSent = true
	sess.mu.Unlock()
	// BEGIN 宽度报上限 maxW：服务端据此封顶成员数，后续自适应
	// 扩宽的晚 JOIN 才不会被当超宽摘除（老服务端 grant=4 时
	// maxW 已钳到 4，行为与旧版一致）。
	beginBody, _ := json.Marshal(stripeBeginData{Tok: tok, Width: maxW})
	err := s.mc.writeFrame(FrameStripeBegin, s.id, beginBody)
	s.writeMu.Unlock()
	if err != nil {
		// BEGIN 没发出去（主连接已死）：普通尾巴已随主连接
		// 丢失，整流失败——此前只 abortLocal 不 fail 流，
		// Read 挂到 30 分钟空闲超时（僵尸流，v4.32 修）。
		sess.closeAuxBeforeAbort()
		sess.abortLocal()
		s.fail(io.EOF)
		return
	}
	if cfg != nil {
		f := cfg.ensureFlow()
		f.registerStripeSession(sess)
		f.stripeSessions.Add(1)
		if s.stripeImmediate() {
			f.stripePreemptive.Add(1)
		}
	}
	log.Printf("stripe: upgraded width=%d members=%d max=%d preemptive=%v host=%s server=%s",
		width, joined+1, maxW, s.stripeImmediate(), TargetTag(s.host, s.port), s.mc.serverName)
	go sess.adaptLoop()
	// 等 ACK：丢失则重发 BEGIN（服务端幂等）。不持 writeMu，
	// 上行分片可先行（服务端 BEGIN 处理后才交付，顺序由服务端保证）。
	for {
		sess.mu.Lock()
		done := sess.ackReceived || sess.closed
		sess.mu.Unlock()
		if done || s.closed.Load() {
			return
		}
		time.Sleep(stripeBeginRetryEvery)
		sess.mu.Lock()
		done = sess.ackReceived || sess.closed
		mem := sess.anyMemberLocked()
		sess.mu.Unlock()
		if done {
			return
		}
		// BEGIN 重发走任意存活成员？服务端 BEGIN 只认主连接流条目；
		// 主连接已死且未 ACK 时普通尾巴可能丢失，流应失败（见
		// detachMember）。这里只在主连接存活时重发。
		if mem != nil && mem == primary {
			_ = s.mc.writeFrame(FrameStripeBegin, s.id, beginBody)
		}
	}
}

// joinAux 在一条辅助连接上分配占位流 ID 并 JOIN，等 ACK（重发防丢帧）。
func (sess *stripeSession) joinAux(mc *MuxConn) (*stripeMember, bool) {
	s := sess.stream
	mc.mu.Lock()
	if mc.dead.Load() || len(mc.streams) >= MaxStreamsPerConn {
		mc.mu.Unlock()
		return nil, false
	}
	id := mc.allocStreamIDLocked()
	placeholder := &Stream{
		mc: mc, id: id,
		recv:      make(chan []byte, 1),
		openDone:  make(chan error, 1),
		done:      make(chan struct{}),
		host:      s.host,
		port:      s.port,
		openedAt:  time.Now(),
		stripeAux: true,
	}
	placeholder.stripePtr.Store(sess)
	mc.streams[id] = placeholder
	mc.mu.Unlock()
	placeholder.touchActivity()
	placeholder.markBulkOnConn() // 辅助连接计 bulk，交互流避开

	member := &stripeMember{mc: mc, id: id, aux: true, placeholder: placeholder}
	sess.mu.Lock()
	if sess.closed {
		sess.mu.Unlock()
		mc.removeStream(id)
		placeholder.unmarkBulkOnConn()
		if cfg := s.mc.cfgOrNil(); cfg != nil {
			cfg.ensureFlow().stripeJoinFail.Add(1)
		}
		return nil, false
	}
	sess.members[mc] = member
	sess.broadcastLocked()
	sess.mu.Unlock()

	joinBody, _ := json.Marshal(stripeJoinData{Tok: sess.tok})
	deadline := time.Now().Add(stripeJoinTimeout)
	for {
		if err := mc.writeFrame(FrameStripeJoin, id, joinBody); err != nil {
			sess.detachMember(mc, false)
			if cfg := s.mc.cfgOrNil(); cfg != nil {
				cfg.ensureFlow().stripeJoinFail.Add(1)
			}
			return nil, false
		}
		select {
		case err := <-placeholder.openDone:
			if err != nil {
				sess.detachMember(mc, false)
				if cfg := s.mc.cfgOrNil(); cfg != nil {
					cfg.ensureFlow().stripeJoinFail.Add(1)
				}
				return nil, false
			}
			if cfg := s.mc.cfgOrNil(); cfg != nil {
				cfg.ensureFlow().stripeJoinOK.Add(1)
			}
			go sess.memberSender(member)
			return member, true
		case <-time.After(time.Second):
			if time.Now().After(deadline) || s.closed.Load() {
				_ = mc.writeFrame(FrameClose, id, nil)
				sess.detachMember(mc, false)
				if cfg := s.mc.cfgOrNil(); cfg != nil {
					cfg.ensureFlow().stripeJoinFail.Add(1)
				}
				return nil, false
			}
			// 重发 JOIN（ACK 可能被坏帧丢弃，服务端幂等）。
		}
	}
}

// detachMember 摘除成员：未确认上行分片回队重传，占位流清理。
// 主连接在 ACK 前死亡 = 普通尾巴可能丢失，整流失败；ACK 后死亡
// 只要还有存活成员流继续。全部成员死亡整流失败。
func (sess *stripeSession) detachMember(mc *MuxConn, connDied bool) {
	sess.mu.Lock()
	m, ok := sess.members[mc]
	if !ok || m.dead {
		sess.mu.Unlock()
		return
	}
	m.dead = true
	delete(sess.members, mc)
	wasPrimary := sess.primary == m
	if wasPrimary {
		sess.primary = nil
	}
	for seq, sh := range sess.upUnacked {
		for _, am := range sh.assigned {
			if am == m && !sess.queued[seq] {
				sess.reQ = append(sess.reQ, seq)
				sess.queued[seq] = true
				if cfg := sess.stream.mc.cfgOrNil(); cfg != nil {
					cfg.ensureFlow().stripeRetransmit.Add(1)
					cfg.ensureFlow().stripeRetxMemberLoss.Add(1)
					cfg.noteNodeStripe(sess.stream.mc.serverName, true)
				}
				// 只有连接真死亡的回队计入熔断；缩宽/关闭主动
				// 摘成员的回队是正常调度，不算重传风暴证据。
				if connDied && sess.stream.mc.pool != nil {
					sess.stream.mc.pool.noteStripeShardMode(true, sess.slotProbe, sess.slotBypass)
				}
				break
			}
		}
	}
	m.inflight = 0
	alive := sess.aliveCountLocked()
	ackReceived := sess.ackReceived
	beginSent := sess.beginSent
	closed := sess.closed
	placeholder := m.placeholder
	sess.broadcastLocked()
	sess.mu.Unlock()

	if cfg := sess.stream.mc.cfgOrNil(); cfg != nil && connDied {
		cfg.ensureFlow().stripeMemberLoss.Add(1)
	}
	if placeholder != nil {
		placeholder.unmarkBulkOnConn()
		mc.removeStream(m.id)
		placeholder.fail(io.EOF)
	}
	if closed {
		return
	}
	if alive == 0 {
		sess.stream.fail(io.EOF)
		return
	}
	if wasPrimary && !ackReceived {
		// 主连接在 ACK 前死亡（含 BEGIN 尚未发出的 JOIN 阶段）：
		// 普通 DATA 尾巴可能已丢，字节流有洞，不能假装无缝
		// （设计 §5.1）。v4.32 修僵尸流：此前 beginSent=false
		// 时不 fail，deliveryLoop 等 ACK、Read 挂到 30 分钟
		// 空闲超时才返回。通知服务端中止会话并整流失败。
		_ = beginSent
		sess.sendResetAll()
		sess.stream.fail(io.EOF)
	}
}

// closeAuxBeforeAbort BEGIN 发出前放弃升级时，先给每个辅助
// 占位发 FrameClose 再 abortLocal（v4.43 修复 C）。v4.42 只
// abortLocal 不发帧：服务端 pending 会话（已 JOIN 的辅助
// 成员+配额）要等 30s TTL 才回收，期间占成员名额与流配额，
// 聚合期反复放弃升级时 pending 会话堆积。FrameClose 到服务
// 端走 closeStream->detachMember，最后一个辅助离开即 abort
// pending 会话立即回收。同步发（控制帧优先通道，不被 DATA
// 堵）；连接已死的成员 writeFrame 直接报错忽略。
func (sess *stripeSession) closeAuxBeforeAbort() {
	sess.mu.Lock()
	var aux []*stripeMember
	for _, m := range sess.members {
		if m.aux && !m.dead && m.placeholder != nil {
			aux = append(aux, m)
		}
	}
	sess.mu.Unlock()
	for _, m := range aux {
		_ = m.mc.writeFrame(FrameClose, m.id, nil)
	}
	if len(aux) > 0 {
		log.Printf("stripe: upgrade aborted before BEGIN, closed %d aux placeholder(s) host=%s server=%s",
			len(aux), TargetTag(sess.stream.host, sess.stream.port), sess.stream.mc.serverName)
	}
}

// abortLocal 本地清理会话（流失败/关闭收尾）：摘全部占位、唤醒等待者。
// 不发帧（对端已中止或连接已死时用）；需要通知对端时先 sendResetAll。
func (sess *stripeSession) abortLocal() {
	sess.mu.Lock()
	if sess.closed {
		sess.mu.Unlock()
		return
	}
	sess.closed = true
	sess.upEst.close() // v4.29：退出共享聚合，份额立即释放
	if cfg := sess.stream.mc.cfgOrNil(); cfg != nil {
		cfg.ensureFlow().unregisterStripeSession(sess)
	}
	slotProbe, slotBypass, slotHeld := sess.slotProbe, sess.slotBypass, sess.slotHeld
	sess.slotHeld = false
	members := make([]*stripeMember, 0, len(sess.members))
	for _, m := range sess.members {
		members = append(members, m)
	}
	sess.members = make(map[*MuxConn]*stripeMember)
	sess.broadcastLocked()
	sess.mu.Unlock()
	for _, m := range members {
		if m.placeholder != nil {
			m.placeholder.unmarkBulkOnConn()
			m.mc.removeStream(m.id)
			m.placeholder.fail(io.EOF)
		}
	}
	if slotHeld && sess.stream.mc != nil && sess.stream.mc.pool != nil {
		sess.stream.mc.pool.releaseStripeSlotMode(slotProbe, slotBypass)
	}
}

func (sess *stripeSession) sendResetAll() {
	sess.mu.Lock()
	members := make([]*stripeMember, 0, len(sess.members))
	for _, m := range sess.members {
		if !m.dead {
			members = append(members, m)
		}
	}
	sess.mu.Unlock()
	for _, m := range members {
		mc, id := m.mc, m.id
		go func() { _ = mc.writeFrame(FrameReset, id, nil) }()
	}
}

func (sess *stripeSession) sendCloseAll() {
	sess.mu.Lock()
	members := make([]*stripeMember, 0, len(sess.members))
	for _, m := range sess.members {
		if !m.dead {
			members = append(members, m)
		}
	}
	sess.mu.Unlock()
	for _, m := range members {
		mc, id := m.mc, m.id
		go func() { _ = mc.writeFrame(FrameClose, id, nil) }()
	}
}

// onBeginAck 主连接 STRIPE_ACK：打开下行交付闸门。
func (sess *stripeSession) onBeginAck() {
	sess.mu.Lock()
	sess.ackReceived = true
	sess.broadcastLocked()
	sess.mu.Unlock()
}

// downReceive 下行分片入重组缓冲：去重、窗口上限、连续段进交付队列。
func (sess *stripeSession) downReceive(seq uint32, payload []byte) {
	if len(payload) == 0 || len(payload) > stripeMaxShardPayload {
		return
	}
	s := sess.stream
	s.noteBytes(false, len(payload))
	s.touchActivity()
	sess.mu.Lock()
	sess.downArrival.add(len(payload), time.Now())
	if sess.closed {
		sess.mu.Unlock()
		return
	}
	if seq < sess.downNext {
		sess.mu.Unlock()
		// 重复分片（重传原件迟到）：乱序误重传的直接证据，
		// 计入熔断评估（v4.26）。
		if cfg := s.mc.cfgOrNil(); cfg != nil {
			cfg.ensureFlow().stripeDupShards.Add(1)
		}
		if s.mc.pool != nil {
			s.mc.pool.noteStripeDupMode(sess.slotProbe, sess.slotBypass)
		}
		return
	}
	if _, dup := sess.downBuf[seq]; dup {
		sess.mu.Unlock()
		if cfg := s.mc.cfgOrNil(); cfg != nil {
			cfg.ensureFlow().stripeDupShards.Add(1)
		}
		if s.mc.pool != nil {
			s.mc.pool.noteStripeDupMode(sess.slotProbe, sess.slotBypass)
		}
		return
	}
	// 缓冲硬上限 = 窗口 + 一片；超限丢弃，缺口 NACK 会让服务端重传
	// （服务端守窗口时不会触发，防对端 bug 灌爆内存）。
	// v4.31 审计 M5：另加条目数与序号窗上限（字节上限挡不住
	// 1 字节小分片的 map 条目膨胀，见常量注释）。seq==
	// downNext 的队头片豁免条目上限（入队即连续交付排空）。
	if sess.downBufBytes+sess.deliverBytes+int64(len(payload)) >
		sess.downWin+stripeMaxShardPayload ||
		seq-sess.downNext > stripeMaxBufferedShards ||
		(len(sess.downBuf) >= stripeMaxBufferedShards && seq != sess.downNext) {
		sess.mu.Unlock()
		return
	}
	// 缺口被填补：记录缺口持续时长 EMA（乱序程度），
	// 驱动 gapNackDelayLocked 自适应等待（v4.26）。
	if seq == sess.downNext && !sess.gapSince.IsZero() {
		d := time.Since(sess.gapSince)
		if sess.gapFillEMA == 0 {
			sess.gapFillEMA = d
		} else {
			sess.gapFillEMA = (sess.gapFillEMA*3 + d) / 4
		}
		sess.gapSince = time.Time{}
		if cfg := s.mc.cfgOrNil(); cfg != nil {
			cfg.ensureFlow().noteGap(d)
		}
	}
	sess.downBuf[seq] = payload // 解密帧体子切片，独占不复用，零拷贝
	sess.downBufBytes += int64(len(payload))
	for {
		data, ok := sess.downBuf[sess.downNext]
		if !ok {
			break
		}
		delete(sess.downBuf, sess.downNext)
		sess.downBufBytes -= int64(len(data))
		sess.downNext++
		sess.deliverQ = append(sess.deliverQ, data)
		sess.deliverBytes += int64(len(data))
	}
	sess.broadcastLocked()
	sess.mu.Unlock()
	if cfg := s.mc.cfgOrNil(); cfg != nil {
		cfg.ensureFlow().stripeShardsDown.Add(1)
		cfg.noteNodeStripe(s.mc.serverName, false)
	}
	if s.mc.pool != nil {
		s.mc.pool.noteStripeShardMode(false, sess.slotProbe, sess.slotBypass)
	}
}

// gapNackDelayLocked 缺口 NACK 等待（v4.26 乱序容忍）：基础
// 300ms，按观测缺口填补时长 EMA 放大到 2 倍、上限 1.2s。
// 乱序越重等越久，避免迟到分片被误判丢失引发重传风暴；
// 真丢包时恢复延迟相应增加，但聚合吞吐不塌。调用方持锁。
// stripeRetxGate/stripeRetxAllowed/stripeWidthCapForSessions
// 与服务端 v2.10.13 同名同逻辑：重传门随 RTprop 缩放
// （max(base,1.5×RTprop) 钳 900ms）+ retransmitCt 退避
// （≥2 门×2、≥4 门×4）；多流限宽单流保 8、多会话钳 6/4/2。
func stripeRetxGate(base, rtprop time.Duration) time.Duration {
	g := base
	if d := rtprop * 3 / 2; d > g {
		g = d
	}
	if g > 900*time.Millisecond {
		g = 900 * time.Millisecond
	}
	return g
}

func stripeRetxAllowed(now, lastSent, lastRequeue time.Time, retransmitCt int, base, rtprop time.Duration) bool {
	g := stripeRetxGate(base, rtprop)
	switch {
	case retransmitCt >= 4:
		g *= 4
	case retransmitCt >= 2:
		g *= 2
	}
	return now.Sub(lastSent) >= g && now.Sub(lastRequeue) >= g
}

func stripeWidthCapForSessions(maxW, active int) int {
	capW := maxW
	switch {
	case active >= 8:
		capW = 2
	case active >= 4:
		capW = 4
	case active >= 2:
		capW = 6
	}
	if capW > maxW {
		capW = maxW
	}
	if capW < 1 {
		capW = 1
	}
	return capW
}

// assignedSlowLocked 上行队头分片所在成员慢/未知才 dup
// （服务端 assignedSlowLocked 镜像）。持 sess.mu。
func (sess *stripeSession) assignedSlowLocked(sh *cliShard) bool {
	var sum float64
	var n int
	for _, m := range sess.members {
		if !m.dead && m.rateEWMA > 0 {
			sum += m.rateEWMA
			n++
		}
	}
	if n == 0 {
		return true
	}
	avg := sum / float64(n)
	for _, am := range sh.assigned {
		if am.dead || am.rateEWMA <= 0 || am.rateEWMA < avg/2 {
			return true
		}
	}
	return len(sh.assigned) == 0
}

func (sess *stripeSession) gapNackDelayLocked() time.Duration {
	// v4.32 NACK 时序仿真（batch2_sim_test.go）：RTprop
	// 相对等待 max(300ms,1.5×RTprop) 在 223/400ms 两档
	// 乱序仿真中重传率反而略升（0.13%->0.42% /
	// 0.10%->0.18%）、吞吐不升，仿真不支持放大，保持
	// 300ms 基础 + 缺口 EMA 自适应（上限 1.2s）。
	d := stripeGapNackAfter
	if sess.gapFillEMA*2 > d {
		d = sess.gapFillEMA * 2
	}
	if d > stripeGapNackMax {
		d = stripeGapNackMax
	}
	return d
}

// downEnd 下行 END（目标 EOF）：记录总分片数，收齐交付后报 EOF。
func (sess *stripeSession) downEnd(total uint32) {
	sess.mu.Lock()
	if sess.downEndTotal == nil {
		t := total
		sess.downEndTotal = &t
	}
	sess.broadcastLocked()
	sess.mu.Unlock()
}

// deliveryLoop 把重组好的下行数据交付 Stream.recv（ACK 闸门后），
// 发 WINDOW 信用、缺口 NACK，并处理 END 收齐 / Close 排空收尾。
func (sess *stripeSession) deliveryLoop() {
	s := sess.stream
	for {
		sess.mu.Lock()
		// 等可交付数据或状态变化（100ms tick 做 NACK/信用 flush）。
		for len(sess.deliverQ) == 0 || !sess.ackReceived {
			if sess.closed {
				sess.mu.Unlock()
				return
			}
			if sess.checkFinishLocked() {
				sess.mu.Unlock()
				return
			}
			sess.waitTimeoutLocked(100 * time.Millisecond)
			sess.tickLocked()
		}
		// v4.27 信用记账修正：recv 队列深度钳到 16 帧再投递，
		// downDelivered（信用）不再领先应用读取 64 帧（约 1MB
		// 窗口外排队）。等待期间照常 tick（NACK/信用 flush）。
		for len(s.recv) >= stripeRecvGateFrames && !sess.closed {
			select {
			case <-s.done:
				sess.mu.Unlock()
				return
			default:
			}
			sess.waitTimeoutLocked(5 * time.Millisecond)
			sess.tickLocked()
			if len(sess.deliverQ) == 0 || !sess.ackReceived {
				break
			}
		}
		// v4.31 审计严-1：closed 且交付队列非空时旧代码
		// continue 回外层——等待条件（队列空/未 ACK）不成立、
		// recv 门因 closed 跳过，无睡眠空转占满一个核且永不
		// 退出。关闭即退出，队列残余随会话丢弃。
		if sess.closed {
			sess.mu.Unlock()
			return
		}
		if len(sess.deliverQ) == 0 || !sess.ackReceived {
			sess.mu.Unlock()
			continue
		}
		data := sess.deliverQ[0]
		sess.deliverQ = sess.deliverQ[1:]
		sess.deliverBytes -= int64(len(data))
		sess.mu.Unlock()

		select {
		case s.recv <- data:
		case <-s.done:
			return
		}
		sess.mu.Lock()
		sess.downDelivered += int64(len(data))
		if sess.downDelivered-sess.lastWindowSent >= stripeWindowUpdateBytes {
			sess.sendWindowLocked(stripeNackNone)
		}
		finished := sess.checkFinishLocked()
		sess.mu.Unlock()
		if finished {
			return
		}
	}
}

// tickLocked 周期任务：缺口 NACK、信用 flush、上行无进展重传、
// Close 排空超时。调用方持锁；发帧走异步（sendWindowLocked）。
func (sess *stripeSession) tickLocked() {
	if sess.closed {
		return
	}
	now := time.Now()
	// 下行缺口：缓冲有后续分片但缺 downNext。
	if sess.ackReceived && len(sess.downBuf) > 0 {
		if sess.gapSince.IsZero() {
			sess.gapSince = now
		} else if delay := sess.gapNackDelayLocked(); now.Sub(sess.gapSince) >= delay &&
			now.Sub(sess.lastNackAt) >= delay {
			sess.lastNackAt = now
			sess.sendWindowLocked(sess.downNext)
		}
	} else {
		sess.gapSince = time.Time{}
	}
	// 信用 flush：交付已推进但未广告满 32KiB 时 100ms 内补发，
	// 避免服务端等信用饿住。
	if sess.downDelivered > sess.lastWindowSent &&
		now.Sub(sess.lastWindowAt) >= 100*time.Millisecond {
		sess.sendWindowLocked(stripeNackNone)
	} else if sess.ackReceived && sess.downDelivered > 0 &&
		now.Sub(sess.lastWindowAt) >= stripeWindowResendInterval {
		// v4.32 WINDOW 信用周期重发：信用帧被坏帧丢弃后
		// 服务端窗口满停滞、本端 delivered 未再推进不再发
		// WINDOW，下行死锁到空闲超时。绝对量重发幂等，
		// 每秒重发当前信用自愈。
		sess.sendWindowLocked(stripeNackNone)
		if cfg := sess.stream.mc.cfgOrNil(); cfg != nil {
			cfg.ensureFlow().stripeWindowResend.Add(1)
		}
	}
	// 上行无进展重传：最旧未确认分片久未推进（BEGIN/分片帧被坏帧
	// 丢弃等），回队经任意成员重发。
	if len(sess.upUnacked) > 0 && now.Sub(sess.lastUpProgress) >= 750*time.Millisecond {
		if sh, ok := sess.upUnacked[sess.upAckNext]; ok && !sess.queued[sess.upAckNext] &&
			stripeRetxAllowed(now, sh.lastSentAt, sh.lastRequeue, sh.retransmitCt,
				750*time.Millisecond, sess.upEst.rtpropValue()) &&
			sess.assignedSlowLocked(sh) {
			sh.lastRequeue = now
			sh.retransmitCt++
			sess.reQ = append(sess.reQ, sess.upAckNext)
			sess.queued[sess.upAckNext] = true
			sess.lastUpProgress = now
			sess.broadcastLocked()
		}
	}
	// Close 排空超时：尾部迟迟未确认也清理，不无限滞留占位。
	if sess.closing && now.After(sess.closeDeadline) {
		sess.mu.Unlock()
		sess.sendCloseAll()
		sess.abortLocal()
		sess.mu.Lock()
	}
}

// checkFinishLocked 检查收尾条件（调用方持锁，返回 true 表示
// deliveryLoop 应退出；收尾动作在锁外执行需先解锁——这里用
// goroutine 异步执行，避免持锁发帧/回调）。
func (sess *stripeSession) checkFinishLocked() bool {
	if sess.closed {
		return true
	}
	// 下行 END 收齐且交付完：报 EOF，通知服务端清理。
	if sess.downEndTotal != nil && sess.ackReceived &&
		sess.downNext >= *sess.downEndTotal && len(sess.deliverQ) == 0 &&
		!sess.downEOFDone {
		sess.downEOFDone = true
		go func() {
			sess.sendCloseAll()
			sess.stream.failClean()
			sess.abortLocal()
		}()
		return true
	}
	// 客户端 Close 尾部已全部确认：通知服务端清理占位。
	if sess.closing && sess.upEndTotal != nil && sess.upAckNext >= *sess.upEndTotal {
		go func() {
			sess.sendCloseAll()
			sess.abortLocal()
		}()
		return true
	}
	return false
}

// sendWindowLocked 广告下行信用（异步发，单飞；绝对量乱序无害）。
func (sess *stripeSession) sendWindowLocked(nack uint32) {
	mem := sess.anyMemberLocked()
	if mem == nil {
		return
	}
	if !sess.windowInFlight.CompareAndSwap(false, true) {
		// v4.28 看门狗：WINDOW 写出卡死 >3s（连接写队列堵死）
		// 时允许重发，单飞标志不再永久吞掉信用广告——信用
		// 停发 = 服务端窗口满、下行归零。
		if at := sess.windowFlightAt.Load(); at == 0 ||
			time.Since(time.Unix(0, at)) < 3*time.Second {
			return
		}
	}
	sess.windowFlightAt.Store(time.Now().UnixNano())
	sess.lastWindowSent = sess.downDelivered
	sess.lastWindowAt = time.Now()
	body := encodeStripeWindow(sess.downNext, uint64(sess.downDelivered), nack)
	mc, id := mem.mc, mem.id
	go func() {
		defer sess.windowInFlight.Store(false)
		_ = mc.writeFrame(FrameStripeWindow, id, body)
	}()
}

// upWindow 处理服务端 WINDOW（上行信用）：释放已确认副本、推进信用、
// NACK 缺口回队。
func (sess *stripeSession) upWindow(ackNext uint32, delivered uint64, nack uint32) {
	sess.mu.Lock()
	if sess.closed {
		sess.mu.Unlock()
		return
	}
	if ackNext > sess.upNextSeq {
		ackNext = sess.upNextSeq
	}
	now := time.Now()
	var boundarySent time.Time
	var boundaryDeliveredAtSend int64
	if ackNext > sess.upAckNext {
		var lastSent time.Time
		for seq := sess.upAckNext; seq < ackNext; seq++ {
			if sh, ok := sess.upUnacked[seq]; ok {
				share := int64(0)
				if len(sh.assigned) > 0 {
					share = int64(len(sh.data)) / int64(len(sh.assigned))
				}
				for _, am := range sh.assigned {
					am.inflight -= int64(len(sh.data))
					if am.inflight < 0 {
						am.inflight = 0
					}
					am.ackedAccum += share
				}
				if sh.firstSentAt.After(lastSent) {
					lastSent = sh.firstSentAt
					boundaryDeliveredAtSend = sh.deliveredAtSend
				}
				delete(sess.upUnacked, seq)
			}
		}
		sess.upAckNext = ackNext
		sess.lastUpProgress = now
		boundarySent = lastSent
		if !lastSent.IsZero() {
			rtt := now.Sub(lastSent)
			sess.upEst.onRTT(rtt, now)
			if cfg := sess.stream.mc.cfgOrNil(); cfg != nil {
				cfg.ensureFlow().noteRTT(rtt, sess.upEst.rtpropValue())
			}
		}
	}
	// v4.31 审计 M6（服务端严-3 镜像）：delivered 钳到已
	// 发送字节——伪造/损坏的巨大 delivered 会让上行流控
	// 上界与 BBR cap 失效。uint64 比较防 int64 溢出翻负。
	if delivered > uint64(sess.upSentBytes) {
		delivered = uint64(sess.upSentBytes)
	}
	if int64(delivered) > sess.upDelivered {
		sess.upDelivered = int64(delivered)
		sess.lastUpProgress = now
	}
	sess.upEst.onDelivered(sess.upDelivered, now, boundarySent, boundaryDeliveredAtSend, sess.upSentBytes-sess.upDelivered)
	sess.sampleMemberRatesLocked(now)
	if nack != stripeNackNone && nack >= sess.upAckNext && nack < sess.upNextSeq {
		if sh, ok := sess.upUnacked[nack]; ok && !sess.queued[nack] &&
			stripeRetxAllowed(now, sh.lastSentAt, sh.lastRequeue, sh.retransmitCt,
				sess.gapNackDelayLocked(), sess.upEst.rtpropValue()) {
			aliveAssigned := 0
			for _, am := range sh.assigned {
				if !am.dead {
					aliveAssigned++
				}
			}
			if aliveAssigned < sess.aliveCountLocked() && sess.assignedSlowLocked(sh) {
				sh.lastRequeue = time.Now()
				sh.retransmitCt++
				sess.reQ = append(sess.reQ, nack)
				sess.queued[nack] = true
				if cfg := sess.stream.mc.cfgOrNil(); cfg != nil {
					cfg.ensureFlow().stripeRetransmit.Add(1)
					cfg.ensureFlow().stripeRetxNack.Add(1)
					cfg.noteNodeStripe(sess.stream.mc.serverName, true)
				}
				if sess.stream.mc.pool != nil {
					sess.stream.mc.pool.noteStripeShardMode(true, sess.slotProbe, sess.slotBypass)
				}
			}
		}
	}
	sess.broadcastLocked()
	sess.mu.Unlock()
}

// writeChunk 上行分片写入：窗口信用内入队即返回（副本保留到确认）。
// 窗口耗尽时阻塞（背压），受 deadline/流关闭约束。
func (sess *stripeSession) writeChunk(p []byte, deadline time.Time) error {
	sess.mu.Lock()
	// v4.27：inflight 上限取 BBR cap（协商窗口为硬上限，cap 已钳）。
	for sess.upSentBytes-sess.upDelivered+int64(len(p)) > sess.upEst.capAt(time.Now()) {
		if sess.closed || sess.stream.closed.Load() {
			sess.mu.Unlock()
			return io.ErrClosedPipe
		}
		if !deadline.IsZero() && time.Now().After(deadline) {
			sess.mu.Unlock()
			return errStreamDeadline
		}
		sess.waitTimeoutLocked(100 * time.Millisecond)
	}
	if sess.closed {
		sess.mu.Unlock()
		return io.ErrClosedPipe
	}
	seq := sess.upNextSeq
	body := make([]byte, 4+len(p))
	body[0] = byte(seq >> 24)
	body[1] = byte(seq >> 16)
	body[2] = byte(seq >> 8)
	body[3] = byte(seq)
	copy(body[4:], p)
	sess.upNextSeq++
	sess.upSentBytes += int64(len(p))
	sess.upUnacked[seq] = &cliShard{data: body[4:], body: body}
	sess.newQ = append(sess.newQ, seq)
	sess.queued[seq] = true
	sess.broadcastLocked()
	sess.mu.Unlock()
	if cfg := sess.stream.mc.cfgOrNil(); cfg != nil {
		cfg.ensureFlow().stripeShardsUp.Add(1)
		cfg.noteNodeStripe(sess.stream.mc.serverName, false)
	}
	if sess.stream.mc.pool != nil {
		sess.stream.mc.pool.noteStripeShard(false)
	}
	return nil
}

// memberSender 成员上行发送 goroutine：拉分片（重传优先）经本连接发出。
func (sess *stripeSession) memberSender(m *stripeMember) {
	for {
		sess.mu.Lock()
		var seq uint32
		var shard *cliShard
		for {
			if sess.closed || m.dead {
				sess.mu.Unlock()
				return
			}
			capBytes := sess.memberCapLocked(m)
			if sess.beginSent {
				seq, shard = sess.popWorkLocked(m, m.inflight < capBytes)
				if shard != nil {
					break
				}
			}
			sess.waitTimeoutLocked(500 * time.Millisecond)
		}
		m.inflight += int64(len(shard.data))
		shard.assigned = append(shard.assigned, m)
		if shard.lastSentAt.IsZero() {
			shard.deliveredAtSend = sess.upDelivered
			shard.firstSentAt = time.Now()
		}
		shard.lastSentAt = time.Now()
		paceWait := sess.upEst.paceWait(len(shard.data), shard.lastSentAt)
		body := shard.body
		if body == nil {
			body = make([]byte, 4+len(shard.data))
			body[0] = byte(seq >> 24)
			body[1] = byte(seq >> 16)
			body[2] = byte(seq >> 8)
			body[3] = byte(seq)
			copy(body[4:], shard.data)
		}
		sess.mu.Unlock()

		if paceWait > 0 {
			if cfg := sess.stream.mc.cfgOrNil(); cfg != nil {
				cfg.ensureFlow().notePaceWait(paceWait)
			}
			if !sess.paceSleep(m, paceWait) {
				return
			}
		}
		err := m.mc.writeFrameClass(FrameStripeData, m.id, body, time.Time{}, true)
		if err != nil {
			sess.detachMember(m.mc, true)
			return
		}
	}
}

// memberCapLocked 单成员上行 inflight 上限（v4.27，见 bbr.go
// memberCapBytes）。调用方持锁。
func (sess *stripeSession) memberCapLocked(m *stripeMember) int64 {
	alive := sess.aliveCountLocked()
	var rateSum float64
	rated := 0
	for _, am := range sess.members {
		if !am.dead && am.rateEWMA > 0 {
			rateSum += am.rateEWMA
			rated++
		}
	}
	avg := 0.0
	if rated > 0 {
		avg = rateSum / float64(rated)
	}
	return memberCapBytes(sess.bbrOn, sess.upEst.cap(), sess.upWin, alive, m.rateEWMA, avg, 256<<10)
}

// sampleMemberRatesLocked 成员交付速率 EWMA 采样（WINDOW 到达时
// 调，间隔攒到 10ms）。调用方持锁。
func (sess *stripeSession) sampleMemberRatesLocked(now time.Time) {
	if sess.lastMemberAt.IsZero() {
		sess.lastMemberAt = now
		return
	}
	dt := now.Sub(sess.lastMemberAt)
	if dt < 10*time.Millisecond {
		return
	}
	sess.lastMemberAt = now
	for _, m := range sess.members {
		rate := float64(m.ackedAccum) / dt.Seconds()
		m.ackedAccum = 0
		if m.rateEWMA == 0 {
			m.rateEWMA = rate
		} else {
			m.rateEWMA = m.rateEWMA*0.7 + rate*0.3
		}
	}
}

// paceSleep pacing 等待（可被会话/成员关闭打断）。返回 false 表示
// 应退出发送 goroutine。分片已计入 inflight/assigned，退出路径由
// detachMember 回队，不丢片。
func (sess *stripeSession) paceSleep(m *stripeMember, wait time.Duration) bool {
	deadline := time.Now().Add(wait)
	for {
		remain := time.Until(deadline)
		if remain <= 0 {
			return true
		}
		if remain > 5*time.Millisecond {
			remain = 5 * time.Millisecond
		}
		time.Sleep(remain)
		sess.mu.Lock()
		dead := sess.closed || m.dead
		sess.mu.Unlock()
		if dead {
			return false
		}
	}
}

// popWorkLocked 取一个待发分片：重传队列优先。扫描整队找第一个
// 未分配给本成员的分片（已分配给本成员的留在队里等其他成员拉，
// 不能丢弃——否则重传项被原发送成员吞掉）。allowNew=false 时只取
// 重传（成员 inflight 达上限时重传仍须能发：它已计入窗口，
// 否则 ack 卡在缺口、所有成员 inflight 满、重传发不出去 = 死锁）。
func (sess *stripeSession) popWorkLocked(m *stripeMember, allowNew bool) (uint32, *cliShard) {
	queues := []*[]uint32{&sess.reQ}
	if allowNew {
		queues = append(queues, &sess.newQ)
	}
	for _, q := range queues {
		for i := 0; i < len(*q); {
			seq := (*q)[i]
			sh, ok := sess.upUnacked[seq]
			if !ok {
				*q = append((*q)[:i], (*q)[i+1:]...)
				delete(sess.queued, seq)
				continue
			}
			already := false
			for _, am := range sh.assigned {
				if am == m && !am.dead {
					already = true
					break
				}
			}
			if already {
				i++
				continue
			}
			*q = append((*q)[:i], (*q)[i+1:]...)
			delete(sess.queued, seq)
			return seq, sh
		}
	}
	return 0, nil
}

// clientClose 客户端 Close 条带流：发 END(totalSeq) 给全部成员，
// 后台等上行尾部确认后清理（deliveryLoop/checkFinish 驱动），
// Close 本身立即返回。未 BEGIN 的会话直接 CLOSE 清理。
func (sess *stripeSession) clientClose() {
	sess.mu.Lock()
	if sess.closed {
		sess.mu.Unlock()
		return
	}
	if !sess.beginSent {
		sess.mu.Unlock()
		sess.sendCloseAll()
		sess.abortLocal()
		return
	}
	sess.closing = true
	sess.closeDeadline = time.Now().Add(stripeCloseDrainTimeout)
	total := sess.upNextSeq
	sess.upEndTotal = &total
	members := make([]*stripeMember, 0, len(sess.members))
	for _, m := range sess.members {
		if !m.dead {
			members = append(members, m)
		}
	}
	sess.broadcastLocked()
	sess.mu.Unlock()
	body := []byte{byte(total >> 24), byte(total >> 16), byte(total >> 8), byte(total)}
	for _, m := range members {
		mc, id := m.mc, m.id
		go func() { _ = mc.writeFrame(FrameStripeEnd, id, body) }()
	}
}

var errStripeClosed = errors.New("stripe session closed")

func (sess *stripeSession) isBeginSent() bool {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	return sess.beginSent && !sess.closed
}

func (sess *stripeSession) isAckReceived() bool {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	return sess.ackReceived
}

// downDrained 下行是否已收齐（END 已知且分片齐、交付队列空）。
func (sess *stripeSession) downDrained() bool {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	return sess.downEndTotal != nil && sess.downNext >= *sess.downEndTotal &&
		len(sess.deliverQ) == 0
}

// adaptGrowDecision 扩宽判定纯函数（v4.32 压力拆分）：
// network_reorder_queue_bytes（乱序重组队列，缺队头）与
// application_delivery_queue_bytes（已重组待应用读的交付
// 队列）分开度量——此前两者合并为 queued，慢应用读者
// （视频暂停缓冲/应用读慢）造成的交付积压被误读为网络
// 压力而扩宽，越扩到达越快、积压越重。现规则：
//   - 交付积压占主导（>256KiB 且大于乱序队列）时抑制
//     扩宽（返回 suppressed=true），无论 pressure/rising；
//   - 扩宽主要看乱序队列压力（reorder 接近 BDP cap）与
//     缺口堆积，rising 只在交付积压低时算数。
//
// 返回 (wantGrow, reason, suppressed)。
func adaptGrowDecision(reorderBytes, deliveryBytes, downCapEst int64, rising bool, retxRate float64) (bool, string, bool) {
	if deliveryBytes > 512<<10 && deliveryBytes > reorderBytes {
		return false, "", true
	}
	gap := reorderBytes > 256<<10
	pressure := downCapEst > 0 && reorderBytes*2 > downCapEst
	rise := rising && deliveryBytes < 512<<10
	want := (gap || pressure || rise) && retxRate < 0.05
	if !gap && downCapEst > 0 && reorderBytes*2 < downCapEst && !rise {
		want = false
	}
	reason := "rising"
	switch {
	case gap:
		reason = "reorder-queue"
	case pressure:
		reason = "queue-pressure"
	}
	return want, reason, false
}

// downCapEstimate adaptLoop 扩宽 BDP 门的下行 cap 估计：
// 到达速率 × RTprop × capGain，钳 [bbrMinCapBytes, downWin]。
func downCapEstimate(bw float64, rtprop time.Duration, capGain float64, downWin int64) int64 {
	est := int64(bw * rtprop.Seconds() * capGain)
	if est < bbrMinCapBytes {
		est = bbrMinCapBytes
	}
	if est > downWin {
		est = downWin
	}
	return est
}

// stripeSlotWidth 按名额类型定会话初始/最大宽度：探针钳
// stripeProbeWidth，熔断旁路窄宽 2 且不扩宽（v4.30），再受
// 服务端 grant 上限钳制（serverMax<=0 表示未知/不限）。
func stripeSlotWidth(cfg *Config, probe, bypass bool, serverMax int) (width, maxW int) {
	width = cfg.stripeWidth()
	maxW = cfg.stripeMaxWidth()
	if probe {
		if width > stripeProbeWidth {
			width = stripeProbeWidth
		}
		maxW = stripeProbeWidth
	}
	if bypass {
		width, maxW = 2, 2
	}
	if serverMax > 0 {
		if width > serverMax {
			width = serverMax
		}
		if maxW > serverMax {
			maxW = serverMax
		}
	}
	if maxW < width {
		maxW = width
	}
	return width, maxW
}

// adaptLoop 自适应宽度监控（v4.25）：初始宽度起步，每 500ms
// 采样。扩宽条件（任一）：本周期有条带重传、乱序缓冲堆积
// （成员间速率差/丢包）、下行队列压力过半、或速率仍在爬升
// 且单成员速率已高（起步 ramp 需要更多并行度）。干净高速
// 路径稳态无重传/无乱序堆积则不扩宽，不白占池连接。空闲
// （速率持续低）缩回初始宽度，释放辅助成员回池。扩宽成员
// 仍走 stripeCandidates（bulk 连接优先、交互预留不吃），
// 池扩容受 pool_max_size 上限约束。
func (sess *stripeSession) adaptLoop() {
	s := sess.stream
	sess.adaptLastBytes = s.bytesUp.Load() + s.bytesDown.Load()
	sess.adaptLastAt = time.Now()
	if cfg := s.mc.cfgOrNil(); cfg != nil {
		sess.adaptLastRetx = cfg.ensureFlow().stripeRetransmit.Load()
	}
	ticker := time.NewTicker(stripeAdaptInterval)
	defer ticker.Stop()
	for range ticker.C {
		if s.closed.Load() {
			return
		}
		sess.mu.Lock()
		closed := sess.closed
		alive := sess.aliveCountLocked()
		// v4.32 压力拆分：乱序队列（网络）vs 交付队列
		// （应用读速度，含 recv 通道已投递未读的近似量）。
		reorderBytes := sess.downBufBytes
		deliveryBytes := sess.deliverBytes + int64(len(s.recv))*16000
		// v4.27 扩宽 BDP 门：到达 BtlBw × RTprop（上行估计器同
		// 路径 RTT，未知按 100ms）估下行 BDP cap，inflight 代理
		// （重组+交付队列）接近 cap 才算真带宽受限。
		rtprop := sess.upEst.rtpropValue()
		if rtprop <= 0 {
			rtprop = 100 * time.Millisecond
		}
		// v4.37：cap 系数用配置 stripe_bbr_cap_gain（此前写死
		// 默认 1.5，改配置时 adaptLoop 的 BDP 门与 BBR cap 口径
		// 不一致）。cfgOrNil 为 nil 时 stripeBBRCapGain 回默认。
		downCapEst := downCapEstimate(sess.downArrival.bw, rtprop,
			s.mc.cfgOrNil().stripeBBRCapGain(), sess.downWin)
		bbrOn := sess.bbrOn
		sess.mu.Unlock()
		if closed {
			return
		}
		now := time.Now()
		total := s.bytesUp.Load() + s.bytesDown.Load()
		dt := now.Sub(sess.adaptLastAt).Seconds()
		rate := 0.0
		if dt > 0 {
			rate = float64(total-sess.adaptLastBytes) / dt
		}
		sess.adaptLastBytes = total
		sess.adaptLastAt = now
		var retxDelta int64
		if cfg := s.mc.cfgOrNil(); cfg != nil {
			cur := cfg.ensureFlow().stripeRetransmit.Load()
			retxDelta = cur - sess.adaptLastRetx
			sess.adaptLastRetx = cur
		}
		// v4.26 熔断降宽：重传风暴时存量会话主动缩到 2，
		// 不再扩宽。缩宽释放辅助成员回池，交互预留恢复。
		if s.mc.pool != nil && s.mc.pool.stripeBreakerTripped() {
			if alive > stripeProbeWidth {
				sess.shrinkTo(stripeProbeWidth)
			}
			sess.adaptPressureRounds = 0
			sess.adaptLastRate = rate
			continue
		}
		// v4.42 混合模式聚合期：存量条带会话降宽到
		// hybridAggregateWidth 让出连接给普通流摊开，不扩宽、
		// 不杀会话（跑完自然结束；聚合退出后恢复自适应）。
		if s.mc.pool != nil && s.mc.cfgOrNil().hybridEnabled() &&
			s.mc.pool.hybridAggregateNow() {
			if alive > hybridAggregateWidth {
				sess.shrinkTo(hybridAggregateWidth)
			}
			sess.adaptPressureRounds = 0
			sess.adaptLastRate = rate
			continue
		}
		// 空闲缩宽：持续低速 2 秒且宽于初始宽度。
		if rate < 128<<10 {
			sess.adaptIdleRounds++
			if sess.adaptIdleRounds >= 4 && alive > sess.width {
				sess.shrinkTo(sess.width)
				sess.adaptIdleRounds = 0
			}
			sess.adaptLastRate = rate
			continue
		}
		sess.adaptIdleRounds = 0
		// 交付积压持续（慢应用读者）：抑制扩宽，积压超
		// 1MiB 持续 2 秒且宽于初始宽度时缩回初始宽度，
		// 降低到达并行度让应用排空（v4.32）。
		if deliveryBytes > 1<<20 && deliveryBytes > reorderBytes {
			sess.adaptDeliveryRounds++
			if sess.adaptDeliveryRounds >= 4 && alive > sess.width {
				sess.shrinkTo(sess.width)
				sess.adaptDeliveryRounds = 0
			}
		} else {
			sess.adaptDeliveryRounds = 0
		}
		// 多流限宽（v4.39）：并发会话多时不扩宽、存量超宽
		// 缩回钳值；单流视频保 maxW（8）。
		effMaxW := sess.maxW
		if s.mc.pool != nil {
			effMaxW = stripeWidthCapForSessions(sess.maxW, s.mc.pool.stripeActiveCount())
		}
		if alive > effMaxW {
			sess.shrinkTo(effMaxW)
		}
		// v4.45: unconditional restore to nominal initial width
		// (partial-aux start / aggregate shrink / member death):
		// signal-gated growth alone can park at width 2 on a clean
		// plateau path. Still respects reserve (candidates),
		// aggregate/breaker continues above, delivery backlog,
		// and 2s grow cooldown. Probe/bypass width=2: no-op.
		restoreTarget := sess.width
		if restoreTarget > effMaxW {
			restoreTarget = effMaxW
		}
		if alive < restoreTarget && deliveryBytes <= 1<<20 &&
			time.Since(sess.adaptLastGrowAt) >= 2*time.Second {
			sess.adaptLastGrowAt = time.Now()
			sess.growBy(restoreTarget-alive, "restore-initial")
		} else if alive < effMaxW && rate >= 512<<10 {
			perMember := rate / float64(alive)
			rising := sess.adaptLastRate > 0 && rate > sess.adaptLastRate*1.2 && perMember >= 256<<10
			capEst := downCapEst
			if !bbrOn {
				capEst = sess.downWin
			}
			// v4.26：重传不再是扩宽信号——乱序路径越重传越
			// 扩宽是正反馈风暴（A/B 实锤）。重传率偏高时
			// 也不扩，等熔断/自适应 NACK 把乱序消化。
			retxRate := -1.0
			if s.mc.pool != nil {
				retxRate = s.mc.pool.stripeRetxRate()
			}
			_ = retxDelta
			wantGrow, reason, suppressed := adaptGrowDecision(
				reorderBytes, deliveryBytes, capEst, rising, retxRate)
			if suppressed {
				if cfg := s.mc.cfgOrNil(); cfg != nil {
					cfg.ensureFlow().growSuppressed.Add(1)
				}
			}
			if wantGrow {
				sess.adaptPressureRounds++
			} else {
				sess.adaptPressureRounds = 0
			}
			// 迟滞：连续 2 个采样（1 秒）压力 + 扩宽冷却 2 秒，
			// 避免宽度振荡与瞬时尖峰误扩。
			if sess.adaptPressureRounds >= 2 &&
				time.Since(sess.adaptLastGrowAt) >= 2*time.Second {
				if cfg := s.mc.cfgOrNil(); cfg != nil {
					f := cfg.ensureFlow()
					switch reason {
					case "reorder-queue":
						f.growReorder.Add(1)
					case "queue-pressure":
						f.growPressure.Add(1)
					default:
						f.growRising.Add(1)
					}
				}
				sess.adaptLastGrowAt = time.Now()
				sess.adaptPressureRounds = 0
				sess.growBy(stripeGrowStep, reason)
			}
		}
		sess.adaptLastRate = rate
	}
}

// growBy 扩宽：从池选新辅助成员 JOIN（至多 step 条、不超 maxW）。
func (sess *stripeSession) growBy(step int, reason string) {
	s := sess.stream
	sess.mu.Lock()
	alive := sess.aliveCountLocked()
	exclude := make(map[*MuxConn]bool, len(sess.members))
	for mc := range sess.members {
		exclude[mc] = true
	}
	closed := sess.closed
	sess.mu.Unlock()
	if closed || alive >= sess.maxW {
		return
	}
	want := step
	if alive+want > sess.maxW {
		want = sess.maxW - alive
	}
	candidates := s.mc.pool.stripeCandidatesExcluding(s.mc, want, exclude)
	if len(candidates) < want {
		// 候选不足先扩池（有界），下个采样周期再补。
		s.mc.pool.bumpSizeForStripe()
		go func() { _, _ = s.mc.pool.growOneWait(false) }()
	}
	joined := 0
	for _, mc := range candidates {
		if _, ok := sess.joinAux(mc); ok {
			joined++
		}
	}
	if joined == 0 {
		return
	}
	sess.mu.Lock()
	nowAlive := sess.aliveCountLocked()
	closedNow := sess.closed
	sess.mu.Unlock()
	// JOIN 途中流可能刚结束、成员被全部摘除（实测日志
	// "width grown 4->0"）：此时既没真扩宽也不该计数，
	// 直接静默返回，免得日志误导排查。
	if closedNow || nowAlive <= alive {
		return
	}
	if cfg := s.mc.cfgOrNil(); cfg != nil {
		cfg.ensureFlow().stripeWidthGrow.Add(1)
	}
	log.Printf("stripe: width grown %d->%d max=%d reason=%s host=%s server=%s",
		alive, nowAlive, sess.maxW, reason, TargetTag(s.host, s.port), s.mc.serverName)
}

// shrinkTo 缩宽到 target：摘除多余辅助成员（发 CLOSE，服务端
// 辅助成员离开不影响会话），主连接永不摘。
func (sess *stripeSession) shrinkTo(target int) {
	s := sess.stream
	sess.mu.Lock()
	alive := sess.aliveCountLocked()
	var excess []*stripeMember
	for _, m := range sess.members {
		if alive-len(excess) <= target {
			break
		}
		if m.aux && !m.dead {
			excess = append(excess, m)
		}
	}
	sess.mu.Unlock()
	if len(excess) == 0 {
		return
	}
	for _, m := range excess {
		_ = m.mc.writeFrame(FrameClose, m.id, nil)
		sess.detachMember(m.mc, false)
	}
	if cfg := s.mc.cfgOrNil(); cfg != nil {
		cfg.ensureFlow().stripeWidthShrink.Add(1)
	}
	log.Printf("stripe: width shrunk %d->%d (idle) host=%s server=%s",
		alive, alive-len(excess), TargetTag(s.host, s.port), s.mc.serverName)
}

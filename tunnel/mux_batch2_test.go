// Batch 2 审计修复（客户端 mux 核心）测试：
// 严-1 RESET 原因/busy 重试、严-2 慢目标窗口与超时快速失败、
// 严-3 存活判定与流空闲超时、中-4 CLOSE 尾部数据、
// 中-9 pick 预留、中-10 轮换抖动/限轮换/并行补连接、
// 中-13 写优先队列、中-22 连接级 recover。
package tunnel

import (
	"bufio"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// servePipeReset 对每个 OPEN 回指定原因的 RESET（body 为 nil 表示
// 旧服务端无帧体）。返回收到的 OPEN 次数计数。
func servePipeReset(c2 net.Conn, c2s, s2c []byte, body []byte, opens *atomic.Int32) {
	br := bufio.NewReader(c2)
	for {
		typ, id, _, err := ReadMuxFrameV4(br, c2s)
		if err != nil {
			return
		}
		switch typ {
		case FrameOpen:
			opens.Add(1)
			fr, err := BuildMuxFrameV4(s2c, FrameReset, id, body)
			if err != nil {
				return
			}
			if _, err := c2.Write(fr); err != nil {
				return
			}
		case FramePing:
			fr, _ := BuildMuxFrameV4(s2c, FramePong, 0, nil)
			_, _ = c2.Write(fr)
		}
	}
}

// servePipeAck 对每个 OPEN 回 OPEN-ACK，DATA 回显，PING 回 PONG。
func servePipeAck(c2 net.Conn, c2s, s2c []byte, opens *atomic.Int32) {
	br := bufio.NewReader(c2)
	for {
		typ, id, body, err := ReadMuxFrameV4(br, c2s)
		if err != nil {
			return
		}
		var fr []byte
		switch typ {
		case FrameOpen:
			opens.Add(1)
			fr, _ = BuildMuxFrameV4(s2c, FrameOpenAck, id, nil)
		case FrameData:
			fr, _ = BuildMuxFrameV4(s2c, FrameData, id, body)
		case FramePing:
			fr, _ = BuildMuxFrameV4(s2c, FramePong, 0, nil)
		default:
			continue
		}
		if _, err := c2.Write(fr); err != nil {
			return
		}
	}
}

// 严-1：RESET 原因字节解析与错误分类（含旧服务端无帧体兼容）。
func TestResetReasonParsing(t *testing.T) {
	if got := ParseResetReason(nil); got != ResetReasonTargetFailed {
		t.Fatalf("ParseResetReason(nil) = %d, want %d", got, ResetReasonTargetFailed)
	}
	if got := ParseResetReason([]byte{}); got != ResetReasonTargetFailed {
		t.Fatalf("ParseResetReason(empty) = %d, want target failed", got)
	}
	if got := ParseResetReason([]byte{ResetReasonBusy, 9, 9}); got != ResetReasonBusy {
		t.Fatalf("ParseResetReason(busy+extra) = %d, want busy", got)
	}
	cases := []struct {
		body []byte
		want error
	}{
		{nil, ErrTargetConnectFailed},
		{[]byte{ResetReasonTargetFailed}, ErrTargetConnectFailed},
		{[]byte{ResetReasonBusy}, errOpenBusy},
		{[]byte{ResetReasonProtocolError}, errOpenProtocol},
		{[]byte{99}, errOpenProtocol},
	}
	for _, c := range cases {
		if got := resetError(c.body); !errors.Is(got, c.want) {
			t.Fatalf("resetError(%v) = %v, want %v", c.body, got, c.want)
		}
	}
	// busy 退避：指数增长、封顶、抖动边界。
	oldBase, oldMax := busyOpenBackoffBase, busyOpenBackoffMax
	busyOpenBackoffBase, busyOpenBackoffMax = 100*time.Millisecond, 250*time.Millisecond
	defer func() { busyOpenBackoffBase, busyOpenBackoffMax = oldBase, oldMax }()
	if d := busyBackoffDelay(1, 0.5); d != 100*time.Millisecond {
		t.Fatalf("busyBackoffDelay(1,0.5) = %v, want 100ms", d)
	}
	if d := busyBackoffDelay(3, 0.5); d != 250*time.Millisecond {
		t.Fatalf("busyBackoffDelay(3,0.5) = %v, want capped 250ms", d)
	}
	if d := busyBackoffDelay(1, 0); d != 80*time.Millisecond {
		t.Fatalf("busyBackoffDelay(1,0) = %v, want 80ms", d)
	}
	if d := busyBackoffDelay(0, 0.5); d != 0 {
		t.Fatalf("busyBackoffDelay(0) = %v, want 0", d)
	}
}

// 严-1：openStream 收到带原因 RESET 时按类返回错误。
func TestOpenStreamResetReasons(t *testing.T) {
	cases := []struct {
		name string
		body []byte
		want error
	}{
		{"bodyless old server", nil, ErrTargetConnectFailed},
		{"target failed", []byte{ResetReasonTargetFailed}, ErrTargetConnectFailed},
		{"busy", []byte{ResetReasonBusy}, errOpenBusy},
		{"protocol", []byte{ResetReasonProtocolError}, errOpenProtocol},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			mc, c2, c2s, s2c := pipeMuxConn(t)
			go mc.readLoop()
			var opens atomic.Int32
			go servePipeReset(c2, c2s, s2c, c.body, &opens)
			_, err := mc.openStream("example.com", 443)
			if !errors.Is(err, c.want) {
				t.Fatalf("openStream err = %v, want %v", err, c.want)
			}
			if n := mc.streamCount(); n != 0 {
				t.Fatalf("streamCount = %d, want 0", n)
			}
		})
	}
}

// poolWithPipeConns 把 pipe 连接塞进 cfg 的池（DialStream 集成测试用）。
func poolWithPipeConns(t *testing.T, size int, conns ...*MuxConn) (*Config, *Pool) {
	t.Helper()
	cfg, err := LoadConfigWithServer(writeTestConfigPool(t, testPSKHex, 1, size, 1, 16, 300), "")
	if err != nil {
		t.Fatal(err)
	}
	pool := cfg.Pool()
	t.Cleanup(pool.Close)
	pool.mu.Lock()
	pool.size = size
	pool.conns = append(pool.conns, conns...)
	pool.mu.Unlock()
	return cfg, pool
}

// 严-1：busy 时 DialStream 退避后换另一条连接重试并成功；
// 预留名额全部释放。
func TestDialStreamBusyRetriesOtherConn(t *testing.T) {
	oldBase := busyOpenBackoffBase
	busyOpenBackoffBase = 30 * time.Millisecond
	defer func() { busyOpenBackoffBase = oldBase }()

	mc1, c21, c2s1, s2c1 := pipeMuxConn(t)
	go mc1.readLoop()
	var opens1 atomic.Int32
	go servePipeReset(c21, c2s1, s2c1, []byte{ResetReasonBusy}, &opens1)

	mc2, c22, c2s2, s2c2 := pipeMuxConn(t)
	go mc2.readLoop()
	var opens2 atomic.Int32
	go servePipeAck(c22, c2s2, s2c2, &opens2)

	cfg, _ := poolWithPipeConns(t, 2, mc1, mc2)
	start := time.Now()
	s, err := DialStream(cfg, "example.com", 443)
	if err != nil {
		t.Fatalf("DialStream busy-then-ok: %v", err)
	}
	defer s.Close()
	if d := time.Since(start); d < 20*time.Millisecond {
		t.Fatalf("busy retry took %v, want backoff >= ~24ms applied", d)
	}
	if opens1.Load() != 1 || opens2.Load() != 1 {
		t.Fatalf("opens = %d/%d, want 1 busy + 1 on other conn", opens1.Load(), opens2.Load())
	}
	if st, ok := s.(*Stream); !ok || st.mc != mc2 {
		t.Fatalf("stream landed on wrong conn: %T", s)
	}
	if mc1.pendingOpens.Load() != 0 || mc2.pendingOpens.Load() != 0 {
		t.Fatalf("pendingOpens leaked: %d/%d", mc1.pendingOpens.Load(), mc2.pendingOpens.Load())
	}
}

// 严-1：busy 重试有界——全部连接都 busy 时尝试次数封顶后报错。
func TestDialStreamBusyExhausted(t *testing.T) {
	oldBase, oldMax := busyOpenBackoffBase, busyOpenMaxAttempts
	busyOpenBackoffBase = 10 * time.Millisecond
	busyOpenMaxAttempts = 3
	defer func() { busyOpenBackoffBase, busyOpenMaxAttempts = oldBase, oldMax }()

	var conns []*MuxConn
	var totalOpens atomic.Int32
	for i := 0; i < 2; i++ {
		mc, c2, c2s, s2c := pipeMuxConn(t)
		go mc.readLoop()
		go servePipeReset(c2, c2s, s2c, []byte{ResetReasonBusy}, &totalOpens)
		conns = append(conns, mc)
	}
	cfg, _ := poolWithPipeConns(t, 2, conns...)
	start := time.Now()
	_, err := DialStream(cfg, "example.com", 443)
	if !errors.Is(err, errOpenBusy) {
		t.Fatalf("DialStream err = %v, want errOpenBusy", err)
	}
	if n := totalOpens.Load(); n != 3 {
		t.Fatalf("OPEN attempts = %d, want cap 3", n)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("busy exhausted took %v, want bounded", d)
	}
}

// 严-2：生产时限对齐（open 30s、首窗占大头、总时限 ~30s 量级），
// 且慢目标在首窗内回 ACK 时只发一次 OPEN（不被小窗重置）。
func TestOpenSlowTargetFirstWindow(t *testing.T) {
	if openTimeout != 30*time.Second {
		t.Fatalf("openTimeout = %v, want 30s (align server dial)", openTimeout)
	}
	if openAckRetryTimeout < openTimeout/2 {
		t.Fatalf("openAckRetryTimeout = %v, want most of openTimeout %v", openAckRetryTimeout, openTimeout)
	}
	if dialStreamTotalTimeout > 45*time.Second {
		t.Fatalf("dialStreamTotalTimeout = %v, want ~30s scale", dialStreamTotalTimeout)
	}

	oldRetry, oldTimeout := openAckRetryTimeout, openTimeout
	openAckRetryTimeout = 1 * time.Second
	openTimeout = 2 * time.Second
	defer func() { openAckRetryTimeout, openTimeout = oldRetry, oldTimeout }()

	mc, c2, c2s, s2c := pipeMuxConn(t)
	go mc.readLoop()
	var opens atomic.Int32
	go func() {
		br := bufio.NewReader(c2)
		for {
			typ, id, _, err := ReadMuxFrameV4(br, c2s)
			if err != nil {
				return
			}
			if typ == FrameOpen {
				opens.Add(1)
				time.Sleep(400 * time.Millisecond) // 慢目标拨号
				fr, _ := BuildMuxFrameV4(s2c, FrameOpenAck, id, nil)
				if _, err := c2.Write(fr); err != nil {
					return
				}
			}
		}
	}()
	s, err := mc.openStream("slow.example.com", 443)
	if err != nil {
		t.Fatalf("openStream slow target: %v", err)
	}
	defer s.Close()
	if n := opens.Load(); n != 1 {
		t.Fatalf("OPEN count = %d, want 1 (no reset inside first window)", n)
	}
}

// 严-2：OPEN 总超时后 DialStream 快速失败，不整轮重开、不回落。
func TestDialStreamOpenTimeoutFailsFast(t *testing.T) {
	oldRetry, oldTimeout, oldTotal := openAckRetryTimeout, openTimeout, dialStreamTotalTimeout
	openAckRetryTimeout = 200 * time.Millisecond
	openTimeout = 300 * time.Millisecond
	dialStreamTotalTimeout = 10 * time.Second
	defer func() {
		openAckRetryTimeout, openTimeout, dialStreamTotalTimeout = oldRetry, oldTimeout, oldTotal
	}()

	mc, c2, c2s, _ := pipeMuxConn(t)
	go mc.readLoop()
	var opens atomic.Int32
	go func() { // 永不回 ACK（慢目标挂死）
		br := bufio.NewReader(c2)
		for {
			typ, _, _, err := ReadMuxFrameV4(br, c2s)
			if err != nil {
				return
			}
			if typ == FrameOpen {
				opens.Add(1)
			}
		}
	}()
	cfg, _ := poolWithPipeConns(t, 1, mc)
	start := time.Now()
	_, err := DialStream(cfg, "slow.example.com", 443)
	elapsed := time.Since(start)
	if !errors.Is(err, errOpenTimeout) {
		t.Fatalf("DialStream err = %v, want errOpenTimeout", err)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("DialStream took %v, want fast fail ~300ms", elapsed)
	}
	if n := opens.Load(); n > 2 {
		t.Fatalf("OPEN attempts = %d, want <=2 (no full re-open loop)", n)
	}
}

// 严-3：pick 跳过入站黑洞连接，usableCount 也不计它。
func TestPickSkipsStaleInbound(t *testing.T) {
	cfg, err := LoadConfigWithServer(writeTestConfig(t, testPSKHex), "")
	if err != nil {
		t.Fatal(err)
	}
	p := literalPool(cfg, 2, 2, 4, 5*time.Minute)
	stale := fakeMuxConn(t, time.Now())
	stale.lastInbound.Store(time.Now().Add(-muxLivenessTimeout - time.Minute).UnixNano())
	fresh := fakeMuxConn(t, time.Now())
	fresh.noteInbound()
	addFakeStream(fresh, 1) // fresh 更忙，但 stale 黑洞仍不能选
	p.mu.Lock()
	p.conns = []*MuxConn{stale, fresh}
	usable := p.usableCountLocked()
	p.mu.Unlock()
	if usable != 1 {
		t.Fatalf("usableCount = %d, want 1 (stale excluded)", usable)
	}
	got := p.pick()
	if got != fresh {
		t.Fatalf("pick = %v, want fresh conn (stale skipped)", got)
	}
	got.releasePendingOpen()
}

// 严-3：pingLoop 发现入站黑洞（无 PONG）主动关连接；
// 有 PONG 回复时连接保持存活。
func TestPingLoopLiveness(t *testing.T) {
	oldPing, oldLive := pingInterval, muxLivenessTimeout
	pingInterval = 20 * time.Millisecond
	muxLivenessTimeout = 60 * time.Millisecond
	defer func() { pingInterval, muxLivenessTimeout = oldPing, oldLive }()

	// 黑洞：lastInbound 早已过期，服务端不回任何帧。
	mc, _, _, _ := pipeMuxConn(t)
	mc.pingDone = make(chan struct{})
	mc.lastInbound.Store(time.Now().Add(-time.Second).UnixNano())
	go mc.pingLoop()
	waitDead(t, mc, "blackholed conn")
	<-mc.pingDone

	// 存活：服务端回 PONG，readLoop 刷新 lastInbound。
	mc2, c22, c2s2, s2c2 := pipeMuxConn(t)
	mc2.readDone = make(chan struct{})
	mc2.pingDone = make(chan struct{})
	mc2.noteInbound()
	go mc2.readLoop()
	go mc2.pingLoop()
	var opens atomic.Int32
	go servePipeAck(c22, c2s2, s2c2, &opens)
	time.Sleep(300 * time.Millisecond)
	if mc2.isDead() {
		t.Fatal("conn with PONG replies must stay alive")
	}
	// 先关连接并 join pingLoop/readLoop，再恢复全局时限（防 -race）。
	mc2.Close()
	<-mc2.pingDone
	<-mc2.readDone
}

// 严-3：readLoop 读时限——入站黑洞时读不再无限阻塞。
func TestReadLoopLivenessDeadline(t *testing.T) {
	oldLive := muxLivenessTimeout
	muxLivenessTimeout = 100 * time.Millisecond
	defer func() { muxLivenessTimeout = oldLive }()

	mc, _, _, _ := pipeMuxConn(t)
	mc.readDone = make(chan struct{})
	go mc.readLoop()
	waitDead(t, mc, "readLoop blackholed conn")
	<-mc.readDone // join 后再恢复全局时限（防 -race）
}

// 严-3：流空闲超时——双向无活动 Read 返回 errStreamIdleTimeout；
// 等待期间有活动（写方向 touch）则顺延。
func TestStreamIdleTimeout(t *testing.T) {
	oldIdle := streamIdleTimeout
	streamIdleTimeout = 90 * time.Millisecond
	defer func() { streamIdleTimeout = oldIdle }()

	mc, c2, c2s, _ := pipeMuxConn(t)
	go func() { // 吞掉 idle 超时发出的 RESET，避免 writer 堵住
		br := bufio.NewReader(c2)
		for {
			if _, _, _, err := ReadMuxFrameV4(br, c2s); err != nil {
				return
			}
		}
	}()
	s := &Stream{mc: mc, id: 1, recv: make(chan []byte, 4), openDone: make(chan error, 1), done: make(chan struct{})}
	s.touchActivity()
	start := time.Now()
	_, err := s.Read(make([]byte, 16))
	if !errors.Is(err, errStreamIdleTimeout) {
		t.Fatalf("Read err = %v, want errStreamIdleTimeout", err)
	}
	if d := time.Since(start); d < 80*time.Millisecond || d > 2*time.Second {
		t.Fatalf("idle Read returned after %v, want ~90ms", d)
	}

	// 活动顺延：每 30ms touch 一次共 180ms，Read 应在活动停止
	// 约 90ms 后才超时，总时长明显超过单个 idle 窗口。
	s2 := &Stream{mc: mc, id: 2, recv: make(chan []byte, 4), openDone: make(chan error, 1), done: make(chan struct{})}
	s2.touchActivity()
	stop := make(chan struct{})
	go func() {
		tk := time.NewTicker(30 * time.Millisecond)
		defer tk.Stop()
		for {
			select {
			case <-stop:
				return
			case <-tk.C:
				s2.touchActivity()
			}
		}
	}()
	time.AfterFunc(180*time.Millisecond, func() { close(stop) })
	start = time.Now()
	_, err = s2.Read(make([]byte, 16))
	if !errors.Is(err, errStreamIdleTimeout) {
		t.Fatalf("Read with activity err = %v, want errStreamIdleTimeout", err)
	}
	if d := time.Since(start); d < 200*time.Millisecond {
		t.Fatalf("active stream idle-killed after %v, want >200ms (activity extends)", d)
	}
}

// 中-4：干净 CLOSE 先排空尾部 DATA 再 EOF（多次重复防 select 随机）；
// RESET 路径确定性丢弃尾部。
func TestStreamCloseDrainsTail(t *testing.T) {
	for i := 0; i < 30; i++ {
		s := &Stream{recv: make(chan []byte, 4), openDone: make(chan error, 1), done: make(chan struct{})}
		s.recv <- []byte("tail-1;")
		s.recv <- []byte("tail-2")
		s.failClean()
		var got []byte
		buf := make([]byte, 4)
		for {
			n, err := s.Read(buf)
			got = append(got, buf[:n]...)
			if err == io.EOF {
				break
			}
			if err != nil {
				t.Fatalf("iter %d Read err = %v", i, err)
			}
		}
		if string(got) != "tail-1;tail-2" {
			t.Fatalf("iter %d drained %q, want tail-1;tail-2", i, got)
		}
	}
	s := &Stream{recv: make(chan []byte, 4), openDone: make(chan error, 1), done: make(chan struct{})}
	s.recv <- []byte("discard-me")
	s.fail(ErrTargetConnectFailed)
	if n, err := s.Read(make([]byte, 16)); n != 0 || err != io.EOF {
		t.Fatalf("reset Read = %d,%v, want 0,EOF (tail discarded)", n, err)
	}
}

// 中-9：200 并发 pick 均匀分散（预留生效），不再全挤一条；
// 负载达上限的连接被跳过。
func TestPickReservationHerd(t *testing.T) {
	cfg, err := LoadConfigWithServer(writeTestConfig(t, testPSKHex), "")
	if err != nil {
		t.Fatal(err)
	}
	p := literalPool(cfg, 4, 4, 8, 0)
	var conns []*MuxConn
	for i := 0; i < 4; i++ {
		mc := fakeMuxConn(t, time.Now())
		mc.noteInbound()
		conns = append(conns, mc)
	}
	p.mu.Lock()
	p.conns = conns
	p.mu.Unlock()

	const n = 200
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if p.pick() == nil {
				t.Error("pick returned nil under herd")
			}
		}()
	}
	wg.Wait()
	for i, mc := range conns {
		if got := mc.pendingOpens.Load(); got != n/4 {
			t.Fatalf("conn %d pendingOpens = %d, want %d (even spread)", i, got, n/4)
		}
	}
	// 满载连接跳过：把 0 号填到上限后再 pick，只能选其他连接。
	for id := uint32(1); id <= MaxStreamsPerConn; id++ {
		addFakeStream(conns[0], id)
	}
	for i := 0; i < 30; i++ {
		got := p.pick()
		if got == nil || got == conns[0] {
			t.Fatalf("pick chose full conn (got %v)", got)
		}
		got.releasePendingOpen()
	}
}

// 中-10：轮换年龄抖动系数范围与实际年龄；每轮最多轮换 1 条。
func TestRotationJitterAndCap(t *testing.T) {
	for i := 0; i < 1000; i++ {
		f := newMaxAgeFactor()
		if f < 0.8 || f > 1.2 {
			t.Fatalf("newMaxAgeFactor = %v, want [0.8,1.2]", f)
		}
	}
	mc := &MuxConn{createdAt: time.Now(), maxAgeFactor: 0.8}
	if got := mc.effectiveMaxAge(300 * time.Second); got != 240*time.Second {
		t.Fatalf("effectiveMaxAge(0.8) = %v, want 240s", got)
	}
	mc.maxAgeFactor = 1.2
	if got := mc.effectiveMaxAge(300 * time.Second); got != 360*time.Second {
		t.Fatalf("effectiveMaxAge(1.2) = %v, want 360s", got)
	}
	mc.maxAgeFactor = 0 // 手工构造零值按 1.0
	if got := mc.effectiveMaxAge(300 * time.Second); got != 300*time.Second {
		t.Fatalf("effectiveMaxAge(0) = %v, want 300s", got)
	}
	if mc.overAge(0, time.Now().Add(time.Hour)) {
		t.Fatal("overAge with base=0 must be false (rotation disabled)")
	}

	// 三条全超龄有流：单轮 refill 只轮换 1 条。
	cfg, err := LoadConfigWithServer(writeTestConfig(t, testPSKHex), "")
	if err != nil {
		t.Fatal(err)
	}
	p := literalPool(cfg, 3, 3, 6, time.Minute)
	t.Cleanup(func() { closePoolConns(t, p) })
	var olds []*MuxConn
	for i := 0; i < 3; i++ {
		old := fakeMuxConn(t, time.Now().Add(-10*time.Minute))
		addFakeStream(old, uint32(i+1))
		olds = append(olds, old)
	}
	p.mu.Lock()
	p.conns = olds
	p.mu.Unlock()
	p.refill() // 补连接拨向 127.0.0.1:1 必失败，不影响轮换断言
	draining := 0
	for _, old := range olds {
		if old.isDead() {
			t.Fatal("over-age conn with stream must not be closed")
		}
		if !old.drainingAt.IsZero() {
			draining++
		}
	}
	if draining != 1 {
		t.Fatalf("rotated in one refill = %d, want max 1", draining)
	}
}

// 中-10：refill 补多条连接时并行拨号（在途数 >1），不再串行。
func TestRefillParallelDials(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var heldMu sync.Mutex
	var held []net.Conn
	t.Cleanup(func() {
		heldMu.Lock()
		for _, c := range held {
			_ = c.Close()
		}
		heldMu.Unlock()
		_ = ln.Close()
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			heldMu.Lock()
			held = append(held, c)
			heldMu.Unlock()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	// setup_timeout_sec=1：挂起的握手 1 秒后失败，refill 随后退出。
	yaml := "servers:\n  - name: node1\n    host: 127.0.0.1\n    port: " + itoa(port) +
		"\n    psk_hex: " + testPSKHex + "\n    key_id: main\nactive_server: node1\n" +
		"socks_listen: 127.0.0.1:10808\nhttp_listen: 127.0.0.1:10809\ndefault_action: proxy\n" +
		"verify_peer: false\ndial_timeout_sec: 5\nsetup_timeout_sec: 1\n"
	path := filepath.Join(t.TempDir(), "client.yaml")
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfigWithServer(path, "")
	if err != nil {
		t.Fatal(err)
	}
	p := literalPool(cfg, 3, 3, 6, 0)
	done := make(chan struct{})
	go func() {
		p.refill()
		close(done)
	}()
	peak := 0
	deadline := time.Now().Add(900 * time.Millisecond)
	for time.Now().Before(deadline) {
		p.growMu.Lock()
		if p.growInFlight > peak {
			peak = p.growInFlight
		}
		p.growMu.Unlock()
		if peak >= poolGrowMaxConcurrency {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if peak < 2 {
		t.Fatalf("refill dial peak in-flight = %d, want parallel (>=2)", peak)
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("refill did not finish after dial timeouts")
	}
}

// 中-13：写队列挑选顺序——控制帧越过其他流的 DATA，
// 但不越过同流更早的 DATA。
func TestPickWriteIndex(t *testing.T) {
	mk := func(typ byte, id uint32) *writeRequest { return &writeRequest{typ: typ, streamID: id} }
	q := []*writeRequest{mk(FrameData, 1), mk(FrameData, 2), mk(FrameClose, 3), mk(FrameClose, 1)}
	if idx := pickWriteIndex(q); idx != 2 {
		t.Fatalf("pickWriteIndex = %d, want 2 (close3 jumps data)", idx)
	}
	q = []*writeRequest{mk(FrameData, 1), mk(FrameClose, 1), mk(FramePing, 0)}
	if idx := pickWriteIndex(q); idx != 2 {
		t.Fatalf("pickWriteIndex = %d, want 2 (ping jumps, close1 blocked by data1)", idx)
	}
	q = []*writeRequest{mk(FrameData, 1), mk(FrameClose, 1)}
	if idx := pickWriteIndex(q); idx != 0 {
		t.Fatalf("pickWriteIndex = %d, want 0 (data before same-stream close)", idx)
	}
	q = []*writeRequest{mk(FrameOpen, 5), mk(FrameData, 1)}
	if idx := pickWriteIndex(q); idx != 0 {
		t.Fatalf("pickWriteIndex = %d, want 0 (open first)", idx)
	}
}

// 中-13：writer 集成——在写帧堵住时，CLOSE 越过排队的其他流
// DATA 先写出，同流 DATA→CLOSE 顺序不破。
func TestWriterPriorityIntegration(t *testing.T) {
	mc, c2, c2s, _ := pipeMuxConn(t)
	var wg sync.WaitGroup
	write := func(typ byte, id uint32, body []byte) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = mc.writeFrame(typ, id, body)
		}()
		time.Sleep(50 * time.Millisecond) // 保证入队顺序
	}
	write(FrameData, 1, []byte("blocker")) // writer 取走后堵在 net.Pipe 写
	write(FrameData, 2, []byte("bulk"))
	write(FrameClose, 3, nil)
	write(FrameClose, 2, nil)

	br := bufio.NewReader(c2)
	type ev struct {
		typ byte
		id  uint32
	}
	var got []ev
	for i := 0; i < 4; i++ {
		_ = c2.SetReadDeadline(time.Now().Add(3 * time.Second))
		typ, id, _, err := ReadMuxFrameV4(br, c2s)
		if err != nil {
			t.Fatalf("read frame %d: %v (got %v)", i, err, got)
		}
		got = append(got, ev{typ, id})
	}
	wg.Wait()
	want := []ev{{FrameData, 1}, {FrameClose, 3}, {FrameData, 2}, {FrameClose, 2}}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("frame order = %v, want %v", got, want)
		}
	}
}

// 中-22：readLoop/pingLoop/writer panic 只关本连接，不拖死进程。
func TestConnGoroutineRecover(t *testing.T) {
	// writerLoop：底层 conn 为 nil，写帧 panic 被兜住并唤醒写者。
	mc := &MuxConn{
		tc:      &TunnelConn{keyC2S: make([]byte, 32), keyS2C: make([]byte, 32)},
		proto:   4,
		streams: make(map[uint32]*Stream),
		done:    make(chan struct{}),
	}
	if err := mc.writeFrame(FramePing, 0, nil); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("writeFrame after writer panic err = %v, want ErrClosedPipe", err)
	}
	waitDead(t, mc, "writer panic conn")

	// readLoop：conn/br 为 nil，读 panic 被兜住。
	mc2 := &MuxConn{
		tc:      &TunnelConn{keyC2S: make([]byte, 32), keyS2C: make([]byte, 32)},
		proto:   4,
		streams: make(map[uint32]*Stream),
		done:    make(chan struct{}),
	}
	go mc2.readLoop()
	waitDead(t, mc2, "readLoop panic conn")

	// pingLoop：tc 为 nil，写 PING 时 panic 被兜住。
	oldPing := pingInterval
	pingInterval = 10 * time.Millisecond
	defer func() { pingInterval = oldPing }()
	mc3 := &MuxConn{streams: make(map[uint32]*Stream), done: make(chan struct{}), pingDone: make(chan struct{})}
	mc3.noteInbound()
	go mc3.pingLoop()
	waitDead(t, mc3, "pingLoop panic conn")
	<-mc3.pingDone // join 后再恢复 pingInterval（防 -race）
}

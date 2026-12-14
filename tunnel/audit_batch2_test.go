package tunnel

// 2026-12-14 全代码审计第二批（并发/生命周期）客户端回归测试：
// 共享 BBR 跨会话数据竞争、主连接 BEGIN 前死亡僵尸流、
// WINDOW 信用周期重发、ACK 乱序容忍、可观测性快照。

import (
	"io"
	"sync"
	"testing"
	"time"
)

// 共享 BBR：4 会话并发采样/重算/pacing/快照/关闭，-race 下
// 不得有数据竞争（服务端镜像，见服务端 audit_batch2_test）。
func TestAuditBatch2BBRSharedConcurrentSampling(t *testing.T) {
	base := time.Now()
	shared := newBBRShared(bbrCapGain, base)
	const n = 4
	ests := make([]*bbrEstimator, n)
	for i := range ests {
		ests[i] = newBBREstimatorIn(shared, true, true, 2<<20, base)
	}
	var wg sync.WaitGroup
	for i, e := range ests {
		wg.Add(1)
		go func(i int, e *bbrEstimator) {
			defer wg.Done()
			delivered := int64(0)
			for k := 0; k < 200; k++ {
				now := base.Add(time.Duration(k) * 10 * time.Millisecond)
				delivered += 16000
				e.onDelivered(delivered, now, now.Add(-100*time.Millisecond), delivered-160000, 512<<10)
				e.onRTT(120*time.Millisecond, now)
				_ = e.paceWait(16000, now)
				_ = e.capAt(now)
				_ = e.cap()
				_ = e.snapshot()
				_ = e.rtpropValue()
			}
			e.close()
		}(i, e)
	}
	wg.Wait()
	shared.mu.Lock()
	members := len(shared.members)
	shared.mu.Unlock()
	if members != 0 {
		t.Fatalf("members after close=%d want 0", members)
	}
}

// 僵尸流：主连接在 BEGIN 发出前（JOIN 阶段）死亡，Read 必须
// 立即 EOF，不得挂到 30 分钟空闲超时。
func TestAuditBatch2ZombiePrimaryDeathBeforeBegin(t *testing.T) {
	s := &Stream{recv: make(chan []byte, 64), done: make(chan struct{}),
		openDone: make(chan error, 1),
		mc:       &MuxConn{serverName: "test", streams: make(map[uint32]*Stream)}}
	sess := newStripeSession(s, "tok", 4, 8, 4<<20, 2<<20)
	s.stripePtr.Store(sess)
	primary := &stripeMember{mc: s.mc, id: s.id}
	auxMC := &MuxConn{serverName: "test", streams: make(map[uint32]*Stream)}
	auxMC.dead.Store(true) // sendResetAll 写帧直接失败，不碰 nil tc
	placeholder := &Stream{recv: make(chan []byte, 1), done: make(chan struct{}),
		openDone: make(chan error, 1), mc: auxMC, stripeAux: true}
	placeholder.stripePtr.Store(sess)
	aux := &stripeMember{mc: auxMC, id: 9, aux: true, placeholder: placeholder}
	sess.mu.Lock()
	sess.members[s.mc] = primary
	sess.primary = primary
	sess.members[auxMC] = aux
	// beginSent=false, ackReceived=false：JOIN 阶段主连接死亡。
	sess.mu.Unlock()

	sess.detachMember(s.mc, true)

	done := make(chan error, 1)
	go func() {
		buf := make([]byte, 16)
		_, err := s.Read(buf)
		done <- err
	}()
	select {
	case err := <-done:
		if err != io.EOF {
			t.Fatalf("Read err=%v want EOF", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Read hung after primary death before BEGIN (zombie stream)")
	}
}

// WINDOW 信用周期重发：信用已广告满且 1 秒未发新 WINDOW 时
// tickLocked 必须重发当前绝对信用（信用帧丢失自愈）。
func TestAuditBatch2WindowCreditResend(t *testing.T) {
	cfg := &Config{}
	s := &Stream{recv: make(chan []byte, 64), done: make(chan struct{}),
		openDone: make(chan error, 1),
		mc:       &MuxConn{serverName: "test", cfg: cfg, streams: make(map[uint32]*Stream)}}
	s.mc.dead.Store(true) // WINDOW 写帧直接失败，验重发判定本身
	sess := newStripeSession(s, "tok", 4, 8, 4<<20, 2<<20)
	defer sess.abortLocal()
	primary := &stripeMember{mc: s.mc, id: s.id}
	sess.mu.Lock()
	sess.members[s.mc] = primary
	sess.primary = primary
	sess.ackReceived = true
	sess.downDelivered = 1 << 20
	sess.lastWindowSent = 1 << 20 // 已广告满，无新交付
	sess.lastWindowAt = time.Now().Add(-2 * time.Second)
	before := cfg.ensureFlow().stripeWindowResend.Load()
	sess.tickLocked()
	sess.mu.Unlock()
	if got := cfg.ensureFlow().stripeWindowResend.Load(); got != before+1 {
		t.Fatalf("window resend counter=%d want %d", got, before+1)
	}
	// 未到间隔不重发。
	sess.mu.Lock()
	sess.lastWindowAt = time.Now()
	sess.tickLocked()
	sess.mu.Unlock()
	if got := cfg.ensureFlow().stripeWindowResend.Load(); got != before+1 {
		t.Fatalf("window resent too early: %d", got)
	}
}

// ACK 乱序：WINDOW ackNext/delivered 回退不得回滚状态。
func TestAuditBatch2UpWindowAckReorder(t *testing.T) {
	s := &Stream{recv: make(chan []byte, 64), done: make(chan struct{}),
		mc: &MuxConn{serverName: "test"}}
	sess := newStripeSession(s, "tok", 2, 8, 4<<20, 2<<20)
	defer sess.abortLocal()
	sess.mu.Lock()
	sess.beginSent = true
	sess.mu.Unlock()
	for i := 0; i < 5; i++ {
		if err := sess.writeChunk(make([]byte, 1000), time.Time{}); err != nil {
			t.Fatal(err)
		}
	}
	sess.upWindow(5, 5000, stripeNackNone)
	sess.upWindow(3, 3000, stripeNackNone) // 乱序旧 WINDOW
	sess.mu.Lock()
	defer sess.mu.Unlock()
	if sess.upAckNext != 5 || sess.upDelivered != 5000 {
		t.Fatalf("ack reorder rolled back state: ackNext=%d delivered=%d", sess.upAckNext, sess.upDelivered)
	}
	if len(sess.upUnacked) != 0 {
		t.Fatalf("upUnacked=%d want 0", len(sess.upUnacked))
	}
}

// 可观测性快照：JOIN 成功率/重传拆分/缺口直方图/熔断状态
// 字段齐全且口径正确。
func TestAuditBatch2FlowStatsObservability(t *testing.T) {
	cfg := &Config{}
	f := cfg.ensureFlow()
	f.stripeJoinOK.Add(9)
	f.stripeJoinFail.Add(1)
	f.stripeShardsDown.Add(1000)
	f.stripeDupShards.Add(25)
	f.noteGap(50 * time.Millisecond)
	f.noteGap(500 * time.Millisecond)
	f.notePaceWait(10 * time.Millisecond)
	f.noteRTT(250*time.Millisecond, 223*time.Millisecond)
	st := cfg.FlowStats()
	if st.JoinSuccessRate != 0.9 {
		t.Fatalf("join success rate=%v want 0.9", st.JoinSuccessRate)
	}
	if st.DupShardRate != 0.025 {
		t.Fatalf("dup rate=%v want 0.025", st.DupShardRate)
	}
	if st.GapHistMs[0] != 1 || st.GapHistMs[2] != 1 {
		t.Fatalf("gap hist=%v want [1 0 1 0 0]", st.GapHistMs)
	}
	if st.PaceWaitAvgMs != 10 || st.RTTLoadedAvgMs != 250 || st.RTpropAvgMs != 223 {
		t.Fatalf("pace/rtt avgs wrong: %+v", st)
	}
	if st.BreakerState != "normal" {
		t.Fatalf("breaker state=%q want normal", st.BreakerState)
	}
}

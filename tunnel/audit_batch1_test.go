package tunnel

// 2026-12-14 全代码审计第一批（严重项）客户端回归测试：
// 严-1 deliveryLoop 关闭后自旋、M5 下行小分片条目/序号窗、
// M6 上行 delivered 钳制、slot 双重释放/CAS 泄漏、
// IPv6 非公网判定、negcache errno 判定。

import (
	"errors"
	"fmt"
	"net"
	"os"
	"runtime"
	"syscall"
	"testing"
	"time"
)

// 严-1：closed 且交付队列非空时 deliveryLoop 必须退出
// （旧代码无睡眠空转占满一核且永不返回）。
func TestAuditBatch1DeliveryLoopExitsOnCloseWithQueuedData(t *testing.T) {
	s := &Stream{recv: make(chan []byte, 64), done: make(chan struct{}),
		mc: &MuxConn{serverName: "test"}}
	sess := newStripeSession(s, "tok", 4, 8, 4<<20, 2<<20)
	sess.ackReceived = true
	s.stripePtr.Store(sess)
	// 先灌数据进交付队列（deliveryLoop 未启动），再关闭。
	sess.downReceive(0, []byte("AA"))
	sess.downReceive(1, []byte("BB"))
	sess.mu.Lock()
	queued := len(sess.deliverQ)
	sess.mu.Unlock()
	if queued == 0 {
		t.Fatal("setup: deliverQ empty")
	}
	sess.abortLocal() // closed=true，队列残余保留
	done := make(chan struct{})
	go func() {
		sess.deliveryLoop()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("deliveryLoop did not exit after close with queued data (CPU spin)")
	}
}

// M5：1 字节小分片不得突破条目上限；远未来序号拒绝；
// 队头片豁免条目上限并连续排空。
func TestAuditBatch1DownReceiveEntryCap(t *testing.T) {
	s := &Stream{recv: make(chan []byte, 64), done: make(chan struct{}),
		mc: &MuxConn{serverName: "test"}}
	sess := newStripeSession(s, "tok", 4, 8, 4<<20, 2<<20)
	defer sess.abortLocal()
	one := []byte{0xAB}
	sess.downReceive(stripeMaxBufferedShards+100, one) // 远未来
	sess.mu.Lock()
	if len(sess.downBuf) != 0 {
		t.Fatalf("far-future seq entered buffer: %d", len(sess.downBuf))
	}
	sess.mu.Unlock()
	for seq := uint32(1); seq <= stripeMaxBufferedShards; seq++ {
		sess.downReceive(seq, one)
	}
	sess.mu.Lock()
	if len(sess.downBuf) != stripeMaxBufferedShards {
		t.Fatalf("downBuf entries = %d, want cap %d", len(sess.downBuf), stripeMaxBufferedShards)
	}
	sess.mu.Unlock()
	sess.downReceive(stripeMaxBufferedShards+1, one) // 非队头，超条目上限
	sess.mu.Lock()
	if len(sess.downBuf) != stripeMaxBufferedShards {
		t.Fatalf("entry cap breached: %d", len(sess.downBuf))
	}
	sess.mu.Unlock()
	sess.downReceive(0, one) // 队头豁免，连续段全部进交付队列
	sess.mu.Lock()
	defer sess.mu.Unlock()
	if len(sess.downBuf) != 0 || len(sess.deliverQ) != stripeMaxBufferedShards+1 {
		t.Fatalf("after head fill: downBuf=%d deliverQ=%d", len(sess.downBuf), len(sess.deliverQ))
	}
}

// M6：伪造 delivered=2^62 钳到已发送字节。
func TestAuditBatch1UpWindowDeliveredClamp(t *testing.T) {
	s := &Stream{recv: make(chan []byte, 64), done: make(chan struct{}),
		mc: &MuxConn{serverName: "test"}}
	sess := newStripeSession(s, "tok", 2, 8, 4<<20, 2<<20)
	defer sess.abortLocal()
	if err := sess.writeChunk(make([]byte, 1000), time.Time{}); err != nil {
		t.Fatal(err)
	}
	sess.upWindow(0, 1<<62, stripeNackNone)
	sess.mu.Lock()
	if sess.upDelivered != 1000 {
		t.Fatalf("forged delivered not clamped: upDelivered=%d, want 1000", sess.upDelivered)
	}
	sess.mu.Unlock()
	sess.upWindow(0, ^uint64(0), stripeNackNone)
	sess.mu.Lock()
	defer sess.mu.Unlock()
	if sess.upDelivered != 1000 {
		t.Fatalf("max-uint64 delivered moved state: %d", sess.upDelivered)
	}
}

// slot 所有权：未转交释放恰好一次（重复释放不吃他人名额）；
// 转交后 releaseIfHeld 不释放（abortLocal 负责）。
func TestAuditBatch1StripeSlotHoldExactlyOnce(t *testing.T) {
	p := &Pool{}
	probe, bypass, ok, _ := p.acquireStripeSlotPriority(true)
	if !ok {
		t.Fatal("acquire failed")
	}
	hold := &stripeSlotHold{pool: p, probe: probe, bypass: bypass}
	// 另一会话再占一个名额。
	if _, _, ok, _ := p.acquireStripeSlotPriority(true); !ok {
		t.Fatal("second acquire failed")
	}
	hold.releaseIfHeld()
	hold.releaseIfHeld() // all-joins-failed 式二次释放必须无副作用
	p.mu.Lock()
	active := p.stripeActiveSessions
	p.mu.Unlock()
	if active != 1 {
		t.Fatalf("active sessions = %d, want 1 (double release ate another slot)", active)
	}
	// 转交路径：releaseIfHeld 不释放。
	probe2, bypass2, ok, _ := p.acquireStripeSlotPriority(true)
	if !ok {
		t.Fatal("third acquire failed")
	}
	hold2 := &stripeSlotHold{pool: p, probe: probe2, bypass: bypass2}
	hold2.transfer()
	hold2.releaseIfHeld()
	p.mu.Lock()
	active = p.stripeActiveSessions
	p.mu.Unlock()
	if active != 2 {
		t.Fatalf("active sessions = %d, want 2 (transferred hold must not release)", active)
	}
}

// IPv6 非公网判定：回环/ULA/链路本地/组播/未指定拒绝，
// 公网放行，IPv4/域名不误判。
func TestAuditBatch1NonPublicIPv6(t *testing.T) {
	for _, h := range []string{"::1", "fd00::1", "fc12:3456::1", "fe80::1", "ff02::1", "::", "[::1]", "FE80::ABCD"} {
		if !IsNonPublicIPv6Literal(h) {
			t.Fatalf("%s must be non-public", h)
		}
	}
	for _, h := range []string{"2606:4700:4700::1111", "2001:db8::1", "127.0.0.1", "192.168.1.1", "example.com", ""} {
		if IsNonPublicIPv6Literal(h) {
			t.Fatalf("%s must not be flagged non-public IPv6", h)
		}
	}
}

// negcache errno 判定：包装链里的 ECONNREFUSED（无英文
// 错误串，如 Windows 本地化文本）必须判为 connection-refused
// 且可入负缓存。
func TestAuditBatch1ErrnoCategory(t *testing.T) {
	wrapped := &net.OpError{Op: "dial", Net: "tcp",
		Err: &os.SyscallError{Syscall: "connect", Err: syscall.ECONNREFUSED}}
	if cat := DialErrorCategory(wrapped); cat != "connection-refused" {
		t.Fatalf("category = %q, want connection-refused", cat)
	}
	if !isNegCacheableDirectErr(wrapped) {
		t.Fatal("ECONNREFUSED must be neg-cacheable without English string match")
	}
	// 错误串被本地化/改写时 errno 仍生效。
	localized := fmt.Errorf("dial tcp: connectex: 由于目标计算机积极拒绝，无法连接。: %w", syscall.ECONNREFUSED)
	if cat := DialErrorCategory(localized); cat != "connection-refused" {
		t.Fatalf("localized category = %q", cat)
	}
	reset := fmt.Errorf("read: %w", syscall.ECONNRESET)
	if cat := DialErrorCategory(reset); cat != "connection-reset" {
		t.Fatalf("reset category = %q", cat)
	}
	if isNegCacheableDirectErr(errors.New("some other failure")) {
		t.Fatal("unknown error must not be neg-cacheable")
	}
	// Windows 真实 socket 错误是 WSA 数字码 10061，不是
	// syscall.ECONNREFUSED 合成值（v4.35 CI 根因回归）。
	if runtime.GOOS == "windows" {
		wsa := &net.OpError{Op: "dial", Net: "tcp",
			Err: &os.SyscallError{Syscall: "connectex", Err: syscall.Errno(10061)}}
		if cat := DialErrorCategory(wsa); cat != "connection-refused" {
			t.Fatalf("WSAECONNREFUSED category = %q, want connection-refused", cat)
		}
		if !isNegCacheableDirectErr(wsa) {
			t.Fatal("WSAECONNREFUSED must be neg-cacheable")
		}
	}
}

// v4.11 回归测试（审计 2026-12-01）：
// C-1 池关闭后 DialStream 紧循环、M-12 Close 不唤醒 growOne 等待者、
// H-1 refill 绕过单飞、H-2 回落 DialTunnel 无上限无时限、
// M-1 grow 等待时限错配、M-5 readLoop 未知帧断整连接。
package tunnel

import (
	"bufio"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// C-1：池关闭后 DialStream 必须立即返回错误，而不是无睡眠、无时限地紧循环。
// 旧代码：pick() 恒为 nil、growOne 恒返回 (false, nil)，continue 立即重入，
// 占满一个 CPU 核且永久挂起。
func TestDialStreamClosedPoolReturnsPromptly(t *testing.T) {
	cfg, err := LoadConfigWithServer(writeTestConfig(t, testPSKHex), "")
	if err != nil {
		t.Fatal(err)
	}
	pool := cfg.Pool()
	pool.Close()

	done := make(chan error, 1)
	go func() {
		_, err := DialStream(cfg, "example.com", 443)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("DialStream on closed pool must return an error")
		}
		if !errors.Is(err, io.ErrClosedPipe) {
			t.Fatalf("DialStream on closed pool err = %v, want io.ErrClosedPipe", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("DialStream on closed pool did not return within 5s (busy loop?)")
	}
}

// M-12：Pool.Close 必须唤醒正在等 growOne 的调用方，而不是让它等满
// poolGrowWaitTimeout（45 秒）。桩服务端只接受 TCP、不回握手，
// 让领头扩容拨号一直挂在 TLS 握手里。
func TestGrowOneWaiterWokenByPoolClose(t *testing.T) {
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
			// 只接受、不说话：领头拨号挂在 TLS 握手里。
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	cfg, err := LoadConfigWithServer(writeTestConfigPool(t, testPSKHex, port, 16, 2, 16, 300), "")
	if err != nil {
		t.Fatal(err)
	}
	pool := cfg.Pool()
	defer pool.Close()

	// 中-10 后扩容限并发（poolGrowMaxConcurrency 条同时拨）：先把
	// 并发名额占满（都挂在 TLS 握手里），再起等待者，它才进入等待。
	for i := 0; i < poolGrowMaxConcurrency; i++ {
		go func() {
			_, _ = pool.growOne()
		}()
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		pool.growMu.Lock()
		inFlight := pool.growInFlight
		pool.growMu.Unlock()
		if inFlight >= poolGrowMaxConcurrency {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("growers did not fill concurrency slots within 2s")
		}
		time.Sleep(10 * time.Millisecond)
	}
	waiterDone := make(chan error, 1)
	go func() {
		_, err := pool.growOne()
		waiterDone <- err
	}()
	time.Sleep(200 * time.Millisecond) // 让等待者进入 select 再关池
	start := time.Now()
	pool.Close()
	select {
	case err := <-waiterDone:
		if err != nil {
			t.Fatalf("woken waiter err = %v, want nil", err)
		}
		if d := time.Since(start); d > 5*time.Second {
			t.Fatalf("waiter woken after %v, want < 5s (must not wait out poolGrowWaitTimeout)", d)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("growOne waiter was not woken by Pool.Close within 10s")
	}
}

// H-1：并发 refill 必须走限并发 growOne，不得各自直接 dialOne()。
// 旧代码：8 路 refill 各拨 4 条，可开 ~32 条 TLS；新代码：池大小 4，
// 在途扩容计入 need、总共只应打开池大小量级的连接。
func TestRefillUsesSingleFlight(t *testing.T) {
	cert := testSelfSignedCert(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	psk, _ := hex.DecodeString(testPSKHex)
	var accepted atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			go serveStubV3(t, c, psk, false)
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	cfg, err := LoadConfigWithServer(writeTestConfigPool(t, testPSKHex, port, 4, 2, 8, 300), "")
	if err != nil {
		t.Fatal(err)
	}
	pool := cfg.Pool()
	defer pool.Close()

	const n = 8
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			pool.refill()
		}()
	}
	wg.Wait()
	got := accepted.Load()
	t.Logf("concurrent refill x%d opened %d TLS connections (pool size 4)", n, got)
	if got > 8 {
		t.Fatalf("concurrent refill opened %d TLS connections, want <= 8 (pool size 4)", got)
	}
	pool.mu.Lock()
	live := len(pool.conns)
	pool.mu.Unlock()
	if live > 4 {
		t.Fatalf("pool conns after concurrent refill = %d, want <= 4", live)
	}
}

// H-2：回落 DialTunnel 必须有总时限——桩服务端只接受 TCP、不回握手，
// DialStream（v2only 直落回落）须在 dialStreamTotalTimeout 内报错，
// 而不是被 DialTunnel 拖住数十秒至两分钟。
func TestDialStreamFallbackTimeout(t *testing.T) {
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
	cfg, err := LoadConfigWithServer(writeTestConfigPort(t, testPSKHex, port, false), "")
	if err != nil {
		t.Fatal(err)
	}
	pool := cfg.Pool()
	defer pool.Close()
	pool.markV2Only(nil)

	oldTotal := dialStreamTotalTimeout
	dialStreamTotalTimeout = 3 * time.Second
	defer func() { dialStreamTotalTimeout = oldTotal }()

	start := time.Now()
	_, err = DialStream(cfg, "example.com", 443)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected fallback timeout error, got nil")
	}
	if elapsed > 6*time.Second {
		t.Fatalf("fallback DialStream took %v, want < 6s (total timeout 3s)", elapsed)
	}
	t.Logf("fallback timed out after %v: %v", elapsed.Round(time.Millisecond), err)
}

// H-2：回落 DialTunnel 有并发上限——信号量满时直接快速失败，不拨号。
func TestDialStreamFallbackConcurrencyLimit(t *testing.T) {
	cfg, err := LoadConfigWithServer(writeTestConfig(t, testPSKHex), "")
	if err != nil {
		t.Fatal(err)
	}
	pool := cfg.Pool()
	defer pool.Close()
	pool.markV2Only(nil)

	oldSem := fallbackDialSem
	fallbackDialSem = make(chan struct{}, 1)
	fallbackDialSem <- struct{}{} // 占满唯一的信号量名额
	defer func() { fallbackDialSem = oldSem }()

	start := time.Now()
	_, err = DialStream(cfg, "example.com", 443)
	if err == nil {
		t.Fatal("expected fallback concurrency error, got nil")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("semaphore-full fallback took %v, want fast failure", time.Since(start))
	}
	if !strings.Contains(err.Error(), "too many fallback dials") {
		t.Fatalf("fallback err = %v, want concurrency-limit error", err)
	}
}

// H-2 回归：dialTunnelFallback 的结果通道无缓冲 + 发送端 select/default
// 是竞态——DialTunnel 瞬间失败（如连接被拒）时，发送 goroutine 可能在
// 主 goroutine 进入接收 select 之前就走到发送，无接收者即走 default
// 丢弃结果，主 goroutine 随后等满整个总时限（实测 120 秒），还顺带拖垮
// 调用方的限流窗口。快速失败的回落必须每次都立即返回。
func TestDialTunnelFallbackFastFailRace(t *testing.T) {
	cfg, err := LoadConfigWithServer(writeTestConfig(t, testPSKHex), "")
	if err != nil {
		t.Fatal(err)
	}
	pool := cfg.Pool()
	defer pool.Close()
	pool.markV2Only(nil)

	const n = 100
	start := time.Now()
	for i := 0; i < n; i++ {
		_, err := DialStream(cfg, "example.com", 443)
		if err == nil {
			t.Fatalf("iter %d: expected dial error, got nil", i)
		}
		if d := time.Since(start); d > 20*time.Second {
			t.Fatalf("iter %d: %d fallback dials took %v, want < 20s (a dropped result waits out the 120s total timeout)", i, i+1, d)
		}
	}
	t.Logf("%d fast-failing fallback dials took %v", n, time.Since(start))
}

// M-1：growOne 等待时限须覆盖单次拨号最长耗时
// （DialTimeoutSec 默认 10 秒 + SetupTimeoutSec 默认 30 秒 ≈ 40 秒）。
func TestGrowWaitTimeoutAligned(t *testing.T) {
	if poolGrowWaitTimeout < 40*time.Second {
		t.Fatalf("poolGrowWaitTimeout = %v, want >= 40s (single dial worst case)", poolGrowWaitTimeout)
	}
}

// M-5：readLoop 收到未知帧类型只 RESET 出问题的流，不再断整条连接——
// 另一条流随后仍能正常收 DATA，连接本身不死。
func TestReadLoopUnknownFrameResetsStreamOnly(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	tc := &TunnelConn{conn: c1, br: bufio.NewReader(c1), keyC2S: key, keyS2C: key}
	mc := &MuxConn{tc: tc, proto: 4, streams: make(map[uint32]*Stream), done: make(chan struct{})}
	mkStream := func(id uint32) *Stream {
		s := &Stream{mc: mc, id: id, recv: make(chan []byte, 4), openDone: make(chan error, 1), done: make(chan struct{})}
		mc.streams[id] = s
		return s
	}
	s1 := mkStream(1)
	s2 := mkStream(2)
	// 读掉 failStream 发出的 RESET 帧（net.Pipe 写会阻塞到有人读）。
	go func() {
		buf := make([]byte, 4096)
		for {
			if _, err := c2.Read(buf); err != nil {
				return
			}
		}
	}()
	go mc.readLoop()

	// 未知帧类型 0x99，指向流 1。
	fr, err := BuildMuxFrameV4(key, 0x99, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c2.Write(fr); err != nil {
		t.Fatal(err)
	}
	select {
	case <-s1.done:
	case <-time.After(2 * time.Second):
		t.Fatal("stream 1 was not failed after unknown frame")
	}
	// 流 2 随后仍能正常收 DATA，连接未断。
	fr, err = BuildMuxFrameV4(key, FrameData, 2, []byte("hi"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c2.Write(fr); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2)
	if _, err := io.ReadFull(s2, buf); err != nil {
		t.Fatalf("stream 2 read after unknown frame: %v", err)
	}
	if string(buf) != "hi" {
		t.Fatalf("stream 2 echo = %q, want %q", buf, "hi")
	}
	if mc.isDead() {
		t.Fatal("mux conn must not die on an unknown frame for one stream")
	}
}

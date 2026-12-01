// 突发复用测试：池为空时 30 条并发 DialStream 不得多开 TLS 连接。
// 复现 2026-11-30 手机测速时服务端 0.5 秒内看到约 27 条短 TLS 连接的问题：
// 池为空（或瞬间不可用）时，每个并发 DialStream 各自现拨一条 TLS 连接，
// 池子大小根本拦不住突发。
package tunnel

import (
	"crypto/tls"
	"encoding/hex"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestPoolBurstDoesNotOverDial 池为空时 30 条并发流只应打开池子数量级的
// TLS 连接（手机池 4），而不是每条流各拨一条。
// 关键：突发必须在第一个 refill tick（5 秒）前发出，此时池为空，
// 旧代码里每个 DialStream 都会各自调 dialOne()。
func TestPoolBurstDoesNotOverDial(t *testing.T) {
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

	const n = 30
	streams := make([]io.ReadWriteCloser, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			s, err := DialStream(cfg, "example.com", 443)
			streams[i] = s
			errs[i] = err
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("stream %d DialStream: %v", i, err)
		}
		if streams[i] == nil {
			t.Fatalf("stream %d is nil", i)
		}
	}
	// 池大小 4：突发只应打开 ≤4 条 TLS 连接（允许 refill 在后台多补 1 条的余量，
	// 上限放宽到 8；旧代码会开 ~30 条）。
	got := accepted.Load()
	t.Logf("burst: %d concurrent streams opened %d TLS connections (pool size 4)", n, got)
	if got > 8 {
		t.Fatalf("burst opened %d TLS connections, want <= 8 (pool size 4)", got)
	}
	for _, s := range streams {
		_ = s.Close()
	}
	// 给 refill 一点时间确认池没有继续膨胀（后台补连接也不应超池大小太多）。
	time.Sleep(100 * time.Millisecond)
	pool.mu.Lock()
	live := len(pool.conns)
	pool.mu.Unlock()
	if live > 8 {
		t.Fatalf("pool conns after burst = %d, want <= 8", live)
	}
	// v4.11（H-1）：跑过一次 refill tick（5 秒）再查——后台补连接也走
	// 单飞 growOne，突发后池已满时不得再新开 TLS 连接。
	time.Sleep(6 * time.Second)
	got = accepted.Load()
	t.Logf("after one refill tick: %d TLS connections total", got)
	if got > 8 {
		t.Fatalf("after refill tick, burst opened %d TLS connections, want <= 8 (pool size 4)", got)
	}
	pool.mu.Lock()
	live = len(pool.conns)
	pool.mu.Unlock()
	if live > 8 {
		t.Fatalf("pool conns after refill tick = %d, want <= 8", live)
	}
}

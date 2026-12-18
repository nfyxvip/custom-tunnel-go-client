package tunnel

// v4.53-stealth2 回归：DNS 建流快速超时换连接、节点 DoH
// singleflight 与顺序 bootstrap 的 v4 过滤。

import (
	"bufio"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// DNS（port 53）OPEN 无 ACK 时应在约 3 秒超时（errOpenTimeout），
// 而不是等满 20 秒首尝试/30 秒总时限——上层据此换一条池连接重试。
func TestOpenStreamDNSFastTimeout(t *testing.T) {
	mc, c2, c2s, _ := pipeMuxConn(t)
	go func() { // 服务端侧只读帧、永不回 OPEN-ACK（黑洞连接）
		br := bufio.NewReader(c2)
		for {
			if _, _, _, err := ReadMuxFrameV4(br, c2s); err != nil {
				return
			}
		}
	}()

	start := time.Now()
	_, err := mc.openStream("8.8.8.8", 53)
	elapsed := time.Since(start)
	if !errors.Is(err, errOpenTimeout) {
		t.Fatalf("openStream DNS err = %v, want errOpenTimeout", err)
	}
	if elapsed < 2500*time.Millisecond || elapsed > 6*time.Second {
		t.Fatalf("openStream DNS took %v, want ~3s fast timeout", elapsed)
	}
	if n := mc.streamCount(); n != 0 {
		t.Fatalf("streamCount after timeout = %d, want 0", n)
	}
}

// 并发池拨号解析同一节点域名只发一次 DoH 查询（singleflight），
// 其余等待者直接用填好的缓存。
func TestResolveNodeIPsSingleflight(t *testing.T) {
	old := nodeDoHQuery
	defer func() { nodeDoHQuery = old }()
	nodeResolveMu.Lock()
	nodeResolveCache = make(map[string]nodeResolveEntry)
	nodeResolveMu.Unlock()

	var calls atomic.Int32
	nodeDoHQuery = func(host string) ([]net.IP, bool) {
		calls.Add(1)
		time.Sleep(100 * time.Millisecond) // 给并发等待者排队的时间
		return []net.IP{net.ParseIP("203.0.113.8")}, true
	}
	cfg := &Config{}
	const n = 8
	var wg sync.WaitGroup
	results := make([][]net.IP, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			results[i] = resolveNodeIPs(cfg, "singleflight.example.com")
		}(i)
	}
	wg.Wait()
	if calls.Load() != 1 {
		t.Fatalf("DoH query calls = %d, want 1 (singleflight)", calls.Load())
	}
	for i, ips := range results {
		if len(ips) != 1 || ips[0].String() != "203.0.113.8" {
			t.Fatalf("goroutine %d ips = %v", i, ips)
		}
	}
}

// 顺序 bootstrap（CF→Google）结果只保留 IPv4；全 IPv6 视为失败，
// 让调用方继续试下一个端点/回落。
func TestFilterV4(t *testing.T) {
	ips, ok := filterV4([]net.IP{
		net.ParseIP("2001:db8::1"),
		net.ParseIP("203.0.113.9"),
		net.ParseIP("198.51.100.2"),
	})
	if !ok || len(ips) != 2 || ips[0].String() != "203.0.113.9" || ips[1].String() != "198.51.100.2" {
		t.Fatalf("filterV4 mixed = %v, %v", ips, ok)
	}
	if ips, ok := filterV4([]net.IP{net.ParseIP("2001:db8::1")}); ok || len(ips) != 0 {
		t.Fatalf("filterV4 v6-only = %v, %v, want empty/false", ips, ok)
	}
}

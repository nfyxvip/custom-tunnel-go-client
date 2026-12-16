package tunnel

// Batch C 条带化测试：重组/窗口单元 + 真实服务端集成（TUNNEL_SERVER_BIN）。

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

// 重组：乱序 + 重复分片交付顺序正确，缺口补齐后继续。
func TestStripeReassemblyOutOfOrderDup(t *testing.T) {
	s := &Stream{recv: make(chan []byte, 64), done: make(chan struct{}),
		mc: &MuxConn{serverName: "test"}}
	sess := newStripeSession(s, "tok", 4, 8, 4<<20, 2<<20)
	sess.ackReceived = true
	s.stripePtr.Store(sess)
	go sess.deliveryLoop()
	defer sess.abortLocal()

	sess.downReceive(2, []byte("CC"))
	sess.downReceive(0, []byte("AA"))
	sess.downReceive(2, []byte("CC")) // 重复
	sess.downReceive(3, []byte("DD"))
	// 缺 1：只能交付 AA
	select {
	case got := <-s.recv:
		if string(got) != "AA" {
			t.Fatalf("first delivery = %q, want AA", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no delivery of seq0")
	}
	select {
	case got := <-s.recv:
		t.Fatalf("delivered %q despite gap at seq1", got)
	case <-time.After(200 * time.Millisecond):
	}
	sess.downReceive(1, []byte("BB"))
	sess.downReceive(1, []byte("BB")) // 已交付重复
	var out []byte
	for len(out) < 6 {
		select {
		case got := <-s.recv:
			out = append(out, got...)
		case <-time.After(2 * time.Second):
			t.Fatalf("delivery stalled, got %q", out)
		}
	}
	if string(out) != "BBCCDD" {
		t.Fatalf("reassembled = %q, want BBCCDD", out)
	}
}

// ACK 闸门：BEGIN-ACK 前分片只缓冲不交付（保普通 DATA 尾巴顺序）。
func TestStripeDeliveryGateBeforeAck(t *testing.T) {
	s := &Stream{recv: make(chan []byte, 64), done: make(chan struct{}),
		mc: &MuxConn{serverName: "test"}}
	sess := newStripeSession(s, "tok", 4, 8, 4<<20, 2<<20)
	s.stripePtr.Store(sess)
	go sess.deliveryLoop()
	defer sess.abortLocal()

	sess.downReceive(0, []byte("hello"))
	select {
	case got := <-s.recv:
		t.Fatalf("delivered %q before BEGIN-ACK", got)
	case <-time.After(250 * time.Millisecond):
	}
	sess.onBeginAck()
	select {
	case got := <-s.recv:
		if string(got) != "hello" {
			t.Fatalf("delivery = %q", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no delivery after ACK")
	}
}

// 上行窗口背压：窗口耗尽 Write 阻塞，信用推进后恢复；副本保留到确认。
func TestStripeUplinkWindowBackpressure(t *testing.T) {
	s := &Stream{recv: make(chan []byte, 64), done: make(chan struct{}),
		mc: &MuxConn{serverName: "test"}}
	sess := newStripeSession(s, "tok", 2, 8, 4<<20, 64<<10) // 上行窗口 64KiB
	s.stripePtr.Store(sess)
	defer sess.abortLocal()

	chunk := make([]byte, 16<<10)
	for i := 0; i < 4; i++ { // 4×16KiB = 窗口满
		if err := sess.writeChunk(chunk, time.Time{}); err != nil {
			t.Fatalf("writeChunk %d: %v", i, err)
		}
	}
	done := make(chan error, 1)
	go func() { done <- sess.writeChunk(chunk, time.Time{}) }()
	select {
	case err := <-done:
		t.Fatalf("5th writeChunk should block on window, returned %v", err)
	case <-time.After(250 * time.Millisecond):
	}
	// 服务端确认前 2 片并交付 32KiB：信用恢复，阻塞写完成。
	sess.upWindow(2, 32<<10, stripeNackNone)
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("blocked writeChunk: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("writeChunk still blocked after window update")
	}
	sess.mu.Lock()
	unacked := len(sess.upUnacked)
	sess.mu.Unlock()
	if unacked != 3 { // seq2,3,4 未确认副本保留
		t.Fatalf("unacked copies = %d, want 3", unacked)
	}
}

// 协商解析：READY caps 合法回授 / 畸形降级 / 旧服务端无 caps。
func TestStripeNegotiationParseReady(t *testing.T) {
	pub := make([]byte, 32)
	_ = pub
	cases := []struct {
		name    string
		payload string
		wantCap bool
	}{
		{"granted", `{"t":"ready","ecdh":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","proto":4,"caps":["stripe1"],"sw":4,"swin":4194304,"swin_up":2097152}`, true},
		{"old server", `{"t":"ready","ecdh":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","proto":4}`, false},
		{"bad width", `{"t":"ready","ecdh":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","proto":4,"caps":["stripe1"],"sw":99,"swin":4194304,"swin_up":2097152}`, false},
		{"bad window", `{"t":"ready","ecdh":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","proto":4,"caps":["stripe1"],"sw":4,"swin":100,"swin_up":2097152}`, false},
		{"proto3 no stripe", `{"t":"ready","ecdh":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","proto":3,"caps":["stripe1"],"sw":4,"swin":4194304,"swin_up":2097152}`, false},
	}
	for _, tc := range cases {
		_, _, _, _, grant, err := parseReadyFull([]byte(tc.payload))
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if (grant != nil) != tc.wantCap {
			t.Fatalf("%s: grant=%v wantCap=%v", tc.name, grant, tc.wantCap)
		}
	}
}

// ---- 集成（真实服务端二进制）----

func stripeTestConfig(t *testing.T, serverPort string, extraClient string) *Config {
	t.Helper()
	dir := t.TempDir()
	yaml := fmt.Sprintf(`servers:
  - name: "itest"
    host: "127.0.0.1"
    port: %s
    psk_hex: %q
    key_id: "main"
socks_listen: "127.0.0.1:18081"
verify_peer: false
pool_size: 8
pool_min_size: 4
pool_max_size: 16
console_listen: "off"
stripe_threshold_kb: 64
%s
`, serverPort, testPSKHex, extraClient)
	path := filepath.Join(dir, "client.yaml")
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cfg.ClosePool)
	// v4.44 延迟门：条带机制测试调小门参数（与
	// stripe_threshold_kb: 64 同目的，快速触发升级）；
	// TUN 形态测试（tunShapeConfig）保持生产门值。
	oldDelay, oldMin := stripeUpgradeDelay, stripeUpgradeMinBytes
	stripeUpgradeDelay, stripeUpgradeMinBytes = 0, 64<<10
	t.Cleanup(func() { stripeUpgradeDelay, stripeUpgradeMinBytes = oldDelay, oldMin })
	// 预热池到 8 条连接（真实使用中客户端常驻、池是热的；冷池时
	// 升级会主动扩池短等，见 upgradeStripe）。
	pool := cfg.Pool()
	for i := 0; i < 7; i++ {
		_, _ = pool.growOneWait(true)
	}
	return cfg
}

// downloadTarget 目标服务：连上就发 n 字节确定性数据然后关闭。
func downloadTarget(t *testing.T, n int, drip time.Duration) (string, int, []byte) {
	t.Helper()
	data := make([]byte, n)
	for i := range data {
		data[i] = byte(i*31 + i>>8)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				for off := 0; off < len(data); {
					end := off + 64<<10
					if end > len(data) {
						end = len(data)
					}
					if _, err := c.Write(data[off:end]); err != nil {
						return
					}
					off = end
					if drip > 0 {
						time.Sleep(drip)
					}
				}
			}(c)
		}
	}()
	h, p, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(p)
	return h, port, data
}

func hashHex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// 单流大下载条带化：完整性 + 会话确实建立。
func TestIntegrationStripeDownload(t *testing.T) {
	port := startRealServerPort(t, "")
	cfg := stripeTestConfig(t, port, "")
	host, tport, want := downloadTarget(t, 8<<20, 0)

	conn, err := DialStream(cfg, host, tport)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if sd, ok := conn.(interface{ SetDeadline(time.Time) error }); ok {
		_ = sd.SetDeadline(time.Now().Add(8 * time.Second))
	}
	got, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("read: %v (got %d bytes)", err, len(got))
	}
	if hashHex(got) != hashHex(want) {
		t.Fatalf("download hash mismatch: got %d bytes want %d", len(got), len(want))
	}
	if n := cfg.FlowStats().StripeSessions; n < 1 {
		t.Fatalf("stripe sessions = %d, want >=1", n)
	}
	if n := cfg.FlowStats().StripeShardsDown; n < 100 {
		t.Fatalf("stripe shards down = %d, want many", n)
	}
}

// 单流大上传+回显（双向条带）：完整性。
func TestIntegrationStripeUploadEcho(t *testing.T) {
	port := startRealServerPort(t, "")
	cfg := stripeTestConfig(t, port, "")
	host, tport := startEchoServer(t)

	conn, err := DialStream(cfg, host, tport)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if sd, ok := conn.(interface{ SetDeadline(time.Time) error }); ok {
		_ = sd.SetDeadline(time.Now().Add(8 * time.Second))
	}
	data := make([]byte, 8<<20)
	for i := range data {
		data[i] = byte(i*17 + i>>7)
	}
	go func() {
		_, _ = conn.Write(data)
	}()
	got := make([]byte, len(data))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if !bytes.Equal(got, data) {
		t.Fatal("echo data mismatch")
	}
	if n := cfg.FlowStats().StripeShardsUp; n < 100 {
		t.Fatalf("stripe shards up = %d, want many", n)
	}
}

// 小流不条带化；服务端关闭条带时新客户端降级正常；客户端关闭条带
// 时对新服务端也正常（兼容矩阵集成面）。
func TestIntegrationStripeFallbacks(t *testing.T) {
	// 小流
	port := startRealServerPort(t, "")
	cfg := stripeTestConfig(t, port, "")
	host, tport := startEchoServer(t)
	conn, err := DialStream(cfg, host, tport)
	if err != nil {
		t.Fatal(err)
	}
	echoRoundTrip(t, conn, "small")
	time.Sleep(300 * time.Millisecond)
	if n := cfg.FlowStats().StripeSessions; n != 0 {
		t.Fatalf("small flow striped: sessions=%d", n)
	}

	// 服务端 stripe_enabled: false + 新客户端大流降级单连接
	port2 := startRealServerPort(t, "stripe_enabled: false\n")
	cfg2 := stripeTestConfig(t, port2, "")
	dhost, dport, want := downloadTarget(t, 2<<20, 0)
	conn2, err := DialStream(cfg2, dhost, dport)
	if err != nil {
		t.Fatal(err)
	}
	defer conn2.Close()
	_ = conn2.(interface{ SetDeadline(time.Time) error }).SetDeadline(time.Now().Add(8 * time.Second))
	got, err := io.ReadAll(conn2)
	if err != nil || hashHex(got) != hashHex(want) {
		t.Fatalf("fallback download: err=%v bytes=%d", err, len(got))
	}
	if n := cfg2.FlowStats().StripeSessions; n != 0 {
		t.Fatalf("striped against disabled server: sessions=%d", n)
	}

	// 客户端 stripe_enabled: false + 新服务端
	cfg3 := stripeTestConfig(t, port, "stripe_enabled: false\n")
	conn3, err := DialStream(cfg3, dhost, dport)
	if err != nil {
		t.Fatal(err)
	}
	defer conn3.Close()
	_ = conn3.(interface{ SetDeadline(time.Time) error }).SetDeadline(time.Now().Add(8 * time.Second))
	got, err = io.ReadAll(conn3)
	if err != nil || hashHex(got) != hashHex(want) {
		t.Fatalf("client-disabled download: err=%v bytes=%d", err, len(got))
	}
	if n := cfg3.FlowStats().StripeSessions; n != 0 {
		t.Fatalf("striped with client disabled: sessions=%d", n)
	}
}

// 成员连接中途死亡：下载不断、数据完整（重传续命）。
func TestIntegrationStripeMemberKill(t *testing.T) {
	port := startRealServerPort(t, "")
	cfg := stripeTestConfig(t, port, "")
	// 慢速滴流保证杀连接时下载还在进行（8MiB，64KiB/10ms ≈ 1.3s+）。
	host, tport, want := downloadTarget(t, 8<<20, 10*time.Millisecond)
	conn, err := DialStream(cfg, host, tport)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	stream, ok := conn.(*Stream)
	if !ok {
		t.Fatalf("conn type %T, want *Stream", conn)
	}
	_ = stream.SetDeadline(time.Now().Add(60 * time.Second))

	type result struct {
		data []byte
		err  error
	}
	resCh := make(chan result, 1)
	go func() {
		data, err := io.ReadAll(conn)
		resCh <- result{data, err}
	}()
	// 等条带会话建立后杀一条辅助成员连接。
	deadline := time.Now().Add(10 * time.Second)
	killed := false
	for time.Now().Before(deadline) && !killed {
		if sess := stream.stripePtr.Load(); sess != nil {
			sess.mu.Lock()
			for _, m := range sess.members {
				if m.aux && !m.dead {
					mc := m.mc
					sess.mu.Unlock()
					_ = mc.Close() // 模拟成员连接死亡
					killed = true
					break
				}
			}
			if !killed {
				sess.mu.Unlock()
			}
		}
		if !killed {
			time.Sleep(20 * time.Millisecond)
		}
	}
	if !killed {
		t.Fatal("stripe session with aux member never appeared")
	}
	res := <-resCh
	if res.err != nil {
		t.Fatalf("download after member kill: %v (got %d bytes)", res.err, len(res.data))
	}
	if hashHex(res.data) != hashHex(want) {
		t.Fatalf("hash mismatch after member kill: got %d want %d", len(res.data), len(want))
	}
}

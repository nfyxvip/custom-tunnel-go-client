// v4.7 修复项的单项测试：M-4/M-7/M-20/M-21/M-24/M-25/M-26/M-27/M-28/M-29/
// M-30/M-31/M-32、H-15、L-22/L-23。
package tunnel

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func writeV47Config(t *testing.T, yaml string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "client.yaml")
	if err := os.WriteFile(p, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func captureLog(t *testing.T) (*bytes.Buffer, func()) {
	t.Helper()
	var buf bytes.Buffer
	old := log.Writer()
	log.SetOutput(&buf)
	return &buf, func() { log.SetOutput(old) }
}

const v47BaseYAML = "servers:\n" +
	"  - name: node1\n" +
	"    host: 127.0.0.1\n" +
	"    port: 1\n" +
	"    psk_hex: " + testPSKHex + "\n" +
	"    key_id: main\n" +
	"active_server: node1\n" +
	"socks_listen: 127.0.0.1:10808\n"

// M-27：geoip_doh 须为 https://，否则启动报错。
func TestLoadConfigGeoIPDoHMustBeHTTPS(t *testing.T) {
	yaml := v47BaseYAML + "geoip_doh: \"http://dns.google/dns-query\"\n"
	if _, err := LoadConfig(writeV47Config(t, yaml)); err == nil {
		t.Fatal("http geoip_doh must fail to load")
	} else if !strings.Contains(err.Error(), "https://") {
		t.Fatalf("error = %v, want https requirement", err)
	}
	yaml = v47BaseYAML + "geoip_doh: \"https://dns.google/dns-query\"\n"
	if _, err := LoadConfig(writeV47Config(t, yaml)); err != nil {
		t.Fatalf("https geoip_doh must load: %v", err)
	}
	// 默认值本身就是 https。
	if _, err := LoadConfig(writeV47Config(t, v47BaseYAML)); err != nil {
		t.Fatalf("default geoip_doh must load: %v", err)
	}
}

// M-31：加载时校验 CIDR 合法性与国家码是否在内置清单内。
func TestLoadConfigRuleValidation(t *testing.T) {
	cases := []struct {
		name    string
		rule    string
		wantErr string
	}{
		{"bad CIDR", "rules:\n  - pattern: \"10.0.0.0/33\"\n    action: direct\n", "invalid CIDR"},
		{"unknown geoip country", "rules:\n  - pattern: \"geoip:US\"\n    action: direct\n", "unknown country code"},
		{"unknown geosite country", "rules:\n  - pattern: \"geosite:JP\"\n    action: direct\n", "unknown country code"},
		{"good CIDR", "rules:\n  - pattern: \"192.168.0.0/16\"\n    action: direct\n", ""},
		{"good geoip CN", "rules:\n  - pattern: \"geoip:CN\"\n    action: direct\n", ""},
		{"good geosite CN lowercase", "rules:\n  - pattern: \"geosite:cn\"\n    action: direct\n", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := LoadConfig(writeV47Config(t, v47BaseYAML+c.rule))
			if c.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatal("expected an error, got nil")
			}
			if !strings.Contains(err.Error(), c.wantErr) {
				t.Fatalf("error = %q, want it to contain %q", err.Error(), c.wantErr)
			}
		})
	}
}

// H-15：监听地址配成 0.0.0.0 时启动打醒目警告（不硬拦，加载成功）。
func TestLoadConfigWarnsOnAllInterfaces(t *testing.T) {
	buf, restore := captureLog(t)
	defer restore()
	yaml := "servers:\n" +
		"  - name: node1\n" +
		"    host: 127.0.0.1\n" +
		"    port: 1\n" +
		"    psk_hex: " + testPSKHex + "\n" +
		"active_server: node1\n" +
		"socks_listen: 0.0.0.0:10808\n" +
		"console_listen: 0.0.0.0:10810\n"
	cfg, err := LoadConfig(writeV47Config(t, yaml))
	if err != nil {
		t.Fatalf("0.0.0.0 listen must still load: %v", err)
	}
	if cfg == nil {
		t.Fatal("cfg must not be nil")
	}
	if !strings.Contains(buf.String(), "WARNING") || !strings.Contains(buf.String(), "all interfaces") {
		t.Fatalf("expected all-interfaces WARNING in log, got %q", buf.String())
	}
	// 127.0.0.1 监听不警告。
	buf.Reset()
	if _, err := LoadConfig(writeV47Config(t, v47BaseYAML)); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), "WARNING") {
		t.Fatalf("loopback listen must not warn, got %q", buf.String())
	}
}

// M-30：并发 SetActiveServer + PSK()/TLSConfig() 在 -race 下不得报数据竞争。
func TestConfigRaceSetActiveServerVsReaders(t *testing.T) {
	yaml := "servers:\n" +
		"  - name: a\n" +
		"    host: a.example.com\n" +
		"    psk_hex: " + testPSKHex + "\n" +
		"  - name: b\n" +
		"    host: b.example.com\n" +
		"    psk_hex: " + testPSKHex2 + "\n" +
		"active_server: a\n" +
		"socks_listen: 127.0.0.1:10808\n"
	cfg, err := LoadConfig(writeV47Config(t, yaml))
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-done:
				return
			default:
				_ = cfg.SetActiveServer("a")
				_ = cfg.SetActiveServer("b")
			}
		}
	}()
	go func() {
		defer wg.Done()
		for {
			select {
			case <-done:
				return
			default:
				_ = cfg.PSK()
				_, _ = cfg.TLSConfig()
				_ = cfg.ActiveServerName()
			}
		}
	}()
	time.Sleep(300 * time.Millisecond)
	close(done)
	wg.Wait()
}

// M-28：直连拨号加全局并发上限，超限快速失败。
func TestDialDirectConcurrencyLimit(t *testing.T) {
	old := directDialSem
	directDialSem = make(chan struct{}, 1)
	defer func() { directDialSem = old }()
	// 占满唯一的名额。
	directDialSem <- struct{}{}
	start := time.Now()
	_, err := DialDirect("127.0.0.1", 9, time.Second)
	if err == nil {
		t.Fatal("over-limit direct dial must fail fast")
	}
	if !strings.Contains(err.Error(), "concurrency limit") {
		t.Fatalf("error = %v, want concurrency limit", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatalf("over-limit dial took %v, must fail fast", time.Since(start))
	}
	// 放掉名额后正常拨号成功。
	<-directDialSem
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	c, err := DialDirect("127.0.0.1", port, 2*time.Second)
	if err != nil {
		t.Fatalf("dial under limit must succeed: %v", err)
	}
	_ = c.Close()
}

// L-22：DialTunnel 与 dialOne 取首节点前判空并返回明确错误。
func TestDialEmptyServerList(t *testing.T) {
	cfg := &Config{mu: &sync.RWMutex{}, poolMu: &sync.Mutex{}}
	if _, err := DialTunnel(cfg, "example.com", 443); err == nil {
		t.Fatal("empty server list must fail")
	} else if !strings.Contains(err.Error(), "no servers configured") {
		t.Fatalf("error = %v, want 'no servers configured'", err)
	}
	p := newPool(cfg, 1)
	defer p.Close()
	if _, _, err := p.dialOne(); err == nil {
		t.Fatal("dialOne with empty server list must fail")
	} else if !strings.Contains(err.Error(), "no servers configured") {
		t.Fatalf("error = %v, want 'no servers configured'", err)
	}
}

// L-23：Pool.Close 等待 refill 设 35 秒时限（超时后不再等，直接关池）。
func TestPoolCloseTimeout(t *testing.T) {
	old := poolCloseWaitTimeout
	poolCloseWaitTimeout = 50 * time.Millisecond
	defer func() { poolCloseWaitTimeout = old }()
	// refillDone 永不关闭的池：Close 必须在时限内返回，而不是无限等。
	p := &Pool{stop: make(chan struct{}), refillDone: make(chan struct{})}
	start := time.Now()
	p.Close()
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("Pool.Close took %v, must time out quickly", d)
	}
	select {
	case <-p.refillDone:
		t.Fatal("refillDone must still be open (timeout path)")
	default:
	}
}

// M-24：TunnelConn.Close 与 MuxConn.closeAll 清零两把会话密钥后再关连接。
func TestCloseZeroesSessionKeys(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	k1 := bytes.Repeat([]byte{0xAA}, 32)
	k2 := bytes.Repeat([]byte{0xBB}, 32)
	tc := &TunnelConn{conn: c1, br: bufio.NewReader(c1), keyC2S: k1, keyS2C: k2}
	if err := tc.Close(); err != nil {
		t.Fatal(err)
	}
	for i, b := range k1 {
		if b != 0 {
			t.Fatalf("keyC2S[%d] = %x after Close, want 0", i, b)
		}
	}
	for i, b := range k2 {
		if b != 0 {
			t.Fatalf("keyS2C[%d] = %x after Close, want 0", i, b)
		}
	}
	// MuxConn.closeAll 同样清零（经 tc.Close）。
	c3, c4 := net.Pipe()
	defer c3.Close()
	defer c4.Close()
	k3 := bytes.Repeat([]byte{0xCC}, 32)
	k4 := bytes.Repeat([]byte{0xDD}, 32)
	tc2 := &TunnelConn{conn: c3, br: bufio.NewReader(c3), keyC2S: k3, keyS2C: k4}
	mc := &MuxConn{tc: tc2, streams: make(map[uint32]*Stream), done: make(chan struct{})}
	mc.closeAll()
	for i, b := range k3 {
		if b != 0 {
			t.Fatalf("mux keyC2S[%d] = %x after closeAll, want 0", i, b)
		}
	}
	for i, b := range k4 {
		if b != 0 {
			t.Fatalf("mux keyS2C[%d] = %x after closeAll, want 0", i, b)
		}
	}
}

// M-21：Stream 补 LocalAddr/RemoteAddr（透传底层 MuxConn.tc.conn 的地址）。
func TestStreamAddrs(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	acceptCh := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			acceptCh <- c
		}
	}()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	serverSide := <-acceptCh
	defer serverSide.Close()
	tc := &TunnelConn{conn: c, br: bufio.NewReader(c), keyC2S: make([]byte, 32), keyS2C: make([]byte, 32)}
	mc := &MuxConn{tc: tc, streams: make(map[uint32]*Stream), done: make(chan struct{})}
	s := &Stream{mc: mc, id: 1, recv: make(chan []byte, 1), openDone: make(chan error, 1), done: make(chan struct{})}
	if s.LocalAddr() == nil || s.LocalAddr().String() != c.LocalAddr().String() {
		t.Fatalf("LocalAddr = %v, want %v", s.LocalAddr(), c.LocalAddr())
	}
	if s.RemoteAddr() == nil || s.RemoteAddr().String() != c.RemoteAddr().String() {
		t.Fatalf("RemoteAddr = %v, want %v", s.RemoteAddr(), c.RemoteAddr())
	}
	// 底层为空时返回 nil，不 panic。
	empty := &Stream{}
	if empty.LocalAddr() != nil || empty.RemoteAddr() != nil {
		t.Fatal("addrs of a stream without conn must be nil")
	}
}

// M-32：SetDeadline 每次设新 deadline 前先停掉旧 timer；零值 deadline 明确停掉已有 timer。
func TestSetDeadlineReplacesTimer(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	tc := &TunnelConn{conn: c1, br: bufio.NewReader(c1), keyC2S: make([]byte, 32), keyS2C: make([]byte, 32)}
	mc := &MuxConn{tc: tc, streams: make(map[uint32]*Stream), done: make(chan struct{})}
	newStream := func(id uint32) *Stream {
		s := &Stream{mc: mc, id: id, recv: make(chan []byte, 4), openDone: make(chan error, 1), done: make(chan struct{})}
		mc.streams[id] = s
		return s
	}
	// 旧 timer 被新 deadline 替换：50ms 的 timer 被 10s 的覆盖，150ms 后流还活着。
	s := newStream(1)
	if err := s.SetDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if err := s.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(150 * time.Millisecond)
	if s.closed.Load() {
		t.Fatal("stream must not fail after its old timer was replaced")
	}
	// 零值 deadline 停掉已有 timer：timer 字段须为空，流不再因它失败。
	if err := s.SetDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	s.dlMu.Lock()
	hasTimer := s.timer != nil
	s.dlMu.Unlock()
	if hasTimer {
		t.Fatal("zero deadline must stop the timer")
	}
	time.Sleep(100 * time.Millisecond)
	if s.closed.Load() {
		t.Fatal("stream must not fail after zero deadline cleared the timer")
	}
	s.fail(nil)
	// 已过期的 deadline 立即 fail。
	s2 := newStream(2)
	if err := s2.SetDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	if !s2.closed.Load() {
		t.Fatal("past deadline must fail the stream immediately")
	}
}

// M-20：写路径检查 deadline——已过期的 deadline 下 Write 直接失败，不写出。
func TestStreamWriteChecksDeadline(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	tc := &TunnelConn{conn: c1, br: bufio.NewReader(c1), keyC2S: make([]byte, 32), keyS2C: make([]byte, 32)}
	mc := &MuxConn{tc: tc, streams: make(map[uint32]*Stream), done: make(chan struct{})}
	s := &Stream{mc: mc, id: 1, recv: make(chan []byte, 4), openDone: make(chan error, 1), done: make(chan struct{})}
	mc.streams[1] = s
	if err := s.SetDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Write([]byte("hello")); err == nil {
		t.Fatal("Write with expired deadline must fail")
	}
	if !s.closed.Load() {
		t.Fatal("stream must be failed after deadline write")
	}
}

// M-4：mux writeFrame 写时限——对端不读时写超时，连接被标记死亡。
func TestMuxWriteFrameTimeoutMarksDead(t *testing.T) {
	old := muxWriteTimeout
	muxWriteTimeout = 100 * time.Millisecond
	defer func() { muxWriteTimeout = old }()
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	key := bytes.Repeat([]byte{0x11}, 32)
	tc := &TunnelConn{conn: c1, br: bufio.NewReader(c1), keyC2S: key, keyS2C: key}
	mc := &MuxConn{tc: tc, proto: 3, streams: make(map[uint32]*Stream), done: make(chan struct{})}
	// c2 没人读：WriteAll 会堵到写时限。
	err := mc.writeFrame(FramePing, 0, nil)
	if err == nil {
		t.Fatal("write to an unread pipe must time out")
	}
	if !mc.isDead() {
		t.Fatal("conn must be marked dead after write timeout")
	}
}

// M-29：readLoop 的 recv 投递超时后 fail 本流并发 RESET，不拖住整条连接。
func TestReadLoopSlowReaderReset(t *testing.T) {
	old := recvDeliverTimeout
	recvDeliverTimeout = 100 * time.Millisecond
	defer func() { recvDeliverTimeout = old }()
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	key := bytes.Repeat([]byte{0x22}, 32)
	tc := &TunnelConn{conn: c1, br: bufio.NewReader(c1), keyC2S: key, keyS2C: key}
	mc := &MuxConn{tc: tc, proto: 3, streams: make(map[uint32]*Stream), done: make(chan struct{})}
	s := &Stream{mc: mc, id: 1, recv: make(chan []byte, 1), openDone: make(chan error, 1), done: make(chan struct{})}
	mc.streams[1] = s
	go mc.readLoop()
	defer mc.closeAll()
	// 服务端连发 3 帧 DATA：第一帧进缓冲，第二帧投递超时 → 流被 fail。
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 3; i++ {
			fr, _ := BuildDataFrame(key, BuildMuxPayload(FrameData, 1, []byte("x")))
			if _, err := c2.Write(fr); err != nil {
				return
			}
		}
		// 读掉客户端发来的 RESET（避免 writeFrame 堵住），再退出。
		_ = c2.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 4096)
		_, _ = c2.Read(buf)
	}()
	select {
	case <-s.done:
	case <-time.After(5 * time.Second):
		t.Fatal("slow-reader stream was not failed in time")
	}
	if mc.streamCount() != 0 {
		t.Fatalf("streamCount after slow-reader fail = %d, want 0", mc.streamCount())
	}
	<-done
}

// M-25/M-26：回落 v2、置位 v2only、10 分钟后重回 mux 时各记一条明确日志。
func TestV2FallbackLogs(t *testing.T) {
	buf, restore := captureLog(t)
	defer restore()
	cfg, err := LoadConfig(writeV47Config(t, v47BaseYAML))
	if err != nil {
		t.Fatal(err)
	}
	pool := cfg.Pool()
	defer pool.Close()
	pool.markV2Only(nil)
	if !strings.Contains(buf.String(), "falling back to v2") || !strings.Contains(buf.String(), "node1") {
		t.Fatalf("markV2Only log = %q, want fallback + node name", buf.String())
	}
	if !pool.isV2Only() {
		t.Fatal("pool must be v2only right after mark")
	}
	pool.mu.Lock()
	pool.v2since = time.Now().Add(-11 * time.Minute)
	pool.mu.Unlock()
	if pool.isV2Only() {
		t.Fatal("v2only must expire after 10 minutes")
	}
	if !strings.Contains(buf.String(), "retrying mux") {
		t.Fatalf("expiry log = %q, want 'retrying mux'", buf.String())
	}
}

// M-26：DialTunnel 跨节点故障转移时记一条日志（含节点名）。
func TestDialTunnelFailoverLogs(t *testing.T) {
	buf, restore := captureLog(t)
	defer restore()
	yaml := "servers:\n" +
		"  - name: a\n" +
		"    host: 127.0.0.1\n" +
		"    port: 59901\n" +
		"    psk_hex: " + testPSKHex + "\n" +
		"  - name: b\n" +
		"    host: 127.0.0.1\n" +
		"    port: 59902\n" +
		"    psk_hex: " + testPSKHex2 + "\n" +
		"active_server: a\n" +
		"socks_listen: 127.0.0.1:10808\n" +
		"dial_timeout_sec: 2\n" +
		"setup_timeout_sec: 3\n" +
		"verify_peer: false\n"
	cfg, err := LoadConfig(writeV47Config(t, yaml))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DialTunnel(cfg, "example.com", 443); err == nil {
		t.Fatal("expected a dial error, got nil")
	}
	if !strings.Contains(buf.String(), "trying next node") || !strings.Contains(buf.String(), "node a") || !strings.Contains(buf.String(), "node b") {
		t.Fatalf("failover log = %q, want 'trying next node' with node names", buf.String())
	}
}

// M-7：OPEN-ACK 等得久（目标拨号慢）时记一条含目标与耗时的日志。
func TestOpenStreamSlowLog(t *testing.T) {
	oldThreshold := slowOpenLogThreshold
	slowOpenLogThreshold = 50 * time.Millisecond
	defer func() { slowOpenLogThreshold = oldThreshold }()
	buf, restore := captureLog(t)
	defer restore()

	pskHex := testPSKHex
	cert := testSelfSignedCert(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	psk, _ := hex.DecodeString(pskHex)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				br := bufio.NewReader(c)
				_, body, err := readRawFrame(br)
				if err != nil {
					return
				}
				keyIDLen := int(body[0])
				salt := body[1+keyIDLen : 1+keyIDLen+16]
				nonce := body[1+keyIDLen+16 : 1+keyIDLen+40]
				ct := body[1+keyIDLen+40:]
				authKey := deriveAuthKey(psk, salt)
				pt, err := aeadDecrypt(authKey, nonce, ct)
				if err != nil {
					return
				}
				var a authData
				if err := json.Unmarshal(pt, &a); err != nil {
					return
				}
				cPub, err := base64.StdEncoding.DecodeString(a.ECDH)
				if err != nil {
					return
				}
				sPriv, sPub, err := generateECDHKeypair()
				if err != nil {
					return
				}
				shared, err := ecdhShared(sPriv, cPub)
				if err != nil {
					return
				}
				c2s, s2c := deriveSessionKeys(shared, psk, salt)
				ready, _ := json.Marshal(readyData{T: "ready", ECDH: base64.StdEncoding.EncodeToString(sPub), Proto: 3})
				fr, _ := BuildDataFrame(authKey, ready)
				if _, err := c.Write(fr); err != nil {
					return
				}
				for {
					payload, err := ReadDataFrame(br, c2s)
					if err != nil {
						return
					}
					typ, id, _, err := ParseMuxPayload(payload)
					if err != nil {
						return
					}
					if typ == FrameOpen {
						// 模拟慢目标：300ms 后才回 OPEN-ACK。
						time.Sleep(300 * time.Millisecond)
						fr, _ := BuildDataFrame(s2c, BuildMuxPayload(FrameOpenAck, id, nil))
						if _, err := c.Write(fr); err != nil {
							return
						}
					}
				}
			}(c)
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	cfg := fakeConfig(t, pskHex, port)
	servers := cfg.ServersSnapshot()
	mc, _, err := dialMuxServerProto(cfg, servers[0], 4)
	if err != nil {
		t.Fatalf("dialMuxServerProto: %v", err)
	}
	defer mc.Close()
	s, err := mc.openStream("slow.example.com", 443)
	if err != nil {
		t.Fatalf("openStream: %v", err)
	}
	defer s.Close()
	// Batch 4：日志不再记目标 host（浏览历史），只记匿名标签 + slow。
	if strings.Contains(buf.String(), "slow.example.com") {
		t.Fatalf("slow-open log leaks target host: %q", buf.String())
	}
	if !strings.Contains(buf.String(), TargetTag("slow.example.com", 443)) || !strings.Contains(buf.String(), "slow") {
		t.Fatalf("slow-open log = %q, want anonymized target tag + slow", buf.String())
	}
}

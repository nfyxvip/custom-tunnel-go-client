// 回落硬化测试：
//   - 单连接回落认证必须发 proto=0（纯 v2），不能发 proto=4——未升级
//     服务端把 proto=4 无条件当复用连接，首帧必坏、重试成风暴；
//   - 扩容瞬时失败（EOF 被包装成 ErrMuxNotSupported）时池里还有健康
//     连接就不能置 v2only，否则 10 分钟全部流绕开健康池子回落；
//   - 每次回落都记一条带 reason 的日志，置 v2only 记底层错误。
package tunnel

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// syncBuffer 线程安全的日志捕获缓冲（后台 refill/readLoop 可能并发记日志，
// captureLog 的裸 bytes.Buffer 在 -race 下不安全）。
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func captureLogSync(t *testing.T) (*syncBuffer, func()) {
	t.Helper()
	buf := &syncBuffer{}
	old := log.Writer()
	log.SetOutput(buf)
	return buf, func() { log.SetOutput(old) }
}

// serveCaptureSingleConn 假服务端单连接模式：解密认证并把 authData 送进
// captured，READY 按 readyProto 回（4 时回显 salt/key_id），之后按纯 v2
// 帧回显。用来断言回落认证的 proto 与帧格式。
func serveCaptureSingleConn(conn net.Conn, psk []byte, readyProto int, captured chan<- authData) {
	defer conn.Close()
	br := bufio.NewReader(conn)
	_, body, err := readRawFrame(br)
	if err != nil || len(body) < 1 {
		return
	}
	keyIDLen := int(body[0])
	if len(body) < 1+keyIDLen+40 {
		return
	}
	keyID := string(body[1 : 1+keyIDLen])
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
	captured <- a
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
	ready := readyData{T: "ready", ECDH: base64.StdEncoding.EncodeToString(sPub), Proto: readyProto}
	if readyProto == 4 {
		ready.Salt = base64.StdEncoding.EncodeToString(salt)
		ready.KeyID = keyID
	}
	readyPt, _ := json.Marshal(ready)
	fr, err := BuildDataFrame(authKey, readyPt)
	if err != nil {
		return
	}
	if _, err := conn.Write(fr); err != nil {
		return
	}
	for {
		payload, err := ReadDataFrame(br, c2s)
		if err != nil {
			return
		}
		fr, _ := BuildDataFrame(s2c, payload)
		if _, err := conn.Write(fr); err != nil {
			return
		}
	}
}

// 回落认证 proto 必须为 0，且 TunnelConn 恒走 v2 帧——哪怕服务端在
// READY 里声称 proto=4（本端没发 4，不接受单方面升级到 AAD 帧）。
func TestDialTunnelFallbackAuthProtoZero(t *testing.T) {
	for _, readyProto := range []int{0, 4} {
		t.Run(fmt.Sprintf("readyProto%d", readyProto), func(t *testing.T) {
			cert := testSelfSignedCert(t)
			ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { ln.Close() })
			psk, _ := hex.DecodeString(testPSKHex)
			captured := make(chan authData, 1)
			go func() {
				for {
					c, err := ln.Accept()
					if err != nil {
						return
					}
					go serveCaptureSingleConn(c, psk, readyProto, captured)
				}
			}()
			port := ln.Addr().(*net.TCPAddr).Port
			cfg := fakeConfig(t, testPSKHex, port)

			tun, err := DialTunnel(cfg, "example.com", 443)
			if err != nil {
				t.Fatalf("DialTunnel: %v", err)
			}
			defer tun.Close()
			select {
			case a := <-captured:
				if a.Proto != 0 {
					t.Fatalf("fallback auth proto = %d, want 0 (plain v2)", a.Proto)
				}
				if a.Host != "example.com" || a.Port != 443 {
					t.Fatalf("fallback auth target = %s:%d, want example.com:443", a.Host, a.Port)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("server did not capture auth packet")
			}
			if tun.proto != 0 {
				t.Fatalf("TunnelConn.proto = %d, want 0 (v2 frames)", tun.proto)
			}
			if _, err := tun.Write([]byte("hello")); err != nil {
				t.Fatalf("TunnelConn.Write: %v", err)
			}
			buf := make([]byte, 5)
			if _, err := io.ReadFull(tun, buf); err != nil {
				t.Fatalf("read echo: %v", err)
			}
			if string(buf) != "hello" {
				t.Fatalf("echo = %q, want %q", buf, "hello")
			}
		})
	}
}

// noteMuxNotSupported 门控：健康池子时单次/两次瞬时失败不置位、
// 连续达阈值置位、成功清零后重新累计；池空（或只有超龄连接）立即置位。
// 置位与未置位日志都须带底层错误。
func TestNoteMuxNotSupportedGating(t *testing.T) {
	cfg, err := LoadConfigWithServer(writeTestConfig(t, testPSKHex), "")
	if err != nil {
		t.Fatal(err)
	}
	transient := fmt.Errorf("%w: read READY: EOF", ErrMuxNotSupported)

	t.Run("healthy pool needs consecutive failures", func(t *testing.T) {
		buf, restore := captureLogSync(t)
		defer restore()
		p := literalPool(cfg, 2, 2, 4, 5*time.Minute)
		p.mu.Lock()
		p.conns = []*MuxConn{fakeMuxConn(t, time.Now())}
		p.mu.Unlock()
		if p.pick() == nil {
			t.Fatal("setup: pool must have a healthy conn")
		}
		for i := 1; i < v2OnlyMarkFailureThreshold; i++ {
			if p.noteMuxNotSupported(transient) {
				t.Fatalf("failure %d with healthy pool must not mark v2only", i)
			}
			if p.isV2Only() {
				t.Fatalf("pool marked v2only after %d transient failure(s) with healthy conn", i)
			}
		}
		if !strings.Contains(buf.String(), "not marking v2only yet") ||
			!strings.Contains(buf.String(), "read READY: EOF") {
			t.Fatalf("unmarked log must carry reason + underlying error, got %q", buf.String())
		}
		// 拨号成功清零：之后要重新累计满阈值才置位。
		p.resetMuxGrowFailures()
		for i := 1; i < v2OnlyMarkFailureThreshold; i++ {
			if p.noteMuxNotSupported(transient) {
				t.Fatalf("failure %d after reset must not mark v2only", i)
			}
		}
		if !p.noteMuxNotSupported(transient) {
			t.Fatal("consecutive failures reaching threshold must mark v2only even with healthy conn")
		}
		if !p.isV2Only() {
			t.Fatal("pool must be v2only after threshold reached")
		}
		if !strings.Contains(buf.String(), "falling back to v2") ||
			!strings.Contains(buf.String(), "read READY: EOF") {
			t.Fatalf("mark log must carry fallback + underlying error, got %q", buf.String())
		}
	})

	t.Run("no healthy conn marks immediately", func(t *testing.T) {
		buf, restore := captureLogSync(t)
		defer restore()
		p := literalPool(cfg, 2, 2, 4, 5*time.Minute)
		if p.pick() != nil {
			t.Fatal("setup: empty pool pick must be nil")
		}
		if !p.noteMuxNotSupported(transient) {
			t.Fatal("first failure with no healthy conn must mark v2only (genuine old server)")
		}
		if !p.isV2Only() {
			t.Fatal("pool must be v2only after immediate mark")
		}
		if !strings.Contains(buf.String(), "healthy conns=0") ||
			!strings.Contains(buf.String(), "read READY: EOF") {
			t.Fatalf("mark log must carry healthy count + underlying error, got %q", buf.String())
		}
	})

	t.Run("only over-age conn marks immediately", func(t *testing.T) {
		p := literalPool(cfg, 2, 2, 4, 5*time.Minute)
		p.mu.Lock()
		p.conns = []*MuxConn{fakeMuxConn(t, time.Now().Add(-10*time.Minute))}
		p.mu.Unlock()
		if p.pick() != nil {
			t.Fatal("setup: over-age conn must not be pickable")
		}
		if !p.noteMuxNotSupported(transient) {
			t.Fatal("failure with only over-age conn (pick==nil) must mark v2only")
		}
	})
}

// 集成：池里有健康复用连接、扩容撞上瞬时 EOF（模拟单 IP 上限）时，
// 本条流回落 v2（reason=grow-error、认证 proto=0），但不置 v2only，
// 下一条流继续走健康池子。
func TestDialStreamTransientGrowFailureKeepsHealthyPool(t *testing.T) {
	cert := testSelfSignedCert(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	psk, _ := hex.DecodeString(testPSKHex)
	var muxAttempts atomic.Int32
	var fallbackAuthProto atomic.Int32
	fallbackAuthProto.Store(-1)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serveTransientGrowStub(c, psk, &muxAttempts, &fallbackAuthProto)
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	cfg, err := LoadConfigWithServer(writeTestConfigPool(t, testPSKHex, port, 2, 2, 4, 300), "")
	if err != nil {
		t.Fatal(err)
	}
	pool := cfg.Pool()
	defer pool.Close()

	buf, restore := captureLogSync(t)
	defer restore()

	// v4.27 池预热：等预热拨号落定（第一条成功、第二条被断），
	// 池里留一条健康连接后再走原流程。
	deadline := time.Now().Add(5 * time.Second)
	for {
		pool.growMu.Lock()
		inFlight := pool.growInFlight
		pool.growMu.Unlock()
		if inFlight == 0 && pool.pick() != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("pool prewarm did not settle")
		}
		time.Sleep(10 * time.Millisecond)
	}
	// 预热第二条失败留下的退避清掉，让 s2 的扩容真拨号失败。
	pool.mu.Lock()
	pool.refillFailures = 0
	pool.refillRetryAt = time.Time{}
	pool.muxGrowFailures = 0
	pool.mu.Unlock()
	// 第一条流：走预热建好的复用连接。
	s1, err := DialStream(cfg, "example.com", 443)
	if err != nil {
		t.Fatalf("DialStream #1: %v", err)
	}
	defer s1.Close()
	if _, ok := s1.(*Stream); !ok {
		t.Fatalf("stream #1 type = %T, want *Stream (mux)", s1)
	}
	mc := pool.pick()
	if mc == nil {
		t.Fatal("pool must have a healthy conn after first stream")
	}
	// 把健康连接的流槽位填满，迫使下一条流走扩容分支。
	mc.mu.Lock()
	for len(mc.streams) < MaxStreamsPerConn {
		id := uint32(10000 + len(mc.streams))
		mc.streams[id] = &Stream{mc: mc, id: id, openDone: make(chan error, 1), done: make(chan struct{})}
	}
	mc.mu.Unlock()

	// 第二条流：扩容被服务端直接断开（瞬时 EOF），本条回落 v2，
	// 但不许置 v2only 绕开健康池子。
	s2, err := DialStream(cfg, "example.com", 443)
	if err != nil {
		t.Fatalf("DialStream #2 (fallback): %v", err)
	}
	if _, ok := s2.(*TunnelConn); !ok {
		t.Fatalf("stream #2 type = %T, want *TunnelConn (v2 fallback)", s2)
	}
	if got := fallbackAuthProto.Load(); got != 0 {
		t.Fatalf("fallback auth proto = %d, want 0", got)
	}
	if _, err := s2.Write([]byte("hello")); err != nil {
		t.Fatalf("fallback Write: %v", err)
	}
	echo := make([]byte, 5)
	if _, err := io.ReadFull(s2, echo); err != nil || string(echo) != "hello" {
		t.Fatalf("fallback echo = %q, %v; want hello", echo, err)
	}
	_ = s2.Close()
	if pool.isV2Only() {
		t.Fatal("single transient grow failure with healthy pool must not mark v2only")
	}
	if !strings.Contains(buf.String(), "reason="+fallbackReasonGrowError) ||
		!strings.Contains(buf.String(), "not marking v2only yet") {
		t.Fatalf("log must carry fallback reason=grow-error + not-marking note, got %q", buf.String())
	}

	// 腾出流槽位：下一条流应继续走健康池子，而不是被 v2only 绕开。
	mc.mu.Lock()
	for id := range mc.streams {
		if id >= 10000 {
			delete(mc.streams, id)
		}
	}
	mc.mu.Unlock()
	s3, err := DialStream(cfg, "example.com", 443)
	if err != nil {
		t.Fatalf("DialStream #3: %v", err)
	}
	defer s3.Close()
	if _, ok := s3.(*Stream); !ok {
		t.Fatalf("stream #3 type = %T, want *Stream (healthy pool still used)", s3)
	}
	if pool.isV2Only() {
		t.Fatal("pool must still not be v2only")
	}
}

// serveTransientGrowStub：第一次复用认证正常服务（proto 3 帧），
// 之后的复用认证直接断开（模拟扩容撞单 IP 上限的瞬时 EOF）；
// 带 host 的单连接认证按 v2 回显，并记录其 proto。
func serveTransientGrowStub(conn net.Conn, psk []byte, muxAttempts, fallbackAuthProto *atomic.Int32) {
	defer conn.Close()
	br := bufio.NewReader(conn)
	_, body, err := readRawFrame(br)
	if err != nil || len(body) < 1 {
		return
	}
	keyIDLen := int(body[0])
	if len(body) < 1+keyIDLen+40 {
		return
	}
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
	if a.Host == "" && muxAttempts.Add(1) > 1 {
		return // 瞬时拒绝扩容：客户端读 READY 得 EOF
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
	if a.Host != "" {
		fallbackAuthProto.Store(int32(a.Proto))
		ready, _ := json.Marshal(readyData{T: "ready", ECDH: base64.StdEncoding.EncodeToString(sPub)})
		fr, err := BuildDataFrame(authKey, ready)
		if err != nil {
			return
		}
		if _, err := conn.Write(fr); err != nil {
			return
		}
		for {
			payload, err := ReadDataFrame(br, c2s)
			if err != nil {
				return
			}
			fr, _ := BuildDataFrame(s2c, payload)
			if _, err := conn.Write(fr); err != nil {
				return
			}
		}
	}
	ready, _ := json.Marshal(readyData{T: "ready", ECDH: base64.StdEncoding.EncodeToString(sPub), Proto: 3})
	fr, err := BuildDataFrame(authKey, ready)
	if err != nil {
		return
	}
	if _, err := conn.Write(fr); err != nil {
		return
	}
	for {
		payload, err := ReadDataFrame(br, c2s)
		if err != nil {
			return
		}
		typ, id, data, err := ParseMuxPayload(payload)
		if err != nil {
			return
		}
		switch typ {
		case FrameOpen:
			fr, _ := BuildDataFrame(s2c, BuildMuxPayload(FrameOpenAck, id, nil))
			if _, err := conn.Write(fr); err != nil {
				return
			}
		case FrameData:
			fr, _ := BuildDataFrame(s2c, BuildMuxPayload(FrameData, id, data))
			if _, err := conn.Write(fr); err != nil {
				return
			}
		case FramePing:
			fr, _ := BuildDataFrame(s2c, BuildMuxPayload(FramePong, id, nil))
			_, _ = conn.Write(fr)
		case FrameClose:
			// 只关本流，不断连接（池连接须保持健康供后续流复用）。
		}
	}
}

// 回落日志 reason 覆盖：v2only / backoff / pool-full-timeout
// （grow-error 在上面的集成测试里断言）。
func TestDialStreamFallbackReasonLogs(t *testing.T) {
	t.Run("v2only", func(t *testing.T) {
		cfg, err := LoadConfigWithServer(writeTestConfig(t, testPSKHex), "")
		if err != nil {
			t.Fatal(err)
		}
		pool := cfg.Pool()
		defer pool.Close()
		pool.markV2Only(nil)
		buf, restore := captureLogSync(t)
		defer restore()
		if _, err := DialStream(cfg, "example.com", 443); err == nil {
			t.Fatal("expected dial error to refused port")
		}
		if !strings.Contains(buf.String(), "reason="+fallbackReasonV2Only) {
			t.Fatalf("log must carry reason=v2only, got %q", buf.String())
		}
	})

	t.Run("backoff", func(t *testing.T) {
		cfg, err := LoadConfigWithServer(writeTestConfig(t, testPSKHex), "")
		if err != nil {
			t.Fatal(err)
		}
		pool := cfg.Pool()
		defer pool.Close()
		pool.mu.Lock()
		pool.refillFailures = 1
		pool.refillRetryAt = time.Now().Add(time.Minute)
		pool.mu.Unlock()
		buf, restore := captureLogSync(t)
		defer restore()
		if _, err := DialStream(cfg, "example.com", 443); err == nil {
			t.Fatal("expected dial error to refused port")
		}
		if !strings.Contains(buf.String(), "reason="+fallbackReasonBackoff) ||
			!strings.Contains(buf.String(), errPoolRefillBackoff.Error()) {
			t.Fatalf("log must carry reason=backoff + underlying error, got %q", buf.String())
		}
	})

	t.Run("pool-full-timeout", func(t *testing.T) {
		cfg, err := LoadConfigWithServer(writeTestConfigPool(t, testPSKHex, 1, 1, 1, 1, 300), "")
		if err != nil {
			t.Fatal(err)
		}
		pool := cfg.Pool()
		defer pool.Close()
		// 池满员（1/1）且流槽位占满：等空位超时后回落。
		mc := fakeMuxConn(t, time.Now())
		mc.mu.Lock()
		for len(mc.streams) < MaxStreamsPerConn {
			id := uint32(10000 + len(mc.streams))
			mc.streams[id] = &Stream{mc: mc, id: id, openDone: make(chan error, 1), done: make(chan struct{})}
		}
		mc.mu.Unlock()
		pool.mu.Lock()
		pool.conns = []*MuxConn{mc}
		pool.mu.Unlock()
		defer func() {
			pool.mu.Lock()
			pool.conns = nil
			pool.mu.Unlock()
		}()
		oldWait := poolDialWaitTimeout
		poolDialWaitTimeout = 50 * time.Millisecond
		defer func() { poolDialWaitTimeout = oldWait }()

		buf, restore := captureLogSync(t)
		defer restore()
		if _, err := DialStream(cfg, "example.com", 443); err == nil {
			t.Fatal("expected dial error to refused port")
		}
		if !strings.Contains(buf.String(), "reason="+fallbackReasonPoolFullTimeout) {
			t.Fatalf("log must carry reason=pool-full-timeout, got %q", buf.String())
		}
	})
}

// DialStream 孤儿连接泄漏的测试（2026-11-23 CloudCone 占满事件）。
//
// 根因（v4.1，v4.5 同样存在）：池里连接死光后，DialStream 现拨一条新连接，
// 但池里仍占着死连接、按数量算“满”，新连接进不了池；它只服务一条流，
// 流结束后没有任何人关闭它——它的 pingLoop 每 60 秒发 PING，服务端永不
// 回收，永久占一个 max_conns 名额。手机网络闪断频繁（射频休眠、换基站、
// CGNAT 掐 TCP），每次池死事件都在 refill 补池前的几秒窗口里漏出若干条，
// 2026-11-22 一部手机 3 小时漏了约 75 条，占满 CloudCone 的 85 个名额。
//
// 修复：DialStream 入池前先清死连接再算名额；实在进不了池的连接用
// ownedStream 包起来，流关闭时连同连接一起关闭。
package tunnel

import (
	"bufio"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func writeOrphanTestConfig(t *testing.T, pskHex string, port int) string {
	t.Helper()
	// 池固定 2 条（min=max=size=2，关掉自适应干扰），关掉轮换。
	yaml := "servers:\n" +
		"  - name: node1\n" +
		"    host: 127.0.0.1\n" +
		"    port: " + itoa(port) + "\n" +
		"    psk_hex: " + pskHex + "\n" +
		"    key_id: main\n" +
		"active_server: node1\n" +
		"socks_listen: 127.0.0.1:10808\n" +
		"http_listen: 127.0.0.1:10809\n" +
		"default_action: proxy\n" +
		"verify_peer: false\n" +
		"dial_timeout_sec: 5\n" +
		"setup_timeout_sec: 5\n" +
		"pool_size: 2\n" +
		"pool_min_size: 2\n" +
		"pool_max_size: 2\n" +
		"pool_max_age_sec: 0\n"
	p := filepath.Join(t.TempDir(), "client.yaml")
	if err := os.WriteFile(p, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// healthyConns 读健康连接数（healthyCountLocked 要求调用方持 p.mu）。
func healthyConns(pool *Pool) int {
	pool.mu.Lock()
	defer pool.mu.Unlock()
	return pool.healthyCountLocked()
}

// serveStubV3KeepAlive 与 serveStubV3 相同，但流 CLOSE 时不断开整个连接
// （真实服务端只关流、不关连接；旧桩在 CLOSE 时 return，会把池连接也
// 杀掉，测不出“流关后连接留在池里”）。
func serveStubV3KeepAlive(t *testing.T, conn net.Conn, psk []byte) {
	t.Helper()
	defer conn.Close()
	br := bufio.NewReader(conn)
	var lenBuf [2]byte
	if _, err := io.ReadFull(br, lenBuf[:]); err != nil {
		return
	}
	body := make([]byte, int(binary.BigEndian.Uint16(lenBuf[:])))
	if _, err := io.ReadFull(br, body); err != nil {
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
		case FrameClose:
			// 只关流，不断连接。
		case FramePing:
			fr, _ := BuildDataFrame(s2c, BuildMuxPayload(FramePong, id, nil))
			_, _ = conn.Write(fr)
		}
	}
}

// TestDialStreamDeadPoolNoOrphan：池死光后下一条流新拨的连接必须进池，
// 流关后连接留在池里，第三条流必须复用它、不再拨新连接。
// （旧代码：新连接进不了池，之后每条流都现拨一条孤儿，服务端连接数一直涨。）
func TestDialStreamDeadPoolNoOrphan(t *testing.T) {
	cert := testSelfSignedCert(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	pskHex := strings.Repeat("cd", 32)
	psk, _ := hex.DecodeString(pskHex)
	var accepted atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			go serveStubV3KeepAlive(t, c, psk)
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	cfg, err := LoadConfigWithServer(writeOrphanTestConfig(t, pskHex, port), "")
	if err != nil {
		t.Fatal(err)
	}
	pool := cfg.Pool()
	defer pool.Close()

	// 第一条流现拨一条连接进池，再同步补满到 2 条。
	// （后台 refill 每 5 秒才跑，测试全程不到 1 秒，不会中途插手。）
	s1, err := DialStream(cfg, "example.com", 443)
	if err != nil {
		t.Fatalf("DialStream #1: %v", err)
	}
	pool.refill()
	if n := healthyConns(pool); n != 2 {
		t.Fatalf("healthy conns after refill = %d, want 2", n)
	}
	if accepted.Load() != 2 {
		t.Fatalf("accepted conns = %d, want 2", accepted.Load())
	}

	// 模拟手机网络闪断：池里两条连接同时死掉。
	pool.mu.Lock()
	dead := append([]*MuxConn(nil), pool.conns...)
	pool.mu.Unlock()
	for _, mc := range dead {
		_ = mc.Close()
	}
	_ = s1.Close() // 流挂在已死的连接上，关掉无害

	// 下一条流：新拨的连接必须进池（先清死连接再算名额）。
	s2, err := DialStream(cfg, "example.com", 443)
	if err != nil {
		t.Fatalf("DialStream #2: %v", err)
	}
	if n := healthyConns(pool); n < 1 {
		t.Fatalf("after dead-pool redial, healthy conns = %d, want >= 1 (fresh conn must join the pool)", n)
	}
	st2, ok := s2.(*Stream)
	if !ok {
		t.Fatalf("pooled stream must be *Stream, got %T (orphan leak: fresh conn not pooled)", s2)
	}
	pool.mu.Lock()
	inPool := false
	for _, mc := range pool.conns {
		if mc == st2.mc {
			inPool = true
		}
	}
	pool.mu.Unlock()
	if !inPool {
		t.Fatal("stream #2 conn is not in the pool (orphan leak)")
	}
	_ = s2.Close()
	// 流关掉后连接必须还留在池里（不是用完即弃的孤儿）。
	if n := healthyConns(pool); n < 1 {
		t.Fatalf("after stream #2 close, healthy conns = %d, want >= 1", n)
	}

	// 第三条流必须复用池里的连接，不再拨新连接。
	before := accepted.Load()
	s3, err := DialStream(cfg, "example.com", 443)
	if err != nil {
		t.Fatalf("DialStream #3: %v", err)
	}
	st3, ok := s3.(*Stream)
	if !ok {
		t.Fatalf("stream #3 must be *Stream, got %T", s3)
	}
	if st3.mc != st2.mc {
		t.Fatal("stream #3 must reuse the pooled conn, not dial a new one")
	}
	if accepted.Load() != before {
		t.Fatalf("stream #3 dialled a new conn (accepted %d -> %d): orphan leak", before, accepted.Load())
	}
	_ = s3.Close()
}

// TestDialStreamOverAgePoolNoOrphan：v4.5 真正的孤儿路径（旧代码必 fail）。
//
// pick() 会跳过超龄连接（createdAt 超过 pool_max_age_sec，即使还没被
// 轮换标记 draining），但 healthyCountLocked() 不看年龄——池里 2 条连接
// 都刚过 300 秒时，pick() 返回 nil，DialStream 现拨一条新连接，而健康
// 数 2 >= size 2，新连接进不了池：旧代码直接返回 *Stream，流结束后连接
// 无人关闭，pingLoop 永远跑下去，服务端永不回收。池连接多在启动时一起
// 建成、一起超龄，每 5 分钟的轮换窗口里活跃浏览会漏出多条；64 流打满时
// 同理（openStream 报 errTooManyStreams 后现拨的连接也进不了池）。
// 修复后：进不了池的连接包成 ownedStream，流关闭时连同连接一起关闭。
func TestDialStreamOverAgePoolNoOrphan(t *testing.T) {
	cert := testSelfSignedCert(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	pskHex := strings.Repeat("cd", 32)
	psk, _ := hex.DecodeString(pskHex)
	var accepted atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			go serveStubV3KeepAlive(t, c, psk)
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	// maxAge 设 60 秒（允许的最小值），测试里直接把 createdAt 拨回过去。
	yaml := "servers:\n" +
		"  - name: node1\n" +
		"    host: 127.0.0.1\n" +
		"    port: " + itoa(port) + "\n" +
		"    psk_hex: " + pskHex + "\n" +
		"    key_id: main\n" +
		"active_server: node1\n" +
		"socks_listen: 127.0.0.1:10808\n" +
		"http_listen: 127.0.0.1:10809\n" +
		"default_action: proxy\n" +
		"verify_peer: false\n" +
		"dial_timeout_sec: 5\n" +
		"setup_timeout_sec: 5\n" +
		"pool_size: 2\n" +
		"pool_min_size: 2\n" +
		"pool_max_size: 2\n" +
		"pool_max_age_sec: 60\n"
	p := filepath.Join(t.TempDir(), "client.yaml")
	if err := os.WriteFile(p, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfigWithServer(p, "")
	if err != nil {
		t.Fatal(err)
	}
	pool := cfg.Pool()
	defer pool.Close()

	// 建满 2 条池连接。
	s0, err := DialStream(cfg, "example.com", 443)
	if err != nil {
		t.Fatalf("DialStream #0: %v", err)
	}
	pool.refill()
	if n := healthyConns(pool); n != 2 {
		t.Fatalf("healthy conns after refill = %d, want 2", n)
	}
	// 模拟两条连接同时超龄（轮换 tick 每 5 秒才跑，测试全程不到 1 秒，
	// 不会中途把它们标成 draining）。
	pool.mu.Lock()
	for _, mc := range pool.conns {
		mc.createdAt = time.Now().Add(-61 * time.Second)
	}
	pool.mu.Unlock()
	if mc := pool.pick(); mc != nil {
		t.Fatal("pick() must skip over-age conns")
	}
	_ = s0.Close()

	// 下一条流只能现拨新连接：旧代码里它进不了池，成孤儿。
	s, err := DialStream(cfg, "example.com", 443)
	if err != nil {
		t.Fatalf("DialStream over-age: %v", err)
	}
	if accepted.Load() != 3 {
		t.Fatalf("accepted conns = %d, want 3 (2 pooled + 1 fresh)", accepted.Load())
	}
	owned, ok := s.(*ownedStream)
	if !ok {
		// 旧代码的症状：返回的是裸 *Stream，流关后连接还活着，成孤儿。
		st := s.(*Stream)
		_ = s.Close()
		if !st.mc.isDead() {
			t.Fatal("orphan leak: fresh conn not pooled and still alive after stream close (must be ownedStream)")
		}
		t.Fatalf("stream must be *ownedStream, got %T", s)
	}
	// 修复后：流关闭时连接一起关闭，不留孤儿。
	mc := owned.mc
	_ = s.Close()
	if !mc.isDead() {
		t.Fatal("ownedStream.Close must close the underlying conn")
	}
}

// TestOwnedStreamClosesConn：没进池的流关闭时，必须连同连接一起关闭。
func TestOwnedStreamClosesConn(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	// 读掉对端发来的帧，避免 Stream.Close() 的写阻塞。
	go func() { _, _ = io.Copy(io.Discard, c2) }()
	tc := &TunnelConn{conn: c1, br: bufio.NewReader(c1), keyC2S: make([]byte, 32), keyS2C: make([]byte, 32)}
	mc := &MuxConn{tc: tc, streams: make(map[uint32]*Stream), done: make(chan struct{})}
	s := &Stream{mc: mc, id: 3, recv: make(chan []byte, 4), openDone: make(chan error, 1), done: make(chan struct{})}
	mc.streams[3] = s
	owned := &ownedStream{Stream: s, mc: mc}
	if err := owned.Close(); err != nil {
		t.Fatalf("ownedStream.Close: %v", err)
	}
	if !mc.isDead() {
		t.Fatal("ownedStream.Close must close the underlying conn")
	}
	if mc.streamCount() != 0 {
		t.Fatalf("streamCount after ownedStream.Close = %d, want 0", mc.streamCount())
	}
	// 幂等：再关一次不 panic。
	_ = owned.Close()
	_ = s.Close()
}

// 坏帧降级（对齐服务端 H-6）、OPEN 重试、池补连接退避、
// 每流接收缓冲 64 帧的测试。
package tunnel

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// pipeMuxConn 造一条 net.Pipe 上的 v4 MuxConn（不跑 pingLoop，
// readLoop 由测试按需启动）。返回的 c2s/s2c 是服务端侧用的密钥副本，
// 与客户端存储的那份不共享底层数组（closeAll 清零不影响服务端）。
func pipeMuxConn(t *testing.T) (*MuxConn, net.Conn, []byte, []byte) {
	t.Helper()
	c1, c2 := net.Pipe()
	c2s := bytes.Repeat([]byte{0x11}, 32)
	s2c := bytes.Repeat([]byte{0x22}, 32)
	tc := &TunnelConn{
		conn: c1, br: bufio.NewReader(c1),
		keyC2S: append([]byte(nil), c2s...),
		keyS2C: append([]byte(nil), s2c...),
		proto:  4,
	}
	mc := &MuxConn{
		tc: tc, proto: 4, serverName: "testnode",
		streams: make(map[uint32]*Stream), done: make(chan struct{}),
		createdAt: time.Now(),
	}
	t.Cleanup(func() {
		mc.Close()
		_ = c2.Close()
	})
	return mc, c2, c2s, s2c
}

// corruptMuxFrameV4 造一个长度合法、密文被改坏的 v4 帧（解密必失败，
// 但帧边界完整，降级路径应只丢弃它）。
func corruptMuxFrameV4(t *testing.T, key []byte, typ byte, id uint32, body []byte) []byte {
	t.Helper()
	fr, err := BuildMuxFrameV4(key, typ, id, body)
	if err != nil {
		t.Fatal(err)
	}
	fr[len(fr)-1] ^= 0xff
	return fr
}

func goodMuxFrameV4(t *testing.T, key []byte, typ byte, id uint32, body []byte) []byte {
	t.Helper()
	fr, err := BuildMuxFrameV4(key, typ, id, body)
	if err != nil {
		t.Fatal(err)
	}
	return fr
}

// writeFramesAsync 在 goroutine 里依次写帧（net.Pipe 无缓冲，写会等读端）。
func writeFramesAsync(conn net.Conn, frames [][]byte) chan error {
	done := make(chan error, 1)
	go func() {
		for _, fr := range frames {
			if _, err := conn.Write(fr); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	return done
}

// 坏帧降级：32 个坏帧不杀连接，好帧清零计数后再来 32 个坏帧仍不杀，
// DATA 照常投递；连续 33 个坏帧才断连接。日志格式与服务端一致。
func TestMuxBadFrameDegradeAndReset(t *testing.T) {
	buf, restore := captureLog(t)
	defer restore()
	mc, c2, _, s2c := pipeMuxConn(t)
	s := &Stream{
		mc: mc, id: 1,
		recv:     make(chan []byte, streamRecvBufferFrames),
		openDone: make(chan error, 1),
		done:     make(chan struct{}),
	}
	mc.streams[1] = s
	go mc.readLoop()

	var frames [][]byte
	for i := 0; i < maxConsecutiveBadFrames; i++ {
		frames = append(frames, corruptMuxFrameV4(t, s2c, FrameData, 1, []byte("x")))
	}
	frames = append(frames, goodMuxFrameV4(t, s2c, FramePong, 0, nil)) // 好帧清零
	for i := 0; i < maxConsecutiveBadFrames; i++ {
		frames = append(frames, corruptMuxFrameV4(t, s2c, FrameData, 1, []byte("x")))
	}
	frames = append(frames, goodMuxFrameV4(t, s2c, FrameData, 1, []byte("alive")))
	writeDone := writeFramesAsync(c2, frames)

	readCh := make(chan string, 1)
	go func() {
		b := make([]byte, 5)
		if _, err := io.ReadFull(s, b); err != nil {
			readCh <- "err: " + err.Error()
			return
		}
		readCh <- string(b)
	}()
	select {
	case got := <-readCh:
		if got != "alive" {
			t.Fatalf("read after bad frames = %q, want %q (bad frames must not kill conn)", got, "alive")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out reading DATA after bad frames")
	}
	if err := <-writeDone; err != nil {
		t.Fatalf("write frames: %v", err)
	}
	if mc.isDead() {
		t.Fatal("conn must survive 32+32 bad frames separated by a good frame")
	}
	if !strings.Contains(buf.String(), "mux testnode: bad frame dropped (consecutive 1):") {
		t.Fatalf("bad frame log missing, got %q", buf.String())
	}

	// 连续 33 个坏帧：超过上限，断连接、流收到 EOF。
	frames = frames[:0]
	for i := 0; i < maxConsecutiveBadFrames+1; i++ {
		frames = append(frames, corruptMuxFrameV4(t, s2c, FrameData, 1, []byte("x")))
	}
	writeDone = writeFramesAsync(c2, frames)
	errCh := make(chan error, 1)
	go func() {
		_, err := s.Read(make([]byte, 1))
		errCh <- err
	}()
	select {
	case err := <-errCh:
		if err != io.EOF {
			t.Fatalf("read after 33 bad frames err = %v, want io.EOF", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("conn did not die after 33 consecutive bad frames")
	}
	if err := <-writeDone; err != nil {
		t.Fatalf("write frames: %v", err)
	}
	if !mc.isDead() {
		t.Fatal("conn must be dead after too many consecutive bad frames")
	}
	if !strings.Contains(buf.String(), "too many consecutive bad frames (33), closing connection") {
		t.Fatalf("too-many-bad-frames log missing, got %q", buf.String())
	}
}

// v2 单连接同样降级：坏帧丢弃、好帧照常读，连续 33 个坏帧才报错。
func TestTunnelConnBadFrameDegrade(t *testing.T) {
	buf, restore := captureLog(t)
	defer restore()
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	s2c := bytes.Repeat([]byte{0x33}, 32)
	tc := &TunnelConn{
		conn: c1, br: bufio.NewReader(c1),
		keyC2S: make([]byte, 32), keyS2C: append([]byte(nil), s2c...),
	}
	badFrame := func() []byte {
		fr, err := BuildDataFrame(s2c, []byte("junk"))
		if err != nil {
			t.Fatal(err)
		}
		fr[len(fr)-1] ^= 0xff
		return fr
	}
	good, err := BuildDataFrame(s2c, []byte("hi"))
	if err != nil {
		t.Fatal(err)
	}
	frames := [][]byte{badFrame(), good}
	for i := 0; i < maxConsecutiveBadFrames+1; i++ {
		frames = append(frames, badFrame())
	}
	writeDone := writeFramesAsync(c2, frames)

	b := make([]byte, 2)
	if _, err := io.ReadFull(tc, b); err != nil {
		t.Fatalf("Read after one bad frame: %v", err)
	}
	if string(b) != "hi" {
		t.Fatalf("Read = %q, want %q", b, "hi")
	}
	if _, err := tc.Read(make([]byte, 1)); !errors.Is(err, errFrameCorrupt) {
		t.Fatalf("Read after 33 bad frames err = %v, want errFrameCorrupt", err)
	}
	if err := <-writeDone; err != nil {
		t.Fatalf("write frames: %v", err)
	}
	if !strings.Contains(buf.String(), "tunnel: bad frame dropped (consecutive 1):") {
		t.Fatalf("bad frame log missing, got %q", buf.String())
	}
	if !strings.Contains(buf.String(), "tunnel: too many consecutive bad frames (33), closing connection") {
		t.Fatalf("too-many-bad-frames log missing, got %q", buf.String())
	}
}

// 哨兵区分：解密失败包 errFrameCorrupt（可丢弃续读），
// 长度非法不包（帧边界已丢，必须断连接）。
func TestFrameCorruptSentinel(t *testing.T) {
	key := bytes.Repeat([]byte{0x44}, 32)

	fr := corruptMuxFrameV4(t, key, FrameData, 1, []byte("x"))
	if _, _, _, err := ReadMuxFrameV4(bytes.NewReader(fr), key); !errors.Is(err, errFrameCorrupt) {
		t.Fatalf("ReadMuxFrameV4 corrupt err = %v, want errFrameCorrupt", err)
	}
	df, err := BuildDataFrame(key, []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	df[len(df)-1] ^= 0xff
	if _, err := ReadDataFrame(bytes.NewReader(df), key); !errors.Is(err, errFrameCorrupt) {
		t.Fatalf("ReadDataFrame corrupt err = %v, want errFrameCorrupt", err)
	}
	v4, err := BuildDataFrameV4(key, []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	v4[len(v4)-1] ^= 0xff
	if _, err := ReadDataFrameV4(bytes.NewReader(v4), key); !errors.Is(err, errFrameCorrupt) {
		t.Fatalf("ReadDataFrameV4 corrupt err = %v, want errFrameCorrupt", err)
	}
	// 长度字段非法（n=1 < minFrameLen）：不是 errFrameCorrupt。
	if _, err := ReadDataFrame(bytes.NewReader([]byte{0, 1, 2, 3}), key); err == nil || errors.Is(err, errFrameCorrupt) {
		t.Fatalf("bad length err = %v, want non-corrupt error", err)
	}
}

type muxEvent struct {
	typ  byte
	id   uint32
	body []byte
}

// OPEN 重试：首个 OPEN 的 ACK 丢失（服务端不回），客户端超时后换新
// 流 ID 重发；旧 ID 的迟到 ACK 被丢弃，旧流收到 RESET 清理，
// 数据只发一次、只回显一次，不留孤儿流。
func TestOpenStreamRetryNewStreamID(t *testing.T) {
	oldRetry, oldTimeout := openAckRetryTimeout, openTimeout
	openAckRetryTimeout = 100 * time.Millisecond
	openTimeout = 5 * time.Second
	defer func() { openAckRetryTimeout, openTimeout = oldRetry, oldTimeout }()
	buf, restore := captureLog(t)
	defer restore()

	mc, c2, c2s, s2c := pipeMuxConn(t)
	go mc.readLoop()

	events := make(chan muxEvent, 16)
	go func() {
		br := bufio.NewReader(c2)
		var firstOpenID uint32
		opens := 0
		for {
			typ, id, body, err := ReadMuxFrameV4(br, c2s)
			if err != nil {
				return
			}
			events <- muxEvent{typ, id, append([]byte(nil), body...)}
			switch typ {
			case FrameOpen:
				opens++
				if opens == 1 {
					firstOpenID = id
					continue // 模拟 OPEN-ACK 丢失：不回 ACK
				}
				// 先补发旧 ID 的迟到 ACK（应被丢弃），再 ACK 新 ID。
				fr, _ := BuildMuxFrameV4(s2c, FrameOpenAck, firstOpenID, nil)
				if _, err := c2.Write(fr); err != nil {
					return
				}
				fr, _ = BuildMuxFrameV4(s2c, FrameOpenAck, id, nil)
				if _, err := c2.Write(fr); err != nil {
					return
				}
			case FrameData:
				fr, _ := BuildMuxFrameV4(s2c, FrameData, id, body)
				if _, err := c2.Write(fr); err != nil {
					return
				}
			case FrameClose:
				return
			}
		}
	}()

	s, err := mc.openStream("example.com", 443)
	if err != nil {
		t.Fatalf("openStream with lost first ACK: %v", err)
	}
	if cap(s.recv) != streamRecvBufferFrames || streamRecvBufferFrames != 32 {
		t.Fatalf("stream recv buffer = %d (const %d), want 32 (v4.45)", cap(s.recv), streamRecvBufferFrames)
	}
	if n := mc.streamCount(); n != 1 {
		t.Fatalf("streamCount after retry = %d, want 1 (no leaked old stream)", n)
	}
	if _, err := s.Write([]byte("hello")); err != nil {
		t.Fatalf("Stream.Write: %v", err)
	}
	b := make([]byte, 5)
	if _, err := io.ReadFull(s, b); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if string(b) != "hello" {
		t.Fatalf("echo = %q, want %q", b, "hello")
	}
	// 数据不应被重复发送/回显。
	time.Sleep(200 * time.Millisecond)
	if n := len(s.recv); n != 0 {
		t.Fatalf("duplicate echo frames queued: %d", n)
	}
	_ = s.Close()

	var opens, resets, datas []uint32
	deadline := time.After(2 * time.Second)
collect:
	for len(opens) < 2 || len(resets) < 1 || len(datas) < 1 {
		select {
		case ev := <-events:
			switch ev.typ {
			case FrameOpen:
				opens = append(opens, ev.id)
			case FrameReset:
				resets = append(resets, ev.id)
			case FrameData:
				datas = append(datas, ev.id)
				if string(ev.body) != "hello" {
					t.Fatalf("DATA body = %q, want %q", ev.body, "hello")
				}
			}
		case <-deadline:
			break collect
		}
	}
	if len(opens) != 2 || opens[0] == opens[1] {
		t.Fatalf("OPEN ids = %v, want 2 distinct ids", opens)
	}
	if s.id != opens[1] {
		t.Fatalf("stream id = %d, want second OPEN id %d", s.id, opens[1])
	}
	if len(resets) != 1 || resets[0] != opens[0] {
		t.Fatalf("RESET ids = %v, want [%d] (old stream cleanup)", resets, opens[0])
	}
	if len(datas) != 1 || datas[0] != s.id {
		t.Fatalf("DATA ids = %v, want [%d] exactly once", datas, s.id)
	}
	if !strings.Contains(buf.String(), "no OPEN-ACK") || !strings.Contains(buf.String(), "retrying with new stream id") {
		t.Fatalf("retry log missing, got %q", buf.String())
	}
}

// OPEN 重试不延长总时限：服务端永不回 ACK 时，尝试次数封顶、
// 总耗时约等于 openTimeout，每次尝试的旧流都被 RESET 清理。
func TestOpenStreamRetryTotalDeadline(t *testing.T) {
	oldRetry, oldTimeout, oldAttempts := openAckRetryTimeout, openTimeout, openMaxAttempts
	openAckRetryTimeout = 100 * time.Millisecond
	openTimeout = 450 * time.Millisecond
	openMaxAttempts = 3
	defer func() {
		openAckRetryTimeout, openTimeout, openMaxAttempts = oldRetry, oldTimeout, oldAttempts
	}()

	mc, c2, c2s, _ := pipeMuxConn(t)
	go mc.readLoop()
	events := make(chan muxEvent, 16)
	go func() {
		br := bufio.NewReader(c2)
		for {
			typ, id, body, err := ReadMuxFrameV4(br, c2s)
			if err != nil {
				return
			}
			events <- muxEvent{typ, id, body}
		}
	}()

	start := time.Now()
	_, err := mc.openStream("example.com", 443)
	elapsed := time.Since(start)
	if err == nil || !strings.Contains(err.Error(), "open stream timeout") {
		t.Fatalf("openStream err = %v, want open stream timeout", err)
	}
	if elapsed < 400*time.Millisecond || elapsed > 2*time.Second {
		t.Fatalf("openStream took %v, want ~450ms total deadline", elapsed)
	}
	if n := mc.streamCount(); n != 0 {
		t.Fatalf("streamCount after timeout = %d, want 0", n)
	}

	var opens, resets []uint32
	deadline := time.After(2 * time.Second)
collect:
	for len(opens) < 3 || len(resets) < 3 {
		select {
		case ev := <-events:
			switch ev.typ {
			case FrameOpen:
				opens = append(opens, ev.id)
			case FrameReset:
				resets = append(resets, ev.id)
			}
		case <-deadline:
			break collect
		}
	}
	if len(opens) != 3 {
		t.Fatalf("OPEN attempts = %d, want 3 (cap)", len(opens))
	}
	seen := make(map[uint32]bool)
	for _, id := range opens {
		if seen[id] {
			t.Fatalf("OPEN ids not distinct: %v", opens)
		}
		seen[id] = true
	}
	if len(resets) != 3 {
		t.Fatalf("RESET count = %d, want 3 (every attempt cleaned up)", len(resets))
	}
	for _, id := range resets {
		if !seen[id] {
			t.Fatalf("RESET for unknown id %d, opens %v", id, opens)
		}
	}
}

// 退避时长纯函数：指数翻倍、封顶、±20% 抖动、jitter 钳制。
func TestPoolRefillBackoffDelay(t *testing.T) {
	cases := []struct {
		failures int
		jitter   float64
		want     time.Duration
	}{
		{0, 0.5, 0},
		{1, 0.5, 1 * time.Second},
		{2, 0.5, 2 * time.Second},
		{3, 0.5, 4 * time.Second},
		{4, 0.5, 8 * time.Second},
		{5, 0.5, 16 * time.Second},
		{6, 0.5, 32 * time.Second},
		{7, 0.5, 60 * time.Second},  // 64s 封顶 60s
		{20, 0.5, 60 * time.Second}, // 远超封顶不溢出
		{1, 0, 800 * time.Millisecond},
		{1, 1, 1200 * time.Millisecond},
		{1, -1, 800 * time.Millisecond}, // jitter 钳制
		{1, 2, 1200 * time.Millisecond}, // jitter 钳制
		{7, 1, 72 * time.Second},        // 封顶后再叠抖动
	}
	for _, c := range cases {
		if got := poolRefillBackoffDelay(c.failures, c.jitter); got != c.want {
			t.Errorf("poolRefillBackoffDelay(%d, %v) = %v, want %v", c.failures, c.jitter, got, c.want)
		}
	}
}

// 退避门控与清零：拨号失败后退避期内 growOne 不再拨号；
// 退避过期后可再拨、失败计数继续涨；拨号成功清零。
func TestPoolRefillBackoffGateAndReset(t *testing.T) {
	buf, restore := captureLog(t)
	defer restore()

	// 节点不可达（127.0.0.1:1 拒绝连接）。
	cfg, err := LoadConfigWithServer(writeTestConfig(t, testPSKHex), "")
	if err != nil {
		t.Fatal(err)
	}
	pool := cfg.Pool()
	defer pool.Close()

	// v4.27 池预热会先拨一轮并记退避；等它落定后清零计数，
	// 再按原流程验证退避门。
	deadline := time.Now().Add(5 * time.Second)
	for {
		pool.growMu.Lock()
		inFlight := pool.growInFlight
		pool.growMu.Unlock()
		pool.mu.Lock()
		failures := pool.refillFailures
		pool.mu.Unlock()
		if inFlight == 0 && failures > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("pool prewarm did not settle")
		}
		time.Sleep(10 * time.Millisecond)
	}
	pool.mu.Lock()
	pool.refillFailures = 0
	pool.refillRetryAt = time.Time{}
	pool.mu.Unlock()

	if _, err := pool.growOne(); err == nil || errors.Is(err, errPoolRefillBackoff) {
		t.Fatalf("first growOne err = %v, want real dial error", err)
	}
	if pool.refillBackoffRemaining() <= 0 {
		t.Fatal("backoff must be active after first dial failure")
	}
	if !strings.Contains(buf.String(), "backing off") {
		t.Fatalf("backoff log missing, got %q", buf.String())
	}
	// 退避期内：不拨号，直接报退避。
	if _, err := pool.growOne(); !errors.Is(err, errPoolRefillBackoff) {
		t.Fatalf("growOne during backoff err = %v, want errPoolRefillBackoff", err)
	}
	// 退避过期后可再拨；再次失败计数涨到 2。
	pool.mu.Lock()
	pool.refillRetryAt = time.Now().Add(-time.Second)
	pool.mu.Unlock()
	if _, err := pool.growOne(); err == nil || errors.Is(err, errPoolRefillBackoff) {
		t.Fatalf("growOne after backoff expiry err = %v, want real dial error", err)
	}
	pool.mu.Lock()
	failures := pool.refillFailures
	pool.mu.Unlock()
	if failures != 2 {
		t.Fatalf("refillFailures = %d, want 2", failures)
	}

	// 拨号成功清零退避。
	port := startFakeServer(t, testPSKHex, 4, false)
	cfg2 := fakeConfig(t, testPSKHex, port)
	pool2 := cfg2.Pool()
	defer pool2.Close()
	pool2.mu.Lock()
	pool2.refillFailures = 3
	pool2.refillRetryAt = time.Now().Add(-time.Second) // 已过期，允许拨号
	pool2.mu.Unlock()
	grew, err := pool2.growOne()
	if err != nil || !grew {
		t.Fatalf("growOne to fake server = (%v, %v), want (true, nil)", grew, err)
	}
	pool2.mu.Lock()
	failures = pool2.refillFailures
	pool2.mu.Unlock()
	if failures != 0 {
		t.Fatalf("refillFailures after success = %d, want 0 (reset)", failures)
	}
	if pool2.refillBackoffRemaining() > 0 {
		t.Fatal("backoff must be cleared after successful dial")
	}
}

// 每流接收缓冲 16 帧（v4.44，64->16 降队列驻留）；
// 上行帧大小不变。
func TestStreamRecvBufferFrames(t *testing.T) {
	if streamRecvBufferFrames != 32 {
		t.Fatalf("streamRecvBufferFrames = %d, want 32 (v4.45)", streamRecvBufferFrames)
	}
	// Batch 4：上行帧 32768→16000，与服务端下行同口径落单个 TLS 记录。
	if RelayChunk != 16000 {
		t.Fatalf("RelayChunk = %d, want 16000 (Batch 4 uplink TLS-record fit)", RelayChunk)
	}
	if maxConsecutiveBadFrames != 32 {
		t.Fatalf("maxConsecutiveBadFrames = %d, want 32 (align server H-6)", maxConsecutiveBadFrames)
	}
}

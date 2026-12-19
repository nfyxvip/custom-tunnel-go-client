// 半关闭 pilot 测试（half1 / FrameHalfClose）：协商声明与回授解析、
// CloseWrite 回授/回落、入站半关闭排空尾部后 EOF 且 Write 照常、
// Relay 半关闭传播与旧服务端回落双关。
package tunnel

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net"
	"slices"
	"testing"
	"time"
)

// decodeAuthCaps 服务端视角解密认证包，返回 auth JSON（mux 认证
// host 为空，不能用 parseTestAuthPacket）。
func decodeAuthCaps(t *testing.T, packet []byte) authData {
	t.Helper()
	body := packet[2:]
	keyIDLen := int(body[0])
	off := 1 + keyIDLen
	salt := body[off : off+16]
	nonce := body[off+16 : off+40]
	ct := body[off+40:]
	pt, err := aeadDecrypt(deriveAuthKey(testPSK, salt), nonce, ct)
	if err != nil {
		t.Fatal(err)
	}
	var a authData
	if err := json.Unmarshal(pt, &a); err != nil {
		t.Fatal(err)
	}
	return a
}

// 协商：proto 4 认证恒声明 half1，条带组另加 stripe1+sg；
// proto 3/0 不声明任何 caps（旧服务端/单连接路径不变）。
func TestHalfCloseAuthDeclaration(t *testing.T) {
	packet, _, _, _, err := buildAuthPacketCaps(testPSK, "main", "", 0, 4, "")
	if err != nil {
		t.Fatal(err)
	}
	if a := decodeAuthCaps(t, packet); !slices.Equal(a.Caps, []string{HalfCloseCapV1}) || a.SG != "" {
		t.Fatalf("proto4 caps=%v sg=%q, want [half1] sg empty", a.Caps, a.SG)
	}
	packet, _, _, _, err = buildAuthPacketCaps(testPSK, "main", "", 0, 4, "group-id")
	if err != nil {
		t.Fatal(err)
	}
	if a := decodeAuthCaps(t, packet); !slices.Equal(a.Caps, []string{HalfCloseCapV1, StripeCapV1}) || a.SG != "group-id" {
		t.Fatalf("proto4+stripe caps=%v sg=%q, want [half1 stripe1] sg=group-id", a.Caps, a.SG)
	}
	for _, proto := range []int{0, 3} {
		packet, _, _, _, err = buildAuthPacketCaps(testPSK, "main", "example.com", 443, proto, "group-id")
		if err != nil {
			t.Fatal(err)
		}
		if a := decodeAuthCaps(t, packet); len(a.Caps) != 0 || a.SG != "" {
			t.Fatalf("proto%d caps=%v sg=%q, want none", proto, a.Caps, a.SG)
		}
	}
}

// 协商：READY caps 回授解析——half1+proto4 才授予，旧服务端无
// caps、proto3、未知 cap 一律不授予；与 stripe1 回授互不干扰。
func TestHalfCloseNegotiationParseReady(t *testing.T) {
	const pub = `"ecdh":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="`
	cases := []struct {
		name       string
		payload    string
		wantHalf   bool
		wantStripe bool
	}{
		{"granted", `{"t":"ready",` + pub + `,"proto":4,"caps":["half1"]}`, true, false},
		{"old server", `{"t":"ready",` + pub + `,"proto":4}`, false, false},
		{"proto3 no half", `{"t":"ready",` + pub + `,"proto":3,"caps":["half1"]}`, false, false},
		{"unknown cap", `{"t":"ready",` + pub + `,"proto":4,"caps":["half2"]}`, false, false},
		{"half+stripe", `{"t":"ready",` + pub + `,"proto":4,"caps":["half1","stripe1"],"sw":4,"swin":4194304,"swin_up":2097152}`, true, true},
		{"stripe only", `{"t":"ready",` + pub + `,"proto":4,"caps":["stripe1"],"sw":4,"swin":4194304,"swin_up":2097152}`, false, true},
	}
	for _, tc := range cases {
		_, _, _, _, grant, halfCap, _, err := parseReadyFullVer([]byte(tc.payload))
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if halfCap != tc.wantHalf {
			t.Fatalf("%s: halfCap=%v, want %v", tc.name, halfCap, tc.wantHalf)
		}
		if (grant != nil) != tc.wantStripe {
			t.Fatalf("%s: stripe grant=%v, want %v", tc.name, grant != nil, tc.wantStripe)
		}
	}
}

type halfFrame struct {
	typ  byte
	id   uint32
	body []byte
}

// newHalfTestStream 手工构造一条 proto 4 流：底层 net.Pipe，
// 对端 goroutine 解密收集客户端发出的帧；返回流、帧通道、
// 对端连接与 s2c 密钥（注入入站帧用）。
func newHalfTestStream(t *testing.T, halfCap bool) (*Stream, chan halfFrame, net.Conn, []byte) {
	t.Helper()
	c1, c2 := net.Pipe()
	c2sKey := bytes.Repeat([]byte{0x07}, 32)
	s2cKey := bytes.Repeat([]byte{0x09}, 32)
	tc := &TunnelConn{conn: c1, br: bufio.NewReader(c1), keyC2S: c2sKey, keyS2C: s2cKey}
	mc := &MuxConn{
		tc: tc, proto: 4, halfCap: halfCap,
		streams: make(map[uint32]*Stream), done: make(chan struct{}),
	}
	s := &Stream{
		mc: mc, id: 5,
		recv:     make(chan []byte, 64),
		openDone: make(chan error, 1),
		done:     make(chan struct{}),
		readDone: make(chan struct{}),
	}
	mc.streams[s.id] = s
	s.touchActivity()
	frames := make(chan halfFrame, 16)
	go func() {
		codec, err := newFrameCodec(c2sKey)
		if err != nil {
			return
		}
		br := bufio.NewReader(c2)
		for {
			typ, id, body, err := codec.readMuxV4(br)
			if err != nil {
				return
			}
			frames <- halfFrame{typ: typ, id: id, body: body}
		}
	}()
	t.Cleanup(func() {
		_ = mc.Close()
		_ = c2.Close()
	})
	return s, frames, c2, s2cKey
}

func nextHalfFrame(t *testing.T, frames chan halfFrame) halfFrame {
	t.Helper()
	select {
	case fr := <-frames:
		return fr
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for frame")
		return halfFrame{}
	}
}

// 回授连接：CloseWrite 只发一帧 HalfClose（排在已发 DATA 之后），
// 此后 Write 失败，Read 照常，流不摘表；Close 仍发 CLOSE 收尾。
func TestStreamCloseWriteGranted(t *testing.T) {
	s, frames, _, _ := newHalfTestStream(t, true)
	if _, err := s.Write([]byte("request")); err != nil {
		t.Fatal(err)
	}
	if fr := nextHalfFrame(t, frames); fr.typ != FrameData || string(fr.body) != "request" {
		t.Fatalf("frame = %#x %q, want DATA request", fr.typ, fr.body)
	}
	if err := s.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if fr := nextHalfFrame(t, frames); fr.typ != FrameHalfClose || fr.id != s.id || len(fr.body) != 0 {
		t.Fatalf("frame = %#x id=%d body=%q, want HalfClose", fr.typ, fr.id, fr.body)
	}
	if err := s.CloseWrite(); err != nil {
		t.Fatalf("second CloseWrite must be no-op, got %v", err)
	}
	if _, err := s.Write([]byte("late")); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("Write after CloseWrite err=%v, want ErrClosedPipe", err)
	}
	if s.closed.Load() || s.mc.streamCount() != 1 {
		t.Fatal("stream must stay open and registered after CloseWrite")
	}
	// Read 照常收尾部数据。
	s.recv <- []byte("response")
	buf := make([]byte, 8)
	if _, err := io.ReadFull(s, buf); err != nil || string(buf) != "response" {
		t.Fatalf("Read after CloseWrite = %q, %v", buf, err)
	}
	// Close 收尾：紧跟的下一帧是 CLOSE，证明 HalfClose 只发了一帧。
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if fr := nextHalfFrame(t, frames); fr.typ != FrameClose {
		t.Fatalf("frame after Close = %#x, want CLOSE (HalfClose sent more than once?)", fr.typ)
	}
}

// 未回授（旧服务端）：CloseWrite 回落整流 Close，永不发 HalfClose。
func TestStreamCloseWriteFallbackOldServer(t *testing.T) {
	s, frames, _, _ := newHalfTestStream(t, false)
	if err := s.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if fr := nextHalfFrame(t, frames); fr.typ != FrameClose {
		t.Fatalf("frame = %#x, want CLOSE fallback (never HalfClose to old server)", fr.typ)
	}
	if !s.closed.Load() || s.mc.streamCount() != 0 {
		t.Fatal("fallback CloseWrite must fully close and unregister the stream")
	}
	select {
	case <-s.done:
	default:
		t.Fatal("stream done must be closed after fallback CloseWrite")
	}
}

// 条带流保持旧行为：即使连接已回授 half1，CloseWrite 也整流
// 关闭（走条带 clientClose 发 CLOSE），不发 HalfClose。
func TestStreamCloseWriteStripeFallback(t *testing.T) {
	s, frames, _, _ := newHalfTestStream(t, true)
	sess := &stripeSession{
		stream: s,
		notify: make(chan struct{}),
		members: map[*MuxConn]*stripeMember{
			s.mc: {mc: s.mc, id: s.id},
		},
	}
	s.stripePtr.Store(sess)
	if s.halfCloseSupported() {
		t.Fatal("stripe stream must not report half-close support")
	}
	if err := s.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if fr := nextHalfFrame(t, frames); fr.typ != FrameClose {
		t.Fatalf("frame = %#x, want CLOSE (stripe keeps old behavior)", fr.typ)
	}
	if !s.closed.Load() {
		t.Fatal("stripe CloseWrite fallback must close the stream")
	}
}

// 入站半关闭（经 readLoop 分发）：尾部 DATA 排空后 Read EOF，
// Write 仍可用，流留在表里直到 Close。
func TestStreamIncomingHalfClose(t *testing.T) {
	s, frames, peer, s2cKey := newHalfTestStream(t, true)
	go s.mc.readLoop()

	readAll := make(chan struct {
		data []byte
		err  error
	}, 1)
	go func() {
		data, err := io.ReadAll(s)
		readAll <- struct {
			data []byte
			err  error
		}{data, err}
	}()
	// 服务端：尾部 DATA 后 HalfClose。
	for _, fr := range []struct {
		typ  byte
		body []byte
	}{
		{FrameData, []byte("tail-1")},
		{FrameData, []byte("tail-2")},
		{FrameHalfClose, nil},
	} {
		wire, err := BuildMuxFrameV4(s2cKey, fr.typ, s.id, fr.body)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := peer.Write(wire); err != nil {
			t.Fatal(err)
		}
	}
	select {
	case r := <-readAll:
		if r.err != nil || string(r.data) != "tail-1tail-2" {
			t.Fatalf("ReadAll = %q, %v; want tail drained then EOF", r.data, r.err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Read did not return EOF after incoming HalfClose")
	}
	if s.closed.Load() || s.mc.streamCount() != 1 {
		t.Fatal("stream must stay open and registered after incoming HalfClose")
	}
	// Write 照常。
	if _, err := s.Write([]byte("still-works")); err != nil {
		t.Fatalf("Write after incoming HalfClose: %v", err)
	}
	if fr := nextHalfFrame(t, frames); fr.typ != FrameData || string(fr.body) != "still-works" {
		t.Fatalf("frame = %#x %q, want DATA still-works", fr.typ, fr.body)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if fr := nextHalfFrame(t, frames); fr.typ != FrameClose {
		t.Fatalf("frame after Close = %#x, want CLOSE", fr.typ)
	}
}

// tcpPair 本地应用侧 TCP 对：app 是应用端，relaySide 交给 Relay。
func tcpPair(t *testing.T) (app, relaySide net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	type acceptRes struct {
		c   net.Conn
		err error
	}
	accepted := make(chan acceptRes, 1)
	go func() {
		c, err := ln.Accept()
		accepted <- acceptRes{c, err}
	}()
	app, err = net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	r := <-accepted
	if r.err != nil {
		t.Fatal(r.err)
	}
	t.Cleanup(func() { _ = app.Close() })
	return app, r.c
}

// Relay 半关闭传播：应用 CloseWrite 后只向流发 HalfClose（不双
// 关），尾部响应仍送达应用；对端半关闭后应用见 EOF，Relay 返回。
func TestRelayHalfClosePropagation(t *testing.T) {
	s, frames, _, _ := newHalfTestStream(t, true)
	app, relaySide := tcpPair(t)
	relayDone := make(chan struct{})
	go func() {
		Relay(relaySide, s)
		close(relayDone)
	}()

	if _, err := app.Write([]byte("request")); err != nil {
		t.Fatal(err)
	}
	if err := app.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if fr := nextHalfFrame(t, frames); fr.typ != FrameData || string(fr.body) != "request" {
		t.Fatalf("frame = %#x %q, want DATA request", fr.typ, fr.body)
	}
	if fr := nextHalfFrame(t, frames); fr.typ != FrameHalfClose {
		t.Fatalf("frame = %#x, want HalfClose propagated by Relay", fr.typ)
	}
	if s.closed.Load() {
		t.Fatal("Relay must not close the stream on app EOF when half-close is supported")
	}
	// 尾部响应仍能送达应用，Relay 不提前返回。
	s.recv <- []byte("response")
	buf := make([]byte, 8)
	_ = app.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(app, buf); err != nil || string(buf) != "response" {
		t.Fatalf("app read tail = %q, %v", buf, err)
	}
	select {
	case <-relayDone:
		t.Fatal("Relay returned before the other direction finished")
	case <-time.After(150 * time.Millisecond):
	}
	// 对端半关闭：Relay 向应用传播 CloseWrite，应用见 EOF 后返回。
	s.noteRemoteHalfClose()
	if _, err := app.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("app read after peer half-close err=%v, want EOF", err)
	}
	select {
	case <-relayDone:
	case <-time.After(2 * time.Second):
		t.Fatal("Relay did not return after both directions half-closed")
	}
	if fr := nextHalfFrame(t, frames); fr.typ != FrameClose {
		t.Fatalf("final frame = %#x, want CLOSE cleanup", fr.typ)
	}
}

// Relay 回落：旧服务端未回授时应用 EOF 仍按旧行为双关，
// 不发 HalfClose，Relay 立即返回。
func TestRelayFallbackOldServer(t *testing.T) {
	s, frames, _, _ := newHalfTestStream(t, false)
	app, relaySide := tcpPair(t)
	relayDone := make(chan struct{})
	go func() {
		Relay(relaySide, s)
		close(relayDone)
	}()

	if _, err := app.Write([]byte("request")); err != nil {
		t.Fatal(err)
	}
	if err := app.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if fr := nextHalfFrame(t, frames); fr.typ != FrameData || string(fr.body) != "request" {
		t.Fatalf("frame = %#x %q, want DATA request", fr.typ, fr.body)
	}
	if fr := nextHalfFrame(t, frames); fr.typ != FrameClose {
		t.Fatalf("frame = %#x, want CLOSE (old behavior, never HalfClose)", fr.typ)
	}
	select {
	case <-relayDone:
	case <-time.After(2 * time.Second):
		t.Fatal("Relay did not return after fallback close-both")
	}
	_ = app.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := app.Read(make([]byte, 1)); err == nil {
		t.Fatal("app side must be closed by fallback Relay")
	}
}

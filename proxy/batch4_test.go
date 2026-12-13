package proxy

import (
	"bufio"
	"strings"
	"testing"
)

// Batch 4：hop-by-hop 头剥离（含 Connection 点名头、Upgrade 例外）。
func TestStripHopByHopHeaders(t *testing.T) {
	in := []string{
		"Host: example.com",
		"Connection: keep-alive, X-Custom-Hop",
		"X-Custom-Hop: 1",
		"Keep-Alive: timeout=5",
		"Proxy-Connection: keep-alive",
		"Proxy-Authorization: Basic abc",
		"TE: trailers",
		"Trailer: X-T",
		"Transfer-Encoding: chunked",
		"User-Agent: test",
	}
	out := stripHopByHopHeaders(in)
	joined := strings.Join(out, "\n")
	for _, banned := range []string{"Connection:", "X-Custom-Hop", "Keep-Alive", "Proxy-", "TE:", "Trailer:"} {
		if strings.Contains(joined, banned) {
			t.Fatalf("hop-by-hop header %q not stripped: %v", banned, out)
		}
	}
	// 原始转发不解 chunk：Transfer-Encoding 必须保留。
	if !strings.Contains(joined, "Transfer-Encoding: chunked") ||
		!strings.Contains(joined, "Host: example.com") ||
		!strings.Contains(joined, "User-Agent: test") {
		t.Fatalf("end-to-end headers lost: %v", out)
	}

	// WebSocket 升级：Connection: Upgrade + Upgrade 头成对保留。
	ws := stripHopByHopHeaders([]string{
		"Host: example.com",
		"Connection: Upgrade",
		"Upgrade: websocket",
		"Sec-WebSocket-Key: abc",
	})
	if len(ws) != 4 {
		t.Fatalf("websocket upgrade headers must be kept, got %v", ws)
	}
}

func TestIsValidMethodToken(t *testing.T) {
	for _, m := range []string{"GET", "CONNECT", "PROPFIND", "M-SEARCH"} {
		if !isValidMethodToken(m) {
			t.Fatalf("method %q must be valid", m)
		}
	}
	for _, m := range []string{"", "GE T", "GET\x00", strings.Repeat("A", 33)} {
		if isValidMethodToken(m) {
			t.Fatalf("method %q must be invalid", m)
		}
	}
}

// Batch 4 fuzz：HTTP 代理头行解析（不可信输入）不得 panic/无界分配。
func FuzzReadProxyLine(f *testing.F) {
	f.Add("GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n")
	f.Add(strings.Repeat("A", 20000) + "\n")
	f.Add("")
	f.Fuzz(func(t *testing.T, data string) {
		br := bufio.NewReader(strings.NewReader(data))
		for i := 0; i < 70; i++ {
			line, err := readProxyLine(br)
			if len(line) > maxProxyHeaderLine {
				t.Fatalf("line too long: %d", len(line))
			}
			if err != nil {
				return
			}
		}
		_ = stripHopByHopHeaders(strings.Split(data, "\n"))
	})
}

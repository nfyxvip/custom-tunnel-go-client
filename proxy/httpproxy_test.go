// 代理头部限制测试（审计 v3：HTTP-1）。
package proxy

import (
	"bufio"
	"net"
	"strings"
	"testing"
	"time"

	"tunnel-client/tunnel"
)

// TestHTTPProxyRejectsOversizedHeader 超长头行（>8192 字节）必须被拒，
// 连接直接关闭，不回 200、不拨上游。
func TestHTTPProxyRejectsOversizedHeader(t *testing.T) {
	cfg := &tunnel.Config{DefaultAction: "proxy"}
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		handleHTTPProxy(cfg, c2)
	}()

	_ = c1.SetDeadline(time.Now().Add(5 * time.Second))
	var sb strings.Builder
	sb.WriteString("CONNECT example.com:443 HTTP/1.1\r\n")
	sb.WriteString("X-Long: " + strings.Repeat("a", 9000) + "\r\n\r\n")
	if _, err := c1.Write([]byte(sb.String())); err != nil {
		t.Fatalf("write: %v", err)
	}
	br := bufio.NewReader(c1)
	line, err := br.ReadString('\n')
	if err == nil && strings.Contains(line, "200") {
		t.Fatal("oversized header must not get a 200 response")
	}
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("handleHTTPProxy did not return after oversized header")
	}
}

// TestHTTPProxyRejectsTooManyHeaders 头数超过 64 个必须被拒。
func TestHTTPProxyRejectsTooManyHeaders(t *testing.T) {
	cfg := &tunnel.Config{DefaultAction: "proxy"}
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		handleHTTPProxy(cfg, c2)
	}()

	_ = c1.SetDeadline(time.Now().Add(5 * time.Second))
	var sb strings.Builder
	sb.WriteString("CONNECT example.com:443 HTTP/1.1\r\n")
	for i := 0; i < 70; i++ {
		sb.WriteString("X-H: v\r\n")
	}
	sb.WriteString("\r\n")
	if _, err := c1.Write([]byte(sb.String())); err != nil {
		t.Fatalf("write: %v", err)
	}
	br := bufio.NewReader(c1)
	line, err := br.ReadString('\n')
	if err == nil && strings.Contains(line, "200") {
		t.Fatal("too many headers must not get a 200 response")
	}
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("handleHTTPProxy did not return after too many headers")
	}
}

// SOCKS5 握手测试（I-5）：CONNECT 成功/失败路径。
package proxy

import (
	"bufio"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"tunnel-client/tunnel"
)

// 测试用 PSK（不是真实密钥）：固定的随机值，字节各不相同。
// 注意：全部字节相同的 64 hex 是弱 PSK，I-2 落地后 LoadConfig 会直接拒绝。
const testPSKHex = "715611a05de473bacbad8f5c1043a860718a01f05c238242dc2cb141b007db44"

func proxyTestConfig(t *testing.T) *tunnel.Config {
	t.Helper()
	yaml := "servers:\n" +
		"  - name: node1\n" +
		"    host: 127.0.0.1\n" +
		"    port: 1\n" +
		"    psk_hex: " + testPSKHex + "\n" +
		"active_server: node1\n" +
		"socks_listen: 127.0.0.1:10808\n" +
		"http_listen: 127.0.0.1:10809\n" +
		"default_action: direct\n" +
		"dial_timeout_sec: 2\n"
	p := filepath.Join(t.TempDir(), "client.yaml")
	if err := os.WriteFile(p, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := tunnel.LoadConfig(p)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

// socksGreeting 完成问候阶段，返回方法选择回复。
func socksGreeting(t *testing.T, c net.Conn, br *bufio.Reader) {
	t.Helper()
	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(br, reply); err != nil {
		t.Fatalf("greeting reply: %v", err)
	}
	if reply[0] != 0x05 || reply[1] != 0x00 {
		t.Fatalf("greeting reply = %v, want [5 0]", reply)
	}
}

func TestSOCKS5ConnectSuccess(t *testing.T) {
	cfg := proxyTestConfig(t)
	// 回显目标：直连路由，拨到本机监听器。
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
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c) // 回显
			}(c)
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port

	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	go handleSOCKS5(cfg, server)
	br := bufio.NewReader(client)
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	socksGreeting(t, client, br)
	// CONNECT 127.0.0.1:port
	req := []byte{0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, byte(port >> 8), byte(port)}
	if _, err := client.Write(req); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 10)
	if _, err := io.ReadFull(br, reply); err != nil {
		t.Fatalf("connect reply: %v", err)
	}
	if reply[0] != 0x05 || reply[1] != 0x00 {
		t.Fatalf("connect reply = %v, want REP 0x00 success", reply)
	}
	// 经隧道（这里是直连）回显 "hello"。
	if _, err := client.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 5)
	if _, err := io.ReadFull(br, buf); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if string(buf) != "hello" {
		t.Fatalf("echo = %q, want %q", buf, "hello")
	}
}

func TestSOCKS5ConnectFailure(t *testing.T) {
	cfg := proxyTestConfig(t)
	// 目标端口没人监听：直连失败，回 REP 0x05（Connection refused）。
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close() // 立即关掉，保证没人监听

	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	go handleSOCKS5(cfg, server)
	br := bufio.NewReader(client)
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	socksGreeting(t, client, br)
	req := []byte{0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, byte(port >> 8), byte(port)}
	if _, err := client.Write(req); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 10)
	if _, err := io.ReadFull(br, reply); err != nil {
		t.Fatalf("connect reply: %v", err)
	}
	if reply[0] != 0x05 || reply[1] != 0x05 {
		t.Fatalf("connect reply = %v, want REP 0x05 failure", reply)
	}
}

func TestSOCKS5UnsupportedCommand(t *testing.T) {
	cfg := proxyTestConfig(t)
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	go handleSOCKS5(cfg, server)
	br := bufio.NewReader(client)
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	socksGreeting(t, client, br)
	// BIND（0x02）不支持：回 REP 0x07（Command not supported）。
	req := []byte{0x05, 0x02, 0x00, 0x01, 127, 0, 0, 1, 0, 80}
	if _, err := client.Write(req); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 10)
	if _, err := io.ReadFull(br, reply); err != nil {
		t.Fatalf("bind reply: %v", err)
	}
	if reply[0] != 0x05 || reply[1] != 0x07 {
		t.Fatalf("bind reply = %v, want REP 0x07", reply)
	}
	// 不支持的地址类型（0x09）：回 REP 0x08。
	client2, server2 := net.Pipe()
	defer client2.Close()
	defer server2.Close()
	go handleSOCKS5(cfg, server2)
	br2 := bufio.NewReader(client2)
	_ = client2.SetDeadline(time.Now().Add(5 * time.Second))
	socksGreeting(t, client2, br2)
	req = []byte{0x05, 0x01, 0x00, 0x09}
	if _, err := client2.Write(req); err != nil {
		t.Fatal(err)
	}
	reply = make([]byte, 10)
	if _, err := io.ReadFull(br2, reply); err != nil {
		t.Fatalf("bad atyp reply: %v", err)
	}
	if reply[0] != 0x05 || reply[1] != 0x08 {
		t.Fatalf("bad atyp reply = %v, want REP 0x08", reply)
	}
}

func TestSOCKS5BadVersion(t *testing.T) {
	cfg := proxyTestConfig(t)
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	go handleSOCKS5(cfg, server)
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	// 版本不是 5：直接关闭，不回任何字节。
	if _, err := client.Write([]byte{0x04, 0x01, 0x00}); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2)
	_, err := client.Read(buf)
	if err == nil {
		t.Fatal("bad version must close the connection without a reply")
	}
}

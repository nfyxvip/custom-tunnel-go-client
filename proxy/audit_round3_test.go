package proxy

// 审计第三轮核实（v4.37）：桌面代理 Bulk 标记传播——规则
// bulk:true 的决策必须原样传到建流（HTTP dialByRoute 与
// SOCKS5 两条入口共用 dialStreamViaBulk 接缝）。

import (
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"tunnel-client/tunnel"
)

type nopRWC struct{}

func (nopRWC) Read([]byte) (int, error)    { return 0, io.EOF }
func (nopRWC) Write(p []byte) (int, error) { return len(p), nil }
func (nopRWC) Close() error                { return nil }

func bulkTestConfig() *tunnel.Config {
	return &tunnel.Config{
		DefaultAction: "proxy",
		Rules: []tunnel.Rule{
			{Pattern: "*.youtube.com", Action: "proxy", Server: "sgun", Bulk: true},
		},
	}
}

func TestProxyBulkPropagationHTTP(t *testing.T) {
	var gotBulk bool
	var gotServer, gotHost string
	old := dialStreamViaBulk
	dialStreamViaBulk = func(cfg *tunnel.Config, server, host string, port int, bulk bool) (io.ReadWriteCloser, error) {
		gotServer, gotHost, gotBulk = server, host, bulk
		return nopRWC{}, nil
	}
	defer func() { dialStreamViaBulk = old }()

	cfg := bulkTestConfig()
	conn, action, _, err := dialByRoute(cfg, "www.youtube.com", 443, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	if action != "proxy" || gotServer != "sgun" || gotHost != "www.youtube.com" || !gotBulk {
		t.Fatalf("bulk rule: action=%s server=%s host=%s bulk=%v, want proxy/sgun/www.youtube.com/true",
			action, gotServer, gotHost, gotBulk)
	}
	// 未命中 bulk 规则的普通域名 bulk=false，不误标。
	conn, _, _, err = dialByRoute(cfg, "example.com", 443, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	if gotBulk {
		t.Fatal("non-bulk host propagated bulk=true")
	}
}

func TestProxyBulkPropagationSOCKS5(t *testing.T) {
	captured := make(chan bool, 1)
	old := dialStreamViaBulk
	dialStreamViaBulk = func(cfg *tunnel.Config, server, host string, port int, bulk bool) (io.ReadWriteCloser, error) {
		captured <- bulk
		return nopRWC{}, nil
	}
	defer func() { dialStreamViaBulk = old }()

	client, server := net.Pipe()
	done := make(chan struct{})
	go func() {
		handleSOCKS5(bulkTestConfig(), server)
		close(done)
	}()
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	// 问候：VER=5, 1 method, no-auth。
	if _, err := client.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(client, reply); err != nil {
		t.Fatal(err)
	}
	if reply[0] != 0x05 || reply[1] != 0x00 {
		t.Fatalf("greeting reply=%v", reply)
	}
	// CONNECT www.youtube.com:443（域名型地址）。
	host := "www.youtube.com"
	req := []byte{0x05, 0x01, 0x00, 0x03, byte(len(host))}
	req = append(req, host...)
	req = append(req, 0x01, 0xbb)
	if _, err := client.Write(req); err != nil {
		t.Fatal(err)
	}
	resp := make([]byte, 10)
	if _, err := io.ReadFull(client, resp); err != nil && !errors.Is(err, io.EOF) {
		t.Fatal(err)
	}
	if resp[1] != 0x00 {
		t.Fatalf("socks reply REP=%d, want 0", resp[1])
	}
	select {
	case bulk := <-captured:
		if !bulk {
			t.Fatal("SOCKS5 bulk rule propagated bulk=false")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("dialStreamViaBulk not called via SOCKS5")
	}
	_ = client.Close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("handleSOCKS5 did not exit after client close")
	}
}

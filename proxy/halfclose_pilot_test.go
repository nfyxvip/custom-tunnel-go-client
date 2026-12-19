// bufConn 半关闭透传测试（half-close pilot）：Relay 靠它把上游
// EOF 传播给本地应用，应用见 EOF 后仍可发送。
package proxy

import (
	"bufio"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

func TestBufConnCloseWrite(t *testing.T) {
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
	app, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	r := <-accepted
	if r.err != nil {
		t.Fatal(r.err)
	}
	defer r.c.Close()

	bc := &bufConn{Conn: r.c, br: bufio.NewReader(r.c)}
	if err := bc.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	// 应用见 EOF，但仍可发送，代理侧照常收到。
	_ = app.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := app.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("app read err=%v, want EOF after bufConn CloseWrite", err)
	}
	if _, err := app.Write([]byte("still-sending")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len("still-sending"))
	_ = r.c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(bc, buf); err != nil || string(buf) != "still-sending" {
		t.Fatalf("bufConn read = %q, %v", buf, err)
	}
}

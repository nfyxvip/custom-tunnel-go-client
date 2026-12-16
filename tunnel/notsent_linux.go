//go:build linux || android

package tunnel

import (
	"net"
	"syscall"
)

// v4.45: TCP_NOTSENT_LOWAT 64KiB on client tunnel socket
// (server had it since v2.10.3; client uplink kernel queue was
// uncontrolled, nullifying writer priority). Best effort.
func applyNotSentLowat(conn net.Conn) {
	tcpConn, ok := conn.(*net.TCPConn)
	if !ok {
		return
	}
	raw, err := tcpConn.SyscallConn()
	if err != nil {
		return
	}
	_ = raw.Control(func(fd uintptr) {
		_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, 25, 64<<10)
	})
}

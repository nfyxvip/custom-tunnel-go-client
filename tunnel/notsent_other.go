//go:build !linux && !android

package tunnel

import "net"

// Windows has no TCP_NOTSENT_LOWAT equivalent; no-op.
func applyNotSentLowat(conn net.Conn) {}

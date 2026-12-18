package proxy

// 2026-12-14 审计第一批：IPv6 直连回落拒绝非公网目标
// （防网页借本地代理访问局域网/本机服务）。

import (
	"testing"
	"time"

	"tunnel-client/tunnel"
)

func TestAuditBatch1IPv6FallbackRejectsNonPublic(t *testing.T) {
	on := true
	cfg := &tunnel.Config{IPv6DirectFallback: &on} // P2 起默认关，显式开才回落
	for _, host := range []string{"::1", "fd00::1", "fe80::1", "ff02::1", "::"} {
		conn, handled, err := dialIPv6LiteralFallback(cfg, host, 80, time.Second)
		if conn != nil || !handled || err == nil {
			t.Fatalf("%s: conn=%v handled=%v err=%v, want rejected", host, conn, handled, err)
		}
	}
	// 非 IPv6 字面量不归回落处理。
	if _, handled, _ := dialIPv6LiteralFallback(cfg, "example.com", 80, time.Second); handled {
		t.Fatal("domain must not be handled by IPv6 fallback")
	}
	// 回落关闭时非公网也不处理（走隧道快速失败路径）。
	off := false
	cfgOff := &tunnel.Config{IPv6DirectFallback: &off}
	if _, handled, _ := dialIPv6LiteralFallback(cfgOff, "::1", 80, time.Second); handled {
		t.Fatal("fallback disabled must not handle")
	}
}

// 自定义加密隧道 - Go 客户端：WinINET 代理刷新常量（跨平台文件，
// 供 Windows 实现与常量断言测试共用）。
//
// 值来自 wininet.h（微软文档）：
//
//	INTERNET_OPTION_REFRESH           = 37
//	INTERNET_OPTION_SETTINGS_CHANGED  = 39
//
// 注意：82 是 INTERNET_OPTION_AUTODIAL_MODE，不是 SETTINGS_CHANGED。
// v4.13 之前这里误写成 82，导致 InternetSetOption(SETTINGS_CHANGED)
// 每次都报 ERROR 87（The parameter is incorrect.），注册表写回去了
// 但系统/浏览器收不到刷新通知，关窗口后代理看起来“没清除”
// （v4.14 修复，见 proxy/sysproxy_windows.go）。
package proxy

import (
	"errors"
	"net"
)

const (
	internetOptionSettingsChanged = 39
	internetOptionRefresh         = 37
)

// errSysProxyNotifyOnly 表示注册表已正确写回、只是刷新通知
// （SETTINGS_CHANGED）失败：运行中的客户端可能仍缓存旧代理，
// 但持久状态是对的，状态文件可以删。注册表写失败则返回普通
// 错误，调用方必须保留状态文件供下次启动/看门狗重试恢复
// （中-21：旧实现两类失败不分，恢复失败也删文件报成功）。
var errSysProxyNotifyOnly = errors.New("system proxy registry updated but refresh notification failed")

// LocalProxyAddrs 返回适合写入系统代理（及浏览器版 --proxy-server）
// 的本机地址：监听在全网地址（0.0.0.0、[::]、空 host）时换成
// 127.0.0.1（系统代理是本机在用；旧版只处理 0.0.0.0，[::]:10808
// 会原样写进注册表、根本连不上）；监听在具体地址（127.0.0.1 或
// 局域网 IP）时原样保留——只听局域网 IP 时换成 127.0.0.1 反而连不上。
func LocalProxyAddrs(socksListen, httpListen string) (socksAddr, httpAddr string) {
	strip := func(addr string) string {
		if addr == "" {
			return ""
		}
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return addr
		}
		if host == "" {
			return net.JoinHostPort("127.0.0.1", port)
		}
		if ip := net.ParseIP(host); ip != nil && ip.IsUnspecified() {
			return net.JoinHostPort("127.0.0.1", port)
		}
		return addr
	}
	return strip(socksListen), strip(httpListen)
}

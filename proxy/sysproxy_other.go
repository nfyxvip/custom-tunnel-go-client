//go:build !windows

// 自定义加密隧道 - Go 客户端：非 Windows 系统代理（空实现）。
// 系统代理只在 Windows 上实现；Linux/macOS 上配置 system_proxy=true 会被忽略并记一条日志。
package proxy

import "log"

// SystemProxySupported 系统代理是否受支持（非 Windows 为 false）。
const SystemProxySupported = false

// SysProxyState 空实现，仅为统一接口。
type SysProxyState struct{}

func SetSystemProxy(socksAddr, httpAddr string) (*SysProxyState, error) {
	log.Printf("system proxy is Windows-only; ignored on this OS")
	return &SysProxyState{}, nil
}

func RestoreSystemProxy(old *SysProxyState) {}

func ClearSystemProxy() error {
	log.Printf("system proxy is Windows-only; nothing to clear on this OS")
	return nil
}

func LocalProxyAddrs(socksListen, httpListen string) (socksAddr, httpAddr string) {
	return socksListen, httpListen
}

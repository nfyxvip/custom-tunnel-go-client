//go:build !windows

// 自定义加密隧道 - Go 客户端：非 Windows 系统代理（空实现）。
// 系统代理只在 Windows 上实现；Linux/macOS 上配置 system_proxy=true 会被忽略并记一条日志。
package main

import "log"

// sysProxyState 空实现，仅为统一接口。
type sysProxyState struct{}

func setSystemProxy(socksAddr, httpAddr string) (*sysProxyState, error) {
	log.Printf("system proxy is Windows-only; ignored on this OS")
	return &sysProxyState{}, nil
}

func restoreSystemProxy(old *sysProxyState) {}

func clearSystemProxy() error {
	log.Printf("system proxy is Windows-only; nothing to clear on this OS")
	return nil
}

func localProxyAddrs(socksListen, httpListen string) (socksAddr, httpAddr string) {
	return socksListen, httpListen
}

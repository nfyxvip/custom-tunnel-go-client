//go:build !windows

// 自定义加密隧道 - Go 客户端：非 Windows 系统代理（空实现）。
// 系统代理只在 Windows 上实现；Linux/macOS 上配置 system_proxy=true 会被忽略并记一条日志。
package proxy

import (
	"encoding/json"
	"log"
)

// SystemProxySupported 系统代理是否受支持（非 Windows 为 false）。
const SystemProxySupported = false

// SysProxyState 空实现，仅为统一接口。
type SysProxyState struct{}

// marshalSysProxyState / unmarshalSysProxyState 在非 Windows 上是空实现：
// 状态文件只在 Windows 上写，这里永远返回空值，RecoverStaleState 在
// SystemProxySupported 为 false 时直接返回，不会走到这里。
func marshalSysProxyState(old *SysProxyState) (json.RawMessage, error) {
	return json.Marshal(struct{}{})
}

func unmarshalSysProxyState(raw json.RawMessage) (*SysProxyState, error) {
	return &SysProxyState{}, nil
}

// isPIDAlive 在非 Windows 上恒为 false（状态文件只在 Windows 上用）。
func isPIDAlive(pid int) bool { return false }

func SetSystemProxy(socksAddr, httpAddr string) (*SysProxyState, error) {
	log.Printf("system proxy is Windows-only; ignored on this OS")
	return &SysProxyState{}, nil
}

func RestoreSystemProxy(old *SysProxyState) error { return nil }

func ClearSystemProxy() error {
	log.Printf("system proxy is Windows-only; nothing to clear on this OS")
	return nil
}

func LocalProxyAddrs(socksListen, httpListen string) (socksAddr, httpAddr string) {
	return socksListen, httpListen
}

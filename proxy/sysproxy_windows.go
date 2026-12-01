//go:build windows

// 自定义加密隧道 - Go 客户端：Windows 系统代理
// 把当前用户的系统代理指向本客户端（SOCKS5 + HTTP），一点开关全系统生效。
// 实现：写注册表 HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings
// （ProxyEnable / ProxyServer / ProxyOverride），再调 WinINET InternetSetOption
// 通知系统刷新。启动时保存旧值，退出时恢复；-unproxy 只清除不启动。
package proxy

import (
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// SystemProxySupported 系统代理是否受支持（Windows 为 true）。
const SystemProxySupported = true

const inetSettingsPath = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`

const (
	internetOptionSettingsChanged = 82
	internetOptionRefresh         = 37
)

var wininet = windows.NewLazySystemDLL("wininet.dll")
var procInternetSetOption = wininet.NewProc("InternetSetOptionW")

func internetSetOption(option uintptr) error {
	r, _, err := procInternetSetOption.Call(0, option, 0, 0)
	if r == 0 {
		if err != nil && err != syscall.Errno(0) {
			return err
		}
		return fmt.Errorf("InternetSetOption failed")
	}
	return nil
}

// SysProxyState 启动前保存的系统代理旧值，用于退出时恢复。
type SysProxyState struct {
	hadEnable   bool
	enable      uint32
	hadServer   bool
	server      string
	hadOverride bool
	override    string
	saved       bool
}

// sysProxyStateJSON 是 SysProxyState 的落盘形态（见 sysproxy_state.go）。
// 字段与 SysProxyState 一一对应，只差在可导出、可 JSON 序列化。
type sysProxyStateJSON struct {
	HadEnable   bool   `json:"had_enable"`
	Enable      uint32 `json:"enable"`
	HadServer   bool   `json:"had_server"`
	Server      string `json:"server"`
	HadOverride bool   `json:"had_override"`
	Override    string `json:"override"`
}

// marshalSysProxyState 把内存里的旧值转成可落盘的 JSON。
func marshalSysProxyState(old *SysProxyState) (json.RawMessage, error) {
	if old == nil || !old.saved {
		return nil, fmt.Errorf("no saved proxy state to persist")
	}
	return json.Marshal(sysProxyStateJSON{
		HadEnable:   old.hadEnable,
		Enable:      old.enable,
		HadServer:   old.hadServer,
		Server:      old.server,
		HadOverride: old.hadOverride,
		Override:    old.override,
	})
}

// unmarshalSysProxyState 把状态文件里的旧值转回内存形态。
func unmarshalSysProxyState(raw json.RawMessage) (*SysProxyState, error) {
	var j sysProxyStateJSON
	if err := json.Unmarshal(raw, &j); err != nil {
		return nil, err
	}
	return &SysProxyState{
		hadEnable:   j.HadEnable,
		enable:      j.Enable,
		hadServer:   j.HadServer,
		server:      j.Server,
		hadOverride: j.HadOverride,
		override:    j.Override,
		saved:       true,
	}, nil
}

// isPIDAlive 查指定 PID 的进程是否还活着（OpenProcess + GetExitCodeProcess）。
// PID 不存在、权限不足、或已退出都返回 false；PID 被重用后若活着，
// 返回 true（调用方按活着处理，宁可不恢复也不改别人的代理设置）。
func isPIDAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	var code uint32
	if err := windows.GetExitCodeProcess(h, &code); err != nil {
		return false
	}
	return code == 259 // STILL_ACTIVE
}

func readProxySettings() (*SysProxyState, error) {
	k, err := registry.OpenKey(registry.CURRENT_USER, inetSettingsPath, registry.QUERY_VALUE)
	if err != nil {
		return nil, err
	}
	defer k.Close()
	st := &SysProxyState{}
	if v, _, err := k.GetIntegerValue("ProxyEnable"); err == nil {
		st.hadEnable = true
		st.enable = uint32(v)
	}
	if v, _, err := k.GetStringValue("ProxyServer"); err == nil {
		st.hadServer = true
		st.server = v
	}
	if v, _, err := k.GetStringValue("ProxyOverride"); err == nil {
		st.hadOverride = true
		st.override = v
	}
	st.saved = true
	return st, nil
}

// SetSystemProxy 设置系统代理。socksAddr / httpAddr 为本机监听地址（127.0.0.1:端口）。
func SetSystemProxy(socksAddr, httpAddr string) (*SysProxyState, error) {
	old, err := readProxySettings()
	if err != nil {
		return nil, fmt.Errorf("read proxy settings: %w", err)
	}
	k, err := registry.OpenKey(registry.CURRENT_USER, inetSettingsPath, registry.SET_VALUE)
	if err != nil {
		return nil, err
	}
	defer k.Close()
	// ProxyServer 支持按协议分开：http/https 走 HTTP 代理，socks 走 SOCKS5。
	// 若某项没启用，用已启用那项的地址。
	proxyServer := ""
	if httpAddr != "" {
		proxyServer += "http=" + httpAddr + ";https=" + httpAddr
	}
	if socksAddr != "" {
		if proxyServer != "" {
			proxyServer += ";"
		}
		proxyServer += "socks=" + socksAddr
	}
	if proxyServer == "" {
		return nil, fmt.Errorf("no proxy address configured")
	}
	if err := k.SetDWordValue("ProxyEnable", 1); err != nil {
		return nil, err
	}
	if err := k.SetStringValue("ProxyServer", proxyServer); err != nil {
		return nil, err
	}
	// <local> 表示本地地址不走代理。
	if err := k.SetStringValue("ProxyOverride", "<local>"); err != nil {
		return nil, err
	}
	if err := internetSetOption(internetOptionSettingsChanged); err != nil {
		log.Printf("warn: InternetSetOption(SETTINGS_CHANGED): %v", err)
	}
	if err := internetSetOption(internetOptionRefresh); err != nil {
		log.Printf("warn: InternetSetOption(REFRESH): %v", err)
	}
	log.Printf("system proxy set: %s", proxyServer)
	return old, nil
}

// RestoreSystemProxy 恢复启动前保存的旧值。
func RestoreSystemProxy(old *SysProxyState) {
	if old == nil || !old.saved {
		return
	}
	k, err := registry.OpenKey(registry.CURRENT_USER, inetSettingsPath, registry.SET_VALUE)
	if err != nil {
		log.Printf("warn: restore proxy: %v", err)
		return
	}
	defer k.Close()
	setVal := func(name string, had bool, fn func() error) {
		if had {
			_ = fn()
		} else {
			_ = k.DeleteValue(name)
		}
	}
	setVal("ProxyEnable", old.hadEnable, func() error {
		return k.SetDWordValue("ProxyEnable", old.enable)
	})
	setVal("ProxyServer", old.hadServer, func() error {
		return k.SetStringValue("ProxyServer", old.server)
	})
	setVal("ProxyOverride", old.hadOverride, func() error {
		return k.SetStringValue("ProxyOverride", old.override)
	})
	if err := internetSetOption(internetOptionSettingsChanged); err != nil {
		log.Printf("warn: InternetSetOption(SETTINGS_CHANGED): %v", err)
	}
	if err := internetSetOption(internetOptionRefresh); err != nil {
		log.Printf("warn: InternetSetOption(REFRESH): %v", err)
	}
	log.Printf("system proxy restored")
}

// ClearSystemProxy 直接关闭系统代理（-unproxy 用）。
func ClearSystemProxy() error {
	k, err := registry.OpenKey(registry.CURRENT_USER, inetSettingsPath, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	if err := k.SetDWordValue("ProxyEnable", 0); err != nil {
		return err
	}
	_ = internetSetOption(internetOptionSettingsChanged)
	_ = internetSetOption(internetOptionRefresh)
	return nil
}

// LocalProxyAddrs 返回适合写入系统代理的本机地址（始终用 127.0.0.1，
// 即使监听在 0.0.0.0，系统代理也是本机在用）。
func LocalProxyAddrs(socksListen, httpListen string) (socksAddr, httpAddr string) {
	strip := func(addr string) string {
		if addr == "" {
			return ""
		}
		// "0.0.0.0:10808" -> "127.0.0.1:10808"；"127.0.0.1:10808" 不变
		if strings.HasPrefix(addr, "0.0.0.0:") {
			return "127.0.0.1:" + strings.TrimPrefix(addr, "0.0.0.0:")
		}
		return addr
	}
	return strip(socksListen), strip(httpListen)
}

var _ = unsafe.Pointer(nil)

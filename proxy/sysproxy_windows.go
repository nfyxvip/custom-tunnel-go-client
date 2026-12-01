//go:build windows

// 自定义加密隧道 - Go 客户端：Windows 系统代理
// 把当前用户的系统代理指向本客户端（SOCKS5 + HTTP），一点开关全系统生效。
// 实现：写注册表 HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings
// （ProxyEnable / ProxyServer / ProxyOverride），再调 WinINET InternetSetOption
// 通知系统刷新。启动时保存旧值，退出时恢复；-unproxy 只清除不启动。
package proxy

import (
	"encoding/json"
	"errors"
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

// 刷新常量见 proxy/sysproxy_options.go（SETTINGS_CHANGED=39、REFRESH=37，
// 跨平台文件，附常量断言测试；82 是 AUTODIAL_MODE，v4.14 前误用过）。

var wininet = windows.NewLazySystemDLL("wininet.dll")
var procInternetSetOption = wininet.NewProc("InternetSetOptionW")

// user32：改完注册表后广播 WM_SETTINGCHANGE，让“设置”应用等
// 非 WinINET 客户端也刷新代理（微软 KB 建议的做法；
// SendNotifyMessage 不等窗口处理完就返回，不会像 v4.9 那样卡住）。
var user32 = windows.NewLazySystemDLL("user32.dll")
var procSendNotifyMessage = user32.NewProc("SendNotifyMessageW")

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

// notifyProxyChanged 通知系统代理设置已变：先调 WinINET 的
// SETTINGS_CHANGED（让 WinINET 下次连接时重读注册表）+ REFRESH，
// 再广播 WM_SETTINGCHANGE（让其他应用刷新）。返回两步的合并错误，
// 调用方必须按失败处理、不得再打“set/restored”成功日志——
// v4.13 之前这里失败只打 warn、随后照样打成功日志，是假阳性，
// 用户看到“system proxy restored”却上不了网。广播失败只打 warn，
// 不计入返回值（WinINET 通知是主路）。
func notifyProxyChanged() error {
	var errs []error
	if err := internetSetOption(internetOptionSettingsChanged); err != nil {
		errs = append(errs, fmt.Errorf("InternetSetOption(SETTINGS_CHANGED): %w", err))
	}
	if err := internetSetOption(internetOptionRefresh); err != nil {
		errs = append(errs, fmt.Errorf("InternetSetOption(REFRESH): %w", err))
	}
	// HWND_BROADCAST=0xFFFF，WM_SETTINGCHANGE=0x001A。
	r, _, err := procSendNotifyMessage.Call(0xFFFF, 0x001A, 0, 0)
	if r == 0 {
		log.Printf("warn: SendNotifyMessage(WM_SETTINGCHANGE): %v", err)
	}
	return errors.Join(errs...)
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
	if err := notifyProxyChanged(); err != nil {
		// 注册表已经写好了，代理本身是生效的（新进程读注册表即生效），
		// 只是运行中的 WinINET 客户端可能收不到刷新通知。
		// 返回 old、nil 让 Enable() 继续（保存旧值、写状态文件），
		// 但绝不打“system proxy set”成功日志——通知失败时打成功
		// 日志是 v4.13 的假阳性根源。
		log.Printf("ERROR: system proxy registry written but refresh notification failed: %v", err)
		return old, nil
	}
	log.Printf("system proxy set: %s", proxyServer)
	return old, nil
}

// RestoreSystemProxy 恢复启动前保存的旧值。返回通知失败的错误
// （注册表恢复本身若失败，见函数内日志）；调用方不得在返回
// 错误时打“restored/disabled”成功日志。
func RestoreSystemProxy(old *SysProxyState) error {
	if old == nil || !old.saved {
		return nil
	}
	k, err := registry.OpenKey(registry.CURRENT_USER, inetSettingsPath, registry.SET_VALUE)
	if err != nil {
		log.Printf("ERROR: restore proxy: cannot open registry: %v", err)
		return err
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
	if err := notifyProxyChanged(); err != nil {
		log.Printf("ERROR: system proxy registry restored but refresh notification failed: %v", err)
		return err
	}
	log.Printf("system proxy restored")
	return nil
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
	// 通知失败要返回错误（v4.13 前这里用 _ = 丢掉了，-unproxy
	// 看似成功、实际系统没刷新）。注册表已写 0，调用方仍可凭
	// 错误知道刷新没生效。
	if err := notifyProxyChanged(); err != nil {
		return fmt.Errorf("system proxy registry cleared but refresh notification failed: %w", err)
	}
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

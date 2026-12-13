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
	"syscall"
	"time"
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

// bestEffortNotifyTimeout：REFRESH + WM_SETTINGCHANGE 广播最多等多久。
// 正常情况它们几十毫秒内完成；超过这个时间说明有窗口挂住或 WinINET
// 内部通知被拖住，退出不等它——关键路径（注册表 + SETTINGS_CHANGED）
// 已经完成，浏览器下一次连接就会直接走新代理。5 秒是关窗口时
// CTRL_CLOSE 留给清理的上限，300ms 只占其中一小部分。
const bestEffortNotifyTimeout = 300 * time.Millisecond

// notifyProxyChangedFast 只调关键通知：SETTINGS_CHANGED（39），让 WinINET
// 下次连接时重读注册表。这是关窗口恢复时浏览器能立刻直连的关键一步，
// 必须同步完成、失败必须返回错误。
func notifyProxyChangedFast() error {
	if err := internetSetOption(internetOptionSettingsChanged); err != nil {
		return fmt.Errorf("InternetSetOption(SETTINGS_CHANGED): %w", err)
	}
	return nil
}

// notifyProxyChangedBestEffort 调次要通知：REFRESH（37，让 WinINET 重读
// 代理并通知其他正在运行的进程）+ WM_SETTINGCHANGE 广播（让“设置”
// 应用等非 WinINET 客户端也刷新）。放在后台跑，最多等
// bestEffortNotifyTimeout；超时或失败只打 warn，不影响返回值——
// 它们只是让已经在跑的应用更快注意到变化，绝不能拖住退出。
// 注意：SendNotifyMessage 对其他线程的窗口本应立即返回（微软文档），
// 但全系统广播仍要枚举所有顶层窗口，某个挂住的窗口或 WinINET 内部
// 通知仍可能拖慢调用方，所以这里必须有界。
func notifyProxyChangedBestEffort() {
	ok := runBestEffort(func() {
		if err := internetSetOption(internetOptionRefresh); err != nil {
			log.Printf("warn: InternetSetOption(REFRESH): %v", err)
		}
		// HWND_BROADCAST=0xFFFF，WM_SETTINGCHANGE=0x001A。
		r, _, err := procSendNotifyMessage.Call(0xFFFF, 0x001A, 0, 0)
		if r == 0 {
			log.Printf("warn: SendNotifyMessage(WM_SETTINGCHANGE): %v", err)
		}
	}, bestEffortNotifyTimeout)
	if !ok {
		log.Printf("warn: proxy refresh notification (REFRESH + WM_SETTINGCHANGE) timed out after %v, continuing shutdown", bestEffortNotifyTimeout)
	}
}

// notifyProxyChanged 通知系统代理设置已变：先同步调关键通知
// SETTINGS_CHANGED（39），再用有界等待跑次要通知（REFRESH + 广播）。
// 只在关键通知失败时返回错误——v4.14 之前这里失败只打 warn、随后照样
// 打成功日志，是假阳性；次要通知失败/超时只打 warn，不影响返回值。
// v4.16 之前三步通知是串行的，任何一步拖住都会拖住恢复和退出，
// 关窗口后浏览器要等好几秒才能直连；现在关键路径先完成，
// 次要通知最多拖 300ms。
func notifyProxyChanged() error {
	if err := notifyProxyChangedFast(); err != nil {
		// 关键通知失败也要尽量补一次次要通知（有些客户端只听 REFRESH/
		// 广播），但返回值仍是关键通知的错误，调用方不得打成功日志。
		notifyProxyChangedBestEffort()
		return err
	}
	notifyProxyChangedBestEffort()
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
	// 中-21：PAC（AutoConfigURL）。WinINET 设了 PAC 时优先按 PAC
	// 脚本走，ProxyEnable/ProxyServer 可能被忽略——旧版不处理它，
	// 用户原有 PAC 会让“系统代理已开启”实际不生效（或恢复后 PAC
	// 还指向别处）。现在 Enable 时保存并清除、Disable 时恢复。
	hadAutoConfig bool
	autoConfig    string
	// pacHandled 表示这份旧值包含 PAC 的保存结果、恢复时可以动
	// AutoConfigURL。旧版本写的状态文件没有 PAC 字段（反序列化为
	// false）：那种文件恢复时绝不能删 AutoConfigURL——旧版 Enable
	// 从没清过它，删掉就是毁掉用户原有的 PAC 配置。
	pacHandled bool
	saved      bool
}

// sysProxyStateJSON 是 SysProxyState 的落盘形态（见 sysproxy_state.go）。
// 字段与 SysProxyState 一一对应，只差在可导出、可 JSON 序列化。
type sysProxyStateJSON struct {
	HadEnable     bool   `json:"had_enable"`
	Enable        uint32 `json:"enable"`
	HadServer     bool   `json:"had_server"`
	Server        string `json:"server"`
	HadOverride   bool   `json:"had_override"`
	Override      string `json:"override"`
	HadAutoConfig bool   `json:"had_auto_config,omitempty"`
	AutoConfig    string `json:"auto_config,omitempty"`
	PACHandled    bool   `json:"pac_handled,omitempty"`
}

// marshalSysProxyState 把内存里的旧值转成可落盘的 JSON。
func marshalSysProxyState(old *SysProxyState) (json.RawMessage, error) {
	if old == nil || !old.saved {
		return nil, fmt.Errorf("no saved proxy state to persist")
	}
	return json.Marshal(sysProxyStateJSON{
		HadEnable:     old.hadEnable,
		Enable:        old.enable,
		HadServer:     old.hadServer,
		Server:        old.server,
		HadOverride:   old.hadOverride,
		Override:      old.override,
		HadAutoConfig: old.hadAutoConfig,
		AutoConfig:    old.autoConfig,
		PACHandled:    old.pacHandled,
	})
}

// unmarshalSysProxyState 把状态文件里的旧值转回内存形态。
func unmarshalSysProxyState(raw json.RawMessage) (*SysProxyState, error) {
	var j sysProxyStateJSON
	if err := json.Unmarshal(raw, &j); err != nil {
		return nil, err
	}
	return &SysProxyState{
		hadEnable:     j.HadEnable,
		enable:        j.Enable,
		hadServer:     j.HadServer,
		server:        j.Server,
		hadOverride:   j.HadOverride,
		override:      j.Override,
		hadAutoConfig: j.HadAutoConfig,
		autoConfig:    j.AutoConfig,
		pacHandled:    j.PACHandled,
		saved:         true,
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

// proxyRegistry 是 Internet Settings 注册表键的最小抽象（中-21）：
// 真实现走 Windows 注册表，测试用内存假实现注入写失败，验证
// 部分失败回滚与恢复报错（这些路径在 Linux 上跑不了真注册表）。
type proxyRegistry interface {
	getDWord(name string) (uint32, bool)
	getString(name string) (string, bool)
	setDWord(name string, v uint32) error
	setString(name, v string) error
	deleteValue(name string) error // 值不存在视为成功
}

type winProxyRegistry struct{ k registry.Key }

func (r winProxyRegistry) getDWord(name string) (uint32, bool) {
	v, _, err := r.k.GetIntegerValue(name)
	if err != nil {
		return 0, false
	}
	return uint32(v), true
}

func (r winProxyRegistry) getString(name string) (string, bool) {
	v, _, err := r.k.GetStringValue(name)
	if err != nil {
		return "", false
	}
	return v, true
}

func (r winProxyRegistry) setDWord(name string, v uint32) error {
	return r.k.SetDWordValue(name, v)
}

func (r winProxyRegistry) setString(name, v string) error {
	return r.k.SetStringValue(name, v)
}

func (r winProxyRegistry) deleteValue(name string) error {
	err := r.k.DeleteValue(name)
	if err != nil && errors.Is(err, syscall.Errno(2)) { // ERROR_FILE_NOT_FOUND
		return nil
	}
	return err
}

// openProxyRegistry 打开 Internet Settings 键（读写），返回抽象与关闭函数。
func openProxyRegistry() (proxyRegistry, func(), error) {
	k, err := registry.OpenKey(registry.CURRENT_USER, inetSettingsPath, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return nil, nil, err
	}
	return winProxyRegistry{k: k}, func() { _ = k.Close() }, nil
}

// readProxySettingsFrom 读当前系统代理全部相关值（含 PAC，中-21）。
func readProxySettingsFrom(reg proxyRegistry) *SysProxyState {
	st := &SysProxyState{pacHandled: true, saved: true}
	st.enable, st.hadEnable = reg.getDWord("ProxyEnable")
	st.server, st.hadServer = reg.getString("ProxyServer")
	st.override, st.hadOverride = reg.getString("ProxyOverride")
	st.autoConfig, st.hadAutoConfig = reg.getString("AutoConfigURL")
	return st
}

// writeProxySettings 把一份旧值写回注册表（恢复语义）：原来有的写回、
// 原来没有的删掉。pacHandled 为 false 的旧状态文件不动 AutoConfigURL
// （见 SysProxyState.pacHandled）。任一步失败都收集进返回错误——
// 旧实现用 _ = 吞掉写错误、照样打“restored”是假阳性（中-21）。
func writeProxySettings(reg proxyRegistry, st *SysProxyState) error {
	var errs []error
	set := func(name string, had bool, fn func() error) {
		var err error
		if had {
			err = fn()
		} else {
			err = reg.deleteValue(name)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", name, err))
		}
	}
	set("ProxyEnable", st.hadEnable, func() error { return reg.setDWord("ProxyEnable", st.enable) })
	set("ProxyServer", st.hadServer, func() error { return reg.setString("ProxyServer", st.server) })
	set("ProxyOverride", st.hadOverride, func() error { return reg.setString("ProxyOverride", st.override) })
	if st.pacHandled {
		set("AutoConfigURL", st.hadAutoConfig, func() error { return reg.setString("AutoConfigURL", st.autoConfig) })
	}
	return errors.Join(errs...)
}

// applySystemProxy 把系统代理指向 proxyServer 并返回旧值（不发通知，
// 通知由调用方做）。写序：ProxyServer → ProxyOverride → 清 PAC →
// ProxyEnable=1 最后写（中-21：旧版先写 Enable=1 再写 Server，
// 中途失败会留下“代理开着但指向旧/空地址”的半成品且不回滚）。
// 任一步失败都把旧值整体写回再返回错误。
func applySystemProxy(reg proxyRegistry, proxyServer string) (*SysProxyState, error) {
	old := readProxySettingsFrom(reg)
	steps := []struct {
		name string
		fn   func() error
	}{
		{"ProxyServer", func() error { return reg.setString("ProxyServer", proxyServer) }},
		{"ProxyOverride", func() error { return reg.setString("ProxyOverride", "<local>") }}, // <local> 表示本地地址不走代理
		{"AutoConfigURL", func() error { return reg.deleteValue("AutoConfigURL") }},
		{"ProxyEnable", func() error { return reg.setDWord("ProxyEnable", 1) }},
	}
	for _, step := range steps {
		if err := step.fn(); err != nil {
			if rbErr := writeProxySettings(reg, old); rbErr != nil {
				log.Printf("ERROR: set system proxy failed at %s (%v) and rollback also failed: %v", step.name, err, rbErr)
				return nil, fmt.Errorf("set %s: %w (rollback failed: %v)", step.name, err, rbErr)
			}
			return nil, fmt.Errorf("set %s: %w (rolled back to previous proxy settings)", step.name, err)
		}
	}
	return old, nil
}

// SetSystemProxy 设置系统代理。socksAddr / httpAddr 为本机监听地址（127.0.0.1:端口）。
func SetSystemProxy(socksAddr, httpAddr string) (*SysProxyState, error) {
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
	reg, closeReg, err := openProxyRegistry()
	if err != nil {
		return nil, err
	}
	defer closeReg()
	old, err := applySystemProxy(reg, proxyServer)
	if err != nil {
		return nil, err
	}
	if err := notifyProxyChanged(); err != nil {
		// 注册表已经写好了，代理本身是生效的（新进程读注册表即生效），
		// 只是运行中的 WinINET 客户端可能收不到刷新通知。
		// 返回 old、nil 让 Enable() 继续（保存旧值、写状态文件），
		// 但绝不打“system proxy set”成功日志——关键通知失败时打成功
		// 日志是 v4.13 的假阳性根源。次要通知（REFRESH + 广播）
		// 失败/超时只打 warn，不会走到这里。
		log.Printf("ERROR: system proxy registry written but refresh notification failed: %v", err)
		return old, nil
	}
	log.Printf("system proxy set: %s", proxyServer)
	return old, nil
}

// RestoreSystemProxy 恢复启动前保存的旧值。注册表写回失败返回普通
// 错误（调用方必须保留状态文件重试，绝不能报成功）；注册表已写回
// 但关键通知失败返回 errSysProxyNotifyOnly 的包装。成功时日志里带
// 耗时（注册表写回 + 关键通知 + 最多 300ms 的次要通知），供复测计时。
func RestoreSystemProxy(old *SysProxyState) error {
	if old == nil || !old.saved {
		return nil
	}
	start := time.Now()
	reg, closeReg, err := openProxyRegistry()
	if err != nil {
		log.Printf("ERROR: restore proxy: cannot open registry: %v", err)
		return err
	}
	defer closeReg()
	if err := writeProxySettings(reg, old); err != nil {
		log.Printf("ERROR: restore system proxy registry failed: %v", err)
		// 尽量补一次通知（已写回的那部分值让运行中客户端看到），
		// 但返回值是注册表错误，调用方不得打成功日志、不得删状态文件。
		notifyProxyChangedBestEffort()
		return fmt.Errorf("restore system proxy registry: %w", err)
	}
	if err := notifyProxyChanged(); err != nil {
		log.Printf("ERROR: system proxy registry restored but refresh notification failed: %v", err)
		return fmt.Errorf("%w: %v", errSysProxyNotifyOnly, err)
	}
	log.Printf("system proxy restored in %v", time.Since(start).Round(time.Millisecond))
	return nil
}

// ClearSystemProxy 直接关闭系统代理（-unproxy 用）。
func ClearSystemProxy() error {
	reg, closeReg, err := openProxyRegistry()
	if err != nil {
		return err
	}
	defer closeReg()
	if err := reg.setDWord("ProxyEnable", 0); err != nil {
		return err
	}
	// 中-21：PAC 不在这里删——本客户端从不设置 PAC（只在 Enable 时
	// 清除并在 Disable 时恢复），-unproxy 时还存在的 AutoConfigURL
	// 是用户/公司原有的配置，删掉是破坏性的；但要提醒：PAC 存在时
	// 浏览器可能仍按 PAC 走，关 ProxyEnable 未必恢复直连。
	if pac, ok := reg.getString("AutoConfigURL"); ok && pac != "" {
		log.Printf("warn: AutoConfigURL (PAC) is still set to %q; browsers may keep using it — remove it in Windows proxy settings if you want plain direct access", pac)
	}
	// 通知失败要返回错误（v4.13 前这里用 _ = 丢掉了，-unproxy
	// 看似成功、实际系统没刷新）。注册表已写 0，调用方仍可凭
	// 错误知道刷新没生效。
	if err := notifyProxyChanged(); err != nil {
		return fmt.Errorf("%w: %v", errSysProxyNotifyOnly, err)
	}
	return nil
}

var _ = unsafe.Pointer(nil)

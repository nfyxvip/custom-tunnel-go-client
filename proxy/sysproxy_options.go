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

const (
	internetOptionSettingsChanged = 39
	internetOptionRefresh         = 37
)

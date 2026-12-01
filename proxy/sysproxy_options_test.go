// WinINET 代理刷新常量断言（跨平台测试，在 Linux 上也能跑）。
// 82 误写成 SETTINGS_CHANGED 的教训（v4.14 修复）：常量错一个数字，
// InternetSetOption 就报 ERROR 87，注册表写了、系统却不刷新，
// 而旧日志还照样打“system proxy set/restored”，极难发现。
package proxy

import "testing"

func TestInternetOptionConstants(t *testing.T) {
	// wininet.h：INTERNET_OPTION_REFRESH = 37，
	// INTERNET_OPTION_SETTINGS_CHANGED = 39。
	// 82 是 INTERNET_OPTION_AUTODIAL_MODE，绝不能当 SETTINGS_CHANGED 用。
	if internetOptionRefresh != 37 {
		t.Fatalf("internetOptionRefresh = %d, want 37 (INTERNET_OPTION_REFRESH)", internetOptionRefresh)
	}
	if internetOptionSettingsChanged != 39 {
		t.Fatalf("internetOptionSettingsChanged = %d, want 39 (INTERNET_OPTION_SETTINGS_CHANGED)", internetOptionSettingsChanged)
	}
	if internetOptionSettingsChanged == 82 {
		t.Fatal("internetOptionSettingsChanged must not be 82 (INTERNET_OPTION_AUTODIAL_MODE)")
	}
}

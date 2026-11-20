//go:build !windows

// 自定义加密隧道 - Go 客户端：本地控制台的浏览器残留清理（非 Windows 空实现）。
package console

import "errors"

// cleanupBrowserLeftovers 非 Windows 上不支持（WebView2 只在 Windows 上有）。
func cleanupBrowserLeftovers() (string, error) {
	return "", errors.New("浏览器残留清理只支持 Windows")
}

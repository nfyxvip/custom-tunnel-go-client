// 自定义加密隧道 - Go 客户端：有界等待 helper（跨平台）。
package proxy

import "time"

// runBestEffort 在后台跑 fn，最多等 timeout；fn 在时限内跑完返回 true，
// 超时返回 false（fn 仍在后台跑完，调用方不再等它）。
// 用途：关窗口恢复时的 REFRESH + WM_SETTINGCHANGE 广播——它们只是让
// 已经在跑的应用更快注意到代理变了，绝不能拖住退出。关键路径
// （写注册表 + SETTINGS_CHANGED=39）已经先同步完成，浏览器下一次
// 连接就会直接走新代理；次要通知超时丢了也无害，下次改代理时
// 还会再通知一次。
func runBestEffort(fn func(), timeout time.Duration) bool {
	done := make(chan struct{})
	go func() {
		defer close(done)
		fn()
	}()
	select {
	case <-done:
		return true
	case <-time.After(timeout):
		return false
	}
}

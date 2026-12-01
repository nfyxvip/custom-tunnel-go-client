//go:build !windows

package proxy

// ConsoleCloseChan 在非 Windows 平台上返回一个永不关闭的 channel
// （没有控制台控制事件），select 它会一直阻塞，与 Windows 上
// “未收到关闭事件”时的行为一致。
func ConsoleCloseChan() <-chan struct{} { return nil }

// OnConsoleClose 在非 Windows 平台上是空操作（没有控制台控制事件）。
func OnConsoleClose(onClose func()) {}

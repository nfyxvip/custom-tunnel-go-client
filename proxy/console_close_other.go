//go:build !windows

package proxy

// OnConsoleClose 在非 Windows 平台上是空操作（没有控制台控制事件）。
func OnConsoleClose(onClose func()) {}

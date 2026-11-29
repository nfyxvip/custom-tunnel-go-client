//go:build windows

// 自定义加密隧道 - Go 客户端：控制台窗口关闭时恢复系统代理。
//
// 问题：客户端只处理了 SIGINT/SIGTERM（Ctrl+C），关命令行窗口（点 X）时
// Windows 发的是 CTRL_CLOSE_EVENT，Go 不会把它转成 signal，signal.Notify
// 接不到；进程被直接杀掉，启动时保存的系统代理旧值没被恢复，系统代理就
// 留在指向已死监听（127.0.0.1:10809/10808）的状态，电脑上不了网。
// 本文件用 kernel32 的 SetConsoleCtrlHandler 注册控制台控制处理器，捕获
// CTRL_CLOSE_EVENT / CTRL_LOGOFF_EVENT / CTRL_SHUTDOWN_EVENT，
// 在这些事件里调 onClose（一般是恢复系统代理再退出）。
package proxy

import (
	"log"
	"sync"

	"golang.org/x/sys/windows"
)

// consoleCloseCallback 持有回调地址，进程存活期间不被 GC 回收。
var consoleCloseCallback uintptr

// OnConsoleClose 注册一个 Windows 控制台控制处理器：控制台窗口被关闭
// （CTRL_CLOSE_EVENT）、用户注销（CTRL_LOGOFF_EVENT）或系统关机
// （CTRL_SHUTDOWN_EVENT）时调用 onClose。onClose 只会执行一次。
// CTRL_C_EVENT / CTRL_BREAK_EVENT 不在这里处理，返回 FALSE 交给 Go 自身
// 的运行时处理器（即现有的 SIGINT 路径），Ctrl+C 行为不变。
// 注意：关窗口时系统只给约 5 秒清理时间，onClose 里只做恢复代理这类
// 快速操作，不要做网络 I/O 或长时间等待。
func OnConsoleClose(onClose func()) {
	var once sync.Once
	cb := windows.NewCallback(func(ctrlType uint32) uintptr {
		switch ctrlType {
		case windows.CTRL_CLOSE_EVENT, windows.CTRL_LOGOFF_EVENT, windows.CTRL_SHUTDOWN_EVENT:
			once.Do(func() {
				log.Printf("console closing (event %d), restoring system proxy...", ctrlType)
				onClose()
			})
			return 1 // TRUE：已处理
		}
		return 0 // FALSE：交给下一个处理器（Go 的 SIGINT 处理）
	})
	// 回调地址存到包级变量，防止 GC 回收 handler。
	consoleCloseCallback = cb

	kernel32 := windows.NewLazySystemDLL("kernel32.dll")
	procSetConsoleCtrlHandler := kernel32.NewProc("SetConsoleCtrlHandler")
	r, _, err := procSetConsoleCtrlHandler.Call(cb, 1)
	if r == 0 {
		log.Printf("warn: SetConsoleCtrlHandler: %v", err)
	}
}

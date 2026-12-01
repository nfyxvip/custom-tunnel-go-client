//go:build windows

// 自定义加密隧道 - Go 客户端：控制台窗口关闭时恢复系统代理。
//
// 问题：客户端只处理了 SIGINT/SIGTERM（Ctrl+C），关命令行窗口（点 X）时
// Windows 发的是 CTRL_CLOSE_EVENT，Go 不会把它转成 signal，signal.Notify
// 接不到；进程被直接杀掉，启动时保存的系统代理旧值没被恢复，系统代理就
// 留在指向已死监听（127.0.0.1:10809/10808）的状态，电脑上不了网。
// 本文件用 kernel32 的 SetConsoleCtrlHandler 注册控制台控制处理器，捕获
// CTRL_CLOSE_EVENT / CTRL_LOGOFF_EVENT / CTRL_SHUTDOWN_EVENT。
//
// v4.9 的修法（2026-11-29）为什么还会复现 —— 根因（2026-12-01 复查）：
// v4.9 在回调线程里直接做了全部清理：log.Printf + pm.Disable()（拿锁、
// 写注册表、调 WinINET InternetSetOption 广播）+ os.Exit(0)。但这个回调
// 跑在 Windows 创建的回调线程上，不是 Go 调度器管理的普通 goroutine：
// 在上面拿锁、分配内存、调会阻塞的 WinINET 广播（等所有顶层窗口处理
// WM_SETTINGCHANGE，某个窗口挂住就等很久）、再调 os.Exit，都是已知
// 不可靠的写法；一旦其中一步卡住，Windows 只给约 5 秒清理时间，到时
// 强行杀掉进程，代理就没恢复。更糟的是处理器按注册倒序调用、返回 TRUE
// 即不再调下一个处理器：我们的处理器先于 Go 运行时的处理器执行，
// 它一旦卡住，Go 运行时那个把 CTRL_CLOSE_EVENT 转成 SIGTERM、
// 再等 SIGTERM 处理 goroutine 退出进程的兜底路径也永远轮不到。
// （Go 1.24 运行时源码 runtime/os_windows.go 的 ctrlHandler：
// CTRL_CLOSE/LOGOFF/SHUTDOWN 转 SIGTERM，sigsend 成功后 block() 无限
// 等待程序自己退出——这条路本来能救场，但 v4.9 的处理器把它堵死了。）
//
// v4.13 的修法：回调线程只做最轻的一件事——用 atomic 标志关一个
// channel，立刻返回 TRUE；真正的恢复代理 + 退出由 main goroutine
// （正常 Go 线程，在 ConsoleCloseChan 上 select）执行。回调里不打日志、
// 不拿锁、不碰注册表、不调 os.Exit。
package proxy

import (
	"log"
	"sync"
	"sync/atomic"

	"golang.org/x/sys/windows"
)

// consoleCloseCallback 持有回调地址，进程存活期间不被 GC 回收。
var consoleCloseCallback uintptr

// consoleCloseCh 在控制台关闭/注销/关机时关闭一次；
// consoleCloseFired 保证只关一次（channel 重复 close 会 panic）。
var (
	consoleCloseCh    = make(chan struct{})
	consoleCloseFired atomic.Bool
	consoleCloseReg   sync.Once
)

// ConsoleCloseChan 返回一个 channel：控制台窗口被关闭
// （CTRL_CLOSE_EVENT）、用户注销（CTRL_LOGOFF_EVENT）或系统关机
// （CTRL_SHUTDOWN_EVENT）时关闭。调用方在 main goroutine 里 select
// 这个 channel，收到后在正常 Go 线程里做清理（恢复系统代理）再退出。
// CTRL_C_EVENT / CTRL_BREAK_EVENT 不在这里处理，返回 FALSE 交给 Go 自身
// 的运行时处理器（即现有的 SIGINT 路径），Ctrl+C 行为不变。
// 注册只做一次；重复调用返回同一个 channel。
func ConsoleCloseChan() <-chan struct{} {
	consoleCloseReg.Do(func() {
		cb := windows.NewCallback(func(ctrlType uint32) uintptr {
			switch ctrlType {
			case windows.CTRL_CLOSE_EVENT, windows.CTRL_LOGOFF_EVENT, windows.CTRL_SHUTDOWN_EVENT:
				// 只关 channel，立刻返回。回调线程上不做任何其他事。
				if consoleCloseFired.CompareAndSwap(false, true) {
					close(consoleCloseCh)
				}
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
	})
	return consoleCloseCh
}

// OnConsoleClose 注册一个控制台关闭回调：控制台窗口被关闭/用户注销/
// 系统关机时调用 onClose，onClose 只会执行一次。
// 注意：onClose 不再像 v4.9 那样直接跑在 Windows 回调线程上，而是在
// 一个普通 Go goroutine 里执行（等 ConsoleCloseChan 关闭后调用），
// 所以 onClose 里拿锁、打日志、恢复代理、调 os.Exit 都是安全的。
// 浏览器版（-sysproxy 模式）共用这个 helper，同样受益。
// 客户端 main 推荐直接用 ConsoleCloseChan() 在 main goroutine 里 select，
// 而不是经由这个包装——main goroutine 的 select 还能同时等信号与
// 代理服务退出，比再起一个 goroutine 更可控。
func OnConsoleClose(onClose func()) {
	ch := ConsoleCloseChan()
	go func() {
		<-ch
		onClose()
	}()
}

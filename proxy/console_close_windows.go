//go:build windows

// 自定义加密隧道 - Go 客户端：控制台窗口关闭时恢复系统代理。
//
// 本文件故意不注册任何控制台控制处理器（SetConsoleCtrlHandler）。
// v4.15 之前这里注册过自己的处理器，v4.13 的版本只关一个 channel 就
// 返回 TRUE——这是错的，根因（2026-12-01 定位）：
//
//   - 微软 HandlerRoutine 文档：处理器返回 TRUE 时，“no other handler
//     functions are called and the system terminates the process”。
//     返回 TRUE 不是“已处理、请等主线程清理”，而是“已处理、可以杀了”。
//     5 秒（SPI_GETHUNGAPPTIMEOUT）是处理器自身的运行上限，不是返回后
//     留给主线程的宽限。v4.13 的注释把这个语义理解反了。
//   - Go 1.24 运行时自己的处理器（runtime/os_windows.go 的 ctrlHandler）
//     才是正确的那条路：它把 CTRL_CLOSE_EVENT / CTRL_LOGOFF_EVENT /
//     CTRL_SHUTDOWN_EVENT 转成 SIGTERM 发给 signal.Notify 的接收方，
//     然后 block() 无限期挂起，给主线程留出清理时间（主线程调 os.Exit
//     后进程照常退出）。Go issue #41884 说的正是这个问题。
//   - 我们的处理器后注册、先调用，返回 TRUE 后运行时的处理器永远轮不到，
//     block() 永远不执行，主线程的清理（写注册表、调 WinINET 通知、
//     删状态文件）几乎不可能在进程被终止前跑完。用户 v4.14 实测：
//     点 X 关窗口后 .tunnel-sysproxy-state.json 还在（20:21），
//     Disable() 没跑到，浏览器 ERR_PROXY_CONNECTION_FAILED。
//
// 所以 v4.15 删掉了这套 ConsoleCloseChan 注册：关窗口、注销、关机
// 都由 Go 运行时转成 SIGTERM，走 cmd/client/main.go 里已有的
// signal.Notify(sigCh, SIGINT, SIGTERM) + shutdown() 那条路；
// 浏览器版同理，走它已有的 sigCh goroutine。v4.14 修的
// SETTINGS_CHANGED=39、WM_SETTINGCHANGE 广播、日志诚实化全部保留。
// 进程被强杀（taskkill /F、崩溃）时任何处理器都救不了，由
// cmd/client 的看门狗进程按状态文件恢复（见 watchdog_windows.go）。
package proxy

//go:build windows

// 自定义加密隧道 - Go 客户端：系统代理看门狗（Windows-only，v4.15）。
//
// 作用：父进程死后，按状态文件把系统代理恢复到父进程启动前的旧值。
// 关窗口的正常路径由 Go 运行时把 CTRL_CLOSE_EVENT 转成 SIGTERM、
// 主线程的 shutdown 恢复代理（见 proxy/console_close_windows.go）；
// 但 taskkill /F、崩溃、处理器失效这类“恢复代码根本没跑到”的死法，
// 只能靠一个独立进程在父进程死后收尾。看门狗就是这个安全网。
//
// 启动方式（父进程在 Enable() 之前 spawn，见 spawnWatchdog）：
// 同一个 tunnel-client.exe，加隐藏参数
// `-watchdog <父进程 PID> -watchdog-state <状态文件路径>`，
// 以 DETACHED_PROCESS + HideWindow 启动：不挂在任何控制台上，
// 所以点 X 的 CTRL_CLOSE_EVENT 发不到它；也不会再 spawn 看门狗、
// 不启动代理服务、不开控制台。
//
// 行为：等父进程句柄退出（WaitForSingleObject，INFINITE），然后
// 调 proxy.RecoverStaleStateForPID——仅当状态文件里记录的 PID ==
// 它看守的父进程 PID 且该 PID 已死时才恢复并删文件；PID 不符或
// 文件不在时直接退出。父进程正常退出时已删了状态文件，看门狗
// 醒来发现文件不在，直接退出。父进程在 Disable() 中途被杀
// （注册表已写回、文件未删）时，看门狗再恢复一次是幂等的，无害。
//
// 局限：看门狗自己也能被杀——`taskkill /F /IM tunnel-client.exe`
// 会按镜像名把父子两个一起杀掉，那时退回“下次启动恢复”
// （RecoverStaleState，现无条件执行）；双实例开系统代理由
// 状态文件旁的锁文件拦截（见 proxy/manager.go），看门狗以 PID
// 为键，PID 不符时不动文件，只做到不帮倒忙。
// 任务管理器里会看到两个 tunnel-client.exe，是正常的，
// 见 README-Windows.txt。
package main

import (
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"

	"tunnel-client/proxy"

	"golang.org/x/sys/windows"
)

// spawnWatchdog 启动看门狗子进程，返回子进程 PID。
// 父进程无条件调用（严-4：控制台可随时开代理，看门狗必须先在）；
// 启动失败只返回错误，
// 不影响父进程启动（看门狗是安全网，不是必需品）。
// cfgPath 是父进程实际用的配置文件路径（看门狗模式只用它来
// 满足 flag 解析，不读配置；状态文件路径单独传，见下）。
func spawnWatchdog(cfgPath, statePath string) (int, error) {
	exe, err := os.Executable()
	if err != nil {
		return 0, err
	}
	// 状态文件路径用绝对路径：子进程的工作目录与父进程未必相同，
	// 相对路径会在子进程里指向别处。
	absState, err := filepath.Abs(statePath)
	if err != nil {
		return 0, err
	}
	cmd := exec.Command(exe,
		"-config", cfgPath,
		"-watchdog", strconv.Itoa(os.Getpid()),
		"-watchdog-state", absState)
	cmd.SysProcAttr = &windows.SysProcAttr{
		// DETACHED_PROCESS：不挂在任何控制台上，点 X 的
		// CTRL_CLOSE_EVENT 发不到看门狗；HideWindow：不闪控制台窗口。
		CreationFlags: windows.DETACHED_PROCESS,
		HideWindow:    true,
	}
	// 看门狗的 stdin/stdout/stderr 不接管：DETACHED_PROCESS 下没有
	// 控制台可写，日志丢弃，不阻塞父进程。
	if err := cmd.Start(); err != nil {
		return 0, err
	}
	return cmd.Process.Pid, nil
}

// runWatchdog 是 -watchdog 模式的入口：等父进程死后恢复系统代理。
// 父进程句柄打不开时（父进程已经死了），直接尝试恢复一次再退出。
func runWatchdog(parentPID int, statePath string) {
	if parentPID <= 0 || statePath == "" {
		log.Fatalf("watchdog: bad arguments (parent pid %d, state file %q)", parentPID, statePath)
	}
	h, err := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(parentPID))
	if err != nil {
		// 父进程已经不在了：直接按状态文件恢复一次（若有残留）。
		log.Printf("watchdog: parent process %d already gone (%v), recovering if needed", parentPID, err)
		proxy.RecoverStaleStateForPID(statePath, parentPID)
		return
	}
	defer windows.CloseHandle(h)
	if _, err := windows.WaitForSingleObject(h, windows.INFINITE); err != nil {
		log.Printf("watchdog: wait for parent process %d failed: %v", parentPID, err)
		return
	}
	// 中-21：返回值 true 只表示“已处理/无需重试”（含无状态文件、
	// 从未开过代理），不能据此声称“已恢复”——旧日志是假阳性。
	if proxy.RecoverStaleStateForPID(statePath, parentPID) {
		log.Printf("watchdog: stale-state recovery check done for dead parent process (pid %d)", parentPID)
	} else {
		log.Printf("watchdog: stale state left in place for parent process (pid %d); next startup will retry", parentPID)
	}
}

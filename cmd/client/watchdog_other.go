//go:build !windows

// 自定义加密隧道 - Go 客户端：系统代理看门狗（非 Windows 存根）。
// 看门狗只在 Windows 上有意义（系统代理只在 Windows 上实现）；
// 其他平台上 -watchdog 模式直接报错退出，spawnWatchdog 是空操作。
package main

import "log"

// spawnWatchdog 在非 Windows 上是空操作（没有系统代理要守护）。
func spawnWatchdog(cfgPath, statePath string) (int, error) { return 0, nil }

// runWatchdog 在非 Windows 上直接报错退出。
func runWatchdog(parentPID int, statePath string) {
	log.Fatalf("watchdog: Windows-only")
}

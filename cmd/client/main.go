// 自定义加密隧道 - Go 客户端
// 用法：
//
//	tunnel-client -config client.yaml          启动 SOCKS5 + HTTP 代理
//	tunnel-client -config client.yaml -unproxy  只清除 Windows 系统代理，不启动
//
// 配置全在 YAML 里（见 config.example.yaml），不用改代码。
//
//	SOCKS5（默认 127.0.0.1:10808）+ HTTP/HTTPS 代理（默认 127.0.0.1:10809）
//	分流：按域名/IP 段决定走隧道还是直连；直连用本机 DNS，走隧道由服务端解析。
//	系统代理（Windows，可开关）、局域网监听（0.0.0.0，可开关）。
//	本地控制台（Web 界面，默认 http://127.0.0.1:10810）：浏览器打开，
//	点按钮切线路、开关系统代理、测连通性，不用重启客户端。
//
// 代理服务与系统代理的实现在 proxy 包里（与浏览器内置版共用）。
//
// 退出时恢复系统代理（v4.15 修法，见 proxy/console_close_windows.go）：
// 不再注册自己的控制台控制处理器——v4.13 那套处理器是错的：回调返回
// TRUE 的那一刻 Windows 就直接终止进程，主线程根本没机会清理
// （微软 HandlerRoutine 文档：返回 TRUE 时 no other handler called
// and the system terminates the process；5 秒是处理器自身的运行上限，
// 不是返回后留给主线程的宽限）。现在靠 Go 运行时自己的处理器：
// 它把关窗口（CTRL_CLOSE_EVENT）/注销/关机转成 SIGTERM 发给
// signal.Notify 的接收方，再 block() 挂起给主线程留出清理时间；
// Ctrl+C（SIGINT）、控制台“退出客户端”按钮、代理服务报错退出
// 都走同一个 shutdown（sync.Once，只执行一次）。
// 另外 Enable() 成功后会把旧代理值落盘到配置文件同目录的
// .tunnel-sysproxy-state.json，进程被强杀（taskkill /F、断电、崩溃）
// 导致没机会恢复时，由看门狗子进程（-watchdog 模式，见
// watchdog_windows.go）在父进程死后按文件里的旧值恢复；下次启动
// 也会先按文件里的旧值恢复。-unproxy 仍可手动清理。
// 目标：关掉客户端，系统就自动回到启动前不用代理的上网模式，
// 浏览器直接上网，不用手动清代理。
// v4.16：恢复提速——写注册表 + SETTINGS_CHANGED（39）先同步完成
// （浏览器下一次连接就直连），REFRESH（37）+ WM_SETTINGCHANGE 广播
// 改成最多等 300ms 的 best-effort，不再串行拖住退出；恢复耗时打进
// 日志（system proxy restored in …ms、shutdown complete in …ms），
// 供复测计时。看门狗路径同样受益（它也调 RestoreSystemProxy）。
package main

import (
	"flag"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"tunnel-client/console"
	"tunnel-client/proxy"
	"tunnel-client/tunnel"
)

func main() {
	log.SetFlags(log.LstdFlags | log.Lmicroseconds)
	log.SetOutput(os.Stderr)
	cfgPath := flag.String("config", "client.yaml", "path to client config file (YAML)")
	server := flag.String("server", "", "use this server from the servers list (overrides active_server in config)")
	unproxy := flag.Bool("unproxy", false, "clear Windows system proxy and exit")
	showVersion := flag.Bool("version", false, "print version and exit")
	// 看门狗模式（隐藏参数，父进程自动 spawn，用户不要手动调）：
	// 等 parentPID 的进程死后，按状态文件把系统代理恢复到旧值再退出。
	watchdogPID := flag.Int("watchdog", 0, "watchdog mode: watch this parent PID and restore the system proxy when it dies (internal use only)")
	watchdogState := flag.String("watchdog-state", "", "watchdog mode: path to the .tunnel-sysproxy-state.json file (internal use only)")
	flag.Parse()
	if *showVersion {
		log.SetFlags(0)
		log.Printf("tunnel-client %s", tunnel.VersionString())
		return
	}

	// 系统代理状态文件（兜底恢复用）：配置文件同目录的
	// .tunnel-sysproxy-state.json，只含 PID 与旧代理值，不含 PSK。
	statePath := proxy.SysproxyStateFilePath(*cfgPath)

	// 看门狗模式：不启动代理服务、不 spawn 看门狗、不开控制台，
	// 只等父进程死后恢复系统代理。
	if *watchdogPID != 0 {
		runWatchdog(*watchdogPID, *watchdogState)
		return
	}

	if *unproxy {
		if err := proxy.ClearSystemProxy(); err != nil {
			log.Fatalf("clear system proxy: %v", err)
		}
		proxy.RemoveSysProxyStateFile(statePath)
		log.Printf("system proxy cleared")
		return
	}

	cfg, err := tunnel.LoadConfigWithServer(*cfgPath, *server)
	if err != nil {
		log.Fatalf("load config: %v", err)
	}
	// Batch B：节点质量自动切换监控（配置开启时才真正启动）。
	cfg.StartNodeQualityMonitor()
	cfg.StartFlowStatsLogger() // v4.32：5 分钟可观测性汇总日志

	// 系统代理管理器：启动时按配置决定是否开启，控制台的按钮可随时开关，
	// 退出时恢复 Enable() 前保存的旧值。
	socksAddr, httpAddr := proxy.LocalProxyAddrs(cfg.SOCKSListen, cfg.HTTPListen)
	pm := proxy.NewManager(socksAddr, httpAddr)
	pm.SetStateFile(statePath)
	// 退出时恢复系统代理（defer 只覆盖正常 return 的路径；os.Exit 的路
	// 由下面的 shutdown 显式调 Disable，Disable 本身幂等，多调无害）。
	defer pm.Disable()

	// 优雅退出：恢复系统代理再退出。信号、控制台的
	// “退出客户端”按钮共用同一个 shutdown，只执行一次。
	// 注意：shutdown 只在正常 Go 线程里执行（main goroutine、
	// 信号 goroutine、控制台处理 goroutine）。
	var shutdownOnce sync.Once
	var consoleURLPath string // 控制台链接文件（Batch 4），退出时删除
	shutdown := func() {
		shutdownOnce.Do(func() {
			start := time.Now()
			log.Printf("shutting down...")
			if consoleURLPath != "" {
				_ = os.Remove(consoleURLPath) // os.Exit 不跑 defer，显式删
			}
			pm.Disable()
			cfg.ZeroKeyMaterial() // key-zero pilot：退出前清 PSK 字节
			log.Printf("shutdown complete in %v", time.Since(start).Round(time.Millisecond))
			os.Exit(0)
		})
	}

	// 信号：必须在 Enable() 之前注册，否则启动瞬间关窗口会漏掉事件
	// （Enable 之前代理还没设，漏了也没损失，但注册本身必须早于
	// 任何可能触发退出的操作）。Go 运行时会把关窗口
	// （CTRL_CLOSE_EVENT）/注销/关机转成 SIGTERM 发到这里，
	// 再 block() 挂起给主线程留出清理时间——这是 v4.15 起唯一
	// 的关窗口路径（见 proxy/console_close_windows.go）。
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	// 看门狗：无条件 spawn（严-4），放在 Enable() 之前——它等的是
	// 父进程句柄，Enable() 之后才写状态文件也不影响它；父进程被
	// 强杀时它按状态文件恢复。以前只在 system_proxy=true 时 spawn，
	// 但控制台可随时开代理：false 启动 → 控制台开代理 → 被强杀 →
	// 系统代理指向已死端口且无人恢复。现在只要平台支持就 spawn，
	// 从未开过代理时它醒来发现无状态文件、直接退出，无副作用。
	// 启动失败只打警告，不影响父进程（看门狗是安全网，不是必需品）。
	if proxy.SystemProxySupported {
		if wpid, err := spawnWatchdog(*cfgPath, statePath); err != nil {
			log.Printf("warn: start system proxy watchdog: %v", err)
		} else {
			log.Printf("system proxy watchdog started (pid %d)", wpid)
		}
	}

	// 启动时先恢复上次被强杀留下的系统代理（状态文件残留且 PID 已死），
	// 再按配置开启。恢复也无条件做（严-4）：上次 false 启动、控制台
	// 开了代理又被强杀，这次 false 启动也必须能把残留代理清掉。
	// 无残留文件、或另一实例还活着（PID 匹配检查）时是空操作，
	// 不会动不属于本进程的代理。
	pm.RecoverStaleState()
	if cfg.SystemProxy {
		if err := pm.Enable(); err != nil {
			log.Fatalf("set system proxy: %v", err)
		}
	}

	// 本地控制台（Web 界面）：默认 127.0.0.1:10810，配置 console_listen: "off" 可关闭。
	if cfg.ConsoleListen != "" && cfg.ConsoleListen != "off" {
		cs := console.New(cfg, pm, cfg.ConsoleListen, shutdown)
		go func() {
			if err := cs.Serve(); err != nil {
				log.Printf("console: %v", err)
			}
		}()
		// Batch 4：token 不进日志、不走 ?token= 查询参数。含
		// #token= fragment 的链接写进配置文件同目录的
		// .tunnel-console-url.txt（0600，退出时删除，token 每进程
		// 随机、旧文件随即失效），日志只打路径。用户打开该文件
		// 复制链接到浏览器即可切线路/开关系统代理。
		urlPath := filepath.Join(filepath.Dir(*cfgPath), ".tunnel-console-url.txt")
		consoleURLPath = urlPath
		link := "http://" + cfg.ConsoleListen + "/#token=" + cs.Token() + "\n"
		if err := os.WriteFile(urlPath, []byte(link), 0o600); err != nil {
			log.Printf("console: write console url file failed: %v (console at http://%s/, token unavailable)", err, cfg.ConsoleListen)
		} else {
			_ = os.Chmod(urlPath, 0o600) // 文件已存在时 WriteFile 不改权限，显式收紧
			log.Printf("console: open the link in %s to switch servers and toggle the system proxy (token is in that file, not in this log)", urlPath)
		}
	}

	// 代理服务：跑在 goroutine 里，出错时把错误发给 main goroutine，
	// 由它恢复系统代理后再退出（以前这里直接 log.Fatalf 调 os.Exit，
	// 会绕过 Disable，代理同样留下来）。
	errCh := make(chan error, 2)
	doneCh := make(chan struct{})
	var wg sync.WaitGroup
	if cfg.SOCKSListen != "" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := proxy.ServeSOCKS5(cfg, cfg.SOCKSListen); err != nil {
				select {
				case errCh <- err:
				default:
				}
			}
		}()
	}
	if cfg.HTTPListen != "" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := proxy.ServeHTTPProxy(cfg, cfg.HTTPListen); err != nil {
				select {
				case errCh <- err:
				default:
				}
			}
		}()
	}
	go func() {
		wg.Wait()
		close(doneCh)
	}()
	log.Printf("tunnel client %s (go) started: server %s (%s:%d), failover to %v", tunnel.VersionString(), cfg.ActiveServerName(), cfg.ServerHost, cfg.ServerPort, cfg.ServerNames())

	// 主循环：等信号、代理服务退出二者之一。关窗口（点 X）会经 Go
	// 运行时变成 SIGTERM 走 sigCh；以前是 wg.Wait() 死等，
	// 关窗口信号到了也没人处理——现在 select 能被唤醒。
	select {
	case <-sigCh:
		shutdown()
	case err := <-errCh:
		log.Printf("proxy server error: %v", err)
		pm.Disable()
		os.Exit(1)
	case <-doneCh:
		// 代理服务都退出了（正常情况下不会发生）：恢复代理后正常返回，
		// defer 的 Disable 会再调一次（幂等）。
		pm.Disable()
		return
	}
}

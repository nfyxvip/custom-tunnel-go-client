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
// 退出时恢复系统代理（v4.13 修法，见 proxy/console_close_windows.go）：
// 关窗口（CTRL_CLOSE_EVENT）时，Windows 回调线程只关一个 channel 就返回，
// 真正的恢复代理 + 退出由下面 main goroutine 的 select 执行；
// Ctrl+C（SIGINT）、控制台“退出客户端”按钮、代理服务报错退出
// 都走同一个 shutdown（sync.Once，只执行一次）。另外 Enable() 成功后
// 会把旧代理值落盘到配置文件同目录的 .tunnel-sysproxy-state.json，
// 进程被强杀（taskkill /F、断电、崩溃）导致没机会恢复时，下次启动
// 先按文件里的旧值恢复。-unproxy 仍可手动清理。
package main

import (
	"flag"
	"log"
	"os"
	"os/signal"
	"sync"
	"syscall"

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
	flag.Parse()

	// 系统代理状态文件（兜底恢复用）：配置文件同目录的
	// .tunnel-sysproxy-state.json，只含 PID 与旧代理值，不含 PSK。
	statePath := proxy.SysproxyStateFilePath(*cfgPath)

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

	// 系统代理管理器：启动时按配置决定是否开启，控制台的按钮可随时开关，
	// 退出时恢复 Enable() 前保存的旧值。
	socksAddr, httpAddr := proxy.LocalProxyAddrs(cfg.SOCKSListen, cfg.HTTPListen)
	pm := proxy.NewManager(socksAddr, httpAddr)
	pm.SetStateFile(statePath)
	// 退出时恢复系统代理（defer 只覆盖正常 return 的路径；os.Exit 的路
	// 由下面的 shutdown 显式调 Disable，Disable 本身幂等，多调无害）。
	defer pm.Disable()

	// 关窗口信号：必须在 Enable() 之前注册，否则启动瞬间关窗口
	// 会漏掉事件（Enable 之前代理还没设，漏了也没损失，但注册本身
	// 必须早于任何可能触发退出的操作）。
	closeCh := proxy.ConsoleCloseChan()

	// 优雅退出：恢复系统代理再退出。信号、关窗口、控制台的
	// “退出客户端”按钮共用同一个 shutdown，只执行一次。
	// 注意：shutdown 只在正常 Go 线程里执行（main goroutine、
	// 信号 goroutine、控制台处理 goroutine），绝不在 Windows 的
	// 控制台回调线程里执行——回调线程上拿锁/调 WinINET/调 os.Exit
	// 是 v4.9 修复失效的根因（见 proxy/console_close_windows.go）。
	var shutdownOnce sync.Once
	shutdown := func() {
		shutdownOnce.Do(func() {
			log.Printf("shutting down...")
			pm.Disable()
			os.Exit(0)
		})
	}

	// 启动时先恢复上次被强杀留下的系统代理（状态文件残留且 PID 已死），
	// 再按配置开启。另一实例还活着时只打警告、不动它的代理。
	if cfg.SystemProxy {
		pm.RecoverStaleState()
		if err := pm.Enable(); err != nil {
			log.Fatalf("set system proxy: %v", err)
		}
	}

	// 信号：Ctrl+C / 终止时恢复系统代理再退出。Go 运行时会把
	// CTRL_CLOSE_EVENT 也转成 SIGTERM（runtime 的 ctrlHandler），
	// 但我们的 ConsoleCloseChan 处理器先执行、返回 TRUE 后运行时
	// 的处理器不再被调用，所以 SIGTERM 在这里只是第二层兜底。
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	// 本地控制台（Web 界面）：默认 127.0.0.1:10810，配置 console_listen: "off" 可关闭。
	if cfg.ConsoleListen != "" && cfg.ConsoleListen != "off" {
		cs := console.New(cfg, pm, cfg.ConsoleListen, shutdown)
		go func() {
			if err := cs.Serve(); err != nil {
				log.Printf("console: %v", err)
			}
		}()
		// H-4（v4.11）：控制台 token 不再内嵌进页面，打开页面须带它——
		// 启动日志里只打印这一次含 token 的完整链接（浏览器打开直接可用；
		// curl 等外部调用也可从这里取）。不带 token 的 GET / 直接 403。
		log.Printf("console: open http://%s/?token=%s in your browser to switch servers and toggle the system proxy", cfg.ConsoleListen, cs.Token())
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
	log.Printf("tunnel client (go) started: server %s (%s:%d), failover to %v", cfg.ActiveServerName(), cfg.ServerHost, cfg.ServerPort, cfg.ServerNames())

	// 主循环：等关窗口、信号、代理服务退出三者之一。以前是 wg.Wait()
	// 死等，关窗口信号到了也没人处理——现在 select 能被唤醒。
	select {
	case <-closeCh:
		log.Printf("console closing, restoring system proxy...")
		shutdown()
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

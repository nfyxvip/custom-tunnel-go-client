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

	if *unproxy {
		if err := proxy.ClearSystemProxy(); err != nil {
			log.Fatalf("clear system proxy: %v", err)
		}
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
	if cfg.SystemProxy {
		if err := pm.Enable(); err != nil {
			log.Fatalf("set system proxy: %v", err)
		}
	}

	// 优雅退出：恢复系统代理再退出。信号处理和控制台的“退出客户端”按钮共用。
	shutdown := func() {
		log.Printf("shutting down...")
		pm.Disable()
		os.Exit(0)
	}

	// 关窗口（点 X）/注销/关机时也恢复系统代理再退出。
	// 这些事件不会变成 SIGINT/SIGTERM，signal.Notify 接不到；
	// 不注册处理器的话进程被直接杀掉，系统代理就留在指向已死监听的状态。
	proxy.OnConsoleClose(shutdown)

	// 信号：Ctrl+C / 终止时恢复系统代理再退出。
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		shutdown()
	}()

	// 本地控制台（Web 界面）：默认 127.0.0.1:10810，配置 console_listen: "off" 可关闭。
	if cfg.ConsoleListen != "" && cfg.ConsoleListen != "off" {
		cs := console.New(cfg, pm, cfg.ConsoleListen, shutdown)
		go func() {
			if err := cs.Serve(); err != nil {
				log.Printf("console: %v", err)
			}
		}()
		// CON-1：控制台 token 只在启动时打印这一次（改状态的 POST 要带它，
		// 控制台页面里已内嵌，浏览器打开页面直接可用；curl 等外部调用可从这里取）。
		log.Printf("console token: %s", cs.Token())
	}

	var wg sync.WaitGroup
	if cfg.SOCKSListen != "" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := proxy.ServeSOCKS5(cfg, cfg.SOCKSListen); err != nil {
				log.Fatalf("socks5: %v", err)
			}
		}()
	}
	if cfg.HTTPListen != "" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := proxy.ServeHTTPProxy(cfg, cfg.HTTPListen); err != nil {
				log.Fatalf("http proxy: %v", err)
			}
		}()
	}
	log.Printf("tunnel client (go) started: server %s (%s:%d), failover to %v", cfg.ActiveServerName(), cfg.ServerHost, cfg.ServerPort, cfg.ServerNames())
	if cfg.ConsoleListen != "" && cfg.ConsoleListen != "off" {
		log.Printf("console: open http://%s in your browser to switch servers and toggle the system proxy", cfg.ConsoleListen)
	}
	wg.Wait()
}

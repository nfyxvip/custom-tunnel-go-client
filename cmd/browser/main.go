// 自定义加密隧道 - 浏览器内置版（Windows）
// 用法：
//   tunnel-browser.exe -config client.yaml          启动隧道 + 内嵌浏览器
//   tunnel-browser.exe -config client.yaml -unproxy  只清除 Windows 系统代理，不启动
// 双击即用：先启动 SOCKS5 + HTTP 代理（与普通客户端相同的分流规则），
// 再把 Windows 系统代理指向本客户端，最后打开一个内嵌浏览器窗口
// （系统 WebView2 / Edge 引擎，不用另外下载 Chromium）。
// WebView2 走 Windows 系统代理，所以浏览器流量自动进隧道；
// 国内网站按 client.yaml 的分流规则直连。
// 关闭浏览器窗口即退出并恢复原来的系统代理。不要先关后面的控制台窗口，
// 否则进程被强行结束，系统代理来不及恢复（可用 -unproxy 清除）。
package main

import (
	"flag"
	"log"
	"os"
	"os/signal"
	"sync/atomic"
	"syscall"

	"tunnel-client/proxy"
	"tunnel-client/tunnel"

	webview "github.com/webview/webview_go"
)

// startPage 内置起始页：搜索框 + 常用链接。纯静态 HTML，不依赖任何外部资源，
// 隧道还没连上也能立刻显示。
const startPage = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<title>隧道浏览器</title>
<style>
body{font-family:"Microsoft YaHei","Segoe UI",sans-serif;background:#f5f6fa;color:#222;margin:0;padding:48px 16px;text-align:center}
h1{font-size:28px;margin:0 0 8px}
p{color:#666;font-size:14px;line-height:1.8}
form{margin:28px auto 8px;max-width:560px;display:flex;gap:8px}
input{flex:1;padding:12px 14px;font-size:16px;border:1px solid #ccc;border-radius:8px;outline:none}
input:focus{border-color:#4a90d9}
button{padding:12px 22px;font-size:16px;border:0;border-radius:8px;background:#4a90d9;color:#fff;cursor:pointer}
.links{margin-top:32px}
.links a{display:inline-block;margin:6px 10px;padding:10px 18px;font-size:15px;color:#4a90d9;background:#fff;border:1px solid #dfe3ea;border-radius:8px;text-decoration:none}
.links a:hover{border-color:#4a90d9}
.note{margin-top:40px;font-size:13px;color:#999}
</style>
</head>
<body>
<h1>隧道浏览器</h1>
<p>流量经加密隧道出境（出口为隧道服务器）；国内网站按分流规则直连。<br>
关闭本窗口即退出隧道并恢复原来的系统代理。</p>
<form action="https://www.google.com/search" method="get">
<input type="text" name="q" placeholder="Google 搜索…" autofocus>
<button type="submit">搜索</button>
</form>
<div class="links">
<a href="https://www.google.com">Google</a>
<a href="https://www.youtube.com">YouTube</a>
<a href="https://github.com">GitHub</a>
<a href="https://www.wikipedia.org">Wikipedia</a>
<a href="https://x.com">X</a>
<a href="https://ipinfo.io">查出口 IP</a>
</div>
<p class="note">点“查出口 IP”可确认当前出口地址是否为隧道服务器。<br>
如果页面打不开，先看后面控制台窗口的日志（是否连上隧道）；控制台不要先关。</p>
</body>
</html>
`

func main() {
	log.SetFlags(log.LstdFlags | log.Lmicroseconds)
	log.SetOutput(os.Stderr)
	cfgPath := flag.String("config", "client.yaml", "path to client config file (YAML)")
	unproxy := flag.Bool("unproxy", false, "clear Windows system proxy and exit")
	flag.Parse()

	if *unproxy {
		if err := proxy.ClearSystemProxy(); err != nil {
			log.Fatalf("clear system proxy: %v", err)
		}
		log.Printf("system proxy cleared")
		return
	}

	cfg, err := tunnel.LoadConfig(*cfgPath)
	if err != nil {
		log.Fatalf("load config: %v", err)
	}

	// 先启动代理服务（与普通客户端相同）。
	if cfg.SOCKSListen != "" {
		go func() {
			if err := proxy.ServeSOCKS5(cfg, cfg.SOCKSListen); err != nil {
				log.Fatalf("socks5: %v", err)
			}
		}()
	}
	if cfg.HTTPListen != "" {
		go func() {
			if err := proxy.ServeHTTPProxy(cfg, cfg.HTTPListen); err != nil {
				log.Fatalf("http proxy: %v", err)
			}
		}()
	}

	// 浏览器版强制开系统代理：WebView2 只认系统代理，不开它浏览器就直连了。
	// 与 client.yaml 里 system_proxy 的值无关；退出时恢复旧值。
	socksAddr, httpAddr := proxy.LocalProxyAddrs(cfg.SOCKSListen, cfg.HTTPListen)
	oldProxy, err := proxy.SetSystemProxy(socksAddr, httpAddr)
	if err != nil {
		log.Fatalf("set system proxy: %v", err)
	}

	// 信号：Ctrl+C 时让浏览器主循环退出，走正常清理流程（恢复系统代理）。
	var wv atomic.Value // 存放 webview.WebView
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		log.Printf("shutting down...")
		if v := wv.Load(); v != nil {
			v.(webview.WebView).Terminate()
		} else {
			// 窗口还没建起来：直接恢复系统代理并退出。
			proxy.RestoreSystemProxy(oldProxy)
			os.Exit(0)
		}
	}()

	// 建浏览器窗口（必须在主线程；webview 包的 init 已锁定主线程）。
	w := webview.New(false)
	wv.Store(w)
	w.SetTitle("隧道浏览器")
	w.SetSize(1200, 800, webview.HintNone)
	w.SetHtml(startPage)
	log.Printf("tunnel browser started: server %s:%d", cfg.ServerHost, cfg.ServerPort)
	w.Run()
	w.Destroy()

	// 窗口关闭：恢复系统代理再退出。
	proxy.RestoreSystemProxy(oldProxy)
	log.Printf("tunnel browser exited")
}

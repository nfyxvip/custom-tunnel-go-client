// 自定义加密隧道 - 浏览器内置版（Windows）
// 用法：
//
//	tunnel-browser.exe -config client.yaml          启动隧道 + 内嵌浏览器
//	tunnel-browser.exe -config client.yaml -unproxy  只清除旧版本残留的 Windows 系统代理，不启动
//	tunnel-browser.exe -config client.yaml -sysproxy  启动时同时设 Windows 系统代理（见下），退出时恢复
//
// 双击即用：先启动 SOCKS5 + HTTP 代理，再打开一个内嵌浏览器窗口
// （系统 WebView2 / Edge 引擎，不用另外下载 Chromium）。
// 只有内置浏览器走代理：代理地址只通过 --proxy-server 传给这一个
// WebView2 实例（WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS），不改 Windows
// 系统代理；电脑里的其他软件和其他浏览器一律不受影响。
// 例外：-sysproxy 模式会同时设 Windows 系统代理（和普通客户端一样，
// 指向本浏览器自己的 HTTP 代理），退出时恢复。给 WebView2 不认内置
// 代理参数的机器用：它启动时读系统代理，比环境变量可靠。
// （旧版本是强制开系统代理的；-unproxy 就是用来清掉旧版本可能残留的系统代理。）
//
// 与普通客户端不同，浏览器版是全局代理模式：所有公网流量都走隧道，
// 不按 client.yaml 的域名/geoip/geosite 规则直连（避免 ping0.cc 这类检测
// 看到“多出口 US+CN”）。只保留 CIDR 规则（内网地址直连：隧道服务端够不着
// 用户的局域网，而且内网 IP 不参与指纹检测）。
// 关闭最后一个浏览器窗口即退出。不用先关后面的控制台窗口，
// 关控制台窗口（点 X）时 Go 运行时会把 CTRL_CLOSE_EVENT 转成
// SIGTERM，走信号处理那条路恢复系统代理（只在 -sysproxy 模式下
// 真正做过什么；默认模式下系统代理本来就没动过）。
// 进程被强杀（taskkill /F）时任何处理器都救不了，
// -sysproxy 模式下会留下系统代理，跑一次 -unproxy 就能清掉。
//
// 浏览器窗口自带工具栏（地址栏 + 后退/前进/刷新/主页/新窗口），
// 并做了指纹伪装：时区 America/Los_Angeles、语言 en-US、UA 与引擎版本一致。
// 详见 README-Browser.txt 的“指纹伪装”一节。
package main

import (
	"flag"
	"log"
	"os"
	"os/signal"
	"strings"
	"sync"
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
<p>流量全部经加密隧道出境（出口为隧道服务器）；内网地址直连。<br>
只内置浏览器走隧道，不改系统代理；关闭所有窗口即退出隧道。</p>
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

// fingerprintJS 指纹伪装（每个页面加载时注入，见 webview.Init）。
// 只改浏览器内上报的值，不改系统设置。
//   - 时区：伪装成 America/Los_Angeles（和隧道出口洛杉矶一致）。
//     覆盖 Intl.DateTimeFormat（默认时区 + resolvedOptions）、
//     Date.prototype.getTimezoneOffset 与本地墙上时间读数、toString/toTimeString。
//   - 语言：navigator.language / navigator.languages 改成 en-US。
//     （--lang=en-US 浏览器参数是第一道；这里是兜底，保证 JS 读到的也是 en-US。）
//   - UA：把 navigator.userAgent 规范化成与当前引擎版本一致的干净 Chrome UA
//     （版本号取自真实运行时，不硬编码；去掉 Edg/ 标记）。
//
// 注意：HTTP 请求头里的 User-Agent 不受 JS 影响，仍是 WebView2 原生的；
// 但 ping0.cc 这类检测读的是 JS 的 navigator.userAgent，所以这里改的够用。
const fingerprintJS = `(function () {
  'use strict';
  try {
    // ---------- 时区 America/Los_Angeles ----------
    // 返回某时刻在洛杉矶应有的 getTimezoneOffset 值（PDT +420，PST +480）。
    function laOffset(d) {
      var y = d.getUTCFullYear();
      function nthSunday(year, month, n) {
        var first = new Date(Date.UTC(year, month, 1));
        var date = 1 + ((7 - first.getUTCDay()) % 7) + (n - 1) * 7;
        return Date.UTC(year, month, date);
      }
      // 夏令时：3 月第 2 个周日 10:00 UTC 开始，11 月第 1 个周日 09:00 UTC 结束。
      var start = nthSunday(y, 2, 2) + 10 * 3600 * 1000;
      var end = nthSunday(y, 10, 1) + 9 * 3600 * 1000;
      var t = d.getTime();
      if (t >= start && t < end) return 420; // PDT
      return 480; // PST
    }
    function laName(d) {
      return laOffset(d) === 420 ? 'Pacific Daylight Time' : 'Pacific Standard Time';
    }
    function laGMT(d) {
      return laOffset(d) === 420 ? 'GMT-0700' : 'GMT-0800';
    }
    var origGetTimezoneOffset = Date.prototype.getTimezoneOffset;
    // 把日期平移到“系统本地读数 = 洛杉矶墙上时间”的那个时刻。
    function laShifted(d) {
      var sysOff = origGetTimezoneOffset.call(d);
      return new Date(d.getTime() + (sysOff - laOffset(d)) * 60000);
    }
    Date.prototype.getTimezoneOffset = function () { return laOffset(this); };
    // 本地墙上时间读数（年/月/日/星期/时/分/秒/毫秒）全部按洛杉矶。
    var origGetFullYear = Date.prototype.getFullYear;
    var origGetMonth = Date.prototype.getMonth;
    var origGetDate = Date.prototype.getDate;
    var origGetDay = Date.prototype.getDay;
    var origGetHours = Date.prototype.getHours;
    var origGetMinutes = Date.prototype.getMinutes;
    var origGetSeconds = Date.prototype.getSeconds;
    var origGetMilliseconds = Date.prototype.getMilliseconds;
    Date.prototype.getFullYear = function () { return origGetFullYear.call(laShifted(this)); };
    Date.prototype.getMonth = function () { return origGetMonth.call(laShifted(this)); };
    Date.prototype.getDate = function () { return origGetDate.call(laShifted(this)); };
    Date.prototype.getDay = function () { return origGetDay.call(laShifted(this)); };
    Date.prototype.getHours = function () { return origGetHours.call(laShifted(this)); };
    Date.prototype.getMinutes = function () { return origGetMinutes.call(laShifted(this)); };
    Date.prototype.getSeconds = function () { return origGetSeconds.call(laShifted(this)); };
    Date.prototype.getMilliseconds = function () { return origGetMilliseconds.call(laShifted(this)); };
    // toString / toTimeString：按洛杉矶渲染，并替换 GMT 偏移和时区名。
    var origToString = Date.prototype.toString;
    var origToTimeString = Date.prototype.toTimeString;
    function laToString(d, origFn) {
      var s = origFn.call(laShifted(d));
      s = s.replace(/GMT[+-]\d{4}/, laGMT(d));
      s = s.replace(/\([^)]*\)\s*$/, '(' + laName(d) + ')');
      return s;
    }
    Date.prototype.toString = function () { return laToString(this, origToString); };
    Date.prototype.toTimeString = function () { return laToString(this, origToTimeString); };
    // Intl：默认时区强制 America/Los_Angeles；resolvedOptions 永远上报 LA。
    var OrigDTF = Intl.DateTimeFormat;
    function SpoofedDTF(locales, options) {
      options = options ? Object.assign({}, options) : {};
      if (!options.timeZone) options.timeZone = 'America/Los_Angeles';
      return new OrigDTF(locales, options);
    }
    SpoofedDTF.prototype = OrigDTF.prototype;
    SpoofedDTF.supportedLocalesOf = OrigDTF.supportedLocalesOf;
    Intl.DateTimeFormat = SpoofedDTF;
    var origResolved = OrigDTF.prototype.resolvedOptions;
    OrigDTF.prototype.resolvedOptions = function () {
      var r = origResolved.call(this);
      r.timeZone = 'America/Los_Angeles';
      return r;
    };
    // toLocaleString 系列：用原始方法格式化“平移后的日期”，保留原生默认格式
    // （日期+时间）；调用者明确指定了 timeZone 时不平移、尊重其选择。
    var origToLocaleString = Date.prototype.toLocaleString;
    var origToLocaleDateString = Date.prototype.toLocaleDateString;
    var origToLocaleTimeString = Date.prototype.toLocaleTimeString;
    Date.prototype.toLocaleString = function (locales, options) {
      if (options && options.timeZone) return origToLocaleString.call(this, locales, options);
      return origToLocaleString.call(laShifted(this), locales, options);
    };
    Date.prototype.toLocaleDateString = function (locales, options) {
      if (options && options.timeZone) return origToLocaleDateString.call(this, locales, options);
      return origToLocaleDateString.call(laShifted(this), locales, options);
    };
    Date.prototype.toLocaleTimeString = function (locales, options) {
      if (options && options.timeZone) return origToLocaleTimeString.call(this, locales, options);
      return origToLocaleTimeString.call(laShifted(this), locales, options);
    };
  } catch (e) {}

  try {
    // ---------- 语言 en-US ----------
    Object.defineProperty(navigator, 'language', { get: function () { return 'en-US'; }, configurable: true });
    Object.defineProperty(navigator, 'languages', { get: function () { return ['en-US', 'en']; }, configurable: true });
  } catch (e) {}

  try {
    // ---------- UA：与当前引擎版本一致的干净 Chrome UA ----------
    // WebView2 自带的 UA 本来就与引擎同版本；这里只去掉 Edg/ 标记，
    // 让它看起来像普通 Chrome，并保证版本号取自真实运行时，不会写错。
    var realUA = navigator.userAgent || '';
    var m = realUA.match(/Chrome\/([\d.]+)/);
    var p = realUA.match(/\(([^)]+)\)/);
    if (m) {
      var ver = m[1];
      var plat = p ? p[1] : 'Windows NT 10.0; Win64; x64';
      var cleanUA = 'Mozilla/5.0 (' + plat + ') AppleWebKit/537.36 (KHTML, like Gecko) Chrome/' + ver + ' Safari/537.36';
      Object.defineProperty(navigator, 'userAgent', { get: function () { return cleanUA; }, configurable: true });
      Object.defineProperty(navigator, 'appVersion', { get: function () { return '5.0 (' + plat + ') AppleWebKit/537.36 (KHTML, like Gecko) Chrome/' + ver + ' Safari/537.36'; }, configurable: true });
      Object.defineProperty(navigator, 'vendor', { get: function () { return 'Google Inc.'; }, configurable: true });
    }
  } catch (e) {}
})();`

// toolbarJS 浏览器工具栏（每个页面加载时注入，见 webview.Init）。
// 用 Shadow DOM 实现，避免页面自己的样式干扰；只在顶层页面注入，不进 iframe。
// 功能：后退 / 前进 / 刷新 / 主页 / 地址栏（输入网址回车跳转，不是网址当 Google 搜索）/ 新窗口。
// 地址栏每 300ms 同步一次当前页面 URL（输入框获得焦点时不打扰正在打字）。
const toolbarJS = `(function () {
  'use strict';
  // Init 脚本在 document 创建时就跑，那时 DOM 还没解析，documentElement 可能为 null。
  // 必须等 DOM 就绪再注入，否则 appendChild 会抛错、工具栏静默消失（之前 bug 的根因）。
  // 另外：YouTube 等站发了 require-trusted-types-for 'script'，给 innerHTML 赋字符串会
  // 直接抛 TypeError，所以工具栏必须全用 DOM API + CSSOM 搭（createElement / textContent /
  // el.style），不能用 innerHTML，也不能用 <style>（会被站点的 style-src CSP 挡掉）。
  function inject() {
  try {
    if (window !== window.top) return; // 只在顶层页面加工具栏，不进 iframe
    if (document.getElementById('__tunnel_tb_host')) return; // 已注入
    var host = document.createElement('div');
    host.id = '__tunnel_tb_host';
    host.style.cssText = 'position:fixed;bottom:0;left:0;right:0;height:44px;z-index:2147483647;';
    var root = host.attachShadow({ mode: 'open' });
    function mkBtn(label, title) {
      var b = document.createElement('button');
      b.type = 'button';
      b.title = title;
      b.textContent = label;
      b.style.cssText = 'flex:0 0 auto;min-width:32px;height:30px;padding:0 8px;border:1px solid #dadce0;border-radius:6px;background:#fff;color:#202124;cursor:pointer;font-size:14px';
      b.addEventListener('mouseover', function () { b.style.background = '#eef2f7'; });
      b.addEventListener('mouseout', function () { b.style.background = '#fff'; });
      return b;
    }
    var bar = document.createElement('div');
    bar.style.cssText = 'display:flex;align-items:center;gap:6px;height:44px;padding:0 8px;background:#f8f9fa;border-bottom:1px solid #dadce0;font-family:"Segoe UI","Microsoft YaHei",sans-serif;font-size:14px;box-sizing:border-box';
    var back = mkBtn('\u25C0', '后退');
    var fwd = mkBtn('\u25B6', '前进');
    var reload = mkBtn('\u21BB', '刷新');
    var home = mkBtn('\u2302', '主页');
    var addr = document.createElement('input');
    addr.id = 'tb-addr';
    addr.type = 'text';
    addr.placeholder = '输入网址或搜索…';
    addr.spellcheck = false;
    addr.autocomplete = 'off';
    addr.style.cssText = 'flex:1;min-width:0;height:30px;padding:0 10px;border:1px solid #dadce0;border-radius:6px;font-size:14px;outline:none;box-sizing:border-box;background:#fff;color:#202124';
    var goBtn = mkBtn('前往', '前往');
    var newBtn = mkBtn('\uFF0B 新窗口', '新窗口');
    bar.appendChild(back);
    bar.appendChild(fwd);
    bar.appendChild(reload);
    bar.appendChild(home);
    bar.appendChild(addr);
    bar.appendChild(goBtn);
    bar.appendChild(newBtn);
    root.appendChild(bar);
    var parent = document.documentElement || document.body;
    parent.appendChild(host);
    try { document.documentElement.style.paddingBottom = '44px'; } catch (e) {}
    // 全屏时工具栏会盖住视频的一部分：进全屏就把工具栏藏起来并去掉底边距，
    // 退出全屏再恢复。host 只是 display:none（没删掉），ensure() 的自检不会重复注入。
    function syncFullscreen() {
      var isFs = false;
      try { isFs = !!document.fullscreenElement; } catch (e) {}
      host.style.display = isFs ? 'none' : '';
      try { document.documentElement.style.paddingBottom = isFs ? '0px' : '44px'; } catch (e) {}
    }
    document.addEventListener('fullscreenchange', syncFullscreen);
    document.addEventListener('webkitfullscreenchange', syncFullscreen);
    syncFullscreen();
    var addrFocused = false;
    addr.addEventListener('focus', function () { addrFocused = true; addr.style.borderColor = '#4a90d9'; });
    addr.addEventListener('blur', function () { addrFocused = false; addr.style.borderColor = '#dadce0'; });
    function curURL() { return window.location.href || ''; }
    function showURL() {
      if (addrFocused) return;
      var u = curURL();
      if (u === 'about:blank') u = '';
      if (addr.value !== u) addr.value = u;
    }
    function norm(s) {
      s = (s || '').replace(/^\s+|\s+$/g, '');
      if (!s) return '';
      if (/^https?:\/\//i.test(s)) return s;
      if (/^(localhost|\d{1,3}(\.\d{1,3}){3})(:\d+)?(\/\S*)?$/.test(s)) return 'http://' + s;
      if (/^[^\s]+\.[a-z]{2,}([:/?#]\S*)?$/i.test(s)) return 'https://' + s;
      return 'https://www.google.com/search?q=' + encodeURIComponent(s);
    }
    function go() {
      var u = norm(addr.value);
      if (u) window.location.href = u;
    }
    back.addEventListener('click', function () { window.history.back(); });
    fwd.addEventListener('click', function () { window.history.forward(); });
    reload.addEventListener('click', function () { window.location.reload(); });
    home.addEventListener('click', function () {
      if (window.__tunnelHome) { window.__tunnelHome().catch(function () {}); }
    });
    goBtn.addEventListener('click', go);
    newBtn.addEventListener('click', function () {
      if (window.__tunnelNewWindow) { window.__tunnelNewWindow().catch(function () {}); }
    });
    addr.addEventListener('keydown', function (ev) {
      if (ev.key === 'Enter') { ev.preventDefault(); go(); }
    });
    window.addEventListener('popstate', showURL);
    window.addEventListener('hashchange', showURL);
    setInterval(showURL, 300);
    showURL();
  } catch (e) {}
  }
  // DOM 就绪后再注入；若已就绪则立即注入。
  // 注意：只靠 DOMContentLoaded 不够——有的页面（如 Google）导航后该事件的
  // 时序和 documentElement 的出现时机不稳定，工具栏会再次消失。
  // 所以用多重保障：DOMContentLoaded + load + pageshow + MutationObserver
  //（等 documentElement 出现）+ 每 800ms 自检一次（被人/页面删了也能补回来）。
  function ensure() {
    try {
      if (document.getElementById('__tunnel_tb_host')) return;
    } catch (e) { return; }
    if (document.readyState === 'loading' || !document.documentElement) return;
    inject();
  }
  document.addEventListener('DOMContentLoaded', ensure);
  window.addEventListener('load', ensure);
  window.addEventListener('pageshow', ensure);
  if (typeof MutationObserver !== 'undefined') {
    try {
      var mo = new MutationObserver(function () { ensure(); });
      mo.observe(document, { childList: true, subtree: true });
    } catch (e) {}
  }
  setInterval(ensure, 800);
  ensure();
})();`

// windowsMu / windows 追踪所有打开的浏览器窗口。
// webview 库内部维护窗口计数，只有最后一个窗口关闭时才结束消息循环，
// 所以主窗口的 Run() 会等到所有窗口都关了才返回；之后再统一 Destroy。
var (
	windowsMu sync.Mutex
	windows   []webview.WebView
)

func trackWindow(w webview.WebView) {
	windowsMu.Lock()
	windows = append(windows, w)
	windowsMu.Unlock()
}

// browserConfig：浏览器版用全局代理模式。
// 复制一份配置，只保留 CIDR 规则（内网地址直连），其余域名/geoip/geosite
// 规则全部去掉，默认动作强制为 proxy。这样所有公网流量都走隧道，
// ping0.cc 这类检测只会看到一个出口 IP（隧道服务器）。
// 普通客户端的分流逻辑不受影响（它用原始 cfg）。
func browserConfig(cfg *tunnel.Config) *tunnel.Config {
	bc := *cfg
	var keep []tunnel.Rule
	for _, r := range cfg.Rules {
		if strings.Contains(r.Pattern, "/") {
			keep = append(keep, r) // CIDR（内网段）保留直连
		}
	}
	bc.Rules = keep
	bc.DefaultAction = "proxy"
	return &bc
}

// newBrowserWindow 建一个浏览器窗口（工具栏 + 指纹注入 + 主页/新窗口绑定）。
// 注意：不要在这里调 Run()——主窗口的消息循环会同时处理所有同线程窗口；
// 最后一个窗口关闭时 Run() 才返回。
func newBrowserWindow() webview.WebView {
	w := webview.New(false)
	w.SetTitle("隧道浏览器")
	w.SetSize(1200, 800, webview.HintNone)
	w.Init(fingerprintJS)
	w.Init(toolbarJS)
	if err := w.Bind("__tunnelHome", func() error {
		w.Dispatch(func() { w.SetHtml(startPage) })
		return nil
	}); err != nil {
		log.Printf("bind __tunnelHome: %v", err)
	}
	if err := w.Bind("__tunnelNewWindow", func() error {
		w.Dispatch(func() {
			nw := newBrowserWindow()
			trackWindow(nw)
			nw.SetHtml(startPage)
		})
		return nil
	}); err != nil {
		log.Printf("bind __tunnelNewWindow: %v", err)
	}
	return w
}

// reexecWithEdgeSwitches 用给定的 argv（已带上 --edge-webview-switches）
// 重起当前进程，然后父进程直接退出。重起发生在绑定端口、碰系统代理
// 之前，所以父进程什么都不用清理。失败时只记日志并返回，让浏览器继续
// 在本进程里跑（只剩环境变量那条通道，非管理员运行时仍能工作）。
func reexecWithEdgeSwitches(newArgs []string) {
	exe, err := os.Executable()
	if err != nil {
		exe = os.Args[0]
	}
	files := []*os.File{os.Stdin, os.Stdout, os.Stderr}
	for _, f := range files {
		if f == nil {
			files = nil
			break
		}
	}
	attr := &os.ProcAttr{Files: files, Env: os.Environ()}
	if _, err := os.StartProcess(exe, newArgs, attr); err != nil {
		log.Printf("re-exec with --edge-webview-switches failed: %v; continuing without it", err)
		return
	}
	log.Printf("re-launched with --edge-webview-switches (elevated WebView2 ignores the environment variable)")
	os.Exit(0)
}

func main() {
	log.SetFlags(log.LstdFlags | log.Lmicroseconds)
	log.SetOutput(os.Stderr)
	cfgPath := flag.String("config", "client.yaml", "path to client config file (YAML)")
	server := flag.String("server", "", "use this server from the servers list (overrides active_server in config)")
	unproxy := flag.Bool("unproxy", false, "clear Windows system proxy left by older versions and exit")
	sysproxy := flag.Bool("sysproxy", false, "also set the Windows system proxy to this browser's HTTP proxy while running (use when WebView2 ignores the per-instance proxy); restored on exit")
	// WebView2 自己从命令行读这个参数（见下面的重起说明）；本程序不使用它的值，
	// 但必须注册，否则重起后的子进程会在 flag.Parse() 里因为未知参数而退出。
	flag.String("edge-webview-switches", "", "WebView2 browser switches (read by WebView2 itself from the app command line; ignored by this app)")
	flag.Parse()

	if *unproxy {
		if err := proxy.ClearSystemProxy(); err != nil {
			log.Fatalf("clear system proxy: %v", err)
		}
		proxy.RemoveSysProxyStateFile(proxy.SysproxyStateFilePath(*cfgPath))
		log.Printf("system proxy cleared")
		return
	}

	cfg, err := tunnel.LoadConfigWithServer(*cfgPath, *server)
	if err != nil {
		log.Fatalf("load config: %v", err)
	}

	// 浏览器版用全局代理模式（见 browserConfig），与普通客户端的分流无关。
	bcfg := browserConfig(cfg)
	log.Printf("browser global-proxy mode: %d CIDR rule(s) kept (LAN direct), all public traffic via tunnel", len(bcfg.Rules))

	// 代理地址：优先用 HTTP 代理；HTTP 代理关了才用 SOCKS5；两个都关了就报错退出。
	// 监听地址里的 0.0.0.0 要换成 127.0.0.1（浏览器是从本机连过去的）。
	socksAddr, httpAddr := proxy.LocalProxyAddrs(bcfg.SOCKSListen, bcfg.HTTPListen)
	var proxyURL string
	switch {
	case httpAddr != "":
		proxyURL = "http://" + httpAddr
	case socksAddr != "":
		proxyURL = "socks5://" + socksAddr
	default:
		log.Fatalf("no proxy listen address: set socks_listen or http_listen in config")
	}

	// 以管理员身份运行时，WebView2 会忽略通过本地设备环境
	// （WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS 环境变量 / 注册表）传的
	// 浏览器参数，只认代码里设的 AdditionalBrowserArguments，或本进程
	// 命令行上的 --edge-webview-switches。webview_go 传给
	// CreateCoreWebView2EnvironmentWithOptions 的是 nullptr，没法走前者，
	// 所以这里用后者：第一次启动时带上 --edge-webview-switches 重起一次；
	// 子进程命令行里已经带了这个参数，不再重起。重起发生在绑定任何端口
	// 之前，所以父进程什么都不用清理，直接退出。
	if newArgs := proxy.EdgeSwitchesArgs(proxyURL, os.Args); newArgs != nil {
		reexecWithEdgeSwitches(newArgs)
	}

	// 先启动代理服务（用浏览器版的全局代理配置）。
	if bcfg.SOCKSListen != "" {
		go func() {
			if err := proxy.ServeSOCKS5(bcfg, bcfg.SOCKSListen); err != nil {
				log.Fatalf("socks5: %v", err)
			}
		}()
	}
	if bcfg.HTTPListen != "" {
		go func() {
			if err := proxy.ServeHTTPProxy(bcfg, bcfg.HTTPListen); err != nil {
				log.Fatalf("http proxy: %v", err)
			}
		}()
	}

	// 只让内置浏览器走代理，不动系统代理：代理地址只通过 --proxy-server
	// 传给这一个 WebView2 实例（WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS），
	// 电脑里的其他软件和其他浏览器一律不受影响。管理员运行时 WebView2
	// 会忽略这个环境变量，所以它现在只是双保险（非管理员运行时仍生效），
	// 真正起作用的是上面重起时带上的 --edge-webview-switches。
	// WebView2 启动时读取该环境变量，所以必须在创建第一个 webview 之前设置。
	// WebView2 附加浏览器参数：语言 en-US（影响 navigator.language 和
	// Accept-Language 请求头）+ 只对本实例生效的代理。
	browserArgs := "--lang=en-US --proxy-server=" + proxyURL
	if cur := os.Getenv("WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS"); cur != "" {
		os.Setenv("WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS", cur+" "+browserArgs)
	} else {
		os.Setenv("WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS", browserArgs)
	}
	// -sysproxy：同时设 Windows 系统代理（和普通客户端一样的机制：
	// 注册表 + WinINET 刷新，指向本浏览器自己的 HTTP 代理），退出时恢复。
	// 给 WebView2 不认内置代理参数的机器用：WebView2 启动时读系统代理。
	// 内置参数照样设（双保险）。默认不开，行为和以前一样。
	var pm *proxy.Manager
	if *sysproxy {
		pm = proxy.NewManager(socksAddr, httpAddr)
		pm.SetStateFile(proxy.SysproxyStateFilePath(*cfgPath))
		if !pm.IsSupported() {
			log.Fatalf("sysproxy is Windows-only")
		}
		// 先恢复上次被强杀留下的系统代理（状态文件残留且 PID 已死），再开启。
		pm.RecoverStaleState()
		if err := pm.Enable(); err != nil {
			log.Fatalf("set system proxy: %v", err)
		}
		log.Printf("browser proxy mode: system proxy (-sysproxy) enabled -> %s, will restore on exit", proxyURL)
	} else {
		log.Printf("browser proxy (this WebView2 instance only, system proxy untouched): %s", proxyURL)
	}
	// 退出时恢复系统代理（-sysproxy 才开启过；Disable() 本身是幂等的，
	// 没开启时什么都不做）。defer 覆盖正常退出路径；信号处理里窗口还没
	// 建起来的那条路直接调 os.Exit，会单独再调一次 Disable()。
	defer func() {
		if pm != nil {
			pm.Disable()
		}
	}()

	// 信号：Ctrl+C 时让浏览器主循环退出，走正常清理流程。
	// 窗口已建好时只调 Terminate()，w.Run() 返回后走正常清理（含 defer 恢复系统代理）；
	// 窗口还没建起来时直接退出，这里先恢复系统代理（defer 不会在 os.Exit 时跑）。
	// 关命令行窗口（点 X）/注销/关机时也走这条路：Go 运行时会把
	// CTRL_CLOSE_EVENT 转成 SIGTERM 发到这里（v4.15 之前这里注册过
	// 自己的控制台处理器，那是错的：回调返回 TRUE 的那一刻 Windows
	// 就直接终止进程，清理根本没机会跑；见 proxy/console_close_windows.go）。
	// 浏览器版不接看门狗（-sysproxy 模式只靠这条信号路 + 下次启动恢复）。
	var wv atomic.Value // 存放第一个 webview.WebView
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		log.Printf("shutting down...")
		if v := wv.Load(); v != nil {
			v.(webview.WebView).Terminate()
		} else {
			if pm != nil {
				pm.Disable()
			}
			os.Exit(0)
		}
	}()

	// 建第一个浏览器窗口（必须在主线程；webview 包的 init 已锁定主线程）。
	w := newBrowserWindow()
	trackWindow(w)
	wv.Store(w)
	w.SetHtml(startPage)
	log.Printf("tunnel browser started: server %s (%s:%d), failover to %v (global proxy, timezone America/Los_Angeles, lang en-US)", cfg.ActiveServerName(), cfg.ServerHost, cfg.ServerPort, cfg.ServerNames())
	w.Run()

	// 所有窗口都关了才到这里：销毁窗口再退出（defer 会恢复系统代理，
	// 只在 -sysproxy 模式下真正做过什么；默认模式下系统代理本来就没动过）。
	windowsMu.Lock()
	ws := append([]webview.WebView(nil), windows...)
	windowsMu.Unlock()
	for _, vw := range ws {
		vw.Destroy()
	}
	log.Printf("tunnel browser exited")
}

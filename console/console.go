// 自定义加密隧道 - Go 客户端：本地控制台（Web 界面）
// 在本机开一个 HTTP 服务（默认 127.0.0.1:10810，只监听本机），
// 用浏览器打开就能点按钮切换线路、开关系统代理、测连通性。
// 不用重启客户端：切线路只改当前节点（新连接生效），开关代理直接调系统代理。
package console

import (
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"tunnel-client/proxy"
	"tunnel-client/tunnel"
)

//go:embed index.html
var indexHTML []byte

// Server 本地控制台。
type Server struct {
	cfg      *tunnel.Config
	pm       *proxy.Manager
	addr     string
	start    time.Time
	shutdown func() // main 传入的优雅退出函数（恢复系统代理后退出进程）
	// token 本进程随机生成的控制台 token（CON-1）：所有改状态的 POST
	// 都要带 X-Console-Token 头；页面里内嵌了它，浏览器打开页面就能用，
	// 不用手动复制。启动时 main 会把它打印一次到日志。
	token string
}

// New 新建控制台（不启动）。
func New(cfg *tunnel.Config, pm *proxy.Manager, addr string, shutdown func()) *Server {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return &Server{cfg: cfg, pm: pm, addr: addr, start: time.Now(), shutdown: shutdown, token: hex.EncodeToString(b[:])}
}

// Token 返回本进程的控制台 token（main 启动时打印一次到日志）。
func (s *Server) Token() string { return s.token }

// Serve 启动控制台 HTTP 服务（阻塞到出错）。
func (s *Server) Serve() error {
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleIndex)
	mux.HandleFunc("/api/status", s.handleStatus)
	mux.HandleFunc("/api/server", s.handleSwitchServer)
	mux.HandleFunc("/api/proxy", s.handleProxy)
	mux.HandleFunc("/api/test", s.handleTest)
	mux.HandleFunc("/api/exit", s.handleExit)
	mux.HandleFunc("/api/cleanup-browser", s.handleCleanupBrowser)
	ln, err := net.Listen("tcp", s.addr)
	if err != nil {
		return err
	}
	log.Printf("console listening on %s", s.addr)
	// CON-1：读头时限 5 秒，防慢速占连接。
	return (&http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}).Serve(ln)
}

// checkOrigin 校验 Origin/Referer 是否来自本控制台（CON-1）：
// 同源请求、curl/本地脚本（不带 Origin）放行；其他来源的浏览器请求拒绝。
// 这样任意网页的跨域 POST 到不了改状态的接口。
//
// 只比 scheme + host + 端口，忽略 path/query/fragment：浏览器对同源 GET
// 不发 Origin，只发 Referer，而 Referer 总是带 path（如
// http://127.0.0.1:10810/）。v4.1 直接字符串比对，等于把所有同源 GET
// （/api/status、/api/test）都拒了，控制台在浏览器里状态刷不出来。
func (s *Server) checkOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		origin = r.Header.Get("Referer")
	}
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return false
	}
	_, port, err := net.SplitHostPort(s.addr)
	if err != nil {
		return false
	}
	// 有显式端口必须等于控制台端口；没有显式端口时按 scheme 默认端口比对。
	if p := u.Port(); p != "" {
		if p != port {
			return false
		}
	} else if (u.Scheme == "http" && port != "80") || (u.Scheme == "https" && port != "443") {
		return false
	}
	// 只认本机 host：解析后比 hostname，防止 "127.0.0.1:10810.evil.com"
	// 这类前缀把戏。
	for _, host := range []string{"127.0.0.1", "localhost", "::1"} {
		if u.Hostname() == host {
			return true
		}
	}
	return false
}

// requireAuth 校验改状态 POST 的 token 与来源（CON-1）：
// token 错或缺失、来源不是本控制台，一律 403。
func (s *Server) requireAuth(w http.ResponseWriter, r *http.Request) bool {
	if !s.checkOrigin(r) {
		http.Error(w, "forbidden origin", http.StatusForbidden)
		return false
	}
	got := r.Header.Get("X-Console-Token")
	if len(got) != len(s.token) || subtle.ConstantTimeCompare([]byte(got), []byte(s.token)) != 1 {
		http.Error(w, "forbidden: bad console token", http.StatusForbidden)
		return false
	}
	return true
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	// CON-1：把本进程 token 内嵌进页面，JS 的 POST 会带上它。
	// 页面只在本机浏览器打开，token 不会离开本机。
	_, _ = w.Write(bytes.Replace(indexHTML, []byte("__CONSOLE_TOKEN__"), []byte(s.token), 1))
}

type statusResp struct {
	Active         string   `json:"active"`
	Servers        []string `json:"servers"`
	ProxyEnabled   bool     `json:"proxyEnabled"`
	ProxySupported bool     `json:"proxySupported"`
	Uptime         string   `json:"uptime"`
	ConsoleAddr    string   `json:"consoleAddr"`
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	if !s.checkOrigin(r) {
		http.Error(w, "forbidden origin", http.StatusForbidden)
		return
	}
	writeJSON(w, statusResp{
		Active:         s.cfg.ActiveServerName(),
		Servers:        s.cfg.ServerNames(),
		ProxyEnabled:   s.pm.IsEnabled(),
		ProxySupported: s.pm.IsSupported(),
		Uptime:         time.Since(s.start).Round(time.Second).String(),
		ConsoleAddr:    s.addr,
	})
}

type switchReq struct {
	Name string `json:"name"`
}

func (s *Server) handleSwitchServer(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.requireAuth(w, r) {
		return
	}
	var req switchReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, map[string]any{"ok": false, "error": "bad request: " + err.Error()})
		return
	}
	if err := s.cfg.SetActiveServer(req.Name); err != nil {
		writeJSON(w, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	log.Printf("console: active server switched to %s", req.Name)
	writeJSON(w, map[string]any{"ok": true, "active": s.cfg.ActiveServerName()})
}

type proxyReq struct {
	Enabled bool `json:"enabled"`
}

func (s *Server) handleProxy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.requireAuth(w, r) {
		return
	}
	var req proxyReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, map[string]any{"ok": false, "error": "bad request: " + err.Error()})
		return
	}
	if req.Enabled {
		if err := s.pm.Enable(); err != nil {
			writeJSON(w, map[string]any{"ok": false, "error": err.Error()})
			return
		}
	} else {
		s.pm.Disable()
	}
	writeJSON(w, map[string]any{"ok": true, "proxyEnabled": s.pm.IsEnabled()})
}

// handleTest 经当前线路访问 api.ipify.org，返回出口 IP 与耗时。
// 失败时返回 error（节点不通、目标连不上等）。
func (s *Server) handleTest(w http.ResponseWriter, r *http.Request) {
	if !s.checkOrigin(r) {
		http.Error(w, "forbidden origin", http.StatusForbidden)
		return
	}
	start := time.Now()
	tun, err := tunnel.DialStream(s.cfg, "api.ipify.org", 80)
	if err != nil {
		writeJSON(w, map[string]any{"ok": false, "error": fmt.Sprintf("dial via %s failed: %v", s.cfg.ActiveServerName(), err)})
		return
	}
	defer tun.Close()
	// DialStream 返回 io.ReadWriteCloser；Stream 和 TunnelConn 都有 SetDeadline，
	// 用类型断言取到它（读超时防卡住）。
	if sd, ok := tun.(interface{ SetDeadline(time.Time) error }); ok {
		_ = sd.SetDeadline(time.Now().Add(15 * time.Second))
	}
	if _, err := io.WriteString(tun, "GET / HTTP/1.0\r\nHost: api.ipify.org\r\n\r\n"); err != nil {
		writeJSON(w, map[string]any{"ok": false, "error": "send request: " + err.Error()})
		return
	}
	buf := make([]byte, 4096)
	n, err := tun.Read(buf)
	if err != nil && n == 0 {
		writeJSON(w, map[string]any{"ok": false, "error": "read response: " + err.Error()})
		return
	}
	body := string(buf[:n])
	// 响应体在最后一个空行之后；IP 就是那一行。
	idx := strings.LastIndex(body, "\r\n\r\n")
	ip := strings.TrimSpace(body)
	if idx >= 0 {
		ip = strings.TrimSpace(body[idx+4:])
	}
	// 只取第一行（防多余内容）。
	if i := strings.Index(ip, "\r"); i >= 0 {
		ip = ip[:i]
	}
	if i := strings.Index(ip, "\n"); i >= 0 {
		ip = ip[:i]
	}
	ip = strings.TrimSpace(ip)
	if ip == "" || !strings.Contains(ip, ".") {
		writeJSON(w, map[string]any{"ok": false, "error": "unexpected response: " + body})
		return
	}
	writeJSON(w, map[string]any{
		"ok":     true,
		"exitIP": ip,
		"ms":     time.Since(start).Milliseconds(),
		"server": s.cfg.ActiveServerName(),
	})
}

// handleExit 退出客户端（升级前先彻底关掉旧客户端就点这个）：
// 恢复系统代理后退出进程。响应先发出去，再在新 goroutine 里退出，
// 避免响应没发完进程就没了。
func (s *Server) handleExit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.requireAuth(w, r) {
		return
	}
	writeJSON(w, map[string]any{"ok": true})
	go func() {
		time.Sleep(200 * time.Millisecond)
		log.Printf("console: exit requested, shutting down")
		if s.shutdown != nil {
			s.shutdown()
		}
	}()
}

// handleCleanupBrowser 清理浏览器版残留（WebView2 老进程问题）：
// 杀掉 tunnel-browser.exe 和 msedgewebview2.exe，再删 %APPDATA%\tunnel-browser.exe。
// 仅 Windows 有效；浏览器版升级后打不开网页时点这个，再重开浏览器。
func (s *Server) handleCleanupBrowser(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.requireAuth(w, r) {
		return
	}
	out, err := cleanupBrowserLeftovers()
	if err != nil {
		writeJSON(w, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	log.Printf("console: browser cleanup done: %s", out)
	writeJSON(w, map[string]any{"ok": true, "detail": out})
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(v)
}

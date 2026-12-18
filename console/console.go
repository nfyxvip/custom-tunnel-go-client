// 自定义加密隧道 - Go 客户端：本地控制台（Web 界面）
// 在本机开一个 HTTP 服务（默认 127.0.0.1:10810，只监听本机），
// 用浏览器打开就能点按钮切换线路、开关系统代理、测连通性。
// 不用重启客户端：切线路只改当前节点（新连接生效），开关代理直接调系统代理。
package console

import (
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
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
	// token 本进程随机生成的控制台 token（CON-1）：所有 /api/* 都要
	// 带 X-Console-Token 头（H-14）。Batch 4：token 不再走 ?token=
	// 查询参数（会进浏览器历史/Referer/服务端日志），也不打印进启动
	// 日志（旧日志行还有格式串 bug 把 token 以 EXTRA 形式漏出）；
	// 改走 URL fragment（#token=…，浏览器不发给服务端），main 把含
	// fragment 的链接写进配置文件同目录的 .tunnel-console-url.txt
	// （0600），日志只打文件路径。页面 JS 从 fragment 读 token 存
	// sessionStorage 后立刻抹掉地址栏 fragment。
	token string
	// testMu/testHits：/api/test 的速率限制状态（L-24），按客户端 IP 计。
	testMu   sync.Mutex
	testHits map[string][]time.Time
}

// New 新建控制台（不启动）。
func New(cfg *tunnel.Config, pm *proxy.Manager, addr string, shutdown func()) *Server {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return &Server{cfg: cfg, pm: pm, addr: addr, start: time.Now(), shutdown: shutdown, token: hex.EncodeToString(b[:])}
}

// Token 返回本进程的控制台 token（main 写进控制台链接文件，不进日志）。
func (s *Server) Token() string { return s.token }

// Serve 启动控制台 HTTP 服务（阻塞到出错）。
func (s *Server) Serve() error {
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleIndex)
	mux.HandleFunc("/api/status", s.handleStatus)
	mux.HandleFunc("/api/server", s.handleSwitchServer)
	mux.HandleFunc("/api/proxy", s.handleProxy)
	mux.HandleFunc("/api/pool", s.handlePool)
	mux.HandleFunc("/api/test", s.handleTest)
	mux.HandleFunc("/api/exit", s.handleExit)
	mux.HandleFunc("/api/cleanup-browser", s.handleCleanupBrowser)
	ln, err := net.Listen("tcp", s.addr)
	if err != nil {
		return err
	}
	log.Printf("console listening on %s", s.addr)
	// 时限（v4.34 补齐）：此前只有 ReadHeaderTimeout，慢速
	// body/慢读响应可无限占连接。控制台是本机小请求：读 10s、
	// 写 30s（/api/test 测连通性最长约十几秒）、空闲 60s。
	return (&http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}).Serve(ln)
}

// checkOrigin 校验 Origin/Referer 是否来自本控制台（CON-1）：
// 只拒绝「带了来源头且是外站」的请求；来源头全空时放行，鉴权交给
// requireAuth 的 X-Console-Token。
//
// 为什么空来源必须放行（v4.20 修复 v4.19 回归）：handleIndex 响应带
// Referrer-Policy: no-referrer（防 token 经 Referer 泄漏），浏览器对
// 同源 GET 本来就不发 Origin，Referer 又被 no-referrer 抑制，于是
// 控制台自己的 /api/status 请求 Origin/Referer 双空。v4.19 沿用
// H-14 的「双空拒绝」，等于把控制台自己拒了（403 forbidden origin）。
//
// 安全性不靠来源头、靠 token：X-Console-Token 是自定义头，跨域网页
// 设置它必须先过 CORS 预检，而本服务从不发 CORS 头，预检必然失败，
// 任意网页的跨域请求带不上 token。来源校验保留作第二层：带了
// Origin/Referer 且不是本控制台，一律拒绝（哪怕 token 对）。
// Sec-Fetch-Site（浏览器禁改头）为 cross-site/same-site 时同样拒绝；
// same-origin/none 视为可信信号。
//
// 只比 scheme + host + 端口，忽略 path/query/fragment：Referer 总是
// 带 path（如 http://127.0.0.1:10810/）。v4.1 直接字符串比对，等于
// 把所有同源 GET（/api/status、/api/test）都拒了。
func (s *Server) checkOrigin(r *http.Request) bool {
	switch r.Header.Get("Sec-Fetch-Site") {
	case "cross-site", "same-site":
		return false
	}
	origin := r.Header.Get("Origin")
	if origin == "" {
		origin = r.Header.Get("Referer")
	}
	if origin == "" {
		// 双空：no-referrer 下控制台同源 GET 的正常形态（见上），
		// 放行到 token 校验。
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

// requireAuth 校验 /api/* 的 token 与来源（CON-1）：
// token 错或缺失、来源头表明是外站，一律 403。所有 /api/* 端点
// （含 GET /api/status、/api/test）都经它鉴权；X-Console-Token
// 是真正的鉴权/CSRF 防线（跨域网页带不上自定义头，见 checkOrigin），
// 来源头全空时只验 token。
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
	// Batch 4：GET / 不再鉴权——页面本身不含 token 与任何状态数据
	// （状态/操作全走带 X-Console-Token 的 /api/*），token 经 URL
	// fragment 传递、服务端根本看不到，无从在这一层校验。未带
	// fragment 打开页面只能看到空壳，JS 会提示用链接文件里的地址。
	// 旧 ?token= 查询参数不再被服务端接受（JS 会迁移并抹掉，兼容
	// 旧书签）；响应加 no-store/no-referrer，防缓存与 Referer 泄漏。
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(indexHTML)
}

type statusResp struct {
	Active         string   `json:"active"`
	Servers        []string `json:"servers"`
	ProxyEnabled   bool     `json:"proxyEnabled"`
	ProxySupported bool     `json:"proxySupported"`
	Uptime         string   `json:"uptime"`
	ClientVersion  string   `json:"clientVersion"` // v4.34 版本+commit
	ConsoleAddr    string   `json:"consoleAddr"`
	// Batch 4：拨号计数器（日志匿名化后的可观测性）与 geo 数据版本。
	DialStats      tunnel.DialStatsSnapshot `json:"dialStats"`
	GeoIPVersion   string                   `json:"geoipVersion"`
	GeositeVersion string                   `json:"geositeVersion"`
	// Batch A：规则→节点映射、各节点池/健康/计数、负缓存与 DoH 状态。
	RuleNodes []tunnel.RuleNodeMapping `json:"ruleNodes"`
	NodeStats []tunnel.NodePoolStat    `json:"nodeStats"`
	NegCache  tunnel.NegCacheStats     `json:"negCache"`
	DoH       tunnel.DoHStatus         `json:"doh"`
	// Batch B：节点质量分数/原因、流分配计数、自动切换状态。
	NodeQuality []tunnel.NodeQualityStat `json:"nodeQuality"`
	Flow        tunnel.FlowStats         `json:"flow"`
	AutoSwitch  tunnel.AutoSwitchStatus  `json:"autoSwitch"`
	PoolSize    int                      `json:"poolSize"`
	PoolMinSize int                      `json:"poolMinSize"`
	PoolMaxSize int                      `json:"poolMaxSize"`
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	if !s.requireAuth(w, r) {
		return
	}
	geoipVer, geositeVer := tunnel.GeoDataVersions()
	poolSize, poolMin, poolMax := s.cfg.PoolProfile()
	writeJSON(w, statusResp{
		Active:         s.cfg.ActiveServerName(),
		Servers:        s.cfg.ServerNames(),
		ProxyEnabled:   s.pm.IsEnabled(),
		ProxySupported: s.pm.IsSupported(),
		Uptime:         time.Since(s.start).Round(time.Second).String(),
		ClientVersion:  tunnel.VersionString(),
		ConsoleAddr:    s.addr,
		DialStats:      tunnel.DialStats(),
		GeoIPVersion:   geoipVer,
		GeositeVersion: geositeVer,
		RuleNodes:      s.cfg.RuleNodeMappings(),
		NodeStats:      s.cfg.NodePoolStats(),
		NegCache:       s.cfg.NegCacheStats(),
		DoH:            s.cfg.DoHStatus(),
		NodeQuality:    s.cfg.NodeQualityStats(),
		Flow:           s.cfg.FlowStats(),
		AutoSwitch:     s.cfg.AutoSwitchStatus(),
		PoolSize:       poolSize, PoolMinSize: poolMin, PoolMaxSize: poolMax,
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
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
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
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeJSON(w, map[string]any{"ok": false, "error": "bad request: " + err.Error()})
		return
	}
	if req.Enabled {
		if err := s.pm.Enable(); err != nil {
			writeJSON(w, map[string]any{"ok": false, "error": err.Error()})
			return
		}
	} else if err := s.pm.Disable(); err != nil {
		// 中-21：恢复失败如实上报，不回 ok:true 假阳性。
		writeJSON(w, map[string]any{"ok": false, "error": err.Error(), "proxyEnabled": s.pm.IsEnabled()})
		return
	}
	writeJSON(w, map[string]any{"ok": true, "proxyEnabled": s.pm.IsEnabled()})
}

// handleTest 经当前线路访问 api.ipify.org，返回出口 IP 与耗时。
// 失败时返回 error（节点不通、目标连不上等）。
// L-24：循环读满响应体再解析 IP（不要只读一次——首个 Read 可能只返回
// 响应头，body 尚未到达）；并做速率限制（见 checkTestRate）。
func (s *Server) handleTest(w http.ResponseWriter, r *http.Request) {
	if !s.requireAuth(w, r) {
		return
	}
	if !s.checkTestRate(r) {
		http.Error(w, "too many test requests", http.StatusTooManyRequests)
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
	// L-24：循环读满整个响应（上限 1MB，防无界分配）再解析，
	// 不要只读一次——首个 Read 可能只返回响应头。
	resp, err := io.ReadAll(io.LimitReader(tun, 1<<20))
	if err != nil {
		writeJSON(w, map[string]any{"ok": false, "error": "read response: " + err.Error()})
		return
	}
	body := string(resp)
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
	// v4.31 审计修复：明文 HTTP 回显严格按 IP 解析校验，
	// 非 IP 内容一律不回显给前端（旧逻辑含 "." 即放行且
	// 把整个响应体塞进 error，配合前端 innerHTML 构成
	// token 窃取型 XSS；前端已改 textContent，这里再收口）。
	if parsed := net.ParseIP(ip); parsed == nil {
		writeJSON(w, map[string]any{"ok": false, "error": "unexpected response from exit-IP service"})
		return
	} else {
		ip = parsed.String()
	}
	server := tunnel.NodeNameOf(tun)
	if server == "" {
		server = s.cfg.ActiveServerName()
	}
	writeJSON(w, map[string]any{
		"ok":     true,
		"exitIP": ip,
		"ms":     time.Since(start).Milliseconds(),
		"server": server,
	})
}

// testRateLimitPerMin /api/test 每 IP 每分钟最多 10 次（L-24）：
// 控制台手动点测连通性每分钟 10 次足够；超了返回 429，
// 本机任意进程反复调 /api/test 触发隧道拨号的面被限住。
const testRateLimitPerMin = 10

// checkTestRate /api/test 的速率限制：同一 IP 一分钟窗口内超过上限返回 false。
func (s *Server) checkTestRate(r *http.Request) bool {
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		ip = r.RemoteAddr
	}
	now := time.Now()
	s.testMu.Lock()
	defer s.testMu.Unlock()
	if s.testHits == nil {
		s.testHits = make(map[string][]time.Time)
	}
	hits := s.testHits[ip]
	fresh := hits[:0]
	for _, t := range hits {
		if now.Sub(t) < time.Minute {
			fresh = append(fresh, t)
		}
	}
	if len(fresh) >= testRateLimitPerMin {
		s.testHits[ip] = fresh
		return false
	}
	s.testHits[ip] = append(fresh, now)
	return true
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

type poolReq struct {
	PoolSize    int  `json:"pool_size"`
	PoolMinSize int  `json:"pool_min_size"`
	PoolMaxSize int  `json:"pool_max_size"`
	Clear       bool `json:"clear"`
}

func (s *Server) handlePool(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.requireAuth(w, r) {
		return
	}
	var req poolReq
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeJSON(w, map[string]any{"ok": false, "error": "bad request: " + err.Error()})
		return
	}
	if req.Clear {
		if err := s.cfg.ClearPoolProfile(); err != nil {
			writeJSON(w, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		size, minSize, maxSize := s.cfg.PoolProfile()
		writeJSON(w, map[string]any{"ok": true, "poolSize": size, "poolMinSize": minSize, "poolMaxSize": maxSize})
		return
	}
	if err := s.cfg.SetPoolProfile(req.PoolSize, req.PoolMinSize, req.PoolMaxSize); err != nil {
		writeJSON(w, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, map[string]any{"ok": true, "poolSize": req.PoolSize, "poolMinSize": req.PoolMinSize, "poolMaxSize": req.PoolMaxSize})
}

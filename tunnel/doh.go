// 自定义加密隧道 - Go 客户端：DNS-over-HTTPS（仅用于 GeoIP 分流决策）
//
// 域名目标要判断 geoip 时，需要先把域名解析成 IP。这个解析用 DoH（加密 DNS，
// JSON API），本地 ISP 只能看到连了 cloudflare-dns.com / dns.google，
// 看不到查了哪个域名。查到的 IP 只用于路由决策：
//   - 若最终走隧道，域名仍原样发进隧道，由服务端解析，本地不解析（不泄漏）；
//   - 若最终直连，再用本机系统 DNS 解析一次做实际连接（和现在一样）。
//
// DoH 失败/超时时，geoip 规则视为不匹配（落到下一条规则/默认动作），绝不阻塞连接。
// 解析结果缓存 5 分钟（失败结果缓存 30 秒），避免每个连接都查一次。
// 中-12：单次超时 800ms；同域名并发查询 singleflight 合并成一次；
// 连续失败达阈值后熔断一段冷却期，期间直接按失败返回，不再每个
// 连接都等一次超时。
//
// Batch A（v4.21）DoH 容错重做。起因：直连 DoH 被干扰时熔断打开，
// 30 秒内 geoip:CN 一律不匹配，国内流量被误送进隧道（用户日志实证）。
// 现在三层兜底（geoip_doh_mode=auto 默认）：
//  1. 直连多端点竞速：主端点 + 备用端点（默认 Cloudflare/Google
//     互为备用）并行查询，任一成功即用；
//  2. bootstrap IP：已知端点域名被本机 DNS 污染/拦截时，直接拨
//     1.1.1.1 / 8.8.8.8（TLS SNI 与 Host 仍用端点域名，证书照常校验）；
//  3. 隧道回落：直连全灭后经当前隧道节点查 DoH（服务端解析端点
//     域名、出口查 DNS），geoip 决策照常可用。
//
// 直连与隧道两条路各有独立熔断（连续 3 次整体失败熔断 30 秒）：
// 直连熔断时 auto 直接走隧道，不再整段失效。隧道 DoH 只拨 DoH
// 端点本身、不查负缓存、不触发 DoH 重试，无递归；节点主机名解析
// 始终走系统 DNS，不依赖隧道 DoH，无循环依赖（鸡生蛋问题不存在：
// 隧道先靠系统 DNS 连上节点，DoH 只是之后借道）。
package tunnel

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// defaultGeoIPDoH 默认 DoH 端点（Cloudflare，DNS JSON API）。
const defaultGeoIPDoH = "https://cloudflare-dns.com/dns-query"

// googleGeoIPDoH 另一个内置端点（与 Cloudflare 互为默认备用）。
const googleGeoIPDoH = "https://dns.google/dns-query"

// dohTimeout 直连单端点查询总超时（A + AAAA 并行）。中-12：3s → 800ms。
// 超时只让 geoip 规则不匹配（落默认动作，通常走隧道），代价是慢网络
// 下 geoip:CN 直连命中率下降；换来首连不再被拖数秒。
const dohTimeout = 800 * time.Millisecond

// dohBootstrapTimeout bootstrap IP 查询超时（直连竞速全灭后才试）。
const dohBootstrapTimeout = 500 * time.Millisecond

// dohTunnelTimeout 隧道 DoH 查询超时：含建流 + TLS + 查询，
// 比直连宽松；结果缓存 5 分钟，偶尔慢一次可接受。
const dohTunnelTimeout = 2500 * time.Millisecond

// 熔断参数：连续 dohBreakerThreshold 次查询整体失败后，
// dohBreakerCooldown 内跳过该路径。Batch A：阈值 5→3（一次整体
// 失败已是全部端点都失败，信号比旧单端点强得多）；直连/隧道
// 两条路独立熔断、独立恢复。冷却结束后的第一次查询是试探：
// 成功清零计数，失败立即重新熔断。
const (
	dohBreakerThreshold = 3
	dohBreakerCooldown  = 30 * time.Second
)

// dohCacheTTL 解析结果缓存时间；失败结果缓存时间较短。
const (
	dohCacheTTL    = 5 * time.Minute
	dohNegativeTTL = 30 * time.Second
	// maxDoHCacheEntries 缓存上限（DOH-2）：超了先淘汰过期项，
	// 再淘汰最早过期的那条，缓存永不无限增长。
	maxDoHCacheEntries = 1024
)

// dohBootstrapIPs 已知 DoH 端点域名的 bootstrap IP：本机 DNS 把
// 端点域名污染/拦截时，绕过 DNS 直拨 IP（SNI/Host 仍用域名）。
var dohBootstrapIPs = map[string]string{
	"cloudflare-dns.com": "1.1.1.1",
	"one.one.one.one":    "1.1.1.1",
	"dns.google":         "8.8.8.8",
}

type dohCacheEntry struct {
	ips     []net.IP
	expires time.Time
	neg     bool // 失败的否定缓存
}

// dohCall 一次进行中的 DoH 查询（singleflight，中-12）：同域名的
// 并发调用方等 done 关闭后共享 ips/err，不再各发一遍 A+AAAA。
type dohCall struct {
	done chan struct{}
	ips  []net.IP
	err  error
}

// dohBreaker 一条查询路径（直连/隧道）的熔断状态。
type dohBreaker struct {
	consecFail int
	until      time.Time
}

// geoIPResolver 用 DoH 把域名解析成 IP，供 geoip 规则做路由决策。
type geoIPResolver struct {
	endpoint  string   // 主端点（兼容旧构造/测试）
	endpoints []string // 主 + 备用（Batch A）；为空时用 [endpoint]
	mode      string   // auto / direct / tunnel；空按 auto
	client    *http.Client
	timeout   time.Duration
	cfg       *Config // 隧道回落拨号用；nil 时隧道路径不可用
	// tunnelTLS 隧道 DoH 的 TLS 配置覆盖（仅测试注入自签证书用；
	// 生产为 nil，走系统根证书 + 端点域名 SNI）。
	tunnelTLS *tls.Config

	// 熔断参数：零值表示用上面的默认常量（测试可覆盖小值）。
	breakerThreshold int
	breakerCooldown  time.Duration

	mu            sync.Mutex
	cache         map[string]dohCacheEntry
	inflight      map[string]*dohCall
	directBreaker dohBreaker
	tunnelBreaker dohBreaker
}

func newGeoIPResolver(endpoint string) *geoIPResolver {
	endpoint = strings.TrimSpace(endpoint)
	if endpoint == "" {
		endpoint = defaultGeoIPDoH
	}
	return &geoIPResolver{
		endpoint: strings.TrimRight(endpoint, "/"),
		// 直连：不走环境代理、不走隧道，避免循环依赖。
		client:  &http.Client{Transport: &http.Transport{Proxy: nil}},
		timeout: dohTimeout,
		cache:   make(map[string]dohCacheEntry),
	}
}

// newGeoIPResolverWithOptions 生产构造（Batch A）：主端点 + 备用
// 端点 + 路径模式 + 隧道回落所需的 cfg。fallbacks 为 nil 时自动
// 在 Cloudflare/Google 间补另一个作备用；显式给了（含空列表）
// 就按给的来。
func newGeoIPResolverWithOptions(endpoint string, fallbacks []string, mode string, cfg *Config) *geoIPResolver {
	r := newGeoIPResolver(endpoint)
	r.mode = mode
	r.cfg = cfg
	endpoints := []string{r.endpoint}
	if fallbacks == nil {
		switch r.endpoint {
		case defaultGeoIPDoH:
			fallbacks = []string{googleGeoIPDoH}
		case googleGeoIPDoH:
			fallbacks = []string{defaultGeoIPDoH}
		default:
			fallbacks = []string{defaultGeoIPDoH, googleGeoIPDoH}
		}
	}
	seen := map[string]bool{r.endpoint: true}
	for _, fb := range fallbacks {
		fb = strings.TrimRight(strings.TrimSpace(fb), "/")
		if fb == "" || seen[fb] {
			continue
		}
		seen[fb] = true
		endpoints = append(endpoints, fb)
	}
	r.endpoints = endpoints
	return r
}

// endpointList 全部直连端点（主在前）。
func (r *geoIPResolver) endpointList() []string {
	if len(r.endpoints) > 0 {
		return r.endpoints
	}
	if r.endpoint != "" {
		return []string{r.endpoint}
	}
	return []string{defaultGeoIPDoH}
}

// isValidDomain 校验域名是否合理（DOH-1）：只允许字母数字、连字符、点，
// 每段 1–63 字符、不以连字符开头/结尾，总长 ≤253。含 &、#、空格等字符
// 的 host 直接拒绝，不发 DoH 查询。
func isValidDomain(domain string) bool {
	if len(domain) == 0 || len(domain) > 253 {
		return false
	}
	for _, label := range strings.Split(domain, ".") {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
	}
	return true
}

// evictExpiredLocked 删掉已过期的缓存条目（调用方持有 r.mu）。
func (r *geoIPResolver) evictExpiredLocked(now time.Time) {
	for k, e := range r.cache {
		if !now.Before(e.expires) {
			delete(r.cache, k)
		}
	}
}

// storeLocked 写入一条缓存（调用方持有 r.mu）：先淘汰过期项，
// 满了再淘汰最早过期的那条，保证缓存有界（DOH-2）。
func (r *geoIPResolver) storeLocked(domain string, e dohCacheEntry, now time.Time) {
	r.evictExpiredLocked(now)
	if len(r.cache) >= maxDoHCacheEntries {
		if _, ok := r.cache[domain]; !ok {
			var oldest string
			var oldestExp time.Time
			for k, v := range r.cache {
				if oldest == "" || v.expires.Before(oldestExp) {
					oldest, oldestExp = k, v.expires
				}
			}
			delete(r.cache, oldest)
		}
	}
	r.cache[domain] = e
}

// resolveIPs 用 DoH 解析域名，返回去重后的 IP 列表（A + AAAA 并行查询）。
// 缓存命中直接返回；失败返回 error（调用方把 geoip 规则当作不匹配）。
// 中-12：同域名并发合并（singleflight）。Batch A：直连多端点竞速
// + bootstrap IP + 隧道回落（见文件头），两条路独立熔断；全部路径
// 熔断/失败时不写否定缓存——冷却一结束即可重试，不被 30 秒否定
// 缓存再拖一轮。缓存命中不受熔断影响。
func (r *geoIPResolver) resolveIPs(domain string) ([]net.IP, error) {
	domain = strings.ToLower(strings.TrimSpace(domain))
	if domain == "" {
		return nil, errors.New("empty domain")
	}
	if !isValidDomain(domain) {
		return nil, errors.New("doh: invalid domain")
	}
	now := time.Now()
	r.mu.Lock()
	if e, ok := r.cache[domain]; ok && now.Before(e.expires) {
		ips, neg := e.ips, e.neg
		r.mu.Unlock()
		if neg {
			return nil, errors.New("doh: cached failure")
		}
		return ips, nil
	}
	if r.inflight == nil {
		r.inflight = make(map[string]*dohCall)
	}
	if call, ok := r.inflight[domain]; ok {
		// 已有同域名查询在飞：等它完成共享结果（它受各路径超时
		// 约束，等待有界）。
		r.mu.Unlock()
		<-call.done
		return call.ips, call.err
	}
	call := &dohCall{done: make(chan struct{})}
	r.inflight[domain] = call
	r.mu.Unlock()

	ips, queryOK := r.queryPaths(domain)

	r.mu.Lock()
	now = time.Now()
	if queryOK && len(ips) == 0 {
		// 查询本身成功但无记录（NXDOMAIN/无 A/AAAA）：否定缓存，
		// 这是正常应答不是 DoH 故障。
		r.storeLocked(domain, dohCacheEntry{neg: true, expires: now.Add(dohNegativeTTL)}, now)
		call.err = errors.New("doh: no records")
	} else if queryOK {
		r.storeLocked(domain, dohCacheEntry{ips: ips, expires: now.Add(dohCacheTTL)}, now)
		call.ips = ips
	} else {
		// 全部路径失败/熔断：不写否定缓存，熔断冷却后立即可重试。
		call.err = errors.New("doh: all query paths failed")
	}
	delete(r.inflight, domain)
	close(call.done)
	r.mu.Unlock()
	return call.ips, call.err
}

// queryPaths 按 mode 依次试直连/隧道两条路，任一成功即返回。
// queryOK 表示至少一路查询本身成功（HTTP 200 且 DNS Status=0，
// 哪怕无记录）。
func (r *geoIPResolver) queryPaths(domain string) (ips []net.IP, queryOK bool) {
	paths := r.pathOrder()
	for _, path := range paths {
		if r.breakerOpen(path) {
			continue
		}
		var got []net.IP
		var ok bool
		if path == "direct" {
			got, ok = r.queryDirect(domain)
		} else {
			var avail bool
			got, ok, avail = r.queryTunnel(domain)
			if !avail {
				continue // 无 cfg/端点不可拨：不算失败、不记熔断
			}
		}
		r.notePathResult(path, ok)
		if ok {
			return got, true
		}
	}
	return nil, false
}

// pathOrder 本轮查询的路径顺序（v4.33 审计 Batch3 修及时性）：
// v4.30 要求直连连败 >=9 才隧道优先，但熔断在 3 连败就打开、
// 冷却指数增长（30s→60s→120s→240s→300s），失败计数只能在
// 冷却结束的试探时递增，凑满 9 次要约 17 分钟——"隧道优先"
// 实际上迟迟不生效，期间每轮冷却结束都先等直连 800ms+
// bootstrap 500ms 超时。现改为：直连熔断一打开（3 连败，
// 几次查询内即可达）即隧道优先；冷却结束后放行一轮直连
// 优先试探（恢复探测），试探再败则重新熔断并回到隧道优先。
// 直连成功一次清零计数，恢复直连优先。
func (r *geoIPResolver) pathOrder() []string {
	if r.mode == "tunnel" {
		return []string{"tunnel", "direct"}
	}
	if r.mode == "direct" {
		return []string{"direct"}
	}
	threshold := r.breakerThreshold
	if threshold <= 0 {
		threshold = dohBreakerThreshold
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.directBreaker.consecFail >= threshold &&
		time.Now().Before(r.directBreaker.until) {
		return []string{"tunnel", "direct"}
	}
	return []string{"direct", "tunnel"}
}

// breakerOpen 该路径是否熔断中。
func (r *geoIPResolver) breakerOpen(path string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	b := &r.directBreaker
	if path == "tunnel" {
		b = &r.tunnelBreaker
	}
	return time.Now().Before(b.until)
}

// notePathResult 按一次路径查询结果更新其熔断状态并计数。
func (r *geoIPResolver) notePathResult(path string, ok bool) {
	if path == "direct" {
		if ok {
			stats.dohDirectOK.Add(1)
		} else {
			stats.dohDirectFail.Add(1)
		}
	} else {
		if ok {
			stats.dohTunnelOK.Add(1)
		} else {
			stats.dohTunnelFail.Add(1)
		}
	}
	now := time.Now()
	r.mu.Lock()
	b := &r.directBreaker
	if path == "tunnel" {
		b = &r.tunnelBreaker
	}
	if ok {
		b.consecFail = 0
		b.until = time.Time{}
		r.mu.Unlock()
		return
	}
	b.consecFail++
	threshold := r.breakerThreshold
	if threshold <= 0 {
		threshold = dohBreakerThreshold
	}
	cooldown := r.breakerCooldown
	if cooldown <= 0 {
		cooldown = dohBreakerCooldown
	}
	opened := false
	if b.consecFail >= threshold {
		// v4.30 指数冷却：30s→60s→120s→240s→300s 封顶。
		// 直连长期不可达时不再每 30s 试探+打一条日志（实测
		// 35 连败刷屏）；恢复后成功即清零。
		shift := b.consecFail - threshold
		if shift > 4 {
			shift = 4
		}
		cd := cooldown << shift
		if cd > 300*time.Second {
			cd = 300 * time.Second
		}
		b.until = now.Add(cd)
		cooldown = cd
		opened = true
	}
	fails := b.consecFail
	r.mu.Unlock()
	if opened {
		other := "tunnel"
		if path == "tunnel" {
			other = "direct"
		}
		log.Printf("warn: doh: %s path %d consecutive failures, circuit breaker open for %v (geoip falls back to %s path meanwhile)", path, fails, cooldown, other)
	}
}

// dohAttempt 一次端点查询尝试（client 决定直连/bootstrap/隧道）。
type dohAttempt struct {
	client   *http.Client
	endpoint string
}

// queryDirect 直连路径：全部端点并行竞速，任一成功即用；全灭后
// 再试已知端点的 bootstrap IP（本机 DNS 污染端点域名时兜底）。
func (r *geoIPResolver) queryDirect(domain string) ([]net.IP, bool) {
	endpoints := r.endpointList()
	attempts := make([]dohAttempt, 0, len(endpoints))
	for _, ep := range endpoints {
		attempts = append(attempts, dohAttempt{client: r.client, endpoint: ep})
	}
	if ips, ok := r.raceAttempts(attempts, domain, r.timeout); ok {
		return ips, true
	}
	// bootstrap 兜底：只对已知端点域名，且与竞速阶段分开计时——
	// 正常情况下永远走不到这里，不增加常态延迟。
	var boot []dohAttempt
	seen := make(map[string]bool)
	for _, ep := range endpoints {
		u, err := url.Parse(ep)
		if err != nil {
			continue
		}
		ip, known := dohBootstrapIPs[strings.ToLower(u.Hostname())]
		if !known || seen[ip] {
			continue
		}
		seen[ip] = true
		boot = append(boot, dohAttempt{client: bootstrapDoHClient(u.Hostname(), ip), endpoint: ep})
	}
	if len(boot) == 0 {
		return nil, false
	}
	ips, ok := r.raceAttempts(boot, domain, dohBootstrapTimeout)
	if ok {
		stats.dohBootstrapOK.Add(1)
		log.Printf("doh: direct endpoints failed but bootstrap IP query succeeded (local DNS may be interfering with the DoH endpoint name)")
	}
	return ips, ok
}

// bootstrapDoHClient 构造绕过本机 DNS 的 DoH 客户端：TCP 直拨
// bootstrap IP，TLS SNI 与证书校验仍用端点域名。
func bootstrapDoHClient(hostname, ip string) *http.Client {
	d := &net.Dialer{Timeout: dohBootstrapTimeout}
	return &http.Client{Transport: &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			_, port, err := net.SplitHostPort(addr)
			if err != nil || port == "" {
				port = "443"
			}
			return d.DialContext(ctx, "tcp", net.JoinHostPort(ip, port))
		},
		TLSClientConfig: &tls.Config{ServerName: hostname, MinVersion: tls.VersionTLS12},
	}}
}

// queryTunnel 隧道路径：经当前节点拨 DoH 端点 443 并做 HTTPS
// 查询。avail=false 表示路径不可用（无 cfg、端点不是 https、
// 当前节点未知），不算失败。拨号不查负缓存、不触发 DoH 重试
// （dialStreamRouted useNegCache=false 且目标是 IP/域名直拨，
// 其 RESET 重试查的也是端点域名本身——为防递归，端点域名查询
// 走 resolveIPs 时会命中 singleflight/缓存，不会无限递归；
// 实际拨号失败直接返回，不再叠加）。
func (r *geoIPResolver) queryTunnel(domain string) (ips []net.IP, ok bool, avail bool) {
	if r.cfg == nil {
		return nil, false, false
	}
	endpoint := r.endpointList()[0]
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return nil, false, false
	}
	host := u.Hostname()
	port := 443
	if p := u.Port(); p != "" {
		fmt.Sscanf(p, "%d", &port)
	}
	cfg := r.cfg
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			type result struct {
				conn io.ReadWriteCloser
				err  error
			}
			res := make(chan result, 1)
			go func() {
				// 不查负缓存：DoH 端点不能被死边缘缓存挡住。
				c, err := dialStreamRouted(cfg, "", host, port, dialOpts{})
				res <- result{c, err}
			}()
			select {
			case rr := <-res:
				if rr.err != nil {
					return nil, rr.err
				}
				return &streamNetConn{ReadWriteCloser: rr.conn, local: &net.TCPAddr{}, remote: &net.TCPAddr{IP: net.IPv4zero, Port: port}}, nil
			case <-ctx.Done():
				go func() {
					if rr := <-res; rr.conn != nil {
						_ = rr.conn.Close()
					}
				}()
				return nil, ctx.Err()
			}
		},
		TLSClientConfig:   r.tunnelTLSConfig(host),
		ForceAttemptHTTP2: true,
	}
	client := &http.Client{Transport: transport}
	defer transport.CloseIdleConnections()
	ips, ok = r.queryAll(client, endpoint, domain, dohTunnelTimeout)
	return ips, ok, true
}

// tunnelTLSConfig 隧道 DoH 的 TLS 配置：默认系统根证书校验
// 端点域名；测试可注入 tunnelTLS（自签 DoH 服务端）。
func (r *geoIPResolver) tunnelTLSConfig(host string) *tls.Config {
	if r.tunnelTLS != nil {
		c := r.tunnelTLS.Clone()
		if c.ServerName == "" {
			c.ServerName = host
		}
		return c
	}
	return &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
}

// streamNetConn 把隧道流适配成 net.Conn（http.Transport 拨号用）。
type streamNetConn struct {
	io.ReadWriteCloser
	local  net.Addr
	remote net.Addr
}

func (c *streamNetConn) LocalAddr() net.Addr  { return c.local }
func (c *streamNetConn) RemoteAddr() net.Addr { return c.remote }
func (c *streamNetConn) SetDeadline(t time.Time) error {
	if sd, ok := c.ReadWriteCloser.(interface{ SetDeadline(time.Time) error }); ok {
		return sd.SetDeadline(t)
	}
	return nil
}
func (c *streamNetConn) SetReadDeadline(t time.Time) error {
	if sd, ok := c.ReadWriteCloser.(interface{ SetReadDeadline(time.Time) error }); ok {
		return sd.SetReadDeadline(t)
	}
	return c.SetDeadline(t)
}
func (c *streamNetConn) SetWriteDeadline(t time.Time) error {
	if sd, ok := c.ReadWriteCloser.(interface{ SetWriteDeadline(time.Time) error }); ok {
		return sd.SetWriteDeadline(t)
	}
	return c.SetDeadline(t)
}

// raceAttempts 并行试全部尝试，第一个查询成功（queryOK）的胜出；
// 全部失败才返回失败。其余在飞尝试受自身超时约束自然结束
// （结果通道带缓冲，不泄漏 goroutine）。
func (r *geoIPResolver) raceAttempts(attempts []dohAttempt, domain string, timeout time.Duration) ([]net.IP, bool) {
	if len(attempts) == 1 {
		return r.queryAll(attempts[0].client, attempts[0].endpoint, domain, timeout)
	}
	type result struct {
		ips []net.IP
		ok  bool
	}
	res := make(chan result, len(attempts))
	for _, a := range attempts {
		go func(a dohAttempt) {
			ips, ok := r.queryAll(a.client, a.endpoint, domain, timeout)
			res <- result{ips, ok}
		}(a)
	}
	for range attempts {
		if rr := <-res; rr.ok {
			return rr.ips, true
		}
	}
	return nil, false
}

// queryAll 并行查 A + AAAA 并去重。queryOK 表示至少一路查询本身成功
// （HTTP 200 且 DNS Status=0，哪怕无记录）：熔断只统计“两路都出错”
// 的整体失败，NXDOMAIN/无记录这类正常应答不算 DoH 故障。
func (r *geoIPResolver) queryAll(client *http.Client, endpoint, domain string, timeout time.Duration) (uniq []net.IP, queryOK bool) {
	if timeout <= 0 {
		timeout = dohTimeout
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	type res struct {
		ips []net.IP
		err error
	}
	ch := make(chan res, 2)
	go func() { ips, err := r.query(ctx, client, endpoint, domain, "A"); ch <- res{ips, err} }()
	go func() { ips, err := r.query(ctx, client, endpoint, domain, "AAAA"); ch <- res{ips, err} }()
	var all []net.IP
	for i := 0; i < 2; i++ {
		if rr := <-ch; rr.err == nil {
			queryOK = true
			all = append(all, rr.ips...)
		}
	}
	seen := make(map[string]struct{}, len(all))
	uniq = all[:0]
	for _, ip := range all {
		k := ip.String()
		if _, ok := seen[k]; ok {
			continue
		}
		seen[k] = struct{}{}
		uniq = append(uniq, ip)
	}
	return uniq, queryOK
}

// DoHStatus DoH 状态（控制台用，Batch A）。
type DoHStatus struct {
	Mode              string   `json:"mode"`
	Endpoints         []string `json:"endpoints"`
	DirectBreakerOpen bool     `json:"directBreakerOpen"`
	TunnelBreakerOpen bool     `json:"tunnelBreakerOpen"`
}

// DoHStatus 返回 DoH 模式、端点与熔断状态。
func (c *Config) DoHStatus() DoHStatus {
	st := DoHStatus{Mode: c.GeoIPDoHMode}
	if st.Mode == "" {
		st.Mode = "auto"
	}
	if c.geoip != nil {
		st.Endpoints = c.geoip.endpointList()
		st.DirectBreakerOpen = c.geoip.breakerOpen("direct")
		st.TunnelBreakerOpen = c.geoip.breakerOpen("tunnel")
	}
	return st
}

// dohJSONResponse Cloudflare / Google DNS JSON API 的响应格式（两者兼容）。
type dohJSONResponse struct {
	Status int `json:"Status"`
	Answer []struct {
		Type int    `json:"type"`
		Data string `json:"data"`
	} `json:"Answer"`
}

// query 单次 DoH JSON 查询（type A 或 AAAA）。
func (r *geoIPResolver) query(ctx context.Context, client *http.Client, endpoint, domain, qtype string) ([]net.IP, error) {
	// DOH-1：域名和类型都做 URL 转义，构造的 host 不能注入额外 DoH 参数。
	u := fmt.Sprintf("%s?name=%s&type=%s", endpoint, url.QueryEscape(domain), url.QueryEscape(qtype))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/dns-json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("doh: HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	var dr dohJSONResponse
	if err := json.Unmarshal(body, &dr); err != nil {
		return nil, err
	}
	// v4.33 审计 Batch3：NXDOMAIN（Status=3）是正常应答（域名
	// 不存在，如 googlevideo 死边缘），不是 DoH 路径故障。此前
	// 按错误返回，死边缘查询把直连/隧道两条路的熔断计数都
	// 推高，geoip 决策被误熔断。按"查询成功、无记录"返回，
	// 上层走否定缓存。SERVFAIL 等其余状态仍是故障。
	if dr.Status == 3 {
		return nil, nil
	}
	if dr.Status != 0 {
		return nil, fmt.Errorf("doh: DNS status %d", dr.Status)
	}
	var ips []net.IP
	for _, a := range dr.Answer {
		// type 1 = A，type 28 = AAAA；CNAME（type 5）由服务端跟随，不用处理
		if a.Type != 1 && a.Type != 28 {
			continue
		}
		if ip := net.ParseIP(strings.TrimSpace(a.Data)); ip != nil {
			ips = append(ips, ip)
		}
	}
	return ips, nil
}

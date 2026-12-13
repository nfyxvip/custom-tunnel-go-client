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
// 中-12：单次超时 800ms（旧 3s 会把每个未缓存域名的首连拖住最长 3 秒）；
// 同域名并发查询 singleflight 合并成一次；连续失败达阈值后熔断一段
// 冷却期，期间直接按失败返回（语义不变：geoip 不匹配、落默认动作），
// 不再每个连接都等一次超时。
// DoH 请求始终直连（不走任何代理、不走隧道），避免循环依赖。
package tunnel

import (
	"context"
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

// dohTimeout 单次 DoH 查询总超时（A + AAAA 并行）。中-12：3s → 800ms。
// 超时只让 geoip 规则不匹配（落默认动作，通常走隧道），代价是慢网络
// 下 geoip:CN 直连命中率下降；换来首连不再被拖数秒。
const dohTimeout = 800 * time.Millisecond

// 熔断参数（中-12）：连续 dohBreakerThreshold 次查询整体失败
// （A 与 AAAA 都出错）后，dohBreakerCooldown 内跳过 DoH 直接按失败
// 返回。冷却结束后的第一次查询是试探：成功清零计数，失败立即重新熔断。
const (
	dohBreakerThreshold = 5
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

// geoIPResolver 用 DoH 把域名解析成 IP，供 geoip 规则做路由决策。
type geoIPResolver struct {
	endpoint string
	client   *http.Client
	timeout  time.Duration

	// 熔断参数：零值表示用上面的默认常量（测试可覆盖小值）。
	breakerThreshold int
	breakerCooldown  time.Duration

	mu           sync.Mutex
	cache        map[string]dohCacheEntry
	inflight     map[string]*dohCall
	consecFail   int       // 连续整体失败次数
	breakerUntil time.Time // 熔断截止时刻；零值表示未熔断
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
// 中-12：同域名并发合并（singleflight）；熔断期间（见 dohBreaker*）
// 未缓存域名直接返回 error，不发请求、也不写否定缓存——冷却一结束
// 即可重试，不被 30 秒否定缓存再拖一轮。缓存命中不受熔断影响。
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
		// 已有同域名查询在飞：等它完成共享结果（它受 800ms 超时约束，
		// 等待有界）。
		r.mu.Unlock()
		<-call.done
		return call.ips, call.err
	}
	if now.Before(r.breakerUntil) {
		r.mu.Unlock()
		return nil, errors.New("doh: circuit breaker open")
	}
	call := &dohCall{done: make(chan struct{})}
	r.inflight[domain] = call
	r.mu.Unlock()

	ips, queryOK := r.queryAll(domain)

	r.mu.Lock()
	now = time.Now()
	if len(ips) == 0 {
		r.storeLocked(domain, dohCacheEntry{neg: true, expires: now.Add(dohNegativeTTL)}, now)
		call.err = errors.New("doh: no records")
	} else {
		r.storeLocked(domain, dohCacheEntry{ips: ips, expires: now.Add(dohCacheTTL)}, now)
		call.ips = ips
	}
	r.noteResultLocked(queryOK, now)
	delete(r.inflight, domain)
	close(call.done)
	r.mu.Unlock()
	return call.ips, call.err
}

// queryAll 并行查 A + AAAA 并去重。queryOK 表示至少一路查询本身成功
// （HTTP 200 且 DNS Status=0，哪怕无记录）：熔断只统计“两路都出错”
// 的整体失败，NXDOMAIN/无记录这类正常应答不算 DoH 故障。
func (r *geoIPResolver) queryAll(domain string) (uniq []net.IP, queryOK bool) {
	ctx, cancel := context.WithTimeout(context.Background(), r.timeout)
	defer cancel()
	type res struct {
		ips []net.IP
		err error
	}
	ch := make(chan res, 2)
	go func() { ips, err := r.query(ctx, domain, "A"); ch <- res{ips, err} }()
	go func() { ips, err := r.query(ctx, domain, "AAAA"); ch <- res{ips, err} }()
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

// noteResultLocked 按一次查询结果更新熔断状态（调用方持有 r.mu）。
func (r *geoIPResolver) noteResultLocked(queryOK bool, now time.Time) {
	if queryOK {
		r.consecFail = 0
		r.breakerUntil = time.Time{}
		return
	}
	r.consecFail++
	threshold := r.breakerThreshold
	if threshold <= 0 {
		threshold = dohBreakerThreshold
	}
	cooldown := r.breakerCooldown
	if cooldown <= 0 {
		cooldown = dohBreakerCooldown
	}
	if r.consecFail >= threshold {
		// 试探失败（冷却刚结束、计数未清零）会走到这里立即重新熔断。
		r.breakerUntil = now.Add(cooldown)
		log.Printf("warn: doh: %d consecutive failures, circuit breaker open for %v (geoip rules will not match meanwhile)", r.consecFail, cooldown)
	}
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
func (r *geoIPResolver) query(ctx context.Context, domain, qtype string) ([]net.IP, error) {
	// DOH-1：域名和类型都做 URL 转义，构造的 host 不能注入额外 DoH 参数。
	u := fmt.Sprintf("%s?name=%s&type=%s", r.endpoint, url.QueryEscape(domain), url.QueryEscape(qtype))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/dns-json")
	resp, err := r.client.Do(req)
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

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
// DoH 请求始终直连（不走任何代理、不走隧道），避免循环依赖。
package tunnel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// defaultGeoIPDoH 默认 DoH 端点（Cloudflare，DNS JSON API）。
const defaultGeoIPDoH = "https://cloudflare-dns.com/dns-query"

// dohTimeout 单次 DoH 查询总超时（A + AAAA 并行）。
const dohTimeout = 3 * time.Second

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

// geoIPResolver 用 DoH 把域名解析成 IP，供 geoip 规则做路由决策。
type geoIPResolver struct {
	endpoint string
	client   *http.Client
	timeout  time.Duration

	mu    sync.Mutex
	cache map[string]dohCacheEntry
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
		ips := e.ips
		neg := e.neg
		r.mu.Unlock()
		if neg {
			return nil, errors.New("doh: cached failure")
		}
		return ips, nil
	}
	r.mu.Unlock()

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
			all = append(all, rr.ips...)
		}
	}
	// 去重
	seen := make(map[string]struct{}, len(all))
	uniq := all[:0]
	for _, ip := range all {
		k := ip.String()
		if _, ok := seen[k]; ok {
			continue
		}
		seen[k] = struct{}{}
		uniq = append(uniq, ip)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(uniq) == 0 {
		r.storeLocked(domain, dohCacheEntry{neg: true, expires: now.Add(dohNegativeTTL)}, now)
		return nil, errors.New("doh: no records")
	}
	r.storeLocked(domain, dohCacheEntry{ips: uniq, expires: now.Add(dohCacheTTL)}, now)
	return uniq, nil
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

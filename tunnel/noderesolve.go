package tunnel

// P2 DNS 泄漏修复：节点域名解析。
//
// 旧行为：拨节点时 net.Dialer 直接拨域名，系统 DNS 明文查询
// 节点域名（lsj33.yqyw.us 等），本地网络可观察你在连哪个节点。
// 现在：先经 DoH 解析节点域名再拨 IP。DoH 本身用 bootstrap IP
// 直拨单端点（cloudflare-dns.com -> 1.1.1.1，SNI/证书校验仍用
// 端点域名），不查系统 DNS、只披露给一家。结果缓存 5 分钟，
// 失败否定缓存 30 秒并回落系统 DNS（可用性优先，但打日志明示）。
// TLS ServerName 仍是节点域名（srv.tlsConfig），拨 IP 不影响
// 证书校验。node_doh_resolve: false 恢复旧行为。

import (
	"log"
	"net"
	"strconv"
	"sync"
	"time"
)

const (
	nodeResolveTTL    = 5 * time.Minute
	nodeResolveNegTTL = 30 * time.Second
)

type nodeResolveEntry struct {
	ips     []net.IP
	expires time.Time
}

var (
	nodeResolveMu      sync.Mutex
	nodeResolveQueryMu sync.Mutex // singleflight: pool dials share one DoH query
	nodeResolveCache   = make(map[string]nodeResolveEntry)
	// nodeDoHQuery 可注入（测试）：经 bootstrap DoH 查域名 A 记录。
	nodeDoHQuery = defaultNodeDoHQuery
)

func defaultNodeDoHQuery(host string) ([]net.IP, bool) {
	// Sequential bootstrap endpoints: Cloudflare first, Google only on
	// failure (1.1.1.1 direct is often reset on CN mobile paths; the
	// 800ms geoip timeout is also too short for a cold mobile dial).
	for _, ep := range []struct{ host, url string }{
		{"cloudflare-dns.com", defaultGeoIPDoH},
		{"dns.google", googleGeoIPDoH},
	} {
		r := newGeoIPResolver(ep.url)
		client := bootstrapDoHClient(ep.host, dohBootstrapIPs[ep.host])
		ips, ok := r.queryAll(client, ep.url, host, 2500*time.Millisecond)
		if !ok {
			continue
		}
		return filterV4(ips)
	}
	return nil, false
}

func filterV4(ips []net.IP) ([]net.IP, bool) {
	var v4 []net.IP
	for _, ip := range ips {
		if ip4 := ip.To4(); ip4 != nil {
			v4 = append(v4, ip4)
		}
	}
	return v4, len(v4) > 0
}

// NodeDoHResolveEnabled 节点域名 DoH 解析开关（默认开）。
func (c *Config) NodeDoHResolveEnabled() bool {
	if c == nil || c.NodeDoHResolve == nil {
		return true
	}
	return *c.NodeDoHResolve
}

// resolveNodeIPs 返回节点域名的 IPv4 列表；IP 字面量/开关关/
// DoH 失败时返回 nil（调用方回落按域名拨号=系统 DNS）。
func resolveNodeIPs(cfg *Config, host string) []net.IP {
	if net.ParseIP(host) != nil || !cfg.NodeDoHResolveEnabled() {
		return nil
	}
	now := time.Now()
	nodeResolveMu.Lock()
	if e, ok := nodeResolveCache[host]; ok && now.Before(e.expires) {
		ips := e.ips
		nodeResolveMu.Unlock()
		return ips
	}
	nodeResolveMu.Unlock()

	nodeResolveQueryMu.Lock()
	defer nodeResolveQueryMu.Unlock()
	// Another dial may have filled the cache while we waited.
	nodeResolveMu.Lock()
	if e, ok := nodeResolveCache[host]; ok && now.Before(e.expires) {
		ips := e.ips
		nodeResolveMu.Unlock()
		return ips
	}
	nodeResolveMu.Unlock()
	ips, ok := nodeDoHQuery(host)
	nodeResolveMu.Lock()
	if ok {
		nodeResolveCache[host] = nodeResolveEntry{ips: ips, expires: now.Add(nodeResolveTTL)}
	} else {
		nodeResolveCache[host] = nodeResolveEntry{expires: now.Add(nodeResolveNegTTL)}
	}
	nodeResolveMu.Unlock()
	if !ok {
		log.Printf("warn: node host DoH resolve failed, falling back to system DNS for this dial (node name visible to local DNS)")
		return nil
	}
	return ips
}

// dialNodeTCP 拨节点 TCP：优先 DoH 解析出的 IP（逐个试），
// 全部失败或无解析结果时回落按域名拨（系统 DNS）。
func dialNodeTCP(cfg *Config, srv *Server, timeout time.Duration) (net.Conn, error) {
	d := &net.Dialer{Timeout: timeout}
	var lastErr error
	for _, ip := range resolveNodeIPs(cfg, srv.Host) {
		raw, err := d.Dial("tcp", net.JoinHostPort(ip.String(), strconv.Itoa(srv.Port)))
		if err == nil {
			return raw, nil
		}
		lastErr = err
	}
	raw, err := d.Dial("tcp", net.JoinHostPort(srv.Host, strconv.Itoa(srv.Port)))
	if err != nil && lastErr != nil {
		return nil, err
	}
	return raw, err
}

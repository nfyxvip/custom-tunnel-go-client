package tunnel

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
)

// Batch 4 客户端小项：目标归一化、日志匿名化与拨号计数器。

// NormalizeTargetHost 归一化拨号目标 host：去空白/方括号、去尾随点
// （FQDN 尾随点曾绕过分流规则：example.com. 不命中 *.example.com，
// 却解析到同一站点）、域名小写、IPv4 映射的 IPv6（::ffff:a.b.c.d）
// 还原为 IPv4 字面量（服务端只出站 tcp4，映射形式本可拨通，归一后
// 分流 CIDR 与服务端校验口径一致）。纯 IPv6 字面量原样返回（小写）。
func NormalizeTargetHost(host string) string {
	// 快速路径：已是小写域名/IPv4 字面量（无空白/方括号/尾随点/冒号）
	// 时原样返回，Route 热路径零分配。
	if host != "" && !strings.ContainsAny(host, " \t[]:") &&
		!strings.HasSuffix(host, ".") && strings.ToLower(host) == host {
		return host
	}
	// 空白/方括号/尾随点交替出现（如 "[ 0"、"a.aa .")时循环清到
	// 稳定，保证归一化幂等（fuzz 找到的反例）。
	h := host
	for {
		prev := h
		h = strings.TrimSpace(h)
		h = strings.Trim(h, "[]")
		h = strings.TrimRight(h, ". \t")
		if h == prev {
			break
		}
	}
	if ip := net.ParseIP(h); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			return ip4.String()
		}
		return ip.String()
	}
	return strings.ToLower(h)
}

// IsIPv6Literal host 是否为纯 IPv6 字面量（v4 映射形式不算，归一后是 v4）。
func IsIPv6Literal(host string) bool {
	ip := net.ParseIP(strings.TrimSpace(strings.Trim(host, "[]")))
	return ip != nil && ip.To4() == nil
}

// IsNonPublicIPv6Literal host 是否为非公网 IPv6 字面量
// （回环/ULA 私网/链路本地/未指定/组播，v4.31 审计修复）：
// IPv6 直连回落只应服务公网目标——网页可诱导浏览器经本地
// 代理直连 [::1]/[fe80::…]/[fd00::…] 借道访问局域网与本机
// 服务（LAN borrowing），这类目标一律拒绝回落。显式 direct
// 规则不受影响（用户明确配置的直连照常）。
func IsNonPublicIPv6Literal(host string) bool {
	ip := net.ParseIP(strings.TrimSpace(strings.Trim(host, "[]")))
	if ip == nil || ip.To4() != nil {
		return false
	}
	return ip.IsLoopback() || ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() || ip.IsUnspecified()
}

// IsDomainHost host 是否为域名（非 IP 字面量、非空）。
func IsDomainHost(host string) bool {
	h := NormalizeTargetHost(host)
	return h != "" && net.ParseIP(h) == nil
}

// ErrIPv6TargetUnsupported 纯 IPv6 字面量目标经隧道不可达：服务端只
// 出站 tcp4 且明确拒绝 IPv6 字面量（RESET target-failed）。客户端在
// 拨号前快速失败并给出明确原因，不再等一轮 OPEN/RESET。注意不做
// 静默直连回落——那会绕过分流规则与隐私预期；需要直连 IPv6 的目标
// 应在规则里显式配 direct（直连路径支持 IPv6）。
var ErrIPv6TargetUnsupported = errors.New("tunnel: IPv6 literal target not supported via tunnel (server is IPv4-only); add a direct rule for it if local IPv6 is intended")

// IPv6DirectFallbackEnabled IPv6 字面量直连回落开关（P2 起
// 默认关：静默直连暴露本机出口 IP，隐私优先；显式
// ipv6_direct_fallback: true 才回落，显式 direct 规则不受影响）。
func (c *Config) IPv6DirectFallbackEnabled() bool {
	if c == nil || c.IPv6DirectFallback == nil {
		return false
	}
	return *c.IPv6DirectFallback
}

// validateTargetPort 目标端口范围校验（1-65535）。
func validateTargetPort(port int) error {
	if port < 1 || port > 65535 {
		return errors.New("tunnel: target port out of range 1-65535: " + strconv.Itoa(port))
	}
	return nil
}

// targetLogSalt 每进程随机盐：日志里的目标标签是带盐哈希，同一进程内
// 同一目标标签一致（可关联排查），但日志外泄时不能拿域名表反查。
var targetLogSalt [16]byte

func init() {
	if _, err := rand.Read(targetLogSalt[:]); err != nil {
		panic(err)
	}
}

// TargetTag 日志用的目标匿名标签（Batch 4：日志不再记录 host:port
// 浏览历史）。格式 t#<8位hex>:<port>：端口保留（443/80 等通用信息，
// 排障有用），host 只剩带盐哈希。
func TargetTag(host string, port int) string {
	h := sha256.New()
	h.Write(targetLogSalt[:])
	h.Write([]byte(NormalizeTargetHost(host)))
	sum := h.Sum(nil)
	return "t#" + hex.EncodeToString(sum[:4]) + ":" + strconv.Itoa(port)
}

// dialStats 拨号计数器：日志匿名化后靠计数器保留可观测性
// （控制台 /api/status 暴露，见 console 包）。
type dialStats struct {
	proxyOK      atomic.Int64
	proxyFail    atomic.Int64
	directOK     atomic.Int64
	directFail   atomic.Int64
	fallback     atomic.Int64
	busyRetry    atomic.Int64
	openSlow     atomic.Int64
	ipv6Rejected atomic.Int64
	dohRetry     atomic.Int64
	dohRetryOK   atomic.Int64
	// Batch A：DoH 双路计数 + 负缓存快速失败计数。
	dohDirectOK    atomic.Int64
	dohDirectFail  atomic.Int64
	dohTunnelOK    atomic.Int64
	dohTunnelFail  atomic.Int64
	dohBootstrapOK atomic.Int64
	negCacheHits   atomic.Int64
}

var stats dialStats

// DialStatsSnapshot 计数器快照（控制台状态页用）。
type DialStatsSnapshot struct {
	ProxyOK        int64 `json:"proxyOk"`
	ProxyFail      int64 `json:"proxyFail"`
	DirectOK       int64 `json:"directOk"`
	DirectFail     int64 `json:"directFail"`
	Fallback       int64 `json:"fallback"`
	BusyRetry      int64 `json:"busyRetry"`
	OpenSlow       int64 `json:"openSlow"`
	IPv6Rejected   int64 `json:"ipv6Rejected"`
	DoHRetry       int64 `json:"dohRetry"`
	DoHRetryOK     int64 `json:"dohRetryOk"`
	DoHDirectOK    int64 `json:"dohDirectOk"`
	DoHDirectFail  int64 `json:"dohDirectFail"`
	DoHTunnelOK    int64 `json:"dohTunnelOk"`
	DoHTunnelFail  int64 `json:"dohTunnelFail"`
	DoHBootstrapOK int64 `json:"dohBootstrapOk"`
}

// DialStats 返回当前拨号计数器快照。
func DialStats() DialStatsSnapshot {
	return DialStatsSnapshot{
		ProxyOK:        stats.proxyOK.Load(),
		ProxyFail:      stats.proxyFail.Load(),
		DirectOK:       stats.directOK.Load(),
		DirectFail:     stats.directFail.Load(),
		Fallback:       stats.fallback.Load(),
		BusyRetry:      stats.busyRetry.Load(),
		OpenSlow:       stats.openSlow.Load(),
		IPv6Rejected:   stats.ipv6Rejected.Load(),
		DoHRetry:       stats.dohRetry.Load(),
		DoHRetryOK:     stats.dohRetryOK.Load(),
		DoHDirectOK:    stats.dohDirectOK.Load(),
		DoHDirectFail:  stats.dohDirectFail.Load(),
		DoHTunnelOK:    stats.dohTunnelOK.Load(),
		DoHTunnelFail:  stats.dohTunnelFail.Load(),
		DoHBootstrapOK: stats.dohBootstrapOK.Load(),
	}
}

// NoteDialResult 代理层拨号结果计数（route 为 proxy/direct）。
func NoteDialResult(route string, ok bool) {
	if route == "direct" {
		if ok {
			stats.directOK.Add(1)
		} else {
			stats.directFail.Add(1)
		}
		return
	}
	if ok {
		stats.proxyOK.Add(1)
	} else {
		stats.proxyFail.Add(1)
	}
}

// hasErrno 判断错误链是否含指定 errno：Unix 用 syscall 常量
// errors.Is；Windows 真实 socket 错误是 WSA 数字码（syscall
// 常量为 Go 合成值，匹配不上），故 Windows 上再按数字码比对
// 链中的 syscall.Errno。
func hasErrno(err error, unix syscall.Errno, wsa uintptr) bool {
	if errors.Is(err, unix) {
		return true
	}
	if runtime.GOOS != "windows" {
		return false
	}
	var errno syscall.Errno
	return errors.As(err, &errno) && uintptr(errno) == wsa
}

// DialErrorCategory 把拨号错误归类成不含地址的类别字符串（Batch 4）：
// 原始 net 错误含目标 host:port，记进日志等于记录浏览历史；类别
// （超时/拒绝/DNS/RESET 原因等）足够排障。
func DialErrorCategory(err error) string {
	if err == nil {
		return "ok"
	}
	switch {
	case errors.Is(err, ErrTargetConnectFailed):
		return "target-connect-failed"
	case errors.Is(err, ErrIPv6TargetUnsupported):
		return "ipv6-unsupported"
	case errors.Is(err, ErrNegativeCached):
		return "negative-cached"
	case errors.Is(err, errOpenBusy):
		return "server-busy"
	case errors.Is(err, errOpenProtocol):
		return "server-protocol-error"
	case errors.Is(err, errOpenTimeout):
		return "open-timeout"
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		if dnsErr.IsNotFound {
			return "dns-not-found"
		}
		if dnsErr.Timeout() {
			return "dns-timeout"
		}
		return "dns-error"
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "timeout"
	}
	// v4.31 审计修复（CI negcache）：按 errno 判定，不再匹配
	// 英文错误串——Windows 的 WSA 错误文本（且随系统语言
	// 本地化）不含 "connection refused"，旧判定在 Windows
	// 上直连被拒永不入负缓存。v4.35 再修：Windows 上
	// syscall.ECONNREFUSED 是 Go 合成的 APPLICATION_ERROR
	// 偏移值，不是真实 WSA 码 10061，errors.Is 永远匹配
	// 不上真实 socket 错误（v4.31–v4.34 Windows CI 仍红的
	// 根因）。hasErrno 同时匹配 Unix 常量与 WSA 数字码。
	// 字符串匹配仅作兜底（无 errno 的包装错误）。
	switch {
	case hasErrno(err, syscall.ECONNREFUSED, 10061): // WSAECONNREFUSED
		return "connection-refused"
	case hasErrno(err, syscall.ECONNRESET, 10054), // WSAECONNRESET
		hasErrno(err, syscall.ECONNABORTED, 10053): // WSAECONNABORTED
		return "connection-reset"
	case hasErrno(err, syscall.ENETUNREACH, 10051), // WSAENETUNREACH
		hasErrno(err, syscall.EHOSTUNREACH, 10065), // WSAEHOSTUNREACH
		hasErrno(err, syscall.ENETDOWN, 10050):     // WSAENETDOWN
		return "unreachable"
	case hasErrno(err, syscall.ETIMEDOUT, 10060): // WSAETIMEDOUT
		return "timeout"
	case hasErrno(err, syscall.EPIPE, 10058): // WSAESHUTDOWN
		return "closed"
	}
	msg := err.Error()
	switch {
	case strings.Contains(msg, "connection refused"), strings.Contains(msg, "actively refused"):
		return "connection-refused"
	case strings.Contains(msg, "connection reset"):
		return "connection-reset"
	case strings.Contains(msg, "network is unreachable"), strings.Contains(msg, "no route to host"):
		return "unreachable"
	case strings.Contains(msg, "i/o timeout"), strings.Contains(msg, "deadline exceeded"):
		return "timeout"
	case strings.Contains(msg, "too many fallback"), strings.Contains(msg, "concurrency limit"):
		return "local-concurrency-limit"
	case strings.Contains(msg, "closed pipe"), strings.Contains(msg, "connection closed"):
		return "closed"
	}
	return "other"
}

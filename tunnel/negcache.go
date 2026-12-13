// 自定义加密隧道 - Go 客户端：死边缘负缓存（Batch A，v4.21）
//
// 问题：YouTube 等 CDN 播放器拿到一个已死的边缘节点（googlevideo
// 某台机器连不上/DNS 查不到）后，会对同一 host:port 反复重试，
// 每次都等一轮服务端拨号超时，表现为长时间转圈；只要快速失败，
// 播放器立刻换下一个边缘节点，体验反而好得多。
//
// 做法：目标连接失败（服务端 RESET target-failed，含服务端解析
// 不到域名）或直连 DNS 查无此域/连接被拒时，把 host:port 记一
// 小段时间（默认 45 秒，negative_cache_ttl_sec 可调，0 关闭），
// 期间同目标立即返回 ErrNegativeCached，不再发拨号。快速失败
// 不续期、成功即清除、到期自动重试——永不永久封禁。缓存有界
// （1024 条），日志限速，计数进控制台。
package tunnel

import (
	"errors"
	"log"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// ErrNegativeCached 目标在负缓存期内被快速失败（见文件头）。
var ErrNegativeCached = errors.New("tunnel: target recently failed, fast-failing from negative cache (retry after TTL)")

const (
	// defaultNegCacheTTL 负缓存默认时长：够播放器换边缘、又不至于
	// 把短暂抖动的目标挡太久。
	defaultNegCacheTTL = 45 * time.Second
	// maxNegCacheEntries 负缓存上限（有界，超了淘汰最早到期的）。
	maxNegCacheEntries = 1024
	// negCacheLogInterval 负缓存日志限速间隔。
	negCacheLogInterval = 10 * time.Second
)

type negCache struct {
	ttl time.Duration // 0 = 关闭

	mu         sync.Mutex
	entries    map[string]time.Time // key host:port -> 到期时刻
	lastLog    time.Time
	suppressed int // 限速期内被抑制的日志条数

	hits     atomic.Int64 // 快速失败次数
	recorded atomic.Int64 // 记录次数
}

func newNegCache(ttl time.Duration) *negCache {
	return &negCache{ttl: ttl, entries: make(map[string]time.Time)}
}

func negKey(host string, port int) string {
	return NormalizeTargetHost(host) + ":" + strconv.Itoa(port)
}

// negCacheTTL 返回配置的负缓存时长（手工构造 Config 时用默认值）。
func (c *Config) negCacheTTL() time.Duration {
	if c.neg != nil {
		return c.neg.ttl
	}
	if c.NegativeCacheTTLSec != nil {
		return time.Duration(*c.NegativeCacheTTLSec) * time.Second
	}
	return defaultNegCacheTTL
}

// ensureNeg 懒建负缓存（手工构造 Config 的兜底；生产路径
// LoadConfig 已建）。poolMu 兼作初始化锁（低频路径）。
func (c *Config) ensureNeg() *negCache {
	if c.neg != nil {
		return c.neg
	}
	c.poolMu.Lock()
	defer c.poolMu.Unlock()
	if c.neg == nil {
		c.neg = newNegCache(c.negCacheTTL())
	}
	return c.neg
}

// NegCacheHit 目标是否在负缓存期内（命中即应快速失败）。
// 命中不续期。计数 +1，日志限速。
func (c *Config) NegCacheHit(host string, port int) bool {
	n := c.ensureNeg()
	if n.ttl <= 0 {
		return false
	}
	key := negKey(host, port)
	now := time.Now()
	n.mu.Lock()
	exp, ok := n.entries[key]
	if ok && !now.Before(exp) {
		delete(n.entries, key)
		ok = false
	}
	var logLine bool
	var suppressed int
	if ok {
		n.hits.Add(1)
		if now.Sub(n.lastLog) >= negCacheLogInterval {
			n.lastLog = now
			suppressed = n.suppressed
			n.suppressed = 0
			logLine = true
		} else {
			n.suppressed++
		}
	}
	n.mu.Unlock()
	if logLine {
		if suppressed > 0 {
			log.Printf("negcache: fast-failing %s (recently failed target; %d similar suppressed)", TargetTag(host, port), suppressed)
		} else {
			log.Printf("negcache: fast-failing %s (recently failed target)", TargetTag(host, port))
		}
	}
	return ok
}

// RecordNegCache 记录一次目标失败（reason 只进日志类别，不记 host）。
func (c *Config) RecordNegCache(host string, port int, reason string) {
	n := c.ensureNeg()
	if n.ttl <= 0 {
		return
	}
	key := negKey(host, port)
	now := time.Now()
	n.mu.Lock()
	if _, exists := n.entries[key]; !exists && len(n.entries) >= maxNegCacheEntries {
		// 先淘汰过期项，再淘汰最早到期的，保证有界。
		for k, exp := range n.entries {
			if !now.Before(exp) {
				delete(n.entries, k)
			}
		}
		if len(n.entries) >= maxNegCacheEntries {
			var oldest string
			var oldestExp time.Time
			for k, exp := range n.entries {
				if oldest == "" || exp.Before(oldestExp) {
					oldest, oldestExp = k, exp
				}
			}
			delete(n.entries, oldest)
		}
	}
	n.entries[key] = now.Add(n.ttl)
	n.recorded.Add(1)
	n.mu.Unlock()
	log.Printf("negcache: recorded %s (%s), fast-fail for %v", TargetTag(host, port), reason, n.ttl)
}

// ClearNegCache 成功建连后清除该目标的负缓存记录。
func (c *Config) ClearNegCache(host string, port int) {
	n := c.ensureNeg()
	n.mu.Lock()
	delete(n.entries, negKey(host, port))
	n.mu.Unlock()
}

// NegCacheStats 负缓存状态（控制台用）。
type NegCacheStats struct {
	TTLSec   int   `json:"ttlSec"`
	Size     int   `json:"size"`
	Hits     int64 `json:"hits"`
	Recorded int64 `json:"recorded"`
}

// NegCacheStats 返回负缓存当前状态。
func (c *Config) NegCacheStats() NegCacheStats {
	n := c.ensureNeg()
	n.mu.Lock()
	size := len(n.entries)
	n.mu.Unlock()
	return NegCacheStats{
		TTLSec:   int(n.ttl / time.Second),
		Size:     size,
		Hits:     n.hits.Load(),
		Recorded: n.recorded.Load(),
	}
}

// isNegCacheableDirectErr 直连错误是否值得负缓存：DNS 查无此域
// （死边缘域名）与连接被拒（边缘机器在、端口没开）。超时不记——
// 慢但活着的目标不该被挡，超时本身也已让调用方等够久了。
func isNegCacheableDirectErr(err error) bool {
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return dnsErr.IsNotFound
	}
	return DialErrorCategory(err) == "connection-refused"
}

// DialDirect 按本配置直连目标（带负缓存，Batch A）：
// 负缓存命中立即快速失败；DNS 查无此域/连接被拒时记录；
// 成功清除记录。代理层与安卓都走这里，包级 DialDirect 保留兼容。
func (c *Config) DialDirect(host string, port int, timeout time.Duration) (net.Conn, error) {
	if c.NegCacheHit(host, port) {
		return nil, ErrNegativeCached
	}
	conn, err := DialDirect(host, port, timeout)
	if err != nil {
		if isNegCacheableDirectErr(err) {
			c.RecordNegCache(host, port, DialErrorCategory(err))
		}
		return nil, err
	}
	c.ClearNegCache(host, port)
	return conn, nil
}

// 自定义加密隧道 - Go 客户端：节点健康标记（Batch A，v4.21）
//
// 规则指定节点（如 YouTube → sgun）连不上时，故障转移到当前节点
// 本身不难，难的是别让每条新连接都先在坏节点上等一轮拨号超时。
// 节点拨号失败（TCP/TLS/认证/复用握手）即标记 down 30 秒：期间
// 指定该节点的流量直接走当前节点（记日志、计数）；到期后下一条
// 连接自动重试指定节点，成功即清标记。当前节点本身不受 down
// 标记影响（它没有"更优先"的替代，照常拨号+跨节点故障转移）。
package tunnel

import (
	"log"
	"sync"
	"time"
)

// nodeDownDuration 节点 down 标记时长。
const nodeDownDuration = 30 * time.Second

type nodeHealth struct {
	mu        sync.Mutex
	downUntil map[string]time.Time
	dials     map[string]int64 // 经该节点成功建连
	fails     map[string]int64 // 指定该节点但失败/被转移走
	lastLog   map[string]time.Time
}

func newNodeHealth() *nodeHealth {
	return &nodeHealth{
		downUntil: make(map[string]time.Time),
		dials:     make(map[string]int64),
		fails:     make(map[string]int64),
		lastLog:   make(map[string]time.Time),
	}
}

// ensureHealth 懒建健康表（手工构造 Config 的兜底）。
func (c *Config) ensureHealth() *nodeHealth {
	if c.health != nil {
		return c.health
	}
	c.poolMu.Lock()
	defer c.poolMu.Unlock()
	if c.health == nil {
		c.health = newNodeHealth()
	}
	return c.health
}

// nodeDown 节点是否在 down 标记期内。
func (c *Config) nodeDown(name string) bool {
	if name == "" || c.health == nil {
		return false
	}
	h := c.health
	h.mu.Lock()
	defer h.mu.Unlock()
	until, ok := h.downUntil[name]
	if !ok {
		return false
	}
	if time.Now().After(until) {
		delete(h.downUntil, name)
		return false
	}
	return true
}

// markNodeDown 标记节点 down（拨号失败时调用）；状态变化时记日志。
func (c *Config) markNodeDown(name string, cause error) {
	if name == "" {
		return
	}
	h := c.ensureHealth()
	now := time.Now()
	h.mu.Lock()
	wasDown := now.Before(h.downUntil[name])
	h.downUntil[name] = now.Add(nodeDownDuration)
	h.mu.Unlock()
	if !wasDown {
		log.Printf("node %s marked down for %v (dial failed: %v); rule traffic for it fails over meanwhile", name, nodeDownDuration, cause)
	}
}

// markNodeUp 节点拨号成功：清 down 标记。
func (c *Config) markNodeUp(name string) {
	if name == "" || c.health == nil {
		return
	}
	h := c.health
	h.mu.Lock()
	_, wasDown := h.downUntil[name]
	delete(h.downUntil, name)
	h.mu.Unlock()
	if wasDown {
		log.Printf("node %s recovered, rule traffic returns to it", name)
	}
}

// noteNodeDial 记一次经 node 成功建连；preferred 非空且与 node
// 不同表示发生了故障转移（preferred 记一次 fail）。
func (c *Config) noteNodeDial(preferred, node string) {
	h := c.ensureHealth()
	h.mu.Lock()
	if node != "" {
		h.dials[node]++
	}
	if preferred != "" && node != "" && preferred != node {
		h.fails[preferred]++
	}
	h.mu.Unlock()
	if preferred != "" && node != "" && preferred != node {
		// 故障转移日志限速（每节点 10 秒一条），避免坏节点期间刷屏。
		now := time.Now()
		h.mu.Lock()
		shouldLog := now.Sub(h.lastLog[preferred]) >= 10*time.Second
		if shouldLog {
			h.lastLog[preferred] = now
		}
		h.mu.Unlock()
		if shouldLog {
			log.Printf("rule node %s unavailable, connection failed over to %s", preferred, node)
		}
	}
}

// noteNodeFail 记一次指定节点最终失败（无可用替代时）。
func (c *Config) noteNodeFail(name string) {
	if name == "" {
		return
	}
	h := c.ensureHealth()
	h.mu.Lock()
	h.fails[name]++
	h.mu.Unlock()
}

func (h *nodeHealth) counts(name string) (dials, fails int64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.dials[name], h.fails[name]
}

// NodeNameOf 返回一条已建连接实际走的节点名（Stream/TunnelConn
// 都实现 NodeName()）；未知类型返回 ""。
func NodeNameOf(conn interface{}) string {
	if n, ok := conn.(interface{ NodeName() string }); ok {
		return n.NodeName()
	}
	return ""
}

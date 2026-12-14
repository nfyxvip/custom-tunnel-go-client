// 全代码审计第四批（运维/小项，v4.34）客户端回归测试：
//   - 版本常量/VersionString/对端版本清洗
//   - 写队列 pick 单遍版与旧语义等价（随机队列对照暴力实现）
//   - 池配置校验一致性（负数/超上限报错，不再静默钳制）
//   - 质量吞吐采样口径（慢节点延长窗口也能采样）
package tunnel

import (
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestVersionConstants(t *testing.T) {
	if ProtoV2 != 0 || ProtoV3 != 3 || ProtoV4 != 4 || StripeCapV1 != "stripe1" {
		t.Fatal("protocol constants drifted from wire values")
	}
	if !strings.HasPrefix(VersionString(), ClientVersion) {
		t.Fatalf("VersionString %q must start with %q", VersionString(), ClientVersion)
	}
	if got := sanitizePeerVer("v2.10.10+abc\nfake"); strings.ContainsAny(got, "\n ") {
		t.Fatalf("peer ver not sanitized: %q", got)
	}
}

// pick 暴力参考实现（旧 O(n^2) 语义），与单遍版随机对照。
func pickRef(q []*writeRequest, sinceBulk int) (int, int) {
	blocked := func(i int) bool {
		for _, e := range q[:i] {
			if e.streamID == q[i].streamID && isDataFrame(e.typ) {
				return true
			}
		}
		return false
	}
	for i, req := range q {
		if isControlFrame(req.typ) && !blocked(i) {
			return i, sinceBulk
		}
	}
	firstInter, firstBulk := -1, -1
	for i, req := range q {
		if !isDataFrame(req.typ) || blocked(i) {
			continue
		}
		if req.bulk {
			if firstBulk < 0 {
				firstBulk = i
			}
		} else if firstInter < 0 {
			firstInter = i
		}
		if firstInter >= 0 && firstBulk >= 0 {
			break
		}
	}
	switch {
	case firstInter >= 0 && firstBulk >= 0:
		if sinceBulk >= writeBulkStarveLimit {
			return firstBulk, 0
		}
		return firstInter, sinceBulk + 1
	case firstBulk >= 0:
		return firstBulk, 0
	case firstInter >= 0:
		if sinceBulk < writeBulkStarveLimit {
			sinceBulk++
		}
		return firstInter, sinceBulk
	default:
		return 0, sinceBulk
	}
}

func TestPickWriteIndexClassEquivalence(t *testing.T) {
	rng := rand.New(rand.NewSource(42))
	types := []byte{FrameData, FrameData, FrameData, FrameClose, FrameReset, FramePing, FrameOpen}
	for trial := 0; trial < 3000; trial++ {
		n := rng.Intn(24)
		q := make([]*writeRequest, n)
		for i := range q {
			q[i] = &writeRequest{
				typ:      types[rng.Intn(len(types))],
				streamID: uint32(rng.Intn(4)),
				bulk:     rng.Intn(2) == 0,
				done:     make(chan error, 1),
			}
		}
		if n == 0 {
			continue
		}
		since := rng.Intn(writeBulkStarveLimit + 3)
		gotIdx, gotSince := pickWriteIndexClass(q, since)
		wantIdx, wantSince := pickRef(q, since)
		// since 计数在 firstInter+firstBulk 且 since<limit 时旧版
		// +1、新版同；其余路径一致。下标必须完全一致。
		if gotIdx != wantIdx {
			t.Fatalf("trial %d since=%d: idx %d want %d q=%v", trial, since, gotIdx, wantIdx, q)
		}
		if gotSince != wantSince {
			t.Fatalf("trial %d since=%d: since %d want %d", trial, since, gotSince, wantSince)
		}
	}
}

func writeTempConfig(t *testing.T, extra string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "client.yaml")
	body := "servers:\n  - name: \"a\"\n    host: \"tunnel.example.com\"\n    port: 8443\n" +
		"    psk_hex: \"" + testPSKHex + "\"\n    key_id: \"main\"\n" +
		"socks_listen: \"127.0.0.1:10808\"\nhttp_listen: \"127.0.0.1:10809\"\n" + extra
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestPoolConfigValidationConsistency(t *testing.T) {
	for _, extra := range []string{
		"pool_size: 640\n", "pool_size: -1\n",
		"pool_min_size: 65\n", "pool_max_size: -2\n",
		"pool_max_age_sec: 30\n", "pool_max_age_sec: 7200\n", "pool_max_age_sec: -5\n",
	} {
		if _, err := LoadConfig(writeTempConfig(t, extra)); err == nil {
			t.Fatalf("config %q must be rejected, not silently clamped", extra)
		}
	}
	cfg, err := LoadConfig(writeTempConfig(t, "pool_size: 12\npool_max_size: 20\n"))
	if err != nil {
		t.Fatalf("valid pool config rejected: %v", err)
	}
	if cfg.PoolSize != 12 || cfg.PoolMaxSize != 20 {
		t.Fatalf("pool = %d/%d, want 12/20", cfg.PoolSize, cfg.PoolMaxSize)
	}
}

// 慢节点口径：3Mbps 级流量（约 0.375MiB/s）攒满 2MiB 需约
// 5.3s，旧版每窗丢弃永远无样本；新版延长窗口后应有样本。
func TestQualitySlowNodeThroughputSample(t *testing.T) {
	cfg := &Config{Servers: []Server{{Name: "slow"}}}
	cfg.quality = &qualityState{nodes: make(map[string]*nodeQuality)}
	// 直接驱动采样逻辑（绕过 time.Now）：构造窗状态后喂字节。
	q := &nodeQuality{rateWindowStart: time.Now().Add(-2 * time.Second)}
	cfg.quality.nodes["slow"] = q
	// 窗内已有 1MiB、已过 2s：再喂 1MiB 达量，应记样本。
	q.rateWindowBytes = 1 << 20
	cfg.noteNodeBytesDown("slow", 1<<20)
	if q.bulkRateMbpsEWMA <= 0 || q.lastThroughputAt.IsZero() {
		t.Fatal("slow node reaching 2MiB over extended window must get throughput sample")
	}
	// 未达量不重置窗口（继续攒）。
	q2 := &nodeQuality{rateWindowStart: time.Now().Add(-2 * time.Second), rateWindowBytes: 1 << 19}
	cfg.quality.nodes["slow"] = q2
	cfg.noteNodeBytesDown("slow", 1<<19)
	if q2.rateWindowBytes != 1<<20 {
		t.Fatalf("window bytes = %d, want accumulated %d (not discarded)", q2.rateWindowBytes, 1<<20)
	}
}

// 池大小评估仿真（v4.34，12/16/20 对照，只评估不改默认）：
// 模型：单连接受丢包/BBR 封顶 c Mbps（晚高峰美国节点实测
// 单连接约 0.2-5Mbps、sgun 约 8.7-10.5Mbps/连接），链路总
// 带宽 L；有效并行连接 = min(pool, 服务端 per-IP 上限 16)
// （桌面+手机同出口时还要再分）；聚合 = min(L, eff*c) 再扣
// 每连接约 0.3% 帧/保活开销。条带会话上限 4、宽度上限 8
// 意味着大流最多用 4*8=32 成员，但 per-IP 16 先封顶。
func TestPoolSizeEvaluationSim(t *testing.T) {
	type scen struct {
		name string
		link float64 // Mbps
		per  float64 // 单连接封顶 Mbps
	}
	scens := []scen{
		{"evening-US lossy", 100, 5},
		{"sgun good", 350, 10},
		{"sgun fast", 350, 25},
	}
	for _, sc := range scens {
		for _, pool := range []int{12, 16, 20} {
			eff := pool
			if eff > 16 { // per-IP 上限（用户定不抬）
				eff = 16
			}
			agg := float64(eff) * sc.per
			if agg > sc.link {
				agg = sc.link
			}
			agg *= 1 - 0.003*float64(eff)
			t.Logf("pool-sim %-16s pool=%2d eff=%2d agg=%.0fMbps", sc.name, pool, eff, agg)
		}
	}
	// 结论断言：20 与 16 在 per-IP 16 下聚合相同（多出的池
	// 容量拨不出去），12 在丢包路径比 16 低约 25%。故维持
	// 起始 8/上限 32 自适应 + per-IP 16，不改默认；池上限
	// 32 的价值在多节点（规则指定节点各一池）与手机/电脑
	// 不同出口时，而非单节点单出口堆连接。
	agg := func(pool int, per, link float64) float64 {
		eff := pool
		if eff > 16 {
			eff = 16
		}
		a := float64(eff) * per
		if a > link {
			a = link
		}
		return a
	}
	if agg(20, 5, 100) != agg(16, 5, 100) {
		t.Fatal("pool 20 must not beat 16 under per-IP cap 16")
	}
	if agg(12, 5, 100) >= agg(16, 5, 100)*0.85 {
		t.Fatal("pool 12 should be materially below 16 on lossy path")
	}
}

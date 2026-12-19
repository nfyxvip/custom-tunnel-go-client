// 自定义加密隧道 - Go 客户端：YAML 配置
// 用户只改配置文件，不改代码。真实配置文件 client.yaml 含密钥，绝不进 Git。
package tunnel

import (
	"bytes"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	utls "github.com/refraction-networking/utls"
	"gopkg.in/yaml.v3"
)

// knownCountryCodes 加载期校验用的国家码清单（M-31）：目前只内置了 CN 的
// GeoIP/GeoSite 数据，其他国家码的规则永不匹配，加载时直接报错。
var knownCountryCodes = map[string]bool{"CN": true}

// Rule 一条分流规则：pattern 匹配目标，action 决定走直连还是走隧道。
// pattern 写法：
//
//	"example.com"       精确匹配域名
//	"*.example.com"     匹配 example.com 及其所有子域名
//	".example.com"      同上（后缀匹配）
//	"192.168.0.0/16"    CIDR，只对 IP 目标生效
//	"geoip:CN"          目标 IP 在中国分配的地址段内（域名目标先用 DoH 解析）
//
// action: "direct"（直连）或 "proxy"（走隧道）。
//
// Batch A（v4.21）：action=proxy 的规则可加 server 指定走哪个节点
// （servers 里的节点名），例如 YouTube 固定走 sgun、其余走当前节点：
//
//   - pattern: "*.googlevideo.com"
//     action: "proxy"
//     server: "sgun"
//
// server 为空（旧配置）= 走当前节点（active_server），行为不变。
// node 是 server 的别名，两个都写且不一致时加载报错。指定节点连不上
// 时自动故障转移到当前节点及其余节点（见 DialStreamVia），不会因为
// 一条规则把连接卡死在坏节点上。
type Rule struct {
	Pattern string `yaml:"pattern"`
	Action  string `yaml:"action"`
	Server  string `yaml:"server"` // 可选：指定节点名（仅 action=proxy）
	Node    string `yaml:"node"`   // server 的别名
	// Bulk 标记命中流为大流量（v4.25）：建流即预判大流，立即
	// 条带化不等累计阈值（视频/下载/测速域名用）。仅 proxy 有意义。
	Bulk bool `yaml:"bulk"`
}

// Server 一个隧道服务端节点（多服务器配置里的一项）。
// 每个节点有自己的域名、端口、PSK；客户端按 active_server 选当前节点，
// 连不上时按列表顺序自动试下一个（故障转移，见 DialTunnel）。
type Server struct {
	Name   string `yaml:"name"`
	Host   string `yaml:"host"`
	Port   int    `yaml:"port"`
	PSKHex string `yaml:"psk_hex"`
	KeyID  string `yaml:"key_id"`  // v2：PSK 的标识，默认 "main"
	CAFile string `yaml:"ca_file"` // 可选：为空时用顶层 ca_file
	// Transport 节点级传输方式（对方合并配置兼容，sni-compat pilot）：
	// auto/tcp 走我方 TCP mux；udp 我方不支持，加载时警告并回落 tcp。
	Transport string `yaml:"transport,omitempty"`
	// SNITag 节点级 SNI 标签三态（sni-compat pilot snin1）：
	// 未设=nil、true=本节点发标签、false=本节点不发。解析规则
	// 见 Config.SNITagEnabledFor：任一节点显式 true 进入显式
	// 标记模式，未设节点默认不发（合并配置只需在 home/
	// sanfo-new 两节点各加一行 sni_tag: true，我方节点 SNI
	// 回到真实 host）；无节点 true 时未设节点跟随顶层全局。
	SNITag *bool `yaml:"sni_tag,omitempty"`

	psk []byte `yaml:"-"`

	// TLS 配置缓存（Batch 4）：ca_file 旧实现每拨号读文件+建 CertPool，
	// 池扩容/回落突发时重复 IO 与解析。按 (verifyPeer, caFile) 缓存模板，
	// 每次返回浅拷贝（uTLS 可能改写配置字段，不能共享同一指针）。
	// ca_file 内容变更需重启客户端生效（自定义 CA 轮换罕见，可接受）。
	tlsMu           *sync.Mutex // 指针：Server 会被值拷贝（normalizeServer），拷贝须共享同一把锁
	tlsCached       *utls.Config
	tlsCachedVerify bool
	tlsCachedCA     string
}

// Config 客户端配置。
type Config struct {
	// 旧版单服务器字段（向后兼容：servers 为空时用这些）。
	ServerHost string `yaml:"server_host"`
	ServerPort int    `yaml:"server_port"`
	PSKHex     string `yaml:"psk_hex"`
	KeyID      string `yaml:"key_id"` // v2：PSK 的标识（服务端按它选 PSK），为空默认 "main"

	// 多服务器：servers 为空时走上面旧版字段；非空时用这张表。
	Servers      []Server `yaml:"servers"`
	ActiveServer string   `yaml:"active_server"` // 当前节点名；为空时用 servers[0]

	// Transport 顶层传输方式（对方合并配置兼容，sni-compat pilot）：
	// auto/tcp = 我方 TCP mux；udp 不支持，警告回落 tcp（不静默假装
	// 走了 UDP）；其他值报错。节点级 transport 优先于顶层。
	Transport string `yaml:"transport,omitempty"`
	// SNITag 顶层全局 SNI 标签开关（对方 sni_auth=required 节点
	// 必需，算法见 sni.go）。默认关：关时 SNI=节点 host，与正式版
	// 逐字节一致；开时 SNI=<tag>.<key_id>.<host>，证书仍按 host
	// 校验。节点级 sni_tag 优先于它（显式标记模式见 Server.SNITag）。
	SNITag *bool `yaml:"sni_tag,omitempty"`

	// sniTagOverride 运行时手动开关（snin1，安卓 App「SNI 标签」
	// 开关）：0=未设（按配置解析）、1=强制关、2=强制开。设了
	// 就是最终决定权，配置里全局/节点级 sni_tag 一律忽略。
	// 只经 atomic 访问（拨号热路径读、UI 线程写），不进 YAML。
	sniTagOverride int32 `yaml:"-"`
	// proto3Override 运行时 proto=3 手动开关（split1，与 SNI 标签
	// 开关独立）：0=未设（proto=4）、1=强制关、2=强制开
	// （认证 proto=3、不发 caps、v3 无 AAD 帧）。只经 atomic
	// 访问，不进 YAML；Windows 无开关 UI 时恒 0，行为不变。
	proto3Override int32 `yaml:"-"`

	SOCKSListen string `yaml:"socks_listen"` // 如 "127.0.0.1:10808"，空表示不启用
	HTTPListen  string `yaml:"http_listen"`  // 如 "127.0.0.1:10809"，空表示不启用

	// ProxyAuth：本地代理认证（中-21，opt-in），格式 "user:pass"。
	// 为空（默认）= 无认证，与旧行为一致，本机系统代理/浏览器照常直连；
	// 设置后 SOCKS5 要求用户名/密码认证（RFC 1929），HTTP 代理要求
	// Proxy-Authorization: Basic。监听局域网地址（0.0.0.0 等）时强烈
	// 建议设置，否则局域网任何主机都能白用本隧道。注意：开启后系统
	// 代理指向的浏览器也要填这组凭据（Windows 系统代理本身不带凭据，
	// 浏览器会弹窗询问）；浏览器内置版的内部代理同样受此约束，
	// 一般不要在浏览器版配置里设置。
	ProxyAuth  string `yaml:"proxy_auth"`
	VerifyPeer bool   `yaml:"verify_peer"` // 未写默认 true（H-3，v4.11）；false 只用于本地自签测试
	CAFile     string `yaml:"ca_file"`     // 可选：指定 CA 包（如 cacert.pem）；为空且 verify_peer=true 时用系统根证书

	Rules         []Rule `yaml:"rules"`
	DefaultAction string `yaml:"default_action"` // "proxy" 或 "direct"，默认 proxy

	// GeoIPDoH：geoip 规则查域名 IP 用的 DoH 端点（DNS JSON API）。
	// 默认 Cloudflare https://cloudflare-dns.com/dns-query；
	// 可改成 https://dns.google/dns-query。空表示用默认值。
	GeoIPDoH string `yaml:"geoip_doh"`

	// GeoIPDoHFallbacks：备用 DoH 端点（Batch A）。不写时默认在
	// Cloudflare 与 Google 之间互为备用（主端点是哪个，另一个自动
	// 成为备用）；写了就按写的来。直连查询时主/备并行竞速、任一
	// 成功即用，另有已知端点的 bootstrap IP（1.1.1.1 / 8.8.8.8，
	// SNI 仍用域名）兜底本机 DNS 污染/拦截端点域名的情况。
	GeoIPDoHFallbacks []string `yaml:"geoip_doh_fallbacks"`

	// GeoIPDoHMode：DoH 查询路径（Batch A），默认 "auto"。
	//   auto   直连多端点优先，全部失败后改走隧道查（当前节点出站）；
	//   direct 只直连（旧行为，隧道永不参与 DoH）；
	//   tunnel 隧道优先，失败后直连兜底。
	// 直连与隧道两条路各有独立熔断：直连被墙/被干扰熔断时，auto
	// 直接走隧道，geoip:CN 规则不再整段失效（此前直连熔断 30 秒内
	// geoip 一律不匹配，国内流量被误送进隧道）。隧道 DoH 只查
	// DoH 端点域名本身、由服务端解析，不依赖本机 DNS；节点主机名
	// 的解析始终走系统 DNS，不经过隧道 DoH，无循环依赖。
	GeoIPDoHMode string `yaml:"geoip_doh_mode"`

	// NegativeCacheTTLSec：死边缘负缓存时长（秒，Batch A）。
	// 目标连接失败（服务端 RESET target-failed，含服务端 DNS 解析
	// 不到）或直连 DNS 查无此域/连接被拒时，记住该 host:port 一小
	// 段时间，期间同目标立即快速失败——逼播放器/浏览器换下一个
	// CDN 边缘节点，而不是对着死边缘反复等超时。不写默认 45；
	// 设 0 关闭；范围 0-600。快速失败不续期，到期自动重试，
	// 永不永久封禁。缓存有界（1024 条，见 negcache.go）。
	// 用指针：不填（nil，默认 45）和填 0（关闭）要区分开。
	NegativeCacheTTLSec *int `yaml:"negative_cache_ttl_sec"`

	SystemProxy     bool `yaml:"system_proxy"` // Windows 才有效：设系统代理（默认关）
	DialTimeoutSec  int  `yaml:"dial_timeout_sec"`
	SetupTimeoutSec int  `yaml:"setup_timeout_sec"` // 建隧道总时限（TLS+认证+READY），默认 30 秒

	// ConsoleListen：本地控制台（Web 界面）的监听地址，默认 127.0.0.1:10810；
	// 设为 "off" 关闭控制台。控制台只监听本机，不对外暴露。
	ConsoleListen string `yaml:"console_listen"`

	// PoolSize：v3 复用连接池大小（默认 8，范围 1-16）：客户端维持这么多条
	// 长连接到当前节点，新目标连接在池里开流，不再每次新建 TLS 连接。
	// 服务端不支持 v3 时自动回落到 v2 单连接，池不生效。
	PoolSize int `yaml:"pool_size"`

	// PoolMaxAgeSec：v4.5 池连接最长存活时间（秒）。到时的连接不再接新流，
	// 只在流走完后才关闭（正在跑的视频绝不因年龄被掐断），同时补一条新连接——
	// 长连接跑大流量久了会被越压越慢，轮换让长时间看视频也能保持速度。
	// 未配置默认 300；有效范围 60-3600（超出会钳住）；设为 0 关闭轮换。
	// 用指针：不填（nil）和填 0 要区分开。
	PoolMaxAgeSec *int `yaml:"pool_max_age_sec"`

	// PoolMinSize / PoolMaxSize：v4.5 自适应池的下限/上限。
	// pool_size 是起始大小，池会按需在 min-max 之间自动调：
	// 需求高（流等空位或连接用到 75% 以上）每 10 秒加 1 条，
	// 空闲（总流数不到容量 25%）连续 30 秒每 10 秒减 1 条。
	// 默认 min 4、max 32（v4.25 由 16 放宽：条带扩宽+交互
	// 预留+多条大流并行时 16 偏紧；起始大小仍 8，空闲自动
	// 缩回，不常驻大池）；配置钳制上限 64。
	PoolMinSize int `yaml:"pool_min_size"`
	PoolMaxSize int `yaml:"pool_max_size"`

	// Batch B 流分配（v4.22，见 flowclass.go）：大流量流与交互
	// 小流分开落连接，避免小流被大流队头阻塞。旧配置不写即用
	// 默认值（开）；flow_allocation: false 整体关闭、回到旧的
	// 最少流数 pick + FIFO 写队列。
	FlowAllocation *bool `yaml:"flow_allocation"`
	// BulkThresholdKB：流累计上下行达到此 KiB 数判定为大流
	// （默认 1024，即 1 MiB；范围 64-65536，0 用默认）。
	BulkThresholdKB int `yaml:"bulk_threshold_kb"`
	// BulkMaxStreamsPerConn：每条 bulk 连接上预判大流的软上限
	// （默认 4；范围 1-16，0 用默认）。超了新预判大流改落
	// 干净连接（在保留交互预留的前提下），不把一条连接压爆。
	BulkMaxStreamsPerConn int `yaml:"bulk_max_streams_per_conn"`
	// InteractiveReserveConns：希望保留的干净（无大流）连接数
	// （默认 2；范围 0-8）。干净连接不足且池里有大流时池子
	// 在 pool_max_size 内自动扩容；设 0 表示不预留（只做
	// 落点分离、不为此扩池）。指针区分不填与填 0。
	InteractiveReserveConns *int `yaml:"interactive_reserve_conns"`
	// BulkHostSuffixes：预判大流的域名后缀表（旧字段）。不写用
	// 内置表（googlevideo/youtube/fast.com/Netflix CDN 等，见
	// flowclass.go）；写了完全按配置（空列表 = 不用后缀预判，
	// 只靠同 host 历史大流缓存）。
	BulkHostSuffixes []string `yaml:"bulk_host_suffixes"`
	// BulkDomains：用户追加的预判大流域名后缀（v4.25），与生效
	// 的后缀表（内置或 bulk_host_suffixes）合并。命中即建流
	// 立即条带化。下载站/测速站域名往这里加。
	BulkDomains []string `yaml:"bulk_domains"`
	// BulkPinDefault：youtube/googlevideo 无规则指定节点时的
	// 默认指定节点名（v4.30，opt-in，默认空=不指定）。晚高峰
	// 实测 PC 用了无指定测试配置，YouTube 跟当前美国节点走
	// 连接速度 <2Mbps；填 sgun 后即使规则漏配也自动走 sgun。
	// 已有 youtube/googlevideo 指定规则时以规则为准。
	BulkPinDefault string `yaml:"bulk_pin_default"`

	// Batch B 节点质量（v4.22，见 nodequality.go）：控制台展示
	// 每节点分数与扣分原因（拨号/建流/坏帧/大流吞吐等）。
	// NodeQualityAutoSwitch 开启后，当前节点明显变差且有明显
	// 更好的候选时自动切 active（迟滞+持续两周期+冷却）；
	// 默认关。手动切节点后自动切换暂停一段时间，手动优先。
	NodeQualityAutoSwitch     bool `yaml:"node_quality_auto_switch"`
	NodeQualityCheckSec       int  `yaml:"node_quality_check_sec"`        // 评估间隔秒，默认 30，范围 10-600
	NodeQualityCooldownSec    int  `yaml:"node_quality_cooldown_sec"`     // 两次自动切换最小间隔秒，默认 600，范围 60-86400
	NodeQualityManualPauseSec int  `yaml:"node_quality_manual_pause_sec"` // 手动切后暂停自动秒，默认 1800，范围 0-86400
	NodeQualityMargin         int  `yaml:"node_quality_margin"`           // 候选须高出当前分数，默认 15，范围 5-50

	// Batch C 单流多连接条带化 + 流控窗口（服务端 docs/striping-
	// design.md）：大流量流分片摊到多条池连接并行传输，治丢包+
	// 高 RTT 路径单连接窗口封顶（lax1 YouTube 卡顿）。旧配置不写
	// 即默认开；服务端不支持时协商自动降级单连接。stripe_enabled:
	// false 整体关闭（回到 v4.22 行为）。
	StripeEnabled *bool `yaml:"stripe_enabled"`
	// PaddingEnabled stealth-padding pilot: bucket padding small frames.
	PaddingEnabled *bool `yaml:"padding_enabled"`
	// AlpnH2Enabled ALPN 一致性试点（v4.47-alpn1）：默认开，ALPN
	// offer [h2, http/1.1]（Chrome 同款，显式设置见 alpn.go）；
	// 显式 false 只 offer [http/1.1]，协商回试点前，作 A/B/回滚。
	AlpnH2Enabled *bool `yaml:"alpn_h2_enabled"`
	// StripeWidth 条带初始宽度（成员连接数含主连接），默认 4，
	// 范围 2-8；实际取与池可用连接数、服务端上限的最小值。
	StripeWidth int `yaml:"stripe_width"`
	// StripeMaxWidth 自适应扩宽上限（v4.25），默认 8，范围 2-8。
	// 初始宽度起步，丢包/排队压力/速率爬升时逐步扩到此上限
	// （服务端上限取小，老服务端封顶 4 时自动停在 4）；空闲
	// 回落到初始宽度。设与 stripe_width 相同即固定宽度。
	StripeMaxWidth int `yaml:"stripe_max_width"`
	// StripeThresholdKB 累计上下行达到此 KiB 数触发升级，默认 1024，
	// 范围 64-65536。预判大流（googlevideo 等）不等阈值、立即升级。
	StripeThresholdKB int `yaml:"stripe_threshold_kb"`
	// StripeWindowKB 下行流控窗口 KiB，默认 4096，范围 512-16384；
	// 与服务端上限取小。窗口同时封顶重组缓冲与在途字节。
	StripeWindowKB int `yaml:"stripe_window_kb"`
	// StripeUplinkWindowKB 上行流控窗口 KiB，默认 2048，范围同上。
	StripeUplinkWindowKB int `yaml:"stripe_uplink_window_kb"`
	// StripeMaxSessions 每节点同时条带化的流数上限（v4.26），
	// 默认 4，范围 1-16。测速类多流并发时超限的流走单连接
	// bulk 连接，不再全员扩宽抢池（重传风暴修复）。
	StripeMaxSessions int `yaml:"stripe_max_sessions"`
	// ServerConnCapPerIP 服务端每 IP 连接上限的客户端认知
	// （v4.26），默认 16（服务端默认 max_conns_per_ip）。
	// 池目标大小不超过它，避免扩池拨号撞上限被拒空转；
	// 服务端调高后这里同步调高。范围 4-64。
	ServerConnCapPerIP int `yaml:"server_conn_cap_per_ip"`
	// IPv6DirectFallback 纯 IPv6 字面量目标经隧道不可达（服务端
	// 只出站 tcp4）时是否直连回落（P2 起默认关，隐私优先：
	// 直连会暴露本机出口 IP；显式 true 才回落）。
	IPv6DirectFallback *bool `yaml:"ipv6_direct_fallback"`
	// NodeDoHResolve 节点域名先经 DoH（bootstrap IP 直拨单端点）
	// 解析再拨 IP，避免系统 DNS 明文暴露节点域名（P2，默认开）。
	// DoH 失败回落系统 DNS 并打日志；false 恢复旧行为。
	NodeDoHResolve *bool `yaml:"node_doh_resolve"`
	// StripeBBREnabled 条带 BBR 风格自适应流控（v4.27，默认开）：
	// 按交付速率/RTprop 估 BDP，inflight 上限钳到约 1.5×BDP
	// （协商窗口仍为硬上限），治固定 4MiB/2MiB 窗口远超 BDP 的
	// 应用层排队（满载延迟）。false 回 v4.26 固定窗口行为。
	StripeBBREnabled *bool `yaml:"stripe_bbr_enabled"`
	// StripePacingEnabled 条带分片 pacing（v4.27，默认开）：令牌桶
	// 按 1.15×BtlBw 整形上行分片发送（下行由服务端同开关整形），
	// 突发额度 256KiB（bbrBurstBytes）。false 只关整形、保留 BBR cap。
	StripePacingEnabled *bool `yaml:"stripe_pacing_enabled"`
	// StripeBBRCapGain 聚合 inflight 上限系数（v4.29 共享估计器）：
	// 聚合 cap = gain × 聚合 BDP，默认 1.5，范围 1.0-2.5。
	// 调小降满载延迟、可能降峰值吞吐；调大反之。
	StripeBBRCapGain float64 `yaml:"stripe_bbr_cap_gain"`

	// pools：每节点一个 v3 复用连接池（懒创建，Batch A）。
	// 当前节点与被规则指定的节点各有自己的池并行维护；切当前节点
	// 时只关掉既非当前、又不被任何规则引用的池。poolMu 保护 pools。
	// 用指针+map：browserConfig() 复制 Config 时两份共享同一组池。
	pools  map[string]*Pool `yaml:"-"`
	poolMu *sync.Mutex      `yaml:"-"`

	// neg：死边缘负缓存（Batch A，见 negcache.go）。指针，复制共享。
	neg *negCache `yaml:"-"`

	// health：节点 down 标记（Batch A）：规则指定节点拨号失败后
	// 短时间内直接故障转移到当前节点，不再每条连接都先等它超时。
	health *nodeHealth `yaml:"-"`

	// flow：Batch B 流分配状态（大流 host 缓存+计数器，指针共享）。
	flow *flowState `yaml:"-"`
	// quality：Batch B 节点质量统计与自动切换状态（指针共享）。
	quality *qualityState `yaml:"-"`

	psk   []byte         `yaml:"-"`
	geoip *geoIPResolver `yaml:"-"`

	// proxyUser/proxyPass：ProxyAuth 解析结果，加载时校验并拆分。
	proxyUser string `yaml:"-"`
	proxyPass string `yaml:"-"`

	// 解析后的节点（active 在第一位，其余按配置顺序，供 DialTunnel 故障转移用）。
	servers  []*Server `yaml:"-"`
	active   *Server   `yaml:"-"`
	failover bool      `yaml:"-"` // 故障转移开关，默认 true；bench 压测时关掉（只测指定节点）

	// mu 保护 servers / active / 顶层节点字段：控制台切节点时与 DialTunnel 并发读写。
	// 用指针：browserConfig() 会复制整个 Config，复制锁值会被 go vet 报错，
	// 复制指针则两份配置共用同一把锁（它们本来就共享 servers 列表）。
	mu         *sync.RWMutex `yaml:"-"`
	configPath string        `yaml:"-"`
	// YAML pool profile before UI override (ClearPoolProfile).
	yamlPoolSize, yamlPoolMinSize, yamlPoolMaxSize int `yaml:"-"`
}

// HasPSK 报告节点是否持有 PSK（key-zero pilot：PSKHex 加载后
// 抹掉，不能再用它判断；手工构造未解码的节点看 PSKHex）。
func (s *Server) HasPSK() bool { return len(s.psk) > 0 || s.PSKHex != "" }

// MarshalYAML（key-zero pilot）：PSKHex 字段加载后已被抹掉，
// 序列化时由 []byte 形式的 psk 再生 hex，保证安卓 saveConfigFile
// 等回写路径不丢密钥。手工构造的 Server（psk 为空、PSKHex
// 有值，如 AddServer）原样输出 PSKHex。
func (s Server) MarshalYAML() (any, error) {
	type serverAlias Server
	out := serverAlias(s)
	if len(s.psk) > 0 {
		out.PSKHex = hex.EncodeToString(s.psk)
	}
	return out, nil
}

// MarshalYAML（key-zero pilot）：顶层 psk_hex 同样由当前节点
// psk 再生（加载后字段本身为空）。
func (c Config) MarshalYAML() (any, error) {
	type configAlias Config
	out := configAlias(c)
	if len(c.psk) > 0 {
		out.PSKHex = hex.EncodeToString(c.psk)
	}
	return out, nil
}

// zeroDecodedPSKs 清零全部已解码 PSK（去重别名：顶层 psk 与
// active 节点 psk、legacy 单节点副本可能指向同一底层数组）并
// 抹掉 PSKHex/proxy 凭据引用。只在加载失败或 ZeroSecrets 时调；
// 运行中绝不能调——节点 psk 是池内多连接共享材料，单连接关闭
// 不清它（会话密钥每连接独占，在 TunnelConn.Close 清）。
func (c *Config) zeroDecodedPSKs() {
	seen := make(map[*byte]bool)
	zero := func(b []byte) {
		if len(b) == 0 || seen[&b[0]] {
			return
		}
		seen[&b[0]] = true
		zeroBytes(b)
	}
	zero(c.psk)
	for i := range c.Servers {
		zero(c.Servers[i].psk)
		c.Servers[i].PSKHex = ""
	}
	for _, srv := range c.servers {
		if srv != nil {
			zero(srv.psk)
			srv.PSKHex = ""
		}
	}
	c.PSKHex = ""
	c.ProxyAuth = ""
	c.proxyUser, c.proxyPass = "", ""
}

// RemoveServer 从 Servers 列表移除节点并清零其 PSK 字节
// （key-zero pilot，安卓删节点用）。只对将被丢弃/回写的配置
// 副本调用：live 配置的 servers/active 指针不在此维护，删
// live 节点须走 ReloadConfig 换整份配置（旧配置 ZeroSecrets）。
func (c *Config) RemoveServer(name string) bool {
	for i := range c.Servers {
		if c.Servers[i].Name == name {
			zeroBytes(c.Servers[i].psk)
			c.Servers[i].PSKHex = ""
			c.Servers = append(c.Servers[:i], c.Servers[i+1:]...)
			return true
		}
	}
	return false
}

// ZeroSecrets 关闭全部连接池并清零本配置持有的密钥材料
// （key-zero pilot）：配置被替换（安卓 ReloadConfig）、校验后
// 丢弃、进程停止时调用。调用后本 Config 不得再用于拨号。
// 注意 browserConfig() 复制出的 Config 与原配置共享节点 psk
// 底层数组，清零会影响副本——只在整体停用时调。
func (c *Config) ZeroSecrets() {
	if c == nil {
		return
	}
	c.ClosePool()
	c.zeroDecodedPSKs()
}

// ZeroKeyMaterial 只清 PSK 等密钥字节、不关池（key-zero pilot）：
// 进程退出路径用——关池最长等 35 秒，不能拖慢系统代理恢复；
// 进程随即退出，会话密钥随地址空间消失。
func (c *Config) ZeroKeyMaterial() {
	if c == nil {
		return
	}
	c.zeroDecodedPSKs()
}

// PSK 返回当前节点的预共享密钥（解码后）。
// M-30：持 RLock 读快照再释放，并返回一份副本——与持写锁的 SetActiveServer
// 并发时不读到中间状态，调用方也改不到共享的密钥字节。
func (c *Config) PSK() []byte {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]byte, len(c.psk))
	copy(out, c.psk)
	return out
}

// PoolMaxAge 返回池连接最长存活时间（v4.5 轮换用）；0 表示不轮换。
// 未配置时默认 DefaultPoolMaxAgeSec 秒；配置值钳在 60-3600 秒之间。
func (c *Config) PoolMaxAge() time.Duration {
	if c.PoolMaxAgeSec == nil {
		return DefaultPoolMaxAgeSec * time.Second
	}
	v := *c.PoolMaxAgeSec
	if v <= 0 {
		return 0
	}
	if v < 60 {
		v = 60
	}
	if v > 3600 {
		v = 3600
	}
	return time.Duration(v) * time.Second
}

// Pool 返回当前节点的 v3 复用连接池（懒创建）。
func (c *Config) Pool() *Pool {
	c.mu.RLock()
	active := c.active
	c.mu.RUnlock()
	if active == nil {
		// 手工构造的 Config（测试）：退回候选列表第一位。
		if servers := c.ServersSnapshot(); len(servers) > 0 {
			active = servers[0]
		}
	}
	return c.poolForServer(active)
}

// poolForServer 返回指定节点的连接池（懒创建，Batch A）：
// 当前节点与规则指定节点各有独立池，互不干扰。srv 为 nil 时
// 返回一个无节点池（手工构造 Config 的兜底，拨号时取候选首位）。
func (c *Config) poolForServer(srv *Server) *Pool {
	name := ""
	if srv != nil {
		name = srv.Name
	}
	c.poolMu.Lock()
	defer c.poolMu.Unlock()
	if c.pools == nil {
		c.pools = make(map[string]*Pool)
	}
	if p, ok := c.pools[name]; ok {
		// 已关闭的池也原样返回：DialStream 对它快速返回
		// ErrClosedPipe（切节点/ClosePool 会先把池移出 map，
		// 之后才按需重建；直接 Close 池的调用方预期它保持关闭）。
		return p
	}
	c.mu.RLock()
	size := c.PoolSize
	c.mu.RUnlock()
	if size <= 0 {
		size = DefaultPoolSize
	}
	p := newPoolForServer(c, size, srv)
	c.pools[name] = p
	return p
}

// serverByName 按名找节点（规则指定节点用）；不存在返回 nil。
func (c *Config) serverByName(name string) *Server {
	for i := range c.Servers {
		if c.Servers[i].Name == name {
			return &c.Servers[i]
		}
	}
	return nil
}

// ruleServerNames 返回被规则指定的节点名集合（切节点时保留其池）。
func (c *Config) ruleServerNames() map[string]bool {
	out := make(map[string]bool)
	for _, r := range c.Rules {
		if r.Server != "" {
			out[r.Server] = true
		}
	}
	return out
}

// prunePools 关闭并丢弃 keep 集合之外的全部池（切节点时调用）。
// 只换 map、不在持锁时关闭——关闭要等 refillLoop 退出，而 refill
// 可能在等 c.mu 的读锁，调用方必须先放 c.mu 再关（MUX-6）。
func (c *Config) prunePools(keep map[string]bool) []*Pool {
	c.poolMu.Lock()
	var dropped []*Pool
	for name, p := range c.pools {
		if !keep[name] {
			dropped = append(dropped, p)
			delete(c.pools, name)
		}
	}
	c.poolMu.Unlock()
	return dropped
}

// ClosePool 关闭全部节点的连接池并丢弃（安卓断开时调用）：释放全部
// 服务端名额。下次 Pool()/规则拨号按需重建。多次调用安全。
// 注意：只关池，不动配置本身，之后可照常用同一个 Config 重连。
func (c *Config) ClosePool() {
	for _, p := range c.prunePools(nil) {
		p.Close()
	}
}

// PoolStats 返回当前节点池的实时状态（安卓状态页诊断用）：live 为
// 健康连接数，size 为当前目标池大小，closed 表示池已关闭。
// 池不存在时全为 0/false。
func (c *Config) PoolStats() (live, size int, closed bool) {
	c.mu.RLock()
	name := ""
	if c.active != nil {
		name = c.active.Name
	}
	c.mu.RUnlock()
	c.poolMu.Lock()
	p := c.pools[name]
	c.poolMu.Unlock()
	if p == nil {
		return 0, 0, false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.healthyCountLocked(), p.size, p.closed
}

// NodePoolStat 一个节点的池与健康状态（控制台状态页用，Batch A）。
type NodePoolStat struct {
	Name   string `json:"name"`
	Active bool   `json:"active"`
	Live   int    `json:"live"`  // 池中健康连接数（池未建时 0）
	Size   int    `json:"size"`  // 目标池大小（池未建时 0）
	Down   bool   `json:"down"`  // 近期拨号失败、故障转移跳过中
	Dials  int64  `json:"dials"` // 经本节点成功建连次数（进程内累计）
	Fails  int64  `json:"fails"` // 指定本节点但最终失败/转移走的次数
	// Batch B：池内连接构成（流分配可见性）。
	BulkConns   int `json:"bulkConns"`   // 有大流的连接数
	CleanConns  int `json:"cleanConns"`  // 无大流的干净连接数
	BulkStreams int `json:"bulkStreams"` // 已确认大流数
	Streams     int `json:"streams"`     // 活动流总数
	// v4.32 per-conn 吞吐贡献与聚合吞吐（控制台）：每条池
	// 连接的帧字节与自建连平均速率，及节点合计。
	Conns       []ConnStat `json:"conns"`
	BytesDown   int64      `json:"bytesDown"`
	BytesUp     int64      `json:"bytesUp"`
	AggDownMbps float64    `json:"aggDownMbps"`
	AggUpMbps   float64    `json:"aggUpMbps"`
}

// ConnStat 单条池连接的吞吐贡献快照。
type ConnStat struct {
	BytesDown int64   `json:"bytesDown"`
	BytesUp   int64   `json:"bytesUp"`
	AgeSec    int64   `json:"ageSec"`
	DownMbps  float64 `json:"downMbps"`
	UpMbps    float64 `json:"upMbps"`
	Streams   int     `json:"streams"`
	Bulk      bool    `json:"bulk"`
}

// NodePoolStats 返回全部节点的池状态（按配置顺序）。
func (c *Config) NodePoolStats() []NodePoolStat {
	active := c.ActiveServerName()
	out := make([]NodePoolStat, 0, len(c.Servers))
	c.poolMu.Lock()
	pools := make(map[string]*Pool, len(c.pools))
	for k, v := range c.pools {
		pools[k] = v
	}
	c.poolMu.Unlock()
	for i := range c.Servers {
		name := c.Servers[i].Name
		st := NodePoolStat{Name: name, Active: name == active, Down: c.nodeDown(name)}
		if p := pools[name]; p != nil {
			p.mu.Lock()
			st.Live, st.Size = p.healthyCountLocked(), p.size
			for _, mc := range p.conns {
				if mc == nil || mc.isDead() || !mc.drainingAt.IsZero() {
					continue
				}
				bs := int(mc.bulkStreams.Load())
				st.BulkStreams += bs
				st.Streams += mc.streamCount()
				if bs > 0 {
					st.BulkConns++
				} else {
					st.CleanConns++
				}
				cs := ConnStat{
					BytesDown: mc.bytesDownTotal.Load(),
					BytesUp:   mc.bytesUpTotal.Load(),
					Streams:   mc.streamCount(),
					Bulk:      bs > 0,
				}
				if !mc.createdAt.IsZero() {
					age := time.Since(mc.createdAt)
					cs.AgeSec = int64(age.Seconds())
					if age > 0 {
						cs.DownMbps = float64(cs.BytesDown) * 8 / age.Seconds() / 1e6
						cs.UpMbps = float64(cs.BytesUp) * 8 / age.Seconds() / 1e6
					}
				}
				st.Conns = append(st.Conns, cs)
				st.BytesDown += cs.BytesDown
				st.BytesUp += cs.BytesUp
				st.AggDownMbps += cs.DownMbps
				st.AggUpMbps += cs.UpMbps
			}
			p.mu.Unlock()
		}
		if c.health != nil {
			st.Dials, st.Fails = c.health.counts(name)
		}
		out = append(out, st)
	}
	return out
}

// ActiveServerName 返回当前节点的名。
func (c *Config) ActiveServerName() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.active != nil {
		return c.active.Name
	}
	return ""
}

// ServerNames 按配置顺序返回所有节点名。
func (c *Config) ServerNames() []string {
	names := make([]string, 0, len(c.Servers))
	for i := range c.Servers {
		names = append(names, c.Servers[i].Name)
	}
	return names
}

// ServersSnapshot 返回当前候选节点列表的快照（active 在第一位）。
// DialTunnel 用它代替直接读 c.servers，避免与控制台切节点并发冲突。
func (c *Config) ServersSnapshot() []*Server {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]*Server, len(c.servers))
	copy(out, c.servers)
	return out
}

// FailoverEnabled 返回故障转移开关的当前值。
func (c *Config) FailoverEnabled() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.failover
}

// SetActiveServer 把指定节点设为当前节点（控制台/安卓手动切
// 线路用）：该节点移到候选列表第一位，active 与顶层节点字段
// 同步更新。名字不存在时返回错误，原节点不变。Batch B：手动
// 切节点暂停节点质量自动切换一段时间（手动选择优先）。
func (c *Config) SetActiveServer(name string) error {
	if err := c.setActiveServerInternal(name); err != nil {
		return err
	}
	c.noteManualSwitch()
	return nil
}

// setActiveServerInternal 同 SetActiveServer，但不记手动暂停
// （自动切换自己调用，避免把自己暂停掉）。
func (c *Config) setActiveServerInternal(name string) error {
	c.mu.Lock()
	var target *Server
	for i := range c.Servers {
		if c.Servers[i].Name == name {
			target = &c.Servers[i]
			break
		}
	}
	if target == nil {
		c.mu.Unlock()
		return errors.New("server not found: " + name)
	}
	if c.active == target {
		c.mu.Unlock()
		// compat1：重选同节点也清 v2only（复测入口）。
		c.clearV2OnlyFor(target.Name, "node reselected")
		return nil
	}
	c.active = target
	c.servers = []*Server{target}
	for i := range c.Servers {
		if &c.Servers[i] != target {
			c.servers = append(c.servers, &c.Servers[i])
		}
	}
	c.ServerHost, c.ServerPort, c.PSKHex, c.KeyID, c.psk = target.Host, target.Port, target.PSKHex, target.KeyID, target.psk
	if c.CAFile == "" {
		c.CAFile = target.CAFile
	}
	// 切节点（Batch A）：新当前节点与被规则指定的节点保留各自的池
	// （规则流量不受切线路影响，如 YouTube 固定 sgun）；其余池关掉，
	// 不留闲置连接。先放 c.mu 再关池：Pool.Close() 会等 refillLoop
	// 退出，而 refill 可能在等 c.mu 的读锁，持锁关池会死锁（MUX-6）。
	keep := c.ruleServerNames()
	keep[target.Name] = true
	dropped := c.prunePools(keep)
	c.mu.Unlock()
	for _, p := range dropped {
		p.Close()
	}
	// compat1：切节点清目标池 v2only，旧失败标记不污染复测。
	c.clearV2OnlyFor(target.Name, "node switched")
	return nil
}

// SetFailover 开/关故障转移。关掉后 DialTunnel 只试当前节点（bench 压测指定节点时用，
// 避免上限打满时悄悄切到另一个节点、把压测数字算到别人头上）。
func (c *Config) SetFailover(enabled bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.failover = enabled
}

func LoadConfig(path string) (*Config, error) {
	return LoadConfigWithServer(path, "")
}

// LoadConfigWithServer 加载配置，并用 serverName（命令行 -server）覆盖
// active_server；serverName 为空时用配置里的 active_server，
// 再为空时用 servers[0]。旧版单服务器配置（无 servers）不受影响。
func LoadConfigWithServer(path, serverName string) (*Config, error) {
	// I-2：校验配置文件权限。过松（组/其他用户可读可写）只警告、不报错——
	// 警告写进启动日志提醒收紧权限（chmod 600）；报错会让已在跑的、
	// 权限为 644 的既有配置在重启时直接起不来，代价比风险大。
	// 与服务端 loadConfig 的行为一致。
	// Windows 下跳过：Go 的 FileMode 在 Windows 上不反映真实 ACL
	// （文件恒为 0666，可写文件读到的 mode 永远是 0666），os.Chmod
	// 也改不了它；校验只会误报。Windows 的文件保护靠 ACL 与用户
	// 目录权限，不靠 Unix 权限位。
	if runtime.GOOS != "windows" {
		if fi, err := os.Stat(path); err == nil {
			if perm := fi.Mode().Perm(); perm&0o077 != 0 {
				log.Printf("WARNING: config file %s permissions are %04o (group/other can access); run chmod 600 %s", path, perm, path)
			}
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	// key-zero pilot：配置文件原始字节（含 psk_hex 明文）解析完
	// 即清。yaml 解码出的字符串副本清不掉（Go string 不可变），
	// normalizeServer 解码后抹掉 PSKHex 引用，残余只剩待 GC 副本。
	defer zeroBytes(data)
	// H-3（v4.11）：严格 YAML 解析——未知字段（拼写错误，如 verify-peer）
	// 直接报错，不再静默忽略。
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var cfg Config
	if err := dec.Decode(&cfg); err != nil {
		return nil, err
	}
	// H-3（v4.11）：verify_peer 未写时默认 true——以前 bool 零值 false，
	// 漏写或拼错即静默跳过证书校验。显式写 false 仍可关闭（本地自签测试用）。
	// 注意：不能用 Config.UnmarshalYAML 做默认——yaml.v3 的 Node.Decode
	// 不继承 Decoder 的 KnownFields，严格校验会失效；这里用 probe 结构
	// 单独探测该键是否存在。
	var probe struct {
		VerifyPeer *bool `yaml:"verify_peer"`
	}
	if err := yaml.Unmarshal(data, &probe); err != nil {
		return nil, err
	}
	if probe.VerifyPeer == nil {
		cfg.VerifyPeer = true
	}
	if !cfg.VerifyPeer {
		log.Printf("WARNING: verify_peer is false, TLS certificate verification is disabled; only use this for local self-signed testing")
	}
	// sni-compat pilot：对方合并配置兼容字段。transport 只认
	// auto/tcp/udp（udp 警告回落 tcp，我方无 UDP 载体；选回落而非
	// 报错是为让合并配置能导入、我方节点可用，但日志明说没走 UDP，
	// 不静默假装）。其他值仍报错（防拼写错误静默失效）。
	if err := cfg.normalizeTransport(); err != nil {
		return nil, err
	}
	if tagged := cfg.sniTaggedNodeNames(); len(tagged) > 0 {
		log.Printf("sni_tag: on for node(s) %s (TLS SNI = <tag>.<key_id>.<host>, cert still verified against host; required by sni_auth=required nodes; other nodes send plain host SNI)", strings.Join(tagged, ","))
	}
	// Batch 4：ca_file 相对路径按配置文件所在目录解析，不按进程 cwd——
	// 从快捷方式/服务方式启动时 cwd 不确定，旧行为会找不到 cacert.pem。
	if abs, err := filepath.Abs(path); err == nil {
		dir := filepath.Dir(abs)
		resolveCA := func(ca string) string {
			if ca == "" || filepath.IsAbs(ca) {
				return ca
			}
			return filepath.Join(dir, ca)
		}
		cfg.CAFile = resolveCA(cfg.CAFile)
		for i := range cfg.Servers {
			cfg.Servers[i].CAFile = resolveCA(cfg.Servers[i].CAFile)
		}
	}
	cfg.mu = &sync.RWMutex{}
	SetPaddingEnabled(cfg.PaddingEnabled == nil || *cfg.PaddingEnabled)
	cfg.poolMu = &sync.Mutex{}
	if cfg.SOCKSListen == "" && cfg.HTTPListen == "" {
		return nil, errors.New("at least one of socks_listen / http_listen is required")
	}
	if cfg.DefaultAction == "" {
		cfg.DefaultAction = "proxy"
	}
	if cfg.DefaultAction != "proxy" && cfg.DefaultAction != "direct" {
		return nil, errors.New("default_action must be proxy or direct")
	}
	for i, r := range cfg.Rules {
		if r.Action != "proxy" && r.Action != "direct" {
			return nil, errors.New("rule action must be proxy or direct")
		}
		// Batch A：server/node 别名归一；指定节点只对 proxy 有意义。
		if r.Node != "" {
			if r.Server != "" && r.Server != r.Node {
				return nil, fmt.Errorf("rule %q: server and node disagree (%q vs %q)", r.Pattern, r.Server, r.Node)
			}
			cfg.Rules[i].Server = r.Node
			cfg.Rules[i].Node = ""
			r.Server = r.Node
		}
		if r.Server != "" && r.Action != "proxy" {
			return nil, fmt.Errorf("rule %q: server is only valid with action proxy", r.Pattern)
		}
		if r.Pattern == "" {
			return nil, errors.New("rule pattern must not be empty")
		}
		// M-31：加载时校验 CIDR 合法性与国家码是否在内置清单内，非法即启动报错
		// （以前是静默永不匹配，流量按默认动作走，极难发现配错了）。
		if strings.Contains(r.Pattern, "/") {
			if _, _, err := net.ParseCIDR(r.Pattern); err != nil {
				return nil, fmt.Errorf("rule %q: invalid CIDR: %v", r.Pattern, err)
			}
		}
		if cc, ok := parseGeoIPPattern(r.Pattern); ok && !knownCountryCodes[cc] {
			return nil, fmt.Errorf("rule %q: unknown country code %q (only CN is built in)", r.Pattern, cc)
		}
		if cc, ok := parseGeoSitePattern(r.Pattern); ok && !knownCountryCodes[cc] {
			return nil, fmt.Errorf("rule %q: unknown country code %q (only CN is built in)", r.Pattern, cc)
		}
		cfg.Rules[i].Action = r.Action
	}
	// sni-compat pilot：对方写法 geoip_doh: "https://a,https://b"
	// （逗号双端点）兼容拆为 主端点 + fallbacks（原 fallbacks 保留在后）。
	if strings.Contains(cfg.GeoIPDoH, ",") {
		parts := strings.Split(cfg.GeoIPDoH, ",")
		var eps []string
		for _, part := range parts {
			if part = strings.TrimSpace(part); part != "" {
				eps = append(eps, part)
			}
		}
		if len(eps) > 0 {
			cfg.GeoIPDoH = eps[0]
			cfg.GeoIPDoHFallbacks = append(eps[1:], cfg.GeoIPDoHFallbacks...)
			log.Printf("geoip_doh: comma-separated endpoints split into primary + %d fallback(s) (compat)", len(eps)-1)
		}
	}
	if cfg.GeoIPDoH == "" {
		cfg.GeoIPDoH = defaultGeoIPDoH
	}
	// M-27：geoip_doh 须为 https://，否则启动报错——明文 DoH 可被中间人操纵，
	// 进而把 geoip:CN 路由判为直连。备用端点同口径（Batch A）。
	if !strings.HasPrefix(cfg.GeoIPDoH, "https://") {
		return nil, errors.New("geoip_doh must use https://")
	}
	for _, fb := range cfg.GeoIPDoHFallbacks {
		if !strings.HasPrefix(strings.TrimSpace(fb), "https://") {
			return nil, errors.New("geoip_doh_fallbacks must use https://")
		}
	}
	if cfg.GeoIPDoHMode == "" {
		cfg.GeoIPDoHMode = "auto"
	}
	if cfg.GeoIPDoHMode != "auto" && cfg.GeoIPDoHMode != "direct" && cfg.GeoIPDoHMode != "tunnel" {
		return nil, errors.New("geoip_doh_mode must be auto, direct or tunnel")
	}
	// Batch A 负缓存时长校验：不填默认 45 秒，0 关闭，上限 600。
	negTTL := defaultNegCacheTTL
	if cfg.NegativeCacheTTLSec != nil {
		if *cfg.NegativeCacheTTLSec < 0 || *cfg.NegativeCacheTTLSec > 600 {
			return nil, errors.New("negative_cache_ttl_sec must be 0 (off) or 1-600")
		}
		negTTL = time.Duration(*cfg.NegativeCacheTTLSec) * time.Second
	}
	cfg.neg = newNegCache(negTTL)
	cfg.health = newNodeHealth()
	// Batch B 配置校验：流分配与节点质量参数范围（0/不填用默认）。
	if cfg.BulkThresholdKB < 0 || cfg.BulkThresholdKB > 65536 || (cfg.BulkThresholdKB > 0 && cfg.BulkThresholdKB < 64) {
		return nil, errors.New("bulk_threshold_kb must be 0 (default 1024) or 64-65536")
	}
	if cfg.BulkMaxStreamsPerConn < 0 || cfg.BulkMaxStreamsPerConn > 16 {
		return nil, errors.New("bulk_max_streams_per_conn must be 0 (default 4) or 1-16")
	}
	if cfg.InteractiveReserveConns != nil && (*cfg.InteractiveReserveConns < 0 || *cfg.InteractiveReserveConns > 8) {
		return nil, errors.New("interactive_reserve_conns must be 0-8 (default 2)")
	}
	for _, suf := range cfg.BulkHostSuffixes {
		if strings.TrimSpace(suf) == "" || strings.ContainsAny(suf, " /\\:@") {
			return nil, fmt.Errorf("bulk_host_suffixes: invalid suffix %q", suf)
		}
	}
	for _, suf := range cfg.BulkDomains {
		if strings.TrimSpace(suf) == "" || strings.ContainsAny(suf, " /\\:@") {
			return nil, fmt.Errorf("bulk_domains: invalid suffix %q", suf)
		}
	}
	if cfg.NodeQualityCheckSec < 0 || cfg.NodeQualityCheckSec > 600 || (cfg.NodeQualityCheckSec > 0 && cfg.NodeQualityCheckSec < 10) {
		return nil, errors.New("node_quality_check_sec must be 0 (default 30) or 10-600")
	}
	if cfg.NodeQualityCooldownSec < 0 || cfg.NodeQualityCooldownSec > 86400 || (cfg.NodeQualityCooldownSec > 0 && cfg.NodeQualityCooldownSec < 60) {
		return nil, errors.New("node_quality_cooldown_sec must be 0 (default 600) or 60-86400")
	}
	if cfg.NodeQualityManualPauseSec < 0 || cfg.NodeQualityManualPauseSec > 86400 {
		return nil, errors.New("node_quality_manual_pause_sec must be 0 (default 1800) or 1-86400")
	}
	if cfg.NodeQualityMargin < 0 || cfg.NodeQualityMargin > 50 || (cfg.NodeQualityMargin > 0 && cfg.NodeQualityMargin < 5) {
		return nil, errors.New("node_quality_margin must be 0 (default 15) or 5-50")
	}
	if cfg.StripeWidth < 0 || cfg.StripeWidth > 8 || cfg.StripeWidth == 1 {
		return nil, fmt.Errorf("stripe_width %d out of range 2-8 (0 = default 4)", cfg.StripeWidth)
	}
	if cfg.StripeMaxWidth < 0 || cfg.StripeMaxWidth > 8 || cfg.StripeMaxWidth == 1 {
		return nil, fmt.Errorf("stripe_max_width %d out of range 2-8 (0 = default 8)", cfg.StripeMaxWidth)
	}
	if cfg.StripeThresholdKB < 0 || cfg.StripeThresholdKB > 65536 || (cfg.StripeThresholdKB > 0 && cfg.StripeThresholdKB < 64) {
		return nil, fmt.Errorf("stripe_threshold_kb %d out of range 64-65536 (0 = default 1024)", cfg.StripeThresholdKB)
	}
	if cfg.StripeWindowKB < 0 || cfg.StripeWindowKB > 16384 || (cfg.StripeWindowKB > 0 && cfg.StripeWindowKB < 512) {
		return nil, fmt.Errorf("stripe_window_kb %d out of range 512-16384 (0 = default 4096)", cfg.StripeWindowKB)
	}
	if cfg.StripeUplinkWindowKB < 0 || cfg.StripeUplinkWindowKB > 16384 || (cfg.StripeUplinkWindowKB > 0 && cfg.StripeUplinkWindowKB < 512) {
		return nil, fmt.Errorf("stripe_uplink_window_kb %d out of range 512-16384 (0 = default 2048)", cfg.StripeUplinkWindowKB)
	}
	if cfg.StripeMaxSessions < 0 || cfg.StripeMaxSessions > 16 {
		return nil, fmt.Errorf("stripe_max_sessions %d out of range 1-16 (0 = default 4)", cfg.StripeMaxSessions)
	}
	if cfg.StripeBBRCapGain != 0 && (cfg.StripeBBRCapGain < 1.0 || cfg.StripeBBRCapGain > 2.5) {
		return nil, fmt.Errorf("stripe_bbr_cap_gain %v out of range 1.0-2.5 (0 = default 1.5)", cfg.StripeBBRCapGain)
	}
	if cfg.ServerConnCapPerIP < 0 || cfg.ServerConnCapPerIP > 64 || (cfg.ServerConnCapPerIP > 0 && cfg.ServerConnCapPerIP < 4) {
		return nil, fmt.Errorf("server_conn_cap_per_ip %d out of range 4-64 (0 = default 16)", cfg.ServerConnCapPerIP)
	}
	cfg.flow = &flowState{bulkHosts: make(map[string]time.Time)}
	cfg.quality = &qualityState{nodes: make(map[string]*nodeQuality)}
	// Batch 4 配置校验：时限负数/离谱大值直接报错（拼写错误不再静默
	// 变成默认或挂死拨号）；0 仍表示用默认值。
	if cfg.DialTimeoutSec < 0 || cfg.DialTimeoutSec > 600 {
		return nil, errors.New("dial_timeout_sec must be 0 (default) or 1-600")
	}
	if cfg.SetupTimeoutSec < 0 || cfg.SetupTimeoutSec > 600 {
		return nil, errors.New("setup_timeout_sec must be 0 (default) or 1-600")
	}
	if cfg.DialTimeoutSec == 0 {
		cfg.DialTimeoutSec = 10
	}
	if cfg.SetupTimeoutSec == 0 {
		cfg.SetupTimeoutSec = 30
	}
	if cfg.ConsoleListen == "" {
		cfg.ConsoleListen = "127.0.0.1:10810"
	}
	// 配置校验一致性（v4.34）：池参数与其它数值字段同口径——
	// 负数/超上限启动报错，不再静默钳制（pool_size: 640 这类
	// 误配此前被悄悄改成 64，运营无从察觉）。0=用默认不变；
	// min<=size<=max 的相对关系仍自动对齐（安卓/旧配置可能
	// 只改其一），但对齐结果打日志可见。
	if cfg.PoolSize < 0 || cfg.PoolSize > 64 {
		return nil, fmt.Errorf("pool_size %d out of range 1-64 (0 = default %d)", cfg.PoolSize, DefaultPoolSize)
	}
	if cfg.PoolMinSize < 0 || cfg.PoolMinSize > 64 {
		return nil, fmt.Errorf("pool_min_size %d out of range 1-64 (0 = default %d)", cfg.PoolMinSize, DefaultPoolMinSize)
	}
	if cfg.PoolMaxSize < 0 || cfg.PoolMaxSize > 64 {
		return nil, fmt.Errorf("pool_max_size %d out of range 1-64 (0 = default %d)", cfg.PoolMaxSize, DefaultPoolMaxSize)
	}
	if cfg.PoolMaxAgeSec != nil && (*cfg.PoolMaxAgeSec < 0 || *cfg.PoolMaxAgeSec > 3600 ||
		(*cfg.PoolMaxAgeSec > 0 && *cfg.PoolMaxAgeSec < 60)) {
		return nil, errors.New("pool_max_age_sec must be 0 (off) or 60-3600 (unset = default 300)")
	}
	if cfg.PoolSize == 0 {
		cfg.PoolSize = DefaultPoolSize
	}
	if cfg.PoolMinSize == 0 {
		cfg.PoolMinSize = DefaultPoolMinSize
	}
	if cfg.PoolMaxSize == 0 {
		cfg.PoolMaxSize = DefaultPoolMaxSize
	}
	if cfg.PoolMinSize > cfg.PoolSize {
		log.Printf("config: pool_min_size %d > pool_size %d, aligned to pool_size", cfg.PoolMinSize, cfg.PoolSize)
		cfg.PoolMinSize = cfg.PoolSize
	}
	if cfg.PoolMaxSize < cfg.PoolSize {
		log.Printf("config: pool_max_size %d < pool_size %d, aligned to pool_size", cfg.PoolMaxSize, cfg.PoolSize)
		cfg.PoolMaxSize = cfg.PoolSize
	}
	if abs, err := filepath.Abs(path); err == nil {
		cfg.configPath = abs
	}
	cfg.applyPoolOverrideFile()
	if err := cfg.resolveServers(serverName); err != nil {
		cfg.zeroDecodedPSKs() // key-zero pilot：加载失败清已解码 PSK
		return nil, err
	}
	// key-zero pilot：此后加载失败同样清已解码 PSK。
	failLoaded := func(err error) (*Config, error) {
		cfg.zeroDecodedPSKs()
		return nil, err
	}
	if cfg.BulkPinDefault != "" && cfg.serverByName(cfg.BulkPinDefault) == nil && len(cfg.Servers) > 0 {
		return failLoaded(fmt.Errorf("bulk_pin_default %q: no such server", cfg.BulkPinDefault))
	}
	// Batch A：规则指定节点必须存在于 servers（拼错节点名启动即报错，
	// 不静默落到当前节点——那会让 YouTube 悄悄走错线路还看不出来）。
	for _, r := range cfg.Rules {
		if r.Server != "" && cfg.serverByName(r.Server) == nil {
			return failLoaded(fmt.Errorf("rule %q: server %q not found in servers", r.Pattern, r.Server))
		}
	}
	// DoH 解析器在节点解析后建：隧道回落路径需要 cfg 拨当前节点。
	cfg.geoip = newGeoIPResolverWithOptions(cfg.GeoIPDoH, cfg.GeoIPDoHFallbacks, cfg.GeoIPDoHMode, &cfg)
	// 中-21：proxy_auth 格式校验（"user:pass"，两段都非空）。
	if cfg.ProxyAuth != "" {
		user, pass, ok := strings.Cut(cfg.ProxyAuth, ":")
		if !ok || user == "" || pass == "" || strings.ContainsAny(user, " \t") {
			return failLoaded(errors.New(`proxy_auth must be "user:pass" with non-empty user and password`))
		}
		cfg.proxyUser, cfg.proxyPass = user, pass
	}
	// H-15 + 中-21：监听地址非回环时启动打一条醒目警告（保留 LAN
	// 监听功能，不硬拦）。覆盖 0.0.0.0、[::]、空 host（全网监听）
	// 与具体局域网/公网 IP、非 localhost 主机名。
	authNote := ""
	if cfg.ProxyAuth == "" {
		authNote = " and the proxy has NO authentication (set proxy_auth to require user:pass)"
	}
	// Batch 4：监听地址格式校验（host:port、端口 1-65535）——旧实现
	// 配错要等 net.Listen 报错才发现，且控制台监听失败只打日志不退出。
	if err := validateListenAddr("socks_listen", cfg.SOCKSListen, false); err != nil {
		return failLoaded(err)
	}
	if err := validateListenAddr("http_listen", cfg.HTTPListen, false); err != nil {
		return failLoaded(err)
	}
	if err := validateListenAddr("console_listen", cfg.ConsoleListen, true); err != nil {
		return failLoaded(err)
	}
	warnListenAddr("socks", cfg.SOCKSListen, authNote)
	warnListenAddr("http", cfg.HTTPListen, authNote)
	warnListenAddr("console", cfg.ConsoleListen, " (console still requires its token)")
	cfg.failover = true
	logGeoDataVersion() // Batch 4：geo 数据版本/过期提醒（每进程一次）
	// v4.30：无 youtube/googlevideo 指定规则且未设 bulk_pin_default
	// 时启动警告——晚高峰实测误用无指定测试配置，视频跟当前
	// 美国节点走连接速度 <2Mbps 且不易察觉。
	if cfg.BulkPinDefault == "" && !cfg.hasVideoPin() && len(cfg.Servers) > 1 {
		log.Printf("WARNING: no per-rule node pin for youtube/googlevideo and bulk_pin_default unset; video will follow the current node (evening US nodes may be <2Mbps). Add server: <node> rules or bulk_pin_default: <node>")
	}
	return &cfg, nil
}

// validateListenAddr 校验监听地址格式（Batch 4）：空表示不启用
// （console 另允许 "off"）；其余须为 host:port，端口 1-65535，
// host 为空（全网监听）、IP 字面量或合法主机名。
func validateListenAddr(field, addr string, allowOff bool) error {
	if addr == "" || (allowOff && addr == "off") {
		return nil
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("%s %q: want host:port: %v", field, addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("%s %q: port must be 1-65535", field, addr)
	}
	if host == "" || net.ParseIP(host) != nil {
		return nil
	}
	if len(host) > 253 || strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") ||
		strings.ContainsAny(host, " /\\:@[]") {
		return fmt.Errorf("%s %q: invalid listen host", field, addr)
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return fmt.Errorf("%s %q: invalid listen host", field, addr)
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return fmt.Errorf("%s %q: invalid listen host", field, addr)
			}
		}
	}
	return nil
}

// warnListenAddr 监听地址非回环时打醒目警告（H-15，中-21 补全）：
// 全网监听（空 host、0.0.0.0、[::]）与具体非回环 IP（192.168.x.x 等
// 局域网地址同样能被同网段主机连上，旧版只警告 0.0.0.0/空 host 是
// 漏报）、非 localhost 主机名都警告；127.0.0.0/8、::1、localhost 不警告。
// note 附在警告末尾（如无认证提示）。
func warnListenAddr(kind, addr, note string) {
	if addr == "" || addr == "off" {
		return
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return
	}
	switch {
	case host == "":
		log.Printf("WARNING: %s listening on all interfaces (%s): anyone on the LAN can reach it%s; use 127.0.0.1 unless LAN access is intended", kind, addr, note)
	case strings.EqualFold(host, "localhost"):
		// 回环，不警告。
	default:
		ip := net.ParseIP(host)
		switch {
		case ip == nil:
			log.Printf("WARNING: %s listening on hostname %s (%s): if it resolves beyond loopback, other hosts can reach it%s; use 127.0.0.1 unless LAN access is intended", kind, host, addr, note)
		case ip.IsLoopback():
			// 回环，不警告。
		case ip.IsUnspecified():
			log.Printf("WARNING: %s listening on all interfaces (%s): anyone on the LAN can reach it%s; use 127.0.0.1 unless LAN access is intended", kind, addr, note)
		default:
			log.Printf("WARNING: %s listening on non-loopback address %s: other hosts that can route to it can reach it%s; use 127.0.0.1 unless LAN access is intended", kind, addr, note)
		}
	}
}

// ProxyAuthCreds 返回本地代理认证凭据（中-21）。ok=false 表示未配置
// 认证（默认），代理不要求凭据，与旧行为一致。
func (c *Config) ProxyAuthCreds() (user, pass string, ok bool) {
	if c.proxyUser == "" {
		return "", "", false
	}
	return c.proxyUser, c.proxyPass, true
}

// resolveServers 把 servers 列表（或旧版单服务器字段）解析成候选节点，
// active 放第一位。旧版字段同时填进 Config 顶层，保持现有代码和日志能用。
func (c *Config) resolveServers(serverName string) error {
	if len(c.Servers) == 0 {
		// 旧版单服务器配置。
		if c.ServerHost == "" {
			return errors.New("server_host is required")
		}
		if c.ServerPort == 0 {
			c.ServerPort = 8443
		}
		srv, err := c.normalizeServer(Server{
			Name:   "default",
			Host:   c.ServerHost,
			Port:   c.ServerPort,
			PSKHex: c.PSKHex,
			KeyID:  c.KeyID,
			CAFile: c.CAFile,
		})
		if err != nil {
			return err
		}
		c.servers = []*Server{srv}
		c.active = srv
		c.Servers = []Server{*srv}
		c.ServerHost, c.ServerPort, c.PSKHex, c.KeyID, c.psk = srv.Host, srv.Port, srv.PSKHex, srv.KeyID, srv.psk
		return nil
	}
	// 多服务器配置。
	seen := make(map[string]bool, len(c.Servers))
	for i := range c.Servers {
		s := &c.Servers[i]
		if s.Name == "" {
			return errors.New("servers: name is required")
		}
		if seen[s.Name] {
			return errors.New("servers: duplicate name " + s.Name)
		}
		seen[s.Name] = true
		if s.Host == "" {
			return errors.New("servers: host is required for " + s.Name)
		}
		norm, err := c.normalizeServer(*s)
		if err != nil {
			c.zeroDecodedPSKs()
			return err
		}
		*s = *norm
	}
	activeName := serverName
	if activeName == "" {
		activeName = c.ActiveServer
	}
	if activeName == "" {
		activeName = c.Servers[0].Name
	}
	var active *Server
	for i := range c.Servers {
		if c.Servers[i].Name == activeName {
			active = &c.Servers[i]
			break
		}
	}
	if active == nil {
		return errors.New("active_server not found: " + activeName)
	}
	// 候选顺序：active 在第一位，其余按配置顺序（故障转移用）。
	c.servers = []*Server{active}
	for i := range c.Servers {
		if &c.Servers[i] != active {
			c.servers = append(c.servers, &c.Servers[i])
		}
	}
	c.active = active
	// 顶层字段填成当前节点，保持现有代码和日志能用。
	c.ServerHost, c.ServerPort, c.PSKHex, c.KeyID, c.psk = active.Host, active.Port, active.PSKHex, active.KeyID, active.psk
	if c.CAFile == "" {
		c.CAFile = active.CAFile
	}
	return nil
}

// normalizeServer 补默认值并解码 PSK：端口默认 8443，key_id 默认 "main"，
// ca_file 为空时用顶层 ca_file；psk_hex 必须是 64 个 hex 字符。
func (c *Config) normalizeServer(s Server) (*Server, error) {
	// Batch 4：节点 host 归一（去空白/尾随点/小写，SNI 与拨号一致）
	// 并校验格式；端口 0 用默认、其余须 1-65535。
	s.Host = NormalizeTargetHost(s.Host)
	if s.Host == "" || (net.ParseIP(s.Host) == nil && strings.ContainsAny(s.Host, " /\\:@")) {
		return nil, fmt.Errorf("servers: invalid host %q for %s", s.Host, s.Name)
	}
	if s.Port == 0 {
		s.Port = 8443
	}
	if s.Port < 1 || s.Port > 65535 {
		return nil, fmt.Errorf("servers: port must be 1-65535 for %s", s.Name)
	}
	if s.KeyID == "" {
		s.KeyID = "main"
	}
	if len(s.KeyID) > 64 {
		return nil, errors.New("key_id must be at most 64 chars")
	}
	if s.CAFile == "" {
		s.CAFile = c.CAFile
	}
	if len(s.PSKHex) != 64 {
		return nil, errors.New("psk_hex must be 64 hex chars")
	}
	psk, err := hex.DecodeString(s.PSKHex)
	if err != nil {
		return nil, errors.New("psk_hex is not valid hex")
	}
	// I-2：拒绝弱 PSK——全零、全部字节相同、不同字节少于 4 个、或 ≤8 字节
	// 短周期重复的 64 hex。这类值通常是占位符或误填的测试值，真随机 32
	// 字节撞上的概率可忽略。与服务端 loadConfig 的行为一致（v4.12 加宽）。
	if isWeakPSK(psk) {
		zeroBytes(psk)
		return nil, fmt.Errorf("psk_hex for key_id %q is weak (all zero, repeated byte, low entropy or periodic pattern); generate one with: openssl rand -hex 32", s.KeyID)
	}
	s.psk = psk
	s.PSKHex = "" // key-zero pilot：解码后只保留 []byte；MarshalYAML 时由 psk 再生
	if s.tlsMu == nil {
		s.tlsMu = &sync.Mutex{}
	}
	return &s, nil
}

// isWeakPSK 判断 PSK 是否弱（v4.12 加宽，原来只拒全零/全部字节相同）：
//   - 全零，或全部 32 字节都相同；
//   - 不同字节值少于 4 个；
//   - 字节序列是短周期（≤8 字节）重复。
//
// 与服务端 isWeakPSK 同口径。
func isWeakPSK(psk []byte) bool {
	if len(psk) == 0 {
		return true
	}
	distinct := make(map[byte]struct{}, len(psk))
	for _, b := range psk {
		distinct[b] = struct{}{}
	}
	if len(distinct) < 4 {
		return true
	}
	for period := 1; period <= 8 && period < len(psk); period++ {
		repeats := true
		for i := period; i < len(psk); i++ {
			if psk[i] != psk[i%period] {
				repeats = false
				break
			}
		}
		if repeats {
			return true
		}
	}
	return false
}

// TLSConfig 按当前节点生成 TLS 客户端配置（uTLS：外层握手模仿 Chrome 的 ClientHello，
// 见 tunnel.go 的 DialTunnel）。verify_peer=false 时跳过验证（仅本地自签测试用）。
// verify_peer=true 且 ca_file 指定时，用该 CA 包做根证书；
// ca_file 为空时用系统根证书。
// M-30：持 RLock 读 active 快照再释放（与 SetActiveServer 的写锁并发安全）。
func (c *Config) TLSConfig() (*utls.Config, error) {
	c.mu.RLock()
	active := c.active
	verifyPeer := c.VerifyPeer
	c.mu.RUnlock()
	if active == nil {
		return nil, errors.New("no active server")
	}
	sni, err := c.sniName(active)
	if err != nil {
		return nil, err
	}
	return active.tlsConfig(verifyPeer, sni)
}

// tlsConfig 按本节点生成 TLS 客户端配置：ServerName 用本节点的 host，
// CA 用本节点的 ca_file（为空时用系统根证书）。
// Batch 4：模板缓存——ca_file 只读一次、CertPool 只建一次；每次返回
// 浅拷贝，uTLS 对配置的改写不污染缓存。缓存键 (verifyPeer, caFile)。
func (s *Server) tlsConfig(verifyPeer bool, sni string) (*utls.Config, error) {
	if sni == "" {
		sni = s.Host
	}
	if s.tlsMu == nil { // 手工构造的 Server（测试）兜底；生产路径 normalizeServer 已初始化
		s.tlsMu = &sync.Mutex{}
	}
	s.tlsMu.Lock()
	defer s.tlsMu.Unlock()
	if s.tlsCached != nil && s.tlsCachedVerify == verifyPeer && s.tlsCachedCA == s.CAFile {
		out := s.tlsCached.Clone()
		applySNI(out, s.Host, sni, verifyPeer)
		return out, nil
	}
	t := &utls.Config{
		ServerName: s.Host,
		MinVersion: utls.VersionTLS12,
	}
	if !verifyPeer {
		t.InsecureSkipVerify = true
	} else if s.CAFile != "" {
		pem, err := os.ReadFile(s.CAFile)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("ca_file has no valid certificates")
		}
		t.RootCAs = pool
	}
	s.tlsCached, s.tlsCachedVerify, s.tlsCachedCA = t, verifyPeer, s.CAFile
	out := t.Clone()
	applySNI(out, s.Host, sni, verifyPeer)
	return out, nil
}

// applySNI 把握手 SNI 设为 sni（sni_tag 开时是标签名），证书
// 校验名保持真实 host：uTLS InsecureServerNameToVerify 让库按
// host 验链+主机名，InsecureSkipVerify 不开启（verifyPeer=true
// 时恒 false）。sni==host 时与正式版完全一致（不设该字段）。
func applySNI(t *utls.Config, host, sni string, verifyPeer bool) {
	t.ServerName = sni
	t.InsecureServerNameToVerify = ""
	if verifyPeer && sni != host {
		t.InsecureServerNameToVerify = host
	}
}

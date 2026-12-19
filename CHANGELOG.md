# CHANGELOG — 自定义加密隧道 Go 客户端

版本按发布顺序倒序。日期为 git tag（轻量 tag，日期即提交日期）。

## v4.58 — 2026-12-19 — SNI 标签/proto3 双开关正式版（配安卓 v1.0.61，服务端不变 v2.11.5）

- v4.57-split1 试点真机验证通过后转正式：安卓兼容开关拆为「SNI 标签」与「proto=3 模式」两个独立开关（各自持久化、默认关、新拨号生效、任一切换清 v2only）。只开 proto3 连我方 sgun fast.com 下行 180/上行 64 Mbps、loaded 158ms；两开连对方 home 下行 120/上行 18 Mbps（compat1 单开关 140/50 同量级）。
- 四组合：都关=真实 SNI+proto4+caps（正式行为）；都开=标签+proto3 无 caps（对方 home/sanfo-new）；只开 proto3=真实 SNI+proto3 无 caps（我方节点流头加密更隐蔽，代价无 half-close 协商）；只开标签=标签+proto4+caps。老单开关状态自动迁移到两开关同值，覆盖安装不丢选择。
- Windows 无开关 UI，用配置 sni_tag（proto 仍 4），Windows 兼容开关未做。

## v4.57 — 2026-12-19 — 对方节点兼容模式正式版（配安卓 v1.0.60，服务端不变 v2.11.5）

- v4.56-sni1/v4.56-compat1 试点真机验证通过后转正式：兼容开关打开连对方 home 节点 fast.com 下行 140/上行 50 Mbps（对方自家客户端同节点 110/36，我方 proto4 降级路径 52/40）；开关关闭连我方 sgun 下行 160/上行 36 Mbps，正式行为不变。
- 导入兼容：对方合并配置可直接导入，认 transport（udp 警告回落 tcp）与 sni_tag（顶层+节点级三态），geoip_doh 逗号双端点拆分；未知字段仍严格拒绝。
- 兼容开关语义见下条 compat1 记录。Windows 无开关 UI，用配置 sni_tag（proto 仍 4），Windows 兼容开关未做。

## v4.56-compat1 — 2026-12-19 — 对方节点兼容模式试点（配安卓 v1.0.59-compat1）

- 安卓 App 加「对方节点兼容模式（SNI 标签+proto3）」手动开关（默认关、持久化、最终决定权）：开=SNI 标签+认证 proto=3+不发 caps/sg+v3 无 AAD 帧（对方 mux v3.2 期望），关=真实 host+proto=4+caps 与正式版一致；配置 sni_tag 在安卓只解析不生效。切换新拨号生效、已建连接不断，并清 v2only 标记；兼容模式回落日志 10 秒聚合。导入合并配置不用改文件，切 home/sanfo-new 前打开即可。Windows 用配置开关（顶层/节点级 sni_tag，proto 仍 4）。
- 节点条目支持 sni_tag 三态（未设/true/false），节点级优先于顶层全局。显式标记模式：任一节点显式 true 时未设节点默认不发标签——合并配置顶层 sni_tag:true 不用删，只在 home/sanfo-new 两节点各加一行 sni_tag: true，我方节点 SNI 回到真实 host。无节点 true 时未设节点跟随顶层全局（sni1 旧行为）；节点 false 单独豁免不触发标记模式。加载日志列出发标签的节点名。

## v4.56-sni1 — 2026-12-19 — 导入兼容 + SNI 标签试点（配安卓 v1.0.59-sni1）

- 对方合并配置可导入：新增 transport（顶层+节点级，auto/tcp 走 TCP mux，udp 警告回落 tcp，其他值报错）、sni_tag 字段；geoip_doh 逗号双端点拆为主+fallbacks；未知其他字段仍严格拒绝。
- SNI 标签与对方 v1.21.2 算法逐字节一致：tag=lower(base32(HMAC-SHA256(PSK, unix/300)))[:10]，SNI=<tag>.<key_id>.<host>，服务端容忍 ±1 窗。默认关，关时 SNI=host 与正式版一致；开时证书按真实 host 校验（InsecureServerNameToVerify，InsecureSkipVerify 不开）。

## v4.56 — 2026-12-19 — 密钥清零正式版（配服务端 v2.11.5/安卓 v1.0.59）

- v4.55-zero1 试点真机验证通过后转正式：lsj33 fast.com 下行 280/上行 51 Mbps、loaded 411ms 完整跑完。清零范围与残余见下条试点记录。

## v4.55-zero1 — 2026-12-19 — 密钥清零单项试点（配服务端 v2.11.4-zero1/安卓 v1.0.58-zero1）

- 借鉴清单第 2 项：`zeroBytes` 改 clear+KeepAlive；手写 HKDF/HMAC 清 PRK/中间量（输出与 x/crypto/hkdf 一致）；X25519 临时私钥 []byte 化、握手失败路径与 salt/payload 副本清零；配置原始字节清、PSKHex 加载后抹引用（MarshalYAML 由 []byte 再生，回写不丢）、加载失败清已解码 PSK、新增 ZeroSecrets/ZeroKeyMaterial/RemoveServer/HasPSK。池共享 PSK 不被单连接关闭清。协议/帧格式不变。未叠加 stealth/安卓三件未验证项。

## v4.55 — 2026-12-19 — bulk 域名传递正式版（配服务端 v2.11.4/安卓 v1.0.58）

- v4.54-bulk1 试点转正式：导出 `Config.IsBulkDomain`（预判大流域名后缀表判定，含配置 `bulk_host_suffixes`/`bulk_domains`），安卓 TUN 的 IP 字面量流反查域名命中时把域名传给 OPEN，服务端下行进 256 帧 bulk 队列（原走 64 帧交互队列），客户端侧同时预判 bulk；路由决定不变，桌面路径不调用、行为不变。真机同窗对比（lsj33 fast.com 速度档）：试点下行 300/440 Mbps 均完整跑完，正式版 v4.54 下行 210/120 Mbps（第二测未跑完），中位数约 370 对 165。未叠加 stealth/安卓三件未验证项，服务端不变。

## v4.54-bulk1 — 2026-12-19 — bulk 域名传递试点（配安卓 v1.0.57-bulk1，服务端不变 v2.11.4）

- 导出 `Config.IsBulkDomain`（预判大流域名后缀表判定，含配置 `bulk_host_suffixes`/`bulk_domains`）：安卓 TUN 的 IP 字面量流反查域名命中时把域名传给 OPEN，服务端下行进 256 帧 bulk 队列（原走 64 帧交互队列），客户端侧同时预判 bulk。桌面路径不调用，行为不变。单项试点，真机同时间段交替 A/B（速度档）验证后才转正式；未叠加 stealth/安卓三件未验证项。

## v4.54 — 2026-12-19 — half-close 协商正式版（配服务端 v2.11.4/安卓 v1.0.57）

- v4.53-half1 试点转正式：proto4 声明 half1 caps，服务端 READY 回授才启用 FrameHalfClose；CloseWrite 只关上行、下行继续，Relay 一方向 EOF 传播半关闭而非关两端。老服务端不回授则永不发 HalfClose、CloseWrite 回落整流关闭，自动降级。真机验证：lsj33 fast.com 下行 84/上行 76 Mbps、loaded 461ms 完整跑完，服务端日志 half=true。未叠加 stealth 未验证项。

## v4.53 — 2026-12-18 — DNS/路由泄漏修复正式版（配服务端 v2.11.3/安卓 v1.0.56）

- v4.52-dns1 试点转正式：DoH 直连改顺序尝试（主端点成功时备用零查询，不再双披露）；节点域名先经 DoH bootstrap 单端点解析再拨 IP（缓存 5 分钟，失败回落系统 DNS 并告警，`node_doh_resolve: false` 可关）；IPv6 字面量直连回落默认关（显式 `ipv6_direct_fallback: true` 才回落）。安卓侧 TCP/53 强制走隧道、Private DNS 检测。服务端不变。

## v4.52-dns1 — 2026-12-18 — P2 DNS/路由泄漏试点（配安卓 v1.0.55-dns1，服务端不变）

- DoH 直连改顺序尝试（主端点成功时备用零查询，不再双披露）；节点域名先经 DoH bootstrap 单端点解析再拨 IP（缓存 5 分钟，失败回落系统 DNS 并告警，node_doh_resolve: false 可关）；IPv6 字面量直连回落默认关（显式 ipv6_direct_fallback: true 才回落）。测试目标 lsj33，真机验证后才转正式。

## v4.52 — 2026-12-18 — 池供给正式版（配服务端 v2.11.3）

- v4.51-pool1 试点转正式：预留随档位缩放（隐蔽档 4 条池预留 2→1，大流可用连接 2→3）；吞吐扩池信号（≥30Mbps 且每条 bulk 连接 ≥15Mbps 扩池，≥10Mbps 否决空闲缩池）；pool override 原子写、先持久化后应用、全局锁、控制台「恢复跟随配置」清除入口、活池钳制每 IP 上限。真机验证：lsj33 下行 110/上行 93，另一测下行 87 中途中断（判路径）。服务端不变。

## v4.51 — 2026-12-17 — 客户端上行填充热路径正式版（配服务端 v2.11.2）

- v4.50-padup1 试点转正式：`buildFrame` 接入分桶填充（小帧填到 256/384/512 等桶、大流 ≤63），与服务端下行填充对齐，`padding_enabled` 开关真正控制上行；修 `buildPaddedPlaintext` 缓冲。真机验证：lsj33 断流定位为路径 TCP 超时（非试点），sgun 上行 73Mbps 未受填充影响。服务端不变 v2.11.2。

## v4.50 — 2026-12-16 — 连接池 UI 设置正式版（配服务端 v2.11.2）

- v4.49-poolui1 试点转正式：控制台「连接池」卡片预设隐蔽 4/2/8、均衡 6/3/12、速度 8/4/16 + 自定义三输入，`POST /api/pool`（token 鉴权）校验 1≤min≤size≤max≤16，实时应用到所有节点池并持久化 `pool-override.json`，启动自动加载、非法覆盖忽略。真机三档切档已确认生效（速度受路径限制，日常保持隐蔽档）。默认无 pin 手动选节点、填充与 ALPN 开。服务端不变。

## v4.49 — 2026-12-16 — 连接数收敛正式版（配服务端 v2.11.2）

- 默认池 8/4/16（桌面上限 32）收敛为 4/2/8，显式配置仍可改；lsj33 真机试点下行 130/160、loaded 471ms 通过。默认无 pin 手动选节点、填充与 ALPN 开。服务端不变。

## v4.48 — 2026-12-16 — ALPN 一致性正式版（配服务端 v2.11.2）

- lsj33 真机试点通过后推广。显式 offer [h2, http/1.1]，`alpn_h2_enabled` 默认开，false 只 offer http/1.1 作回滚；连旧服务端协商 http/1.1 照常。

## v4.47-alpn1 — 2026-12-16 — ALPN 一致性试点（配服务端 v2.11.1-alpn1，仅 lsj33）

- 核实 HelloChrome_Auto 本就 offer [h2, http/1.1]；现显式设置 spec ALPN 扩展 + NextProtos（不依赖 preset 内部值）。`alpn_h2_enabled` 默认开；false 只 offer [http/1.1]，协商回试点前作 A/B/回滚。试点客户端连旧服务端协商 http/1.1 照常；数据路径不变。

## v4.47 — 2026-12-16 — 帧长随机填充正式版（配服务端 v2.11.1）

- 小帧随机桶填充、大帧极少填充，`padding_enabled` 默认开；纯 mux、无 pin 手动选节点为默认配置。lsj33 真机试点通过后推广。

## v4.46 — 2026-12-16 — 纯 mux 正式版（配服务端 v2.11.0）

- **生产线切换**：从 `mux-pilot` 分支发布（回滚基底 v4.37）。
  默认关 `stripe_enabled`/`stripe_bbr_enabled`/
  `stripe_pacing_enabled`，不发 stripe BEGIN，流控全交内核
  TCP；纯 mux 大流摊到不同连接，交互预留保留。分流指定
  （youtube/googlevideo→sgun）、安全修复、DoH、负缓存保留。
  显式 `stripe_enabled: true` 可恢复条带做 A/B。
- **弃用 main 混合链**：v4.38–v4.45 因真机回归回滚，本版
  取代之；main 历史保留、不合并。
- **真机依据**：试点 5G fast.com sgun 190、lax1 170、
  sanfo 120/loaded 271ms，对回滚版 76/54。

## v4.37 — 2026-12-15 — 审计第三轮核实小缺口（配服务端 v2.10.11）

- **adaptLoop cap 系数口径**：扩宽 BDP 门的 downCapEst 改用
  配置 stripe_bbr_cap_gain（此前写死默认 1.5，与 BBR cap
  口径不一致）；默认值不变，参数未调。
- **注释修正**：pacing 突发额度注释 128KiB→256KiB
  （与 bbrBurstBytes 实际值一致）。
- **故障转移顺序修正**：fallbackOrder 在指定节点刚失败时
  本应把它排末尾兜底，实际快照原位先加入、仍排第二；
  现跳过原位、末尾加入（当前节点仍第一，行为与注释一致）。
- **测试补齐**：cap_gain 缩放/钳制、熔断旁路宽度恒 2、
  缺口填补 EMA 更新、上行 delivered 正常推进/不回退、
  桌面代理（HTTP+SOCKS5）Bulk 标记传播、视频双域名
  指定/bulk_pin 覆盖四例、指定节点故障转移顺序与实际
  节点记录（含真实服务端集成：死节点→当前节点、Bulk 保留）。
- **未做**：客户端 TCP_NOTSENT_LOWAT（Windows 无等价选项；
  安卓待定）。

## v4.36 — 2026-12-15 — 外部审计第二轮核实（bulk_pin 逐域名）

- **bulk_pin_default 逐域名兜底确认+回归测试**：显式规则只覆盖
  命中的域名，未命中的 youtube/googlevideo 域名仍走
  bulk_pin_default 并带 Bulk 标记（v4.33 起即如此，外部审计
  描述的是 v4.30 旧顺序）；新增部分指定场景测试，含 Bulk 标记
  到建流预判（classifyFlowAtOpenBulk）的传递断言。
- **启动警告按双域名判定**：hasVideoPin 须 youtube 与
  googlevideo 都被指定规则覆盖才关警告，只指定一个时另一个
  仍跟当前节点、警告保留。

## v4.35 — 2026-12-15 — Windows CI 根因修复（WSA errno）

- **negcache errno 判定真修复**：Windows 上 syscall.ECONNREFUSED
  是 Go 合成值而非 WSA 10061，v4.31 的 errors.Is 判定匹配不上
  真实 socket 错误，Windows 直连被拒仍不入负缓存、CI 仍红。
  hasErrno 同时匹配 WSA 数字码（10061/10054/10053/10051/10065/
  10050/10060/10058），字符串兜底补 "actively refused"。

## v4.34 — 2026-12-14 — 全代码审计第四批（运维/小项，配服务端 v2.10.10）

- **版本嵌入**：tunnel.ClientVersion/ClientCommit 可 ldflags
  注入；启动日志、控制台状态页（客户端版本行）、`-version`
  显示版本+commit；协议常量集中（ProtoV2/V3/V4、StripeCapV1）；
  握手可选 `ver` 互报，对端版本每节点记一次日志。
- **控制台加固**：http.Server 补 Read/Write/Idle 超时与
  MaxHeaderBytes；POST body 4KB 上限 + 未知字段拒绝。
- **写队列 pick O(n²)→O(n)**：单遍扫描维护被挡流集合，
  随机队列与旧语义对照测试等价；过载持锁时间大降。
- **配置校验一致性**：pool_size/min/max 负数或 >64、
  pool_max_age_sec 越界启动报错（此前静默钳制）；min/max
  相对对齐保留但打日志。
- **质量分口径**：吞吐采样窗未达 2MiB 时延长窗口继续攒
  （慢节点此前永远无样本只能估算分），达量按实际时长记。
- **示例配置 scrub**：config.example.yaml 真实拓扑换占位
  节点 node-a/node-b；补 bulk_pin_default 示例。
- **池大小评估**：12/16/20 仿真（per-IP 16 下 20 与 16
  聚合相同、12 丢包路径低约 25%），不改默认
  （起始 8/上限 32 自适应、cap_gain 1.5、自动切换关）。
- **CI/发布**：条带生命周期集成 job（需 TUNNEL_CI_TOKEN
  secret，未配明确 SKIP）；scripts/release-check.sh 校验
  版本/README/CHANGELOG/示例 scrub，--full 本地跑集成。

## v4.33 — 2026-12-14 — 全代码审计第三批（功能/安全面，配服务端 v2.10.9）

- **bulk_pin_default 优先级**：显式规则（含 direct、
  geosite/geoip 命中）优先，bulk_pin 只填补无规则命中的
  空缺（此前在规则循环前判定，显式 direct/指定节点被
  覆盖）。pin 检测改按 pattern 实际匹配，*.notyoutube.com
  等子串误报不再误关 bulk_pin/启动警告。
- **DoH**：NXDOMAIN（Status=3）按查询成功无记录处理，
  不再计入直连/隧道熔断（死边缘不再误熔断 geoip）；
  隧道优先改为直连熔断一打开（3 连败）即生效，冷却后
  一轮直连试探恢复。此前须连败 9 次、受指数冷却拖延
  约 17 分钟才生效。
- **条带熔断探针/旁路隔离**：探针、旁路、普通会话分片
  分开计数——旁路重传不能把干净探针判脏再熔断，旁路
  干净分片不能稀释探针重传率；探针样本够大且干净提前
  解除（不等会话结束），短命探针干净证据跨会话累计
  （200 分片/10s），探针阶段拖过 90s 且有干净证据自动
  解除，正常条带不再被无限串行化。
- **工具链/依赖升级**：go.mod Go 1.24.0→1.27.0（构建
  go1.27.5），CI 1.24→1.27；x/crypto→v0.61.0、x/sys→
  v0.51.0、brotli v1.0.6→v1.3.0、klauspost/compress
  v1.17.4→v1.21.0（uTLS v1.8.2 已是最新）。govulncheck
  可达漏洞 41→0。协议不变，cap_gain 1.5、per-IP 16、
  自动切换关不变。

## v4.32 — 2026-12-14 — 全代码审计第二批（并发/生命周期，配服务端 v2.10.8）

- **共享 BBR 跨会话数据竞争**（v4.29 引入）：同服务端，
  估计器字段统一 shared.mu 内读写 + 并发采样 race 测试。
- **僵尸流**：主连接在 BEGIN 前（JOIN 阶段）死亡此前不
  fail 流，Read 挂到 30 分钟空闲超时；现 ACK 前主死整流
  EOF，BEGIN 写失败同样 fail。
- **WINDOW 信用周期重发**（1s）：信用帧丢失不再下行
  死锁到空闲超时。
- **两层 BBR 协调**：聚合 inflight 不足 cap 一半不做
  应用 pacing（仿真：吞吐/探针延迟与旧行为持平 49.8Mbps，
  无回归）；多会话公平仿真视频 20.1/下载 79.8Mbps。
  NACK 时序 RTprop 相对放大仿真不支持（223ms 重传
  0.13%->0.42%、400ms 0.10%->0.18%），保持 300ms+EMA。
- **adaptLoop 压力拆分**：network_reorder_queue_bytes 与
  application_delivery_queue_bytes 分开度量，交付积压
  （慢应用读者）抑制扩宽、持续超 1MiB 缩回初始宽度；
  扩宽主要看乱序队列压力+到达速率。慢读者仿真 20 轮
  零扩宽。
- **可观测性**：控制台 /api/status 新增 per-video-flow
  实际宽度/单流吞吐/熔断状态、per-conn 吞吐贡献与聚合
  吞吐、JOIN 成功率、乱序/重复分片率、缺口时长平均+
  直方图、pacing 等待、队列等待（客户端写队列 vs 服务端
  汇总）、loaded RTT/RTprop、重传拆分、扩宽原因计数；
  新增 5 分钟汇总日志（host 哈希标签，不记目标/IP）。
- 协议不变，旧服务端兼容。

## v4.31 — 2026-12-14 — 全代码审计第一批（严重项，配服务端 v2.10.7）

- **严-1 deliveryLoop 自旋**：会话关闭且交付队列非空时
  无睡眠空转占满一核且永不退出，现关闭即退出。
- **M5 下行小分片条目/序号窗上限**（4096 条，队头豁免）、
  **M6 上行 delivered 钳到已发送字节**（服务端严-2/严-3
  镜像）。
- **slot 双重释放/CAS 泄漏**：名额所有权显式跟踪
  （stripeSlotHold），恰好释放一次。
- **控制台 XSS**：连通性测试 exitIP/error（明文 HTTP 回显）
  不再拼 innerHTML，改 textContent；服务端严格 IP 校验、
  不回显响应体。
- **IPv6 直连回落**拒绝回环/ULA/链路本地/组播/未指定
  目标（防借道局域网）；显式 direct 规则不受影响。
- **negcache errno 判定**：DialErrorCategory 按 errno
  （Windows 即 WSA 码）判定，不再匹配英文错误串——Windows
  直连被拒此前永不入负缓存。
- 回归测试 audit_batch1_test.go（tunnel/proxy/console）。

## v4.29 — 2026-12-14 — 共享 BBR 估计器 + cap gain 1.5（配服务端 v2.10.5）

- **问题**：v4.27 每条带会话独立 BBR 估计、cap=1.75×BDP，
  4 会话共享同一瓶颈互不知情，聚合 inflight 可达设计值约
  4 倍，晚高峰 loaded latency 860ms-1.2s。
- **共享估计器**：每节点池上行一份聚合估计（服务端下行每
  客户端组一份）：聚合 BtlBw=活跃会话交付速率和（max 滤波
  记忆）、聚合 RTprop=活跃会话最小值、聚合 cap=1.5×聚合
  BDP 按会话速率权重公平分配（未用份额可借）、pacing 令牌
  桶聚合一份（1.15×聚合 BtlBw，突发 256KiB）。单会话周期
  探宽（8 个 RTprop 中 4 轮 cap×1.3）补偿纯 1.5 gain 在
  丢包/乱序缺口停滞时的吞吐（仿真 loss7 纯 1.5 掉约 12%）。
- **停滞隔离**：单会话 3 秒无交付只摘除自己的估计份额，
  不毒化共享估计；聚合停滞才整体重置。v4.28 防停滞全部保留。
- 配置 `stripe_bbr_cap_gain`（默认 1.5，范围 1.0-2.5）。
- **熔断恢复提速**：冷却 60s→30s、探针宽度 2→4。晚高峰
  实测熔断冷却期视频单连接约 2Mbps 不够 1440p60；探针仍
  限单会话，风暴复发由重传率再次熔断。
- 仿真对照 v4.28：4 会话聚合吞吐不变（179.9/49.9Mbps），
  满载探针 p50 sgun 型 145→91ms、美国型 423→231ms、
  乱序多流 160→128ms，队列平均等待约减半；单流吞吐
  损失 <5%（loss7 87.5→85.0、reorder 100.3→99.7Mbps）。

## v4.28 — 2026-12-14 — 条带停滞看门狗 + 名额拒绝退避（配服务端 v2.10.4）

- **问题**：PC lsj33 fast.com 下行 7.4Kbps、上行 40Mbps 正常，
  手机同节点正常；日志 18 秒约 50 条 slot denied。服务端证据：
  stripe window full 2 分钟重置、5 分钟分片几乎不增长——
  下行信用/BBR pacing 停滞自锁，4 个停滞会话占满名额，
  其余流每 2 秒重试刷日志。
- **BBR 防停滞**（客户端上行 + 服务端下行同改）：paceWait
  上限 250ms、pacing 速率下限 1MiB/s、估计 3 秒无交付推进
  重置回 Startup、pacing 量子 2ms（Windows 定时器粒度约
  15.6ms，逐片小睡串行化发送）、突发额度 128→256KiB。
- **信用看门狗**：WINDOW 单飞卡死 >3s 允许重发；服务端
  窗口等待 1s 切片复查，不再睡满 2 分钟。
- **名额拒绝**：原因区分 session-cap/breaker-cooldown/
  breaker-probe-busy；日志同节点同原因 10 秒聚合一条；
  每流指数退避 5→30s+抖动，拒绝 8 次或单连接速率已够
  （>=8MiB/s 且拒绝>=3）本流放弃条带化。
- **公平性**：普通升级最多占 cap-1，预判大流（视频/测速）
  预留 1 个名额；cap 默认仍 4。
- **IPv6**：纯 IPv6 字面量目标 proxy 路由时直连回落
  （日志限频明示），`ipv6_direct_fallback: false` 可关；
  旧行为直接 502。

## v4.27 — 2026-12-14 — BBR 自适应流控 + pacing（配服务端 v2.10.3）

- **问题**：条带固定窗口（下行 4MiB/上行 2MiB）远超路径 BDP，
  多出的全是应用层排队（满载延迟 323-807ms）；无 pacing、
  成员上限 window/2 慢成员埋片、信用在进 recv 队列时就释放。
- **BBR 估计器**（每会话/方向）：交付速率采样（BBR 原生口径）
  max 滤波 BtlBw + RTT min 滤波 RTprop，inflight 上限钳到
  clamp(1.75×BDP, 256KiB, 协商窗口)；Startup 指数爬升至 bw
  平台。开关 `stripe_bbr_enabled`（默认开，关=固定窗口）。
- **pacing**：令牌桶 1.15×BtlBw 整形上行分片，突发 128KiB；
  开关 `stripe_pacing_enabled`（默认开）。
- **成员上限**改 max(4 分片, cap/宽度×1.5) 并按成员交付速率
  加权；扩宽另要求 inflight 接近 BDP cap（排队堆积不扩）。
- **信用记账**：deliveryLoop 投递深度钳 16 帧，信用不再领先
  应用读取约 1MB；WINDOW 批处理 128KiB→32KiB。
- **池预热**：启动立即补满 pool_size（旧首 tick 5 秒后），
  扩容并发 3→6。
- **仿真**（离散事件，v4.26→v4.27）：sgun 180M/60ms 探针
  p50 186→106ms；美国 50M/150ms 670→265ms；乱序 25%
  277→123ms；4 会话聚合 745→106ms；丢包 7%/190ms 吞吐
  85→88Mbps、p95 263→208ms。各场景吞吐不降。
- **兼容**：无协议变化，旧服务端照常（上行单侧生效）。

## v4.26 — 2026-12-14 — 条带重传风暴防护（配服务端 v2.10.2）

- **根因纠正**：下午双节点塌速 A/B 实锤条带风暴是主因，
  不是此前判断的约三成放大。sgun 开条带 fast.com 下行
  14 Mbps、质量 64 分（实测 ~20 Mbps）、交互落大流 201
  次；关条带几分钟后下行 130/上行 67、质量 87 分（实测
  ~78 Mbps）、交互落大流 0。服务端 TCP 重传 <0.1% 但严重
  乱序，条带分片重传 25%：迟到分片超 75ms 缺口 NACK
  阈值被误判丢失，重传与原件重复加重乱序；v4.25 还把
  有重传当扩宽信号正反馈，测速多流全员条带化抢池。
- **并发会话上限**：`stripe_max_sessions` 默认 4/节点，
  超限大流走单连接 bulk 连接，测速多流不再全员扩宽。
- **重传熔断**：池级滑动窗重传/重复分片率 >10%（样本
  >=200）触发，存量会话降宽到 2、冷却 60s 不新升级，
  冷却后单会话宽 2 探针，干净 10s 才恢复。重复分片到达
  计入评估；缩宽/关闭主动摘成员不计。
- **扩宽去正反馈**：重传不再是扩宽信号，重传率 >=5% 时
  乱序堆积/队列压力也不扩；扩宽加迟滞（连续 2 采样 +
  2s 冷却）。
- **乱序容忍**：缺口 NACK 等待 75ms→基础 300ms，按缺口
  填补时长 EMA 自适应放大至 1.2s；上行无进展重传
  250ms→750ms。服务端 v2.10.2 队头重复 120→400ms、
  NACK 重传间隔 250→500ms + 发送年龄门。
- **交互预留硬保护**：bulk 主流不污染最后预留干净连接；
  池上限不超过 `server_conn_cap_per_ip`（默认 16，服务端
  每 IP 上限认知），扩池不再撞上限空转。
- 计数器新增 stripeBreakerTrips/stripeDupShards/
  stripeSlotDenied。Android v1.0.28 同步新内核。

## v4.25 — 2026-12-14 — 预判大流立即条带化 + 自适应宽度 + 池上限放宽（配服务端 v2.10.1）

- **问题**：条带化此前只有 googlevideo 后缀预判立即升级，
  其余流累计 1MiB 后才升级、宽度固定 4；看视频/下载/测速
  起步段单连接跑，丢包路径起速慢。用户问能否一开始就用
  大流量连接。
- **预判表扩充**：内置预判大流域名扩为 googlevideo.com /
  youtube.com / fast.com / nflxvideo.net / nflxext.com /
  netflix.com，命中建流即条带化（日志 `preemptive=true`）。
  新增 `bulk_domains` 追加自定义域名；规则可标 `bulk: true`
  让命中流建流即条带化。`bulk_host_suffixes` 旧语义不变
  （写了替换内置表）。
- **持续速率提前升级**：非预判流累计 256KiB 且平均速率
  >=512KiB/s 即升级，不等 1MiB（CONNECT 看不到响应头
  Content-Length，域名预判+速率判定是最早可行信号）。
- **自适应宽度**：初始 4，丢包重传/乱序排队/队列压力/速率
  爬升时逐步扩到 `stripe_max_width`（默认 8，服务端 grant
  封顶；服务端 v2.10.1 默认 grant 4→8，旧服务端自动停在
  4）；空闲缩回初始宽度。干净高速路径稳态不扩宽。辅助
  成员仍不吃交互预留，池扩容有界。预判流升级失败重试
  冷却 10s→2s；有 1 条辅助即 BEGIN，不等满宽度。
- **池上限放宽**：`pool_max_size` 默认 16→32、配置钳制
  16→64（起始大小仍 8、空闲自动缩回，不常驻大池）。
  丢包仿真（190ms/10% 丢包/50Mbit，单流 64MiB）：
  旧反应式宽4 两轮 15.1/25.6 Mbps，新预判+自适应宽8
  两轮 29.2/21.7，池32+宽16 为 26.6、池32+宽8 为
  27.6——大池/宽16 单流无显著增益（方差大、池预热
  主导），故宽度上限保持 8，只放宽池上限作余量。
  干净路径新旧均 >2Gbps（CPU 受限），无可测开销。
  全部轮次哈希完整、无截断。
- 计数器新增 stripePreemptive/stripeWidthGrow/
  stripeWidthShrink（控制台 FlowStats）。Android v1.0.27
  同步新内核。

## v4.24 — 2026-12-14 — 节点质量评分重校准（速度优先）

- **问题**：旧评分以延迟/失败为主、吞吐只在相对塌陷 <40%
  时扣分，出现分数与实测速度倒挂（lax1 95 分下行 110 Mbps、
  sanfo 77 分下行 240 Mbps）。
- **新公式**：吞吐 55 + 可靠性 25 + 延迟 10 + 稳定性 10。
  吞吐分 = 相对分 60%（与最佳实测节点比 ratio^0.7）+ 绝对分
  40%（对数刻度 256 Mbps 满分）；延迟只作小权重，跨洋节点
  不再因天然 RTT 被压到慢节点下面。用用户真实数据合成验证：
  sanfo 99 > lsj33 93 > cloudcone 88 > lax1 81，与 fast.com
  下行 240/190/170/110 排名一致。
- **吞吐测量改聚合口径**：节点全部连接/流的下行字节按 1 秒
  窗采样（窗内 >=2MiB 才记，低需求小流量不污染），时间加权
  EWMA；与多连接测速同口径。单流完成速率降为仅展示。
  条带重传率计入稳定性分。
- **无数据标估算**：无近期吞吐样本（从未测到或 >15 分钟未
  更新）时按其余 45 分折算，控制台/安卓显示 ~XX 分（估算，
  无吞吐数据），旧测量过期自动失效不钉分。
- **自动切换**：仍默认关，迟滞/冷却/手动优先不变；候选优先
  有实测吞吐的节点，估算分不与实测分竞争。
- 无协议/服务端改动（配服务端 v2.10.0 不变）；Android
  v1.0.26 同步新内核。

## v4.23 — 2026-12-14 — Batch C：单流条带化 + 流控窗口（配服务端 v2.10.0）

- **单流多连接条带化**：预判大流（googlevideo 后缀/同 host 历史）
  立即升级、普通流累计达 `stripe_threshold_kb`（默认 1024 KiB）
  后原地升级，分片带序号分发到同节点池内多条连接（默认宽度 4），
  接收端重组去重；单条连接丢包卡顿不再拖死整条流，成员连接
  中途死亡分片经存活成员重传续传。需服务端 v2.10.0+ 协商成功，
  旧服务端自动降级单连接；小流不升级零开销。规则指定节点只在
  该节点池内条带化（YouTube→sgun 不变）；辅助连接不吃交互预留
  的干净连接，候选不足扩池补。
- **流控窗口**：双向（下行默认 4 MiB、上行 2 MiB），发送背压、
  缓冲有界；上行大文件不再因服务端队列满被 RESET。
- **配置**：`stripe_enabled`（默认开）、`stripe_width`、
  `stripe_threshold_kb`、`stripe_window_kb`、
  `stripe_uplink_window_kb` 均可选，旧配置不写即默认启用。
  控制台流统计新增条带会话/分片/重传/成员丢失计数。
- **实测**（netns + tc netem 单流 64 MiB）：190ms RTT + 10%
  丢包 + 50Mbit 瓶颈条带 22.7–28.6 Mbps 全部完整，单连接
  17.2/39.2 Mbps 且 1/3 截断；干净链路本机 CPU 受限口径条带
  约 2.4 Gbps vs 单连接约 3.0 Gbps。
- Android v1.0.25 同步新内核。

## v4.22 — 2026-12-14 — Batch B：流分配 / 节点质量感知

- **流分配**：流累计上下行达到 `bulk_threshold_kb`（默认
  1024 KiB）判定大流，所在连接标记大流专用，后续交互小流
  优先落无大流的干净连接（旧 pick 只看流数，大流连接反而
  最"闲"、小流优先落进去被队头阻塞）。同 host 近期产生过
  大流、或命中 `bulk_host_suffixes`（默认 googlevideo.com）
  的新流预判大流，归位到已有大流连接（每条软上限
  `bulk_max_streams_per_conn` 默认 4），不污染新干净连接。
  干净连接少于 `interactive_reserve_conns`（默认 2）且池里
  有大流时池在 `pool_max_size` 内自动扩容补干净连接，缩池
  不跌破 bulk+预留；交互流无干净连接时先补一条连接再落流。
  上行写队列同连接分级：控制帧 > 交互 DATA > 大流 DATA，
  大流防饿死（每 8 帧交互至少放 1 帧大流）。流不能迁移
  （服务端目标连接绑复用连接），分配在建流时做、动态分类
  影响后续流。`flow_allocation: false` 整体关闭回旧行为；
  旧配置不写新字段即默认启用。控制台新增落点计数/排队
  均值与每节点干净/大流连接数。人工限速 harness（每连接
  512 KiB/s + 5ms 基础延迟、大流下行队列压 512 KiB、干净
  连接有 4 条空闲小流）：小流下行延迟关分配 1.22s → 开
  分配 5.4ms。干净路径基准无退化（pickWriteIndex512
  795→~665ns/op 噪声内，16K 帧构建 ~856MB/s 不变）。
- **节点质量**：每节点衰减计数（半衰期 10 分钟）：拨号成败/
  握手耗时、建流成败与耗时（busy/target-failed 分开）、
  坏帧率、连接意外断开、已确认大流完成吞吐（相对最佳
  节点）、上行排队 EWMA。0-100 分 + 扣分原因，<60 标
  [质量差]，样本不足不下结论；控制台「分流与节点」展示。
  模拟 lax1 丢包路径（握手 900ms、坏帧 2/MB、大流吞吐
  8 vs 160 Mbps）得分 36 并逐项说明。统计只存内存不落盘。
- **自动切换（默认关）**：`node_quality_auto_switch: true`
  开启后，当前节点 <70 分且候选高出 `node_quality_margin`
  （默认 15）分、持续两个评估周期（默认 30s）才切；两次
  自动切换冷却默认 10 分钟；手动切节点后暂停默认 30 分钟，
  手动选择优先；规则指定节点不受影响。
- 服务端不变（配 v2.9.0，无需升级）；安卓内核同步 v4.22
  （v1.0.24，状态页显示节点质量/流分配摘要）。

## v4.21 — 2026-12-14 — Batch A：规则指定节点 / 负缓存 / DoH 容错

- **规则指定节点**：proxy 规则可加 `server: "sgun"`（`node` 别名）
  固定走某节点，独立连接池与当前节点并行；指定节点连不上自动
  故障转移到当前节点及其余节点，down 标记 30 秒内后续连接直接
  转移不再等超时，到期自动重试。控制台新增「分流与节点」卡片
  （规则→节点映射、各节点池/成功/转移计数/down 状态），日志
  标注实际节点。旧配置不写 `server` 行为完全不变；节点名写错
  启动报错。模板配置新增 lax1 节点与 YouTube→sgun 示例规则。
- **死边缘负缓存**：目标连接失败（服务端 RESET target-failed，
  含服务端解析不到）或直连 DNS 查无此域/连接被拒后，45 秒内
  同 host:port 立即快速失败（`negative_cache_ttl_sec` 可调，
  0 关闭），逼播放器换 CDN 边缘；不续期、成功即清、到期重试，
  有界 1024 条，日志限速，计数进控制台。
- **DoH 容错**：geoip DoH 直连多端点并行竞速（Cloudflare/Google
  默认互备，`geoip_doh_fallbacks` 可配）+ bootstrap IP
  （1.1.1.1 / 8.8.8.8）+ 隧道回落（`geoip_doh_mode: auto`
  默认；direct 只直连，tunnel 隧道优先）。直连/隧道独立熔断
  （阈值 5→3，冷却 30 秒）：直连熔断时 geoip:CN 靠隧道 DoH
  继续匹配，不再整段失效。节点主机名解析不依赖隧道 DoH。
- 服务端不变（配 v2.9.0，无需升级）；安卓内核同步 v4.21
  （v1.0.23，TUN 靠 DNS 反查让域名规则节点生效）。

## v4.20 — 2026-12-13 — 修复 v4.19 控制台回归

- **控制台状态刷不出来（forbidden origin）**：v4.19 给控制台页面加
  `Referrer-Policy: no-referrer` 后，浏览器同源 GET /api/status 的
  Origin/Referer 双空，被旧「双空拒绝」误杀，页面报原始
  SyntaxError。修复：来源头全空时放行到 token 校验
  （X-Console-Token 自定义头才是鉴权/CSRF 防线，跨域网页带不上）；
  带了外站 Origin/Referer 或 Sec-Fetch-Site: cross-site/same-site
  仍拒绝，哪怕 token 对。新增 no-referrer 浏览器形态回归测试。
- **前端错误提示**：非 JSON / 错误响应统一转中文友好提示（token
  无效时提示用 .tunnel-console-url.txt 链接打开或重启客户端），
  不再把 SyntaxError 原样显示。无 token 打开页面仍明确提示用
  链接文件。
- 服务端不变（配 v2.9.0）；控制台为桌面端功能，安卓不受影响。

## v4.19 — 2026-12-13 — 审计第四批修复（配服务端 v2.9.0）

- **控制台 token 不再进日志/URL 查询参数**：含 `#token=` fragment
  的链接写进配置文件同目录 `.tunnel-console-url.txt`（0600、退出
  删除、每进程随机）；日志只打文件路径。旧 `?token=` 书签自动
  迁移。打开控制台请复制该文件里的链接。
- **域名尾点规范化**：`example.com.` 与 `example.com` 同等匹配/
  拨号，不再绕过分流规则或建出两套缓存。
- **IPv6**：目标被 RESET 时改走 DoH 查 A 记录重试；纯 IPv6 目标
  快速失败，不再干等超时。
- **配置校验**收紧；`ca_file` 相对路径按配置文件所在目录解析
  （与启动工作目录无关）。
- **日志匿名化**：目标记为 `t#<hash>:port`，不记域名/IP 明文；
  拨号计数进控制台 `/api/status`。
- **HTTP 代理**：剥离 hop-by-hop 头、校验请求头，防请求走私类
  畸形头透传。
- **流 ID 回绕**：长连接流 ID 耗尽回绕时正确处理，不撞存活流。
- **Geo 数据**：版本戳（geoip 2026-11-19 / geosite 20261118141523）
  启动日志可见，超 180 天打过期警告；更新为手动流程（见
  `tunnel/geo_version.go`），无自动更新通道。
- **性能**：codec/AEAD 缓存、tlsConfig 缓存；上行分片
  32768→16000 字节；`x/crypto` → v0.48.0（Go 1.24 可用最高版）。
- **测试**：新增 benchmark、fuzz 目标与集成测试。
- **评估后不改**：每流接收队列维持 64 帧（配合 16000 字节帧
  足够，加大只增缓冲延迟）。

## v4.18 — 2026-12-13 — 审计第二批修复（客户端 11 项，配服务端 v2.8.9）

2026-12-13 全面审计“全修”第二批（客户端为主）：

- **严-1 RESET 原因码**：解析服务端 RESET 帧体原因码（0=目标失败/
  1=忙可重试/2=协议错误，无帧体按 0，兼容旧服务端）；“忙”时换
  连接退避重试（最多 4 次、200ms→2s 抖动退避），不再把容量满
  误报为“目标连不上”。旧客户端忽略帧体，兼容新服务端。
- **严-2 慢目标**：OPEN 首试窗口 2s→20s、总时限 15s→30s 对齐
  服务端拨号；超时/目标失败快速失败，不再整轮重开重拨（此前
  拨号 9–30s 的目标永远建不通）。
- **严-3 存活检测**：记录每连接最近入站帧时间，2.5 个 ping 周期
  无入站（含 PONG）判定黑洞并关连接，pick 不再把新流塞给黑洞
  连接；流空闲 30 分钟超时（双向活动刷新，长下载不受影响）。
- **严-4 看门狗无条件**：watchdog 与残留系统代理恢复不再看
  system_proxy 配置，控制台中途开代理后强杀/崩溃也能恢复。
- **中-4 CLOSE 尾数据**：干净关闭先排空已收数据再 EOF，下载不再
  随机截断。
- **中-9 pick 预留**：pick 时预留 pendingOpens，突发并发不再全挤
  一条连接吃 64 流上限错误。
- **中-10 池轮换**：连接年龄 ±20% 抖动、每轮最多轮换 1 条、
  refill 有限并行拨号（上限 3），不再 8 条同 tick 超龄。
- **中-12 DoH**：超时 3s→800ms、同域名 singleflight、连续失败
  熔断 30s，DoH 不可达时新域名不再逐个等 3 秒。
- **中-13 写队头阻塞**：单写者优先级队列，控制帧越过排队 DATA
  （不越同流先行 DATA，保序）；残留：正在写的那一帧不可抢占。
- **中-21 系统代理边角**：PAC 保存/清除/恢复、部分失败整体回滚、
  恢复失败如实报错并保留状态文件重试、双实例锁拒绝第二实例
  抢代理、LAN 监听警告补全（[::]/具体 IP/主机名）、可选
  proxy_auth 代理认证（默认关）。
- **中-22 recover**：连接级 goroutine panic 只关该连接；accept
  出错指数退避+日志节流，不再刷屏空转。

## v4.17 — 2026-12-13 — 坏帧根因双保险 + 下行速度优化

- **根因双保险**：fallback 单连接认证 proto 4→0（纯 v2 帧，兼容未
  升级服务端；AAD 仅 fallback 放弃，mux 仍 proto=4）。服务端 v2.8.6
  已实现单连接 v4 模式，旧客户端亦可受益。
- **markV2Only 门控**：瞬时 grow 失败（per-IP 上限/重置）不再一票
  把整个池标记 v2only 10 分钟；池中无可用连接才立即标记，否则连续
  3 次失败才标记。每次 fallback 都打日志（reason=v2only/grow-error/
  pool-full-timeout/backoff）。
- **下行坏帧降级+日志**：对齐服务端 H-6，坏帧丢弃续读，连续 >32
  才断连，日志格式与服务端一致；v2 单连接同样降级。此前一帧坏
  整条连接全灭且无日志。
- **OPEN 重试**：2 秒无 OPEN-ACK 换新流 ID 重试（等待翻倍、最多
  3 次、总时限仍 15 秒，旧流 RESET 清理）；池 refill 指数退避
  （1s→60s 上限、±20% 抖动）抑制重试风暴。
- **每流 recv 缓冲 16→64 帧**，配合服务端下行 8KB 帧；上行帧不变。

## v4.16 — 2026-12-01

- 优化：点 X 关命令行窗口后系统代理恢复得慢（v4.15 用户实测“现在好像
  可以了”，但恢复要等好几秒）。定位：恢复路径是注册表写回 →
  InternetSetOption(SETTINGS_CHANGED=39) → InternetSetOption(REFRESH=37)
  → SendNotifyMessage(HWND_BROADCAST, WM_SETTINGCHANGE) 三步通知串行，
  任何一步拖住都会拖住恢复和退出；5 秒是关窗口时 CTRL_CLOSE 留给
  清理的上限。REFRESH 的作用是“重读注册表并通知其他正在运行的进程”，
  SETTINGS_CHANGED 是“让 WinINET 下次连接时重读注册表”——浏览器下一次
  连接直连只需要注册表 + 39；SendNotifyMessage 对其他线程的窗口本应
  立即返回，但全系统广播仍要枚举所有顶层窗口，仍可能被拖慢。
  修法：通知拆成关键路径 + best-effort。写注册表 + 39 先同步完成并
  打耗时日志；37 + 广播改成后台跑、最多等 300ms（proxy/best_effort.go
  的 runBestEffort，附跨平台测试 TestRunBestEffortCompletes/
  TestRunBestEffortTimesOut），超时或失败只打 warn，不拖住退出；
  39 失败仍返回错误、不打成功日志（v4.14 的诚实化保留）。
  恢复耗时打进日志（`system proxy restored in …ms`、
  `shutdown complete in …ms`），供复测计时；看门狗路径同样受益
  （它也调 RestoreSystemProxy；看门狗本身是 WaitForSingleObject
  事件驱动，没有轮询间隔可缩）。SET（启动设代理）和 -unproxy 也
  共用同一套通知，同样提速。
- 注意：浏览器已打开的标签页里、经已死代理正在进行的连接（例如在看
  的视频分片）失败后要按浏览器自己的节奏重试，这部分是浏览器行为，
  客户端改不了；计时日志能分清“恢复花了多少毫秒”和“浏览器重试花了
  几秒”。未在真实 Windows 上验证，须用户在 PC 上按复测步骤计时验证。

## v4.15 — 2026-12-01

- 修复：点 X 关命令行窗口后系统代理仍不恢复（v4.14 修完用户实测仍复现，
  状态文件 20:21 还在、Disable() 没跑到，浏览器 ERR_PROXY_CONNECTION_FAILED）。
  根因：v4.13 注册的关窗口处理器本身就是错的——回调里关 channel 后
  立即返回 TRUE，Windows 会在处理器返回的那一刻直接终止进程，主线程
  根本没机会清理。微软 HandlerRoutine 文档：返回 TRUE 时 no other
  handler functions are called and the system terminates the process；
  5 秒是处理器自身的运行上限，不是返回后留给主线程的宽限；v4.13 的
  注释把这个语义理解反了。Go 1.24 运行时自己的处理器
  （runtime/os_windows.go 的 ctrlHandler）才是正确的那条路：它把
  CTRL_CLOSE_EVENT 转成 SIGTERM 发给 signal.Notify 的接收方，再
  block() 挂起给主线程留出清理时间（Go issue #41884 同样结论）。
  我们的处理器后注册、先调用，返回 TRUE 后运行时的处理器永远轮不到。
  修法（方案 A）：删掉这套 ConsoleCloseChan 注册
  （proxy/console_close_windows.go 只剩说明文档，不再注册处理器；
  proxy/console_close_other.go 删除；cmd/browser/main.go 里同样有
  bug 的 OnConsoleClose 也删掉），关窗口/注销/关机都由 Go 运行时转成
  SIGTERM，走 cmd/client/main.go 里已有的 signal.Notify(sigCh,
  SIGINT, SIGTERM) + shutdown()；signal.Notify 移到 Enable() 之前
  注册，缩小启动瞬间漏事件的窗口。浏览器版靠它已有的 sigCh
  goroutine 走正常清理。v4.14 的 SETTINGS_CHANGED=39、WM_SETTINGCHANGE
  广播、日志诚实化、常量测试全部保留。
- 新增：系统代理看门狗（安全网，与方案 A 一起发）。启动时（Enable()
  之前，system_proxy=true 时）在同一 exe 上加隐藏参数
  `-watchdog <父进程 PID> -watchdog-state <状态文件>` 再起一个子进程
  （cmd/client/watchdog_windows.go，Windows-only；非 Windows 为存根），
  以 DETACHED_PROCESS + HideWindow 启动，不挂控制台、不再 spawn
  看门狗、不启动代理服务。看门狗用 OpenProcess(SYNCHRONIZE) +
  WaitForSingleObject 等父进程句柄退出，死后调
  proxy.RecoverStaleStateForPID——仅当状态文件里记录的 PID == 看守
  的父进程 PID 且已死时才按旧值恢复并删文件；PID 不符或文件不在时
  直接退出。父进程在 Disable() 中途被杀时再恢复一次是幂等的。
  恢复逻辑从 recoverStaleSysProxyState 抽成共用函数，不再复制 PID
  校验。局限：看门狗自己也能被杀——taskkill /F /IM tunnel-client.exe
  会按镜像名把父子一起杀掉，那时退回“下次启动恢复”；双实例仍是
  未定义行为，PID 不符时不动文件；任务管理器里会看到两个
  tunnel-client.exe，是正常的（README-Windows.txt 已说明）。
  浏览器版 -sysproxy 模式不接看门狗，只做处理器修法。
- 测试：新增 TestRecoverStaleStateForPIDWrongPID /
  TestRecoverStaleStateForPIDDeadPID；删除已不存在的
  TestConsoleCloseChanNonWindows；`go vet`（Linux 与 GOOS=windows）
  与 `go test ./proxy/ ./tunnel/ ./console/ ./cmd/client/` 通过；
  浏览器版用 mingw CGO 交叉编译验证通过（GOOS=windows
  CGO_ENABLED=1）。未在真实 Windows 上验证，须用户在 PC 上实测。

## v4.14 — 2026-12-01

- 修复：点 X 关命令行窗口后系统代理仍不恢复（v4.13 修完用户实测仍复现）。
  根因：`proxy/sysproxy_windows.go` 里 `INTERNET_OPTION_SETTINGS_CHANGED`
  的常量从第一版（提交 e308e33）起就写错了——写的是 82，而 82 是
  `INTERNET_OPTION_AUTODIAL_MODE`，真正的 SETTINGS_CHANGED 是 39
  （`INTERNET_OPTION_REFRESH` = 37 是对的）。向 AUTODIAL_MODE 传 NULL, 0
  必然报 ERROR 87（`The parameter is incorrect.`），正好是用户截图里
  启动时两次出现的 `warn: InternetSetOption(SETTINGS_CHANGED)`。
  后果：注册表写回去了，但系统/浏览器收不到刷新通知，缓存仍是旧代理，
  用户看到的就是代理没清除；`SetSystemProxy` / `RestoreSystemProxy` 里
  通知失败只打 warn、随后照样打 `system proxy set/restored`，是假阳性
  日志；`ClearSystemProxy` 里两次调用的返回值还用 `_ =` 丢掉了，
  `-unproxy` 同样受影响。
  修法：常量 82 改为 39（移到跨平台文件 `proxy/sysproxy_options.go`，
  附常量断言测试 `TestInternetOptionConstants`，SETTINGS_CHANGED==39、
  REFRESH==37，防止以后再写错）；通知抽成 `notifyProxyChanged()`，
  失败时打 ERROR 日志、不再打 set/restored/disabled 成功日志，
  `RestoreSystemProxy` 改为返回错误（调用方 `Manager.Disable`、
  `recoverStaleSysProxyState` 按失败处理），`ClearSystemProxy` 的
  通知失败也返回错误；再按微软 KB 建议用 user32
  `SendNotifyMessage(HWND_BROADCAST, WM_SETTINGCHANGE)` 广播一次，
  让“设置”应用等非 WinINET 客户端也刷新（SendNotifyMessage 不等
  窗口处理完就返回，不会像 v4.9 那样卡住；广播失败只打 warn）。
- 注意：用户 20:06 启动时又恢复了一个死进程（pid 424）的残留，说明
  上一次关窗口后状态文件还在、Disable() 没跑完或没跑到。v4.13 的关
  窗口链路逐行复查没发现明显死锁，但没有真实 Windows 验证，不能
  排除 handler 没跑到——本次只修 39，关窗口路径是否跑到，须用户
  在 PC 上按复测步骤（状态文件 + 注册表 + 日志）定论。
- 局限：本次修复未在真实 Windows 上验证（交叉编译 + Linux 测试），
  须用户在 PC 上实测关窗口验证。
- 测试：新增 `proxy/sysproxy_options_test.go`（`TestInternetOptionConstants`）；
  `go vet`（Linux 与 GOOS=windows）与 `go test ./proxy/ ./tunnel/ ./console/ ./cmd/client/` 通过。

## v4.13 — 2026-12-01

- 修复：点 X 关命令行窗口后系统代理不恢复（v4.9 修过一次仍复现）。
  根因（Go 1.24 运行时源码 `runtime/os_windows.go` 的 `ctrlHandler` 核实）：
  v4.9 在 Windows 控制台回调线程里直接做了全部清理——`log.Printf` +
  `pm.Disable()`（拿锁、写注册表、调 WinINET `InternetSetOption` 广播）
  + `os.Exit(0)`。回调跑在 Windows 创建的线程上，不是 Go 调度器的普通
  线程，在上面拿锁、分配内存、调会阻塞的 WinINET 广播、再调 `os.Exit`
  是不可靠的写法；一旦卡住，Windows 只给约 5 秒清理时间，到时强行杀
  掉进程，代理就没恢复。更糟的是处理器按注册倒序调用、返回 TRUE 即不
  再调下一个处理器：我们的处理器先于 Go 运行时的处理器执行，一旦卡住，
  运行时那个把 `CTRL_CLOSE_EVENT` 转成 SIGTERM、再等 SIGTERM 处理
  goroutine 退出进程的兜底路径也永远轮不到。
  修法：回调线程只做最轻的一件事——用 atomic 标志关一个 channel，立刻
  返回 TRUE；真正的恢复代理 + 退出由 main goroutine 在
  `ConsoleCloseChan()` 上 select 后执行（`proxy/console_close_windows.go`，
  新增 `ConsoleCloseChan`；`OnConsoleClose` 改为在普通 Go goroutine 里
  执行回调，浏览器版 `-sysproxy` 模式同样受益）。`cmd/client/main.go`
  的 `wg.Wait()` 死等改成 select（关窗口 / 信号 / 代理服务退出），
  `shutdown` 改为 `sync.Once`（信号、关窗口、控制台退出按钮共用），
  关闭信号在 `Enable()` 之前注册；代理服务报错不再直接 `log.Fatalf`
  绕过 `Disable`，而是发给 main goroutine 恢复代理后再退出。
- 兜底：`Enable()` 成功后把 PID 与旧代理值原子写入配置文件同目录的
  `.tunnel-sysproxy-state.json`（0600，只含 PID 与旧代理值，不含 PSK），
  `Disable()` 成功后删掉；下次启动（或 `Enable`）时若文件残留且记录的
  PID 已死，先按文件里的旧值恢复再正常开启；PID 还活着（另一实例在跑）
  则不动、只打警告。`taskkill /F`、断电、崩溃这类任何处理器都救不了的
  关闭方式，靠这个兜底在下次启动时恢复；`-unproxy` 仍可手动清理。
  并发假设：同一配置目录同一时间只跑一个实例，双实例同时开系统代理
  是未定义行为，状态文件只能做到“不帮倒忙”。
- 局限：`taskkill /F` 等直接杀进程的方式当次仍救不了（靠下次启动恢复）；
  本次修复未在真实 Windows 上验证（交叉编译 + Linux 测试），须用户在
  PC 上实测关窗口验证。
- 测试：新增 `proxy/sysproxy_state_test.go`（状态文件读写往返、PID 归属
  判断、残留恢复、非 Windows 上不落盘等）。

## v4.12 — 2026-12-01

审计修复 Phase 5（Medium/Low 收尾；审计报告 `~/workspace/tunnel-audit-2026-12-01.md`）：

- **M-7**：HTTP 代理日志不再记完整请求目标（含查询串）。明文 HTTP 分支的
  成功/失败日志只记方法与 `host:port`（CONNECT 分支本来就只记 host:port），
  敏感查询参数不再落入 stderr 日志。
- **L-4**：弱 PSK 判定加宽（与服务端 v2.8.3/v3.0.5 同口径）——不同字节少于
  4 个、或 ≤8 字节短周期重复的 PSK 也拒绝；原来只拒全零/全部字节相同。
- **L-3**：密钥材料清零——每帧用的会话密钥副本（`keyC2SCopy`/`keyS2CCopy`）
  在 `TunnelConn.Read/Write`、`MuxConn.writeFrameDeadline/readLoop` 里用完
  即清；数据帧解密明文先拷贝载荷再清零（`ReadDataFrame`、`ReadDataFrameV4`、
  `ReadMuxFrameV4`、`readFirstFrame`），不留在内存里。
- 可复现构建：README 构建命令加 `-trimpath -ldflags="-s -w"`，Go 版本要求
  1.24（与 `go.mod`、CI 一致）。
- 测试：`TestConfigWeakPSKRejected` 增加周期 2/4/8 与双字节 PSK 用例。

## v4.11 — 2026-12-01

审计修复 Phase 1（客户端核心；审计报告 `~/workspace/tunnel-audit-2026-12-01.md`）：
- **C-1**：池关闭后 `DialStream` 紧循环（v4.10 新引入）。切节点/断开时在途请求对着已关闭的池空转、占满一个 CPU 核、永久挂起。修复：`Pool.Close()` 先置 `closed` 并关闭 `closedCh` 唤醒等待者、再等 refill；`DialStream` 循环每次都查池关闭与总时限，`growOne` 未扩容且仍无可用连接时睡一小会再重拾。
- **M-12**：`Pool.Close` 不唤醒 `growOne` 等待者——等待者改在 `closedCh` 上同时等，关池即醒，不再等满等待时限。
- **M-1**：`growOne` 等待时限 15 秒短于单次拨号最长耗时（约 40 秒），对齐到 45 秒。
- **H-1**：后台 `refill` 绕过单飞 `growOne` 直接拨号，与 `DialStream` 的扩容并发、口径不一致。修复：`refill` 也走 `growOneWait(false)`（已有扩容在途即跳过，不拖住整轮）。
- **H-2**：池满 10 秒回落 `DialTunnel` 无并发上限、无总时限、无取消。修复：回落走 `dialTunnelFallback`——并发上限 16、总时限 120 秒（自 `DialStream` 开始计）、超时后迟到的连接直接关掉。另修一个实现中引入的竞态：结果通道无缓冲 + 发送端 `select/default` 会在 `DialTunnel` 瞬间失败时丢结果、让调用方等满 120 秒（`TestConsoleTestRateLimit` 在 `-race` 并行下因此失败）；现用带缓冲通道 + 超时 cleanup。
- **H-3**：`verify_peer` 默认 `false` + YAML 非严格解析，拼写错误静默跳过证书校验。修复：未写默认 `true`（显式 `false` 仍可关闭，启动打 WARNING）；`LoadConfig` 改用严格 YAML 解析（`KnownFields`），未知/拼写错误字段启动即报错。
- **H-4**：控制台 token 可经未鉴权的 `GET /` 直接取得。修复：`GET /` 也要鉴权（`?token=` 参数或 `X-Console-Token` 头），token 不再注入页面（JS 从 URL 里读）；启动日志改为打印含 token 的完整控制台链接。
- **M-5**：`readLoop` 收到未知帧即断整条连接。修复：只 RESET 出问题的流，其他流继续走。
- 测试：新增 `TestDialStreamClosedPoolReturnsPromptly`、`TestGrowOneWaiterWokenByPoolClose`、`TestRefillUsesSingleFlight`、`TestDialStreamFallbackTimeout`、`TestDialStreamFallbackConcurrencyLimit`、`TestDialTunnelFallbackFastFailRace`、`TestGrowWaitTimeoutAligned`、`TestReadLoopUnknownFrameResetsStreamOnly`、`TestVerifyPeerDefaultsTrue`、`TestStrictYAMLRejectsUnknownFields`、`TestConsoleIndexRequiresToken`；突发测试跑过一次 refill tick 再断言。`TestConfigMultiServer` 显式写 `verify_peer: false`（默认已改 true）。

## v4.10 — 2026-11-30

- 修复连接池突发超开：池为空/瞬间不可用时每个并发 DialStream 各自现拨一条 TLS 连接，30 条并发流开 30 条 TLS 连接，撞服务端单 IP 上限（2026-11-30 手机测速时服务端 0.5 秒内看到约 27 条短连接）。根因：DialStream 的现拨回落无协调，池大小检查在拨号之后，超出的连接已建好才被当成一次性连接丢弃。修复：DialStream 严格复用池子——扩容拨号单飞（`Pool.growOne`，同一时刻最多一个拨号在途，其余等它完成再复用新连接）；池满员时等流位释放（短间隔重拾 pick），不再现拨超出池子上限的连接；等满 10 秒仍无空位回落 v2 兜底。扩容/等空位的判断改用可用数（不含超龄连接），超龄池的新连接直接进池顶替，不再产生一次性 ownedStream（已删除该类型，超龄孤儿测试随之更新为入池断言）。自适应扩/缩与后台 refill 不变。
- 测试：新增 `TestPoolBurstDoesNotOverDial`（30 并发流，修复前开 30 条 TLS 连接，修复后只开 1 条）；实测 sgun 节点：30 并发流服务端日志只出现 1 条新 TLS 连接（mux v4），无超限、无报错。

## v4.9 — 2026-11-29

- 修复：关命令行窗口（点 X）退出后系统代理不恢复。原因：客户端只处理 SIGINT/SIGTERM（Ctrl+C），关窗口时 Windows 发的是 CTRL_CLOSE_EVENT，Go 不会把它转成 signal，保存的系统代理旧值没被恢复，代理留在指向已死监听（127.0.0.1:10809/10808）的状态，电脑上不了网。修复：`proxy.OnConsoleClose`（`proxy/console_close_windows.go`，用 `golang.org/x/sys/windows` 的 `SetConsoleCtrlHandler`，已有依赖）捕获 CTRL_CLOSE_EVENT / CTRL_LOGOFF_EVENT / CTRL_SHUTDOWN_EVENT，在事件里恢复系统代理再退出；CTRL_C_EVENT 仍返回 FALSE 交给 Go 自身的 SIGINT 处理，Ctrl+C 行为不变。控制台版与浏览器版（-sysproxy 模式）共用同一个 helper。
- 配置模板更新：`config.example.yaml` 跟进当前部署——sanfo 改走 Docker v3.0.1 的 443（sanfo.655343.xyz:443）、cloudcone 改 cca2（cca1 现为 decoy）、三节点 key_id 均为 main2、默认节点 sanfo；PSK 仍为占位符。

## v4.8 — 2026-11-26

- CI：新增 GitHub Actions（`.github/workflows/ci.yml`）——Linux 跑 `gofmt` 门禁 + `go vet` + `go test -race`，Windows 跑 `go vet` + `go test`；Go 1.24。`cmd/browser` 不在 CI 内（依赖 CGO + WebView2，Linux 要 GTK/WebKit、Windows 要 mingw-w64，仍由发布流程在构建机上编译）。
- 客户端 I-2：配置文件权限过松（组/其他用户可读可写）时启动打 WARNING 提示 `chmod 600`，只警告不拒绝；弱 PSK（全零或全部字节相同）加载时直接拒绝；与服务端行为一致。
- 测试：新增弱 PSK 拒绝与权限警告测试；测试夹具的弱 PSK（全 "11"/"22"、全零、`strings.Repeat("ab"/"cd"/"ef", 32)`）全部换成非弱固定值；`gofmt -w` 全库格式化。

## v4.7 — 2026-11-24

- 协议 v4：mux 帧与单连接帧加 AAD 绑定；READY 回显 salt 与 key_id，客户端校验通过后才派生会话密钥；重放窗口 TTL 300 秒；预认证每 IP 上限。
- 控制台鉴权收紧：全部 `/api/*`（含 GET）都要 token；无 Origin 又无 Referer 不再放行；`/api/test` 加速率限制。
- mux / 直连 / 连接池健壮性修复；对应服务端 v2.8 的 34 项对照修复。

## v4.6 — 2026-11-22

- 修复连接池孤儿连接泄漏：死连接与超龄连接不再占池名额；进不了池的新连接用 ownedStream 包起来，流关闭时连同连接一起关闭；OPEN 失败立即关闭连接。

## v4.5 — 2026-11-23

- 连接池轮换：超龄连接先标记 draining、不再接新流，流数为 0 时才关闭，在途流不被掐断。
- 自适应池大小：默认 8，范围 4–16，按负载扩缩，有服务端压力保护。

## v4.4 — 2026-11-22

- 浏览器版：提权（管理员）运行时也能走代理——启动时重执行一次，改用 `--edge-webview-switches` 传 `--proxy-server`（环境变量方式会被提权进程忽略）。

## v4.3 — 2026-11-22

- 浏览器版：`-sysproxy` 模式——运行时改系统代理，退出时恢复。

## v4.2 — 2026-11-22

- 控制台 `checkOrigin` 只比较 scheme + 主机 + 端口。
- 打包默认节点为 cloudcone。

## v4.1 — 2026-11-22

- 修复 v3 审计发现：控制台 token（CON-1）、MUX-5/6/7、DOH-1/2、CRY-1（部分）、HTTP-1；补 mux 测试。

## v4.0 — 2026-11-20

- 协议 v3 复用：连接池、`DialStream`、v2 回退、`pool_size` 配置。
- `poolMu` 改指针（修 `go vet` copylocks）。

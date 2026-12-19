# 自定义加密隧道 - Go 客户端（协议 v2）-muse

Go 版隧道客户端（Windows + Linux）。当前版本 **v4.56-compat1**（2026-12-19，对方节点兼容模式试点，基于 v4.56-sni1：安卓 App「对方节点兼容模式（SNI 标签+proto3）」开关默认关且为最终决定权（开=标签 SNI+proto3 认证+无 caps+v3 帧，关=正式版行为；导入合并配置不用改文件、切 home/sanfo-new 前打开），配置层节点级 sni_tag 三态供 Windows 用；无节点 true 时跟随顶层全局，正式配置无此字段与 v4.56 一致；配安卓 v1.0.59-compat1，服务端未动）。
**生产线说明**：本版本从 `mux-pilot` 分支发布（回滚基底 v4.37 + 纯 mux 默认：条带/BBR/pacing 默认关、大流摊连接）；`main` 混合模式/BBR 链（v4.38–v4.45）已因真机回归弃用，不合并、不部署，保留备查。显式配置 `stripe_enabled: true` 可恢复条带做 A/B。配合 Go 服务端（`~/workspace/custom-tunnel-go/`）使用。
**协议 v2 与 v1 不兼容**：v2 客户端连不上 v1 服务端，v1 客户端也连不上 v2 服务端。

> **v4.19 控制台打开方式变了（重要）**：控制台 token 不再打印进启动
> 日志，也不再走 `?token=` 查询参数。启动后，含 `#token=` fragment 的
> 完整链接写在配置文件同目录的 **`.tunnel-console-url.txt`**（权限
> 0600，退出时自动删除，token 每进程随机）。打开该文件、复制链接到
> 浏览器即可切线路/开关系统代理。旧的 `?token=` 书签会自动迁移到
> 新方式；直接打开 `http://127.0.0.1:10810` 不带 token 会被拒。

## 功能

- **SOCKS5 代理**（默认 `127.0.0.1:10808`）：Firefox 填这个。支持域名、IPv4、IPv6。
- **HTTP/HTTPS 代理**（默认 `127.0.0.1:10809`）：明文 HTTP 转发 + CONNECT（HTTPS）。
- **分流**：按域名/IP 段决定走隧道还是直连，写在配置文件里。
- **单流条带化（v4.23，v4.25 预判+自适应宽度，v4.26 风暴防护）**：大/长流原地
  升级为多连接条带（初始宽度 4、同节点池内），分片序号重组去重
  + 双向流控窗口；单条连接丢包卡顿或中途死亡不再拖死整条流
  （分片经存活成员重传）。v4.25 起视频/测速域名（内置
  googlevideo/youtube/fast.com/Netflix CDN，`bulk_domains` 可
  追加、规则可标 `bulk: true`）建流即条带化不等累计阈值；
  持续速率达标的下载 256KiB 提前升级；宽度按丢包/排队/爬升
  自适应扩到 `stripe_max_width`（默认 8，服务端封顶），空闲
  缩回。v4.26 起并发条带会话上限 `stripe_max_sessions`
  （默认 4/节点）+ 重传熔断（重传率 >10% 降宽冷却、窄探针
  恢复）+ 缺口 NACK 乱序自适应等待，治乱序路径重传风暴
  （2026-12-14 A/B：开条带 14 Mbps vs 关 130 Mbps）。
  小流不升级；`stripe_enabled: false` 可关。设计见
  服务端仓库 `docs/striping-design.md`。
- **流分配（v4.22）**：大流量流（累计 ≥1 MiB 判定）所在连接
  标记为大流专用，后续交互小流避开它落干净连接；同 host 历史
  大流 / `googlevideo.com` 等后缀预判大流并归位到已有大流
  连接；干净连接不足时池自动扩容补（上限 `pool_max_size`）；
  上行写队列交互帧优先于大流帧（防饿死配额）。`flow_allocation:
  false` 可关。控制台可见落点计数与排队均值。人工限速 harness
  （每连接 512 KiB/s、大流队列压 512 KiB）下小流下行延迟
  关分配 1.22s → 开分配 5.4ms。
- **节点质量（v4.22，v4.24 重校准）**：每节点 0-100 分 +
  构成原因，速度优先：实测下行聚合吞吐 55 分（相对最佳节点
  + 对数绝对刻度）+ 可靠性 25 + 延迟 10 + 稳定性 10（坏帧/
  连接断开/条带重传率/上行排队）。无近期吞吐数据时显示
  ~XX 分（估算）；控制台标坏节点。`node_quality_
  auto_switch: true` 开启保守自动切换（默认关；迟滞 15 分 +
  持续两周期 + 10 分钟冷却 + 手动切后暂停 30 分钟）。
- **规则指定节点（v4.21）**：proxy 规则可加 `server: "sgun"` 固定走
  某节点（独立连接池，与当前节点并行），如 YouTube 走 sgun、其余
  走当前节点 lax1；指定节点连不上自动故障转移，控制台可见
  规则→节点映射与各节点计数。旧配置不写 `server` 行为不变。
- **死边缘负缓存（v4.21）**：目标连接失败后 45 秒内同目标立即
  快速失败，逼播放器换 CDN 边缘节点，不再反复等超时。
- **DoH 容错（v4.21）**：geoip 的 DoH 直连多端点竞速（Cloudflare/
  Google 互备）+ bootstrap IP + 隧道回落，双路独立熔断；直连
  DoH 被干扰时 geoip:CN 不再整段失效。
- **DNS 策略**：直连的目标用本机系统 DNS 解析；走隧道的目标把域名原样发进隧道，
  由服务端解析，本地不解析（不泄漏、不污染）。
- **系统代理**（仅 Windows，可开关）：启动时自动设 Windows 系统代理，退出时恢复。
- **局域网监听**：监听地址改成 `0.0.0.0`，家里其他设备也能连。公共 Wi-Fi 下不要开。
- **背压**：写阻塞即限流，内存有界，不会像旧 PHP 版那样看视频爆内存。
- **前向保密**（v2）：每次连接做 X25519 临时密钥交换，会话密钥依赖临时共享秘密；
  临时私钥用完即删，PSK 以后泄露也解不开已录下的流量。
- **PSK 多把 + 轮换**（v2）：`key_id` 标识用哪把 PSK，服务端可多把并存、按过期时间拒绝。
- **Chrome TLS 指纹**（v2）：外层 TLS 用 uTLS，ClientHello 模仿 Chrome（HelloChrome_Auto），
  不再是 Go 默认的 ClientHello；证书校验行为不变（verify_peer / ca_file）。
- **连接池复用 + 轮换 + 自适应（v3/v4.5）**：默认 8 条长连接跑多目标流，
  不再每次新建 TLS 连接；每条连接最多活 300 秒就自动轮换（长连接跑大流量
  久了会被越压越慢，轮换让长时间看视频也能保持速度）——超龄连接不再接
  新流，只在流走完后才关闭，正在跑的视频绝不因年龄被掐断；整池都超龄也
  有流时，仍会主动拨新连接顶上。池大小按需在 4–16 之间自动调（需求高每
  10 秒加 1 条，空闲连续 30 秒每 10 秒减 1 条，服务端压力大时不扩）。
  `pool_size`（起始 8）、`pool_min_size`（4）、`pool_max_size`（32，v4.25 放宽）、
  `pool_max_age_sec`（300，0 关闭轮换）都可在 client.yaml 里改。
- **v4.19 审计第四批**：域名尾点规范化（`example.com.` 与
  `example.com` 同等处理）；IPv6 目标被 RESET 时改走 DoH 查 A 记录
  重试、纯 IPv6 快速失败不再干等；配置校验收紧，`ca_file` 相对
  路径按**配置文件所在目录**解析（不再依赖启动时的工作目录）；
  日志目标匿名化为 `t#<hash>:port`（不记域名/IP 明文），拨号计数
  可在控制台 `/api/status` 查看；HTTP 代理剥离 hop-by-hop 头并
  校验请求头；流 ID 回绕处理；上行分片 32768→16000 字节（与
  服务端下行帧对齐）；codec/AEAD/tlsConfig 缓存；
  `golang.org/x/crypto` 升 v0.48.0（Go 1.24 可用最高版）；新增
  benchmark/fuzz/集成测试。每流接收队列维持 64 帧（评估后决定
  不改：配合 16000 字节帧已足够，再大只加缓冲延迟）。

## 协议 v2（与服务端逐字节一致）

- 认证包 `[u16 总长][u8 key_id 长度][key_id][16B salt][24B nonce][密文]`，
  密文 JSON `{"t":"auth","ts":...,"host":"...","port":...,"ecdh":"<base64 客户端临时公钥>"}`，
  认证密钥 = HKDF-SHA256(PSK, salt, info `tunnel-auth-v2`)。
- 会话密钥 = HKDF-SHA256(共享秘密||PSK, salt, info `tunnel-c2s-v2` / `tunnel-s2c-v2`)。
  READY 帧用认证密钥加密（JSON `{"t":"ready","ecdh":"<base64 服务端临时公钥>"}`），
  目标连不上回载荷为 `ERROR` 的帧（认证密钥加密）。
- 数据帧 `[u16 长度][24B nonce][密文]`，明文 = `[u16 填充长度][0-255B 随机填充][载荷]`。

## 快速开始（Windows）

1. 把 `tunnel-client.exe`、`client.yaml`、`cacert.pem` 放到同一个文件夹。
2. 复制 `config.example.yaml` 为 `client.yaml`，填好：
   - `server_host` / `server_port`：隧道域名和端口
   - `psk_hex`：预共享密钥（64 个 hex 字符，必须和服务端同一 key_id 的一致）
   - `key_id`：PSK 标识，默认 `main`
   - `ca_file`：`cacert.pem`（验证服务端证书用；没有它就把 `verify_peer` 设 false，仅测试用）
3. 运行：`tunnel-client.exe -config client.yaml`
4. Firefox：设置 -> 网络设置 -> 手动配置代理，SOCKS 主机 `127.0.0.1` 端口 `10808`，
   选 SOCKS v5，并勾选“代理 DNS”（这样 DNS 也走隧道）。
   或者直接把 `system_proxy` 设 true，启动时自动设好系统代理。
5. 控制台：打开 client.yaml 同目录的 `.tunnel-console-url.txt`，
   复制里面的链接到浏览器（token 在链接的 `#token=` 里，不在日志里）。
6. 只清系统代理（客户端崩溃后恢复用）：`tunnel-client.exe -config client.yaml -unproxy`

Linux 同理：`./tunnel-client -config client.yaml`（系统代理在 Linux 上无效，会记一条日志）。

## 分流规则（config.yaml 的 rules）

按顺序匹配，第一条命中即生效；都不命中用 `default_action`。

```yaml
rules:
  - pattern: "*.cn"
    action: "direct"
  - pattern: "192.168.0.0/16"
    action: "direct"
default_action: "proxy"
```

pattern 写法：

| 写法 | 含义 |
|---|---|
| `example.com` | 精确匹配域名（不区分大小写） |
| `*.example.com` | 匹配 example.com 及其所有子域名 |
| `.example.com` | 同上（后缀匹配） |
| `192.168.0.0/16` | CIDR，只对 IP 目标生效 |
| `geosite:CN` | 目标域名在中国域名清单里（见下面 GeoSite 说明） |
| `geoip:CN` | 目标 IP 在中国分配的地址段内（见下面 GeoIP 说明） |

action：`direct`（直连，不走隧道）或 `proxy`（走隧道）。

proxy 规则可加 `server` 指定节点（v4.21，`node` 是别名）：

```yaml
rules:
  - pattern: "*.youtube.com"
    action: "proxy"
    server: "sgun"        # 固定走 sgun，其余走当前节点
  - pattern: "*.googlevideo.com"
    action: "proxy"
    server: "sgun"
```

指定节点有独立连接池，与当前节点互不影响（控制台切线路不影响
规则流量）；它连不上时自动故障转移到当前节点及其余节点，30 秒内
后续连接直接走当前节点不再等超时，到期自动重试。日志标注实际
节点（`via proxy node=sgun`，转移时标注 rule node）；控制台
「分流与节点」卡片显示规则→节点映射与各节点池/计数/down 状态。
节点名写错启动即报错。

## GeoSite 分流（`geosite:CN`）

直接按域名匹配，不用解析、不用 DoH，比 `geoip:CN` 快。数据是 v2fly
domain-list-community（release 20261118141523 的 `dlc.dat_plain.yml`）
的 `cn` 分类，共 6760 条：domain（后缀）6713 条、full（精确）44 条、
regexp 3 条；keyword 型在该版本 cn 分类里是 0 条。
以紧凑二进制形式嵌在程序里（`tunnel/geosite_cn.bin`，约 88 KB），
suffix/full 查二分搜索，regexp 只有 3 条直接匹配。

- **只对域名生效**：IP 目标一律不命中（GeoSite 只管域名），落到下一条规则。
- **不用 DoH**：`geosite:CN` 不解析域名、不查 IP，DoH 挂了也不影响；
  所以放 `geoip:CN` 前面——清单里的域名直接命中，省一次 DNS 查询。
- **匹配语义与 V2Ray 的 geosite:cn 一致**：domain 型按标签后缀匹配
  （`baidu.com` 命中 `www.baidu.com`，`notbaidu.com` 不命中）；
  full 型只精确命中；regexp 型按 Go regexp 匹配。
  清单里的 `@ads/@cn/@telemetry` 等属性标记已去掉，plain `geosite:CN`
  不过滤属性。
- **和 geoip:CN 的分工**：geosite 管“域名在清单里”的国内站（快），
  geoip 管“域名不在清单里、但解析出的 IP 在中国”的兜底（慢一次 DoH）。
  两个都配上，国内直连最全。
- **数据更新（手动，v4.19）**：geo 数据是内嵌静态快照，没有自动
  更新通道（自动拉取需要签名校验与回滚设计）。启动日志会打印数据
  版本（geoip 2026-11-19 / geosite release 20261118141523）；数据
  超过 180 天未更新会打过期警告。更新流程见 `tunnel/geo_version.go`
  头注释：下载新版 v2fly 数据、重编 `.bin`、改版本常量、跑 geo
  测试、随新版客户端发布（Android 内核同步重编）。数据过期只影响
  分流命中率，不影响连通性。

## GeoIP 分流（`geoip:CN`）

不用一个个列域名：`geoip:CN` 匹配所有解析到中国 IP 的目标。数据是 v2fly
geoip.dat 的 CN 条目（IPv4 8161 条 + IPv6 7028 条 CIDR，合并后 5314 + 4661 段），
以紧凑二进制形式嵌在程序里（`tunnel/geoip_cn.bin`，约 188 KB），查找用二分搜索。

- **IP 目标**：直接查内置 CN 段，不用联网。
- **域名目标**：先用 DoH（DNS-over-HTTPS，默认 Cloudflare
  `https://cloudflare-dns.com/dns-query`，可改 `geoip_doh` 换成 Google）
  把域名解析成 IP 再判断。查询是加密的，本地 ISP 看不到域名；结果缓存 5 分钟。
- **隐私**：DoH 查到的 IP 只用于路由决策。走隧道时，域名仍原样发进隧道，
  本地不解析（不泄漏）；直连时，再用本机系统 DNS 解析一次做实际连接。
- **失败时不阻塞**：DoH 失败或超时，该规则视为不匹配，落到下一条
  规则/默认动作，连接照常进行。
- **容错（v4.21）**：`geoip_doh_mode: "auto"`（默认）直连多端点
  并行竞速（`geoip_doh` + `geoip_doh_fallbacks`，不写备用时
  Cloudflare/Google 自动互备），端点域名被本机 DNS 干扰时试
  bootstrap IP（1.1.1.1 / 8.8.8.8，SNI 仍用域名），直连全灭后
  改走隧道查 DoH。直连/隧道独立熔断（连续 3 次失败熔断 30 秒）：
  直连熔断时直接走隧道，geoip:CN 不再整段失效。`direct` 只直连
  （旧行为），`tunnel` 隧道优先。节点主机名解析始终走系统 DNS，
  不依赖隧道 DoH，无循环依赖。
- **放最后**：把 `geoip:CN` 放在域名规则后面——域名规则命中了就不用查 DNS，
  快；GeoIP 是兜底的国内直连。注意全球 CDN 的域名解析结果因地而异，
  DoH 返回哪个 IP 就按哪个 IP 判。

## 配置文件说明

见 `config.example.yaml`，每项都有中文注释。关键项：

- `servers`：服务端节点列表。每个节点有自己的 `name`（唯一）、`host`、
  `port`、`psk_hex`、`key_id`；`ca_file` 可按节点单独指定，为空时用全局的。
  不同节点的 PSK 不同，各自和对应服务端 config.yaml 里同一 key_id 的值一致。
- `active_server`：当前用的节点名；为空时用 `servers[0]`。
  换节点有两种办法：改 `active_server` 后重启，或启动时加 `-server <名字>`
  临时覆盖（例如 `tunnel-client.exe -config client.yaml -server friend-vps`）。
- 故障转移（基础版）：当前节点连不上（TCP/TLS/认证失败）时，客户端按
  `servers` 列表顺序自动试下一个节点；都连不上才报错。目标连接失败
  （服务端回 ERROR）不转移——那是目标的问题，不是节点的问题。
  压测工具 bench 默认关掉故障转移，只测指定节点，避免上限打满时悄悄
  切到另一个节点、把数字算到别人头上。
- 旧版单服务器配置（只有 `server_host` / `server_port` / `psk_hex` /
  `key_id`，没有 `servers`）仍然能用，行为和原来一样。
- `psk_hex`：预共享密钥。真实配置文件含密钥，**绝不进 Git**（见 `.gitignore`）。
- `socks_listen` / `http_listen`：监听地址。`127.0.0.1` 只允许本机，
  `0.0.0.0` 允许局域网；空字符串表示不启用该代理。
- `verify_peer`：是否验证服务端证书。正式用保持 `true`。
- `ca_file`：CA 包路径（随客户端附带的 `cacert.pem`）。为空时用系统根证书。
  相对路径按**配置文件所在目录**解析（v4.19），从任何工作目录启动
  都能找到与 client.yaml 同目录的 `cacert.pem`；改 CA 内容需重启生效。
- `system_proxy`：Windows 系统代理开关（默认关）。
- `geoip_doh`：GeoIP 分流查域名用的 DoH 端点（默认 Cloudflare）；
  `geoip_doh_fallbacks` 备用端点，`geoip_doh_mode` 查询路径
  （auto/direct/tunnel，见上）。
- `negative_cache_ttl_sec`：死边缘负缓存时长（默认 45，0 关闭）。
- `dial_timeout_sec` / `setup_timeout_sec`：建连超时（秒）。

## 多服务器（v3.2 起）

一个客户端可以配多个隧道服务端节点（多 VPS），切换节点不用换客户端：

```yaml
servers:
  - name: "cloudcone"
    host: "cca1.655343.xyz"
    port: 8443
    psk_hex: "PASTE_CLOUDCONE_64_HEX_CHARS_HERE"
    key_id: "main"
  - name: "friend-vps"
    host: "朋友 VPS 的域名"
    port: 8443
    psk_hex: "PASTE_FRIEND_VPS_64_HEX_CHARS_HERE"
    key_id: "main"
active_server: "cloudcone"
```

每台 VPS 上跑同一份服务端（二进制 + 配置），各用各的域名、证书、PSK；
每个 VPS 的并发上限（`max_conns`）要单独压测再定（CloudCone 是 85）。
加新节点就是往 `servers` 里加一行，客户端不用重新编译。

## 浏览器内置版（Windows，cmd/browser/）

`tunnel-browser.exe`：启动隧道代理后打开一个内嵌浏览器窗口（系统 WebView2 /
Edge 引擎，不用另外下载 Chromium，不用再配 Firefox / Chrome 的代理）。
只有内置浏览器走代理：代理地址只通过 `--proxy-server` 传给这一个
WebView2 实例（`WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS`），不改 Windows
系统代理；电脑里的其他软件和其他浏览器一律不受影响。
（旧版本是强制开系统代理的；`-unproxy` 是清理旧版残留用的。）
起始页是内置搜索页（Google 搜索框 + 常用链接 + 查出口 IP）。

窗口自带工具栏（HTML 注入，Shadow DOM）：后退 / 前进 / 刷新 / 主页 /
地址栏（输入网址回车跳转，不是网址当 Google 搜索）/ 新窗口。
新窗口是同进程的第二个 webview 窗口（同样带工具栏、同样走隧道）；
关掉最后一个窗口时程序退出。

浏览器版是全局代理模式：所有公网流量都走隧道，不按 `client.yaml` 的
域名/geoip/geosite 规则直连（只保留 CIDR 内网段直连），
所以指纹检测只会看到一个出口 IP。普通客户端的分流逻辑不受影响。

指纹伪装（只改浏览器内上报的值，不改系统）：时区 America/Los_Angeles
（JS 注入，含夏令时）、语言 en-US（`--lang=en-US` 浏览器参数 + JS 兜底）、
UA 规范化成与当前引擎版本一致的干净 Chrome UA。
做不到的：中文字体（系统自带）、IDC 机房 IP（VPS 属性）、
DNS 解析器数量为 0（故意不做本地 DNS，域名由服务端解析，见 README-Browser.txt）。

用法与普通客户端相同，只是多一个 `WebView2Loader.dll` 必须和 exe 放同一目录。
Windows 11 自带 WebView2 运行时；Windows 10 多数机器也有，没有就去微软官网
免费装 WebView2 Runtime。

交叉编译（Linux 上编 Windows 版，需要 mingw-w64 的 gcc + g++；webview_go 自带
WebView2 头文件，但 mingw 缺 `EventToken.h`，用 `third_party/webview2-shim/`
里的兼容版补上）：

```sh
./build-browser.sh   # 编出 tunnel-browser.exe（Windows 64 位，控制台程序）
```

代理服务与系统代理的实现在 `proxy/` 包里（普通客户端与浏览器版共用）。

## 压测工具

`cmd/bench`：对隧道服务端做并发 + 吞吐压测。

```sh
bench -config client.yaml -n 50 -target 127.0.0.1:18080 -path /big.bin
```

输出 READY 成功数、建连耗时（最小/平均/最大）、下载成功数、总字节数、聚合吞吐（Mbps）。
它直接连隧道服务端，不经过 SOCKS5/HTTP 代理层。

## 从源码编译

需要 Go 1.27+：

```sh
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X tunnel-client/tunnel.ClientVersion=v4.34 -X tunnel-client/tunnel.ClientCommit=$(git rev-parse --short HEAD)" -o tunnel-client ./cmd/client        # Linux
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X tunnel-client/tunnel.ClientVersion=v4.34 -X tunnel-client/tunnel.ClientCommit=$(git rev-parse --short HEAD)" -o tunnel-client.exe ./cmd/client  # Windows
go build -o bench ./cmd/bench                # 压测工具
go vet ./... && go test ./...                # 检查 + 测试
```

静态编译（`CGO_ENABLED=0`），单个二进制文件，无需额外依赖。

## 文件说明

- `tunnel/`：协议层（与服务端逐字节一致的帧格式、HKDF、XChaCha20-Poly1305）、
  隧道连接、配置、分流规则。
- `proxy/`：代理服务（SOCKS5、HTTP 代理）与 Windows 系统代理，普通客户端与
  浏览器版共用（从 `cmd/client/` 抽出）。
- `cmd/client/`：普通客户端主程序。
- `cmd/browser/`：浏览器内置版主程序（WebView2 窗口 + 内置起始页 + 工具栏 + 指纹伪装 + 全局代理模式）。
- `cmd/bench/`：压测工具。
- `third_party/webview2-shim/EventToken.h`：mingw 交叉编译用的 Windows SDK
  头文件兼容版（只含 `EventRegistrationToken` 结构体定义）。
- `build-browser.sh`：浏览器版交叉编译脚本。
- `config.example.yaml`：配置模板（仅占位符）。
- `tunnel/protocol.go` 与服务端的 `protocol.go` 必须保持一致，改了一边要同步另一边。

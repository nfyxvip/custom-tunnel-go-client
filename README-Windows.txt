自定义加密隧道 - Go 客户端（Windows 版）v4.27

client.yaml 已填好你的真实配置（lax1 / sgtx / sgun / sanfo /
sanfo-native / cloudcone / lsj33，当前节点 lax1，YouTube 规则
固定走 sgun，system_proxy 已开），
解压即用，不要外传。
不要删除 cacert.pem（验证服务端证书要用，删了连不上）。


- tunnel-client.exe Go 客户端（Windows 64 位）
- client.yaml 配置文件（已填好：服务器地址按当前部署，
  lax1 / sgtx / sgun / sanfo / sanfo-native / cloudcone / lsj33，
  psk_hex 是你的真实密钥，system_proxy: true）
- cacert.pem CA 证书包（验证服务端证书）
- README-Windows.txt 本说明


v4.27 改了什么（BBR 自适应流控，服务端已升级 v2.10.3）：
- 条带流控从固定窗口（下行 4MiB/上行 2MiB）改成按路径
  带宽×延迟（BDP）自适应：窗口不再远超需要，下载/看视频
  时网页、消息等交互流量的满载延迟应明显下降，吞吐不降。
- 分片发送加 pacing 整形，不再一口气突发塞满队列。
- 连接池启动预热：打开客户端即建满连接，首条大流不用等。
- 回滚开关：client.yaml 加 stripe_bbr_enabled: false 回旧
  固定窗口；stripe_pacing_enabled: false 只关整形。
  不写即默认开，旧配置直接覆盖 exe 即可。

v4.26 改了什么（条带重传风暴防护，服务端已升级 v2.10.2）：
- 乱序路径不再误判分片丢失引发重传风暴；并发条带会话
  上限 4、重传熔断、交互预留硬保护、池上限对齐服务端
  单 IP 上限 16。

v4.25 改了什么（预判大流 + 自适应宽度，服务端已升级 v2.10.1）：
- 看视频/下载/测速一开始就用多连接：YouTube/googlevideo/
  fast.com/Netflix 等域名建流立即条带化，不等跑满 1MiB；
  普通下载速率达标 256KiB 提前升级。日志出现
  stripe: upgraded ... preemptive=true 即预判生效。
- 条带宽度自适应：初始 4 条，丢包/排队时自动扩到最多
  8 条（日志 stripe: width grown），空闲缩回。干净线路
  不乱扩。
- 连接池上限默认 16→32（起始仍 8，空闲自动缩回）；
  本包 client.yaml 已更新 pool_max_size: 32 与
  YouTube 规则 bulk: true，覆盖 exe + 用新 client.yaml
  （或只覆盖 exe、旧配置也兼容，默认值即新行为）。

v4.24 改了什么（节点质量评分重校准）：
- 节点分数改为速度优先：实测下行吞吐占 55 分，延迟只占
  10 分。以前慢节点可能 95 分、快节点 77 分，现在分数排名
  和测速排名一致。逐台跑一次 fast.com（或下个大文件），
  控制台分数就会按实测速度重排，原因里写明实测下行 Mbps。
- 还没测过吞吐的节点显示 ~XX 分（估算，无吞吐数据），
  测过之后变成实测分；15 分钟没新数据自动变回估算。
- 自动切换仍默认关；覆盖 exe 即可，client.yaml 不用改。

v4.23 改了什么（Batch C，服务端已升级 v2.10.0）：
- 单流条带化：看视频/下载的大流量自动拆到 4 条连接并行传，
  一条连接丢包卡顿不再拖死整条流；连接中途断了分片自动换
  其他连接重传。默认开，不用改配置；小流量（网页/API）不
  受影响。日志里看到 stripe: upgraded width=4 就是已启用。
- 流控窗口：上行大文件不再容易被服务端队列满断掉。
- 覆盖 exe 即可，client.yaml 不用改（覆盖前先退出旧客户端）。

v4.22 改了什么（Batch B）：
- 流分配：看视频/下载的大流量和打开网页的小流量自动分开走
  不同的池连接，网页不再被视频流量堵住排队。默认开，不用改
  配置；控制台「分流与节点」能看到大流/干净连接数与落点计数。
- 节点质量：控制台给每个节点打分并说明扣分原因（握手慢、
  坏帧多、大流吞吐塌陷等），质量差的节点会标出来。自动切换
  默认关；想开在 client.yaml 加 node_quality_auto_switch: true
  （手动切过节点后自动切换会暂停 30 分钟，手动选择优先）。
- 覆盖 exe 即可，client.yaml 不用改（覆盖前先退出旧客户端）。

v4.21 改了什么（Batch A）：
- 规则指定节点：client.yaml 里 YouTube / googlevideo 已固定走
  sgun，其余走当前节点 lax1；sgun 连不上自动切回 lax1，不用管。
  控制台新增「分流与节点」卡片，能看到规则→节点和各节点状态。
- 死边缘负缓存：某个视频边缘节点连不上时 45 秒内快速失败，
  播放器会立刻换下一个边缘，少转圈。
- DoH 容错：直连 DoH 被干扰时自动改走隧道查，国内直连分流
  （geoip:CN）不再整段失效。
- 覆盖 exe + 用新 client.yaml（覆盖前先退出旧客户端）。

v4.20 改了什么：
- 修复 v4.19 控制台打开后状态刷不出来、报 forbidden origin /
  SyntaxError 的问题。覆盖 exe 即可，client.yaml 不用改
  （覆盖前先退出旧客户端）。控制台仍用 .tunnel-console-url.txt
  里的链接打开（见下）。

v4.19 改了什么（重要：控制台打开方式变了）：
- 控制台 token 不再打印进启动日志，也不再用 ?token= 参数。
  启动后，client.yaml 同目录会生成 .tunnel-console-url.txt，
  里面是一行带 #token= 的完整链接；打开这个文件、复制链接到
  浏览器，就能切线路/开关系统代理。文件退出时自动删除，
  token 每次启动都换新，旧标签页失效是正常的，重新复制即可。
  旧版说明里“用启动日志里那行链接打开”已作废。
  直接打开 http://127.0.0.1:10810 不带 token 会被拒。
- 域名尾点（example.com.）自动规范化；IPv6 目标失败时自动
  改查 IPv4 重试；日志里的目标改成匿名标识，不记域名明文。
- ca_file 相对路径按 client.yaml 所在目录找，从任何目录启动
  都能找到同目录的 cacert.pem。
- 上行分片改 16000 字节，与服务端下行对齐；其余用法不变，
  client.yaml 不用改，覆盖 exe 即可（覆盖前先退出旧客户端）。

v4.16 改了什么：
- 优化了点 X 关命令行窗口后系统代理恢复的速度（v4.15 能恢复，但要等
  好几秒）。以前恢复是三步通知串行：写注册表 → SETTINGS_CHANGED(39)
  → REFRESH(37) → WM_SETTINGCHANGE 广播，任何一步拖住都会拖住恢复
  和退出。现在拆成关键路径 + best-effort：写注册表 + 39 先同步完成
  （浏览器下一次连接就直连），37 + 广播改成后台跑、最多等 300ms，
  超时也不拖住退出。恢复耗时打进日志（system proxy restored in …ms、
  shutdown complete in …ms），复测时可以计时。看门狗路径同样受益。
  注意：浏览器已打开的标签页里正在进行的连接，失败后要按浏览器自己
  的节奏重试，这部分客户端改不了；计时日志能分清是哪一段慢。
  注意：控制台 token 每次启动都会变，旧标签页会报
  forbidden: bad console token，要用当次启动日志里那行完整链接打开。

v4.15 改了什么：
- 修了点 X 关命令行窗口后系统代理仍不恢复（v4.14 修完用户实测仍复现）。
  根因：v4.13 注册的关窗口处理器是错的——回调返回 TRUE 的那一刻
  Windows 就直接终止进程，主线程根本没机会清理（微软文档：返回 TRUE
  时 no other handler called and the system terminates the process；
  5 秒是处理器自身的运行上限，不是返回后留给主线程的宽限）。
  现在删掉了自己的处理器，靠 Go 运行时把关窗口转成 SIGTERM，
  主线程收到后恢复系统代理再退出；Ctrl+C、控制台退出按钮也走同一条路。
  目标：关掉客户端，系统就自动回到启动前不用代理的上网模式，
  浏览器直接上网，不用手动清代理。
- 加了看门狗：启动时再起一个不挂控制台的子进程（任务管理器里会看到
  两个 tunnel-client.exe，是正常的），等父进程死后按状态文件恢复
  系统代理。点 X、任务管理器结束任务、崩溃都能覆盖；但
  taskkill /F /IM tunnel-client.exe 会按名字把父子一起杀掉，
  那时看门狗也救不了，退回下次启动恢复。
  注意：控制台 token 每次启动都会变，旧标签页会报
  forbidden: bad console token，要用当次启动日志里那行完整链接打开。

v4.14 改了什么：
- 修了点 X 关命令行窗口后系统代理仍不恢复（v4.13 修完用户实测仍复现）。
  根因：通知系统刷新代理的常量从第一版起就写错了——82 是
  INTERNET_OPTION_AUTODIAL_MODE，真正的 SETTINGS_CHANGED 是 39。
  注册表写回去了，系统没收到刷新通知，浏览器缓存里仍是旧代理。
  现在 82 改成 39，通知失败不再打“恢复成功”这种假日志，
  还多广播一次 WM_SETTINGCHANGE 让“设置”应用也刷新。
  注意：控制台 token 每次启动都会变，旧标签页会报
  forbidden: bad console token，要用当次启动日志里那行完整链接打开。
- 关窗口后状态文件还在、Disable() 没跑完的可能仍未定论，
  本次只修 39，须按复测步骤（状态文件 + 注册表 + 日志）验证。

v4.13 改了什么：
- 修了点 X 关命令行窗口后系统代理不恢复（v4.9 修过一次仍复现）。
  根因：v4.9 在 Windows 控制台回调线程里直接做清理（打日志、拿锁、
  写注册表、调 WinINET、再 os.Exit），回调线程不是 Go 调度器的普通
  线程，这样写不可靠，卡住就被系统 5 秒后强杀，代理没恢复。现在回调
  线程只发一个关闭信号就返回，真正的恢复由主线程做；Ctrl+C、关窗口、
  控制台退出按钮都走同一个只执行一次的退出流程。
- 加了兜底：启动系统代理后，旧代理值会存在 client.yaml 同目录的
  .tunnel-sysproxy-state.json（只含旧代理值，不含密钥）；如果进程是
  被任务管理器结束任务、taskkill /F、断电这类方式杀掉的，下次启动
  会先按文件里的旧值恢复系统代理。万一代理还是没恢复，跑一次
  tunnel-client.exe -config client.yaml -unproxy 就能手动清掉。
  注意：taskkill /F 当次仍救不了，只能靠下次启动恢复。


1. 解压到一个文件夹（比如桌面上的 tunnel-client）。
2. 双击 tunnel-client.exe，或在命令行运行：
tunnel-client.exe -config client.yaml
看到 SOCKS5 / HTTP 代理开始监听，就说明跑起来了。
要停掉，按 Ctrl+C，或者直接点 X 关窗口；两种都会恢复系统代理。
3. 控制台（Web 界面）：客户端启动后，打开 client.yaml 同目录的
.tunnel-console-url.txt，复制里面的链接到浏览器（token 在链接里，
不在日志里），就能看到当前线路、点按钮切换线路
（sgun / sanfo / sanfo-native / cloudcone / lsj33，
不用重启客户端，新连接立即走新线路）、
开关系统代理、测试当前线路的出口 IP。
4. Firefox 设置（推荐）：
设置 → 网络设置 → 手动代理配置：
- SOCKS 主机：127.0.0.1，端口：10808，选 SOCKS v5
- 勾上“代理 DNS（使用 SOCKS v5 时）”
或者用 HTTP 代理：HTTP 代理 127.0.0.1，端口 10809。
然后直接上外网，出口 IP 是当前节点的 IP
（sgun 是 45.38.210.199，sanfo 是 23.82.125.243，
cloudcone 是 103.232.95.47，lsj33 是 23.19.228.140）。
system_proxy 已是 true，启动客户端时自动把 Windows 系统代理
指向它，退出时自动恢复；不想用系统代理时改回 false 就行。


都改 client.yaml，改完重启客户端生效：
- socks_listen：SOCKS5 监听地址。默认 127.0.0.1:10808（只本机）。
改成 0.0.0.0:10808，局域网内其他设备也能连。公共 Wi-Fi 下不要开 0.0.0.0。
- http_listen：HTTP/HTTPS 代理监听地址。默认 127.0.0.1:10809。
设为空字符串可关闭 HTTP 代理。
- rules：分流规则。按顺序匹配，第一条命中即生效；都不命中用 default_action。
写法：精确域名 "example.com"；"*.example.com" 匹配该域名及子域名；
".example.com" 同上；"192.168.0.0/16" 是 CIDR（只对 IP 目标生效）。
action：direct（直连，不走隧道）或 proxy（走隧道）。
特殊写法："geosite:CN" 是中国域名清单（6760 条，直接按域名匹配，最快）；"geoip:CN" 是中国 IP 段（域名要先解析成 IP 再判断，是兜底）。
DNS 策略：直连的目标用本机系统 DNS 解析；走隧道的目标把域名原样发进隧道，
由服务端解析，本地不解析（不泄漏、不污染）。
- default_action：都不匹配时的默认动作，proxy（走隧道）或 direct（直连）。
- system_proxy：true 开启 Windows 系统代理自动设置，false 不碰系统设置。
  不管这里是 true 还是 false，控制台（链接在 .tunnel-console-url.txt）
  都能随时开关。

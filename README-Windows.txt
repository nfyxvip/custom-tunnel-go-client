自定义加密隧道 - Go 客户端（Windows 版）v4.12

client.yaml 已填好你的真实配置（sgun / sanfo / sanfo-native /
cloudcone / lsj33，当前节点 sgun，system_proxy 已开），
解压即用，不要外传。
不要删除 cacert.pem（验证服务端证书要用，删了连不上）。


- tunnel-client.exe Go 客户端（Windows 64 位）
- client.yaml 配置文件（已填好：服务器地址按当前部署，
  sgun / sanfo / sanfo-native / cloudcone / lsj33，
  psk_hex 是你的真实密钥，system_proxy: true）
- cacert.pem CA 证书包（验证服务端证书）
- README-Windows.txt 本说明


v4.12 改了什么：
- 客户端日志不再记完整请求目标：HTTP 代理日志只记方法 +
  host:port，不再记带查询串的完整目标地址。
- 弱 PSK 判定加宽：字节种类少于 4 种、或字节序列周期 ≤8
  的密钥现在会被拒绝（以前只拦全同字节、"password" 之类）。
- 会话密钥材料及时清零：每帧加解密用的会话密钥副本用完即清零，
  减少密钥材料在内存里的残留时间。
- 服务端配合：sgun / sanfo-native / lsj33 / cloudcone 已升
  v2.8.4（原生 :8443），sanfo Docker 已升 v3.0.6（:443），
  新增 per-IP 流配额、IPv6 /64 聚合限流、坏帧只断单流、
  写队列背压、accept 退避；冷池 21 并发突发 0 失败。


1. 解压到一个文件夹（比如桌面上的 tunnel-client）。
2. 双击 tunnel-client.exe，或在命令行运行：
tunnel-client.exe -config client.yaml
看到 SOCKS5 / HTTP 代理开始监听，就说明跑起来了。
要停掉，按 Ctrl+C，或者直接点 X 关窗口；两种都会恢复系统代理。
3. 控制台（Web 界面）：客户端启动后，用浏览器打开
http://127.0.0.1:10810，就能看到当前线路、点按钮切换线路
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
  不管这里是 true 还是 false，控制台（http://127.0.0.1:10810）都能随时开关。

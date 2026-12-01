自定义加密隧道 - 浏览器内置版（Windows 11）

双击 tunnel-browser.exe 就能用：先启动隧道代理，再打开一个内嵌浏览器窗口
（系统 WebView2 / Edge 引擎，不用另外下载 Chromium，
不用再配 Firefox / Chrome 的代理）。
只有内置浏览器走代理：代理地址只传给这一个 WebView2 实例，
不改 Windows 系统代理；电脑里的其他软件和其他浏览器一律不受影响。


- tunnel-browser.exe 浏览器内置版客户端（Windows 64 位）
- WebView2Loader.dll WebView2 加载器（必须和 exe 放在同一个文件夹，别删）
- client.yaml 配置文件（本包已填好真实配置，解压即用；
  GitHub Release 的模板包里是占位符，需自行填密钥，见下）
- cacert.pem CA 证书包（验证服务端证书，别删）
- README-Browser.txt 本说明


本包的 client.yaml 里 psk_hex 已填好真实密钥（5 节点：sgun /
sanfo / sanfo-native / cloudcone / lsj33，当前节点 sgun），
不用改，直接双击就能用。
GitHub Release 的模板包里 psk_hex 是占位符
PASTE_YOUR_64_HEX_CHARS_HERE：把它换成你自己的密钥
（和服务端 config.yaml 里同一个值；你之前普通客户端的
client.yaml 里就有，复制过来就行）。只改 psk_hex 这一行，其他不用动。


1. 解压到一个文件夹（比如桌面上的 tunnel-browser）。
四个文件要在同一个文件夹里。
2. 双击 tunnel-browser.exe。
会先弹出一个控制台窗口（显示日志，别关），然后打开浏览器窗口，
首页有搜索框和常用链接（Google、YouTube、GitHub、查出口 IP）。
3. 点“查出口 IP”，显示 45.38.210.199（当前节点 sgun）就说明走通了。
4. 退出：关浏览器窗口，程序自动退出。
不要先关控制台窗口：那样进程会被强行结束（系统代理本来就没动过，
所以不用恢复什么，但隧道进程会被杀掉）。


== v4.12（2026-12-01）==

- 内核升到客户端 v4.12：HTTP 代理日志不再记带查询串的完整目标、
  弱 PSK 判定加宽、会话密钥用完即清零（与普通客户端同批）。
- 服务端配合：sgun / sanfo-native / lsj33 / cloudcone 已升 v2.8.4，
  sanfo Docker 已升 v3.0.6；冷池 21 并发突发 0 失败。
- 指纹 P0 修复（WebRTC 泄漏 + 后台节流）还在 browser-fp-fix 分支上，
  本版没合进来，等 WebView2 Runtime 升级后在 ping0.cc 重测再发。

== 工具栏 ==
每个页面底部都有一条工具栏（后退 / 前进 / 刷新 / 主页 / 地址栏 / 新窗口）：
- 地址栏：输入网址后回车跳转；输入的不是网址时当作 Google 搜索。
  比如输入 example.com 会打开 https://example.com，输入“你好”会去 Google 搜“你好”。
  地址栏会跟随页面自动显示当前网址（正在输入时不打扰）。
- 后退 / 前进：按浏览器历史记录前后翻页。
- 刷新：重新加载当前页。
- 主页：回到内置起始页（Google 搜索 + 常用链接）。
- 新窗口：打开一个新的浏览器窗口（同样带工具栏、同样走隧道）。
  关掉其中一个窗口不影响其他窗口；关掉最后一个窗口时程序退出。


== 全局代理模式（和普通客户端不一样） ==
浏览器版默认所有公网流量都走隧道，不按 client.yaml 里的分流规则直连。
也就是说：不管访问国内站还是国外站，出口都只有一个 IP（隧道服务器），
ping0.cc 这类检测不会再看到“多出口 US+CN”。
只保留内网地址直连（192.168.x.x、10.x.x.x、172.16.x.x、127.x.x.x），
因为隧道服务端够不着你的局域网，而且内网 IP 不参与指纹检测。
代价：国内网站也会走隧道（比直连慢一点），但能换一个干净的单一出口。
普通客户端（tunnel-client.exe）不受影响，照样按 client.yaml 分流。


浏览器版不改 Windows 系统代理（不管 client.yaml 里 system_proxy
写的是 true 还是 false）：代理地址只通过 --proxy-server 传给内置的
这一个 WebView2 实例，电脑里的其他软件和其他浏览器一律不受影响。
如果哪天发现系统代理被改了（一般是旧版本残留的），运行一次只清除不启动：
tunnel-browser.exe -config client.yaml -unproxy
（-unproxy 就是清理旧版残留用的；新版自己从来不设系统代理。）


== -sysproxy：如果浏览器不走代理 ==

有些机器上的 WebView2 不认内置代理参数：浏览器能打开，起始页正常，
但一开网页就超时，控制台日志里一条 "[http] CONNECT …" 都没有
（请求根本没到代理，直连出去了）。遇到这种，改用系统代理模式启动：

tunnel-browser.exe -sysproxy

启动时像普通客户端一样设 Windows 系统代理（指向浏览器自己的
127.0.0.1:10809），WebView2 启动时会读系统代理，退出（关掉最后一个
浏览器窗口、或 Ctrl+C）时自动恢复原来的系统代理设置。
不用它的时候双击启动，行为和以前一样，完全不碰系统代理。
注意：如果用 -sysproxy 时先关了控制台窗口、或进程被强行结束，
系统代理会留在开启状态，跑一次 tunnel-browser.exe -unproxy 就能清掉。

== v4.4：管理员运行时内置代理失效的修法 ==

上面那种“不认内置代理参数”，后来查清了原因：以管理员身份运行时，
WebView2 会忽略通过环境变量传的浏览器参数（--proxy-server 也在内），
只认程序自己命令行上的参数。所以 v4.4 改成：启动时先带上
--edge-webview-switches=--lang=en-US --proxy-server=http://127.0.0.1:10809
把自己重起一次，之后就按以前的方式工作，别的都不用改。
双击启动就行，不用再写 .bat、不用加 -sysproxy；
只有内置浏览器走隧道，其他软件还是按原来的网络走。
启动日志里会多一行 re-launched with --edge-webview-switches，
说明重起成功。如果这招在你的机器上也不行，再用上面的 -sysproxy 兜底。

== v4.5：连接池轮换 + 自适应 ==

长时间看视频越看越慢，是因为客户端和服务端之间一直用同一批长连接，
跑大流量久了会被越压越慢。v4.5 改成三招一起用，不用你管：
- 池默认 8 条长连接（原来 4 条）：流摊得更开，每条带更少的流量，
  一条卡住了也不至于拖住全部。
- 轮换：每条连接最多活 300 秒，到时自动换新的，旧的不再接新流，
  等流走完再关，看视频中间不会断；就算整池都到时间了也有流，
  也会先拨新连接顶上，不会没连接可用。
- 自适应：用的人多、流不够用了，每 10 秒加 1 条（最多 16 条）；
  闲下来（总流数不到容量 25%）连续 30 秒，每 10 秒减 1 条（最少 4 条）；
  服务端压力大（拨号/建流变慢或拨不通）时不加。
想自己调的话，client.yaml 里改 pool_size（起始大小）、pool_min_size、
pool_max_size、pool_max_age_sec（轮换秒数，0 就是关掉轮换）就行，
改完重启客户端生效。日志里看到 pool: size 8 -> 9 (demand high) 就是
在扩池，pool: rotating conn age=312s streams=0 就是在轮换。


== 指纹伪装（做了什么） ==
这个浏览器在上报身份时做了伪装，只改浏览器内上报的值，不改系统设置：
- 时区：跟随当前节点伪装（sgun → Asia/Singapore + en-SG，
  洛杉矶节点 → America/Los_Angeles + en-US，含夏令时切换）。
  ping0.cc 上看到的时区会是伪装后的时区，而不是你机器的真实时区。
- 语言：navigator.language 和 Accept-Language 都是 en-US。
- UA：navigator.userAgent 规范化成与当前 WebView2 引擎版本一致的干净 Chrome UA
  （版本号取自真实运行时，不会写错；去掉了 Edg/ 标记）。
  注意：HTTP 请求头里的 User-Agent 还是 WebView2 原生的，只有 JS 读到的改了；
  ping0.cc 读的是 JS 的值，所以这一项够用。
- 全局代理（见上）：只有一个出口 IP，不会出现 US+CN 两个出口。
- WebRTC：⚠️ 2026-12-01 在 ping0.cc 上观测到真实 IP 通过 WebRTC 泄漏
  出去了（disable_non_proxied_udp + JS 桩没拦住）。修复在
  browser-fp-fix 分支上做，正在等升级 WebView2 Runtime 后在 ping0.cc
  上重测确认。重测通过之前，不要在这个浏览器里做敏感注册/登录。

== 指纹伪装（做不到的，别误会） ==
- 中文字体：系统里装了 SimSun、雅黑这类中文字体，浏览器藏不住。
  ping0.cc 仍会看到 has_cn_fonts=true。这是系统自带的，改不了。
- IDC 机房 IP：出口 45.38.210.199（sgun）是 VPS 的机房 IP，不是住宅 IP。
  要住宅 IP 得换 URnetwork 这类住宅代理，跟隧道是两回事。
- RAF 帧间隔：如果你是在远程桌面里测，帧率不标准是远程桌面的问题，
  在本地机器上用一般是正常的。
- DNS 解析器数量（resolver_count=0）：这是故意不做本地 DNS 的设计，
  不是泄漏。浏览器所有请求都走代理，域名由隧道服务端在美国解析，
  本地根本不查 DNS，所以 ping0.cc 看不到解析器。
  想让它“看到一个美国解析器”，就得让浏览器自己在本地做 DNS，
  那反而会把域名泄漏给本地网络，得不偿失，所以没做。


- Windows 11：WebView2 运行时自带，直接能用。
- Windows 10：多数机器也自带；如果打开后浏览器窗口是空白的，
去微软官网免费装一下 WebView2 Runtime（搜 "WebView2 Runtime"）。
- WebView2Loader.dll 必须和 exe 在同一目录，否则打不开窗口。


- 双击没反应 / 窗口空白：确认 WebView2Loader.dll 和 exe 在同一目录；
再看控制台窗口的日志（是不是连不上隧道、密钥不对）。
- 页面打不开：先看控制台日志有没有 "proxy failed"；确认 client.yaml
里的 psk_hex 填对了、cacert.pem 没删。
- 控制台不要先关；想退出就关浏览器窗口。
- 工具栏没出现：极少数页面会挡住注入的工具栏，刷新一次一般就出来了。

# CHANGELOG — 自定义加密隧道 Go 客户端

版本按发布顺序倒序。日期为 git tag（轻量 tag，日期即提交日期）。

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

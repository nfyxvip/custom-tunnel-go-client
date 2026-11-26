# CHANGELOG — 自定义加密隧道 Go 客户端

版本按发布顺序倒序。日期为 git tag（轻量 tag，日期即提交日期）。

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

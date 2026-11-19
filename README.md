# 自定义加密隧道 - Go 客户端

Go 版隧道客户端（Windows + Linux）。配合 Go 服务端（`~/workspace/custom-tunnel-go/`）使用，
线协议与 PHP 版完全一致，服务端不用改。

## 功能

- **SOCKS5 代理**（默认 `127.0.0.1:10808`）：Firefox 填这个。支持域名、IPv4、IPv6。
- **HTTP/HTTPS 代理**（默认 `127.0.0.1:10809`）：明文 HTTP 转发 + CONNECT（HTTPS）。
- **分流**：按域名/IP 段决定走隧道还是直连，写在配置文件里。
- **DNS 策略**：直连的目标用本机系统 DNS 解析；走隧道的目标把域名原样发进隧道，
  由服务端解析，本地不解析（不泄漏、不污染）。
- **系统代理**（仅 Windows，可开关）：启动时自动设 Windows 系统代理，退出时恢复。
- **局域网监听**：监听地址改成 `0.0.0.0`，家里其他设备也能连。公共 Wi-Fi 下不要开。
- **背压**：写阻塞即限流，内存有界，不会像旧 PHP 版那样看视频爆内存。

## 快速开始（Windows）

1. 把 `tunnel-client.exe`、`client.yaml`、`cacert.pem` 放到同一个文件夹。
2. 复制 `config.example.yaml` 为 `client.yaml`，填好：
   - `server_host` / `server_port`：隧道域名和端口
   - `psk_hex`：预共享密钥（64 个 hex 字符，必须和服务端一致）
   - `ca_file`：`cacert.pem`（验证服务端证书用；没有它就把 `verify_peer` 设 false，仅测试用）
3. 运行：`tunnel-client.exe -config client.yaml`
4. Firefox：设置 -> 网络设置 -> 手动配置代理，SOCKS 主机 `127.0.0.1` 端口 `10808`，
   选 SOCKS v5，并勾选“代理 DNS”（这样 DNS 也走隧道）。
   或者直接把 `system_proxy` 设 true，启动时自动设好系统代理。
5. 只清系统代理（客户端崩溃后恢复用）：`tunnel-client.exe -config client.yaml -unproxy`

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

action：`direct`（直连，不走隧道）或 `proxy`（走隧道）。

## 配置文件说明

见 `config.example.yaml`，每项都有中文注释。关键项：

- `server_host` / `server_port`：隧道服务端地址。
- `psk_hex`：预共享密钥。真实配置文件含密钥，**绝不进 Git**（见 `.gitignore`）。
- `socks_listen` / `http_listen`：监听地址。`127.0.0.1` 只允许本机，
  `0.0.0.0` 允许局域网；空字符串表示不启用该代理。
- `verify_peer`：是否验证服务端证书。正式用保持 `true`。
- `ca_file`：CA 包路径（随客户端附带的 `cacert.pem`）。为空时用系统根证书。
- `system_proxy`：Windows 系统代理开关（默认关）。
- `dial_timeout_sec` / `setup_timeout_sec`：建连超时（秒）。

## 压测工具

`cmd/bench`：对隧道服务端做并发 + 吞吐压测。

```sh
bench -config client.yaml -n 50 -target 127.0.0.1:18080 -path /big.bin
```

输出 READY 成功数、建连耗时（最小/平均/最大）、下载成功数、总字节数、聚合吞吐（Mbps）。
它直接连隧道服务端，不经过 SOCKS5/HTTP 代理层。

## 从源码编译

需要 Go 1.22+：

```sh
go build -o tunnel-client ./cmd/client        # Linux
GOOS=windows GOARCH=amd64 go build -o tunnel-client.exe ./cmd/client  # Windows
go build -o bench ./cmd/bench                # 压测工具
go vet ./... && go test ./...                # 检查 + 测试
```

静态编译（`CGO_ENABLED=0`），单个二进制文件，无需额外依赖。

## 文件说明

- `tunnel/`：协议层（与服务端逐字节一致的帧格式、HKDF、XChaCha20-Poly1305）、
  隧道连接、配置、分流规则。
- `cmd/client/`：客户端主程序（SOCKS5、HTTP 代理、系统代理）。
- `cmd/bench/`：压测工具。
- `config.example.yaml`：配置模板（仅占位符）。
- `tunnel/protocol.go` 与服务端的 `protocol.go` 必须保持一致，改了一边要同步另一边。

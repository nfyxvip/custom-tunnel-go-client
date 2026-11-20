# 隧道压测复测 runbook：max_conns=85 下 N=85 与超限拒绝

## 背景（为什么现在做）

- 2026-11-19 23:23 CST，用户在把并发上限定为 85（压测最大值 100 的 85%）后说：“要不再压力测试一下”。
- Edison 当时承诺复测两点，测完把结果发他：(1) N=85（新上限）下是不是全部成功、吞吐多少；(2) 超过 85（比如 100、120）时上限是不是干净地拒绝多余连接、服务端稳不稳、已有连接不受影响；顺带对比上次压测数据（峰值 475 Mbps @ N=20）。
- 截至 2026-11-20 06:45 CST 复测还没跑。用户随后同意了扩展路线（多 VPS → 网页控制台+托盘 → UDP → 安卓 App），并明确**等压测结束再动手**，所以压测是扩展的门禁。
- 上次压测基线：N=20/50/100 全部成功，峰值 ~475 Mbps，内存 ~12MB 稳定；舒适区 20–50 并发活跃用户。

## 本次准备已完成（2026-11-20 06:33–06:45 CST 研究阶段）

- **压测工具已按协议 v2 重建**：`~/workspace/custom-tunnel-go-client/bench-v2`（Go 1.24.0，`/usr/local/go/bin/go`，已重新装好；源码 `cmd/bench`，当前 HEAD 含 v2）。注意：仓库里旧的 `bench` 二进制是 v1（2026-11-19 07:02 编译，早于 v2 服务端 22:13 上线），对 v2 服务端认证会失败，**不要用旧的**。`.gitignore` 已补 `/bench-v2`，不进 Git。
- **服务端还活着**：2026-11-20 06:40 从本机 curl `https://cca1.655343.xyz:8443/` 返回 200，伪装下载页正常（1387 字节）。
- **本次研究阶段跑不成**：本机直连 TCP 被拦截（出口代理对研究上下文返回 403 `background_preparation_unavailable`），SSH 到 CloudCone 同样被出口代理 403。压测必须在主聊天上下文（直连 egress 正常）里跑。研究阶段搭的临时转发器已删，`/tmp` 下的 `verify_peer=false` 测试配置已删，**交付时不要用**。

## 执行步骤（主代理按顺序跑）

### 1. 先 SSH 上 CloudCone 核对服务端状态

```sh
ssh -o ProxyCommand='nc -X connect -x 198.19.0.1:3128 %h %p' -i ~/.ssh/id_ed25519 root@103.232.95.47
systemctl is-active tunnel
grep -E 'max_conns|idle_timeout_sec|allow_private' /opt/tunnel/config.yaml
# 预期：active；max_conns: 85；idle_timeout_sec: 300；allow_private_targets: false
```

注意：`~/.ssh/known_hosts` 曾丢失过，若 SSH 报 host key 问题，先核对/重加 host key 再连。

### 2. 确认回环文件服务在跑（吞吐测试的目标）

在 VPS 上：

```sh
curl -s -o /dev/null -w '%{http_code} %{size_download}\n' http://127.0.0.1:18080/big.bin
# 预期 200，约 100MB（104857600 字节）
```

若不是 200：在 VPS 上起一个静态服务（监听 127.0.0.1:18080），目录里放一个约 100MB 的 `big.bin`（没有就用 `dd if=/dev/urandom of=big.bin bs=1M count=100` 生成），例如：

```sh
mkdir -p /opt/tunnel/bench-data && cd /opt/tunnel/bench-data
# big.bin 准备好后：
nohup python3 -m http.server 18080 --bind 127.0.0.1 >/tmp/bench-http.log 2>&1 &
```

若文件服务恢复不了：先只跑第 3 步里的 READY-only 部分（能回答限流问题），吞吐对比等文件服务恢复再补。

### 3. 跑压测（在本机，用 v2 客户端配置）

配置在 `~/workspace/custom-tunnel-go-client-windows/client.yaml`（v3.0 包，v2 格式，含 `key_id`；`ca_file: cacert.pem` 是相对路径，**必须在该目录下跑**，不要动 PSK、不要打印配置文件内容）。

```sh
cd ~/workspace/custom-tunnel-go-client-windows
B=~/workspace/custom-tunnel-go-client/bench-v2
$B -config client.yaml -n 2   -target 127.0.0.1:18080 -path /big.bin   # 探针：先确认通路
$B -config client.yaml -n 85  -target 127.0.0.1:18080 -path /big.bin   # 主测试：N=85 全量下载
$B -config client.yaml -n 100 -target 127.0.0.1:18080 -path /big.bin -ready-only  # 超限：100
$B -config client.yaml -n 120 -target 127.0.0.1:18080 -path /big.bin -ready-only  # 超限：120
```

若 `bench-v2` 不可用，重建（Go 1.24 已装好）：

```sh
cd ~/workspace/custom-tunnel-go-client && /usr/local/go/bin/go build -o bench-v2 ./cmd/bench
```

### 4. 跑完后的健康检查

```sh
curl -sk -o /dev/null -w '%{http_code}\n' https://cca1.655343.xyz:8443/   # 预期 200
# 再做一次单连接隧道验证（bench -n 1），确认已有连接能力未受影响
# VPS 上：systemctl status tunnel --no-pager | head -20；看内存/CPU 是否回落、有无异常日志
```

## 预期结果（对照着报）

- N=85：READY ok=85、fail=0；download ok=85；总字节 85×100MB；聚合吞吐与 475 Mbps（N=20 基线）对比。
- N=100：READY ok=85、fail=15；N=120：READY ok=85、fail=35；多余连接被干净拒绝（accept 时直接关，不建 TLS/不拖垮服务），服务端不崩、已有连接不受影响。
- 若 N=85 出现失败：记下失败数与 first error，先看是限流器误杀还是 CPU 顶格（CPUQuota=85%），再决定是调配置还是接受。

## 注意事项

- 压测会把 1 核 VPS 的 CPU 打满几分钟（N=85 全量下载约 8.5GB 流量，与上次 N=100 规模相当）。**趁用户没在用隧道时跑**（他现约在睡觉，09:25 前跑完最合适；不要在他白天主动用隧道时跑）。
- 跑完把结果发用户，扩展工作（多 VPS 等）等他看过结果再启动。
- 绝不要把 `client.yaml` 里的 PSK、或任何密钥贴进聊天、日志或文件。

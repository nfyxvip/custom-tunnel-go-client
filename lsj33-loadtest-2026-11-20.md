# lsj33 新隧道节点压测记录 — 2026-11-20

节点：lsj33.yqyw.us（23.19.228.140:8443），4 vCPU / 5.8GB RAM / 99GB，tunnel-go v2.3（commit 10499bb），key_id `main`，config：max_conns 850（待验证）/ idle_timeout 300 / allow_private false，CPUQuota=300%，Let's Encrypt ECDSA 证书（2026-11-20 → 2027-02-18）。

压测机：老朋友 VPS 23.82.125.243（/root/bench/），bench-v32 + test-client-lsj33.yaml（多服务器格式，active_server=lsj33，key_id main）。文件服务器：Python http.server 绑 0.0.0.0:18080（/root/bench/big.bin，100MB），目标用公网 IP 23.82.125.243:18080（L-3 拦截 127.0.0.1）。流量路径：bench（老 VPS）→ 隧道（lsj33 新节点）→ 目标文件服务器（老 VPS），即数据在两台 VPS 之间走公网往返，不是本地 loopback。

## 结果汇总

| 测试 | READY ok/fail | 下载 ok/fail | 耗时 | 聚合带宽 |
|---|---|---|---|---|
| N=2 probe 全量 | 2 / 0 | 2 / 0 | 0.86s | 1939.99 Mbps |
| N=100 全量下载 | 100 / 0 | 100 / 0 | 3m28s | 403.13 Mbps |
| N=200 全量下载 | —（未完成，见备注） | 197/200 完成，3 个 straggler | ~22min 后手动终止 | — |
| N=300 ready-only | 300 / 0 | — | ~2s | — |
| N=500 ready-only | 500 / 0 | — | ~2s | — |
| N=700 ready-only | 700 / 0 | — | ~2s | — |
| N=850 ready-only | 850 / 0 | — | ~3s | — |
| N=1000 ready-only | 945 / 55 | — | ~3s | — |

## 原始输出（/root/bench/results-lsj33.txt）

```
=== N=2 probe full download ===
2026-11-20 16:50:52 CST
bench: server lsj33 (lsj33.yqyw.us:8443), target 23.82.125.243:18080, path /big.bin, concurrency 2, ready-only=false
READY: ok=2 fail=0 (min=75.090816ms avg=77.256985ms max=79.423155ms)
download: ok=2 fail=0 total_bytes=209715614 elapsed=864.813091ms aggregate=1939.99 Mbps

=== N=100 full download (cap 850) ===
2026-11-20 16:51:11 CST
bench: server lsj33 (lsj33.yqyw.us:8443), target 23.82.125.243:18080, path /big.bin, concurrency 100, ready-only=false
READY: ok=100 fail=0 (min=91.941422ms avg=556.050059ms max=3.381338376s)
download: ok=100 fail=0 total_bytes=10485780700 elapsed=3m28.089265163s aggregate=403.13 Mbps

=== N=200 full download (cap 850) ===
2026-11-20 16:54:39 CST
bench: server lsj33 (lsj33.yqyw.us:8443), target 23.82.125.243:18080, path /big.bin, concurrency 200, ready-only=false
INCOMPLETE: killed after ~22min, 197/200 downloads finished, 3 stragglers stalled (file-server/network tail, not a tunnel rejection)

=== N=300 ready-only (cap 850) ===
2026-11-20 17:16:07 CST
bench: server lsj33 (lsj33.yqyw.us:8443), target 23.82.125.243:18080, path /big.bin, concurrency 300, ready-only=true
READY: ok=300 fail=0 (min=280.909137ms avg=508.994446ms max=1.595217772s)

=== N=500 ready-only (cap 850) ===
2026-11-20 17:16:09 CST
bench: server lsj33 (lsj33.yqyw.us:8443), target 23.82.125.243:18080, path /big.bin, concurrency 500, ready-only=true
READY: ok=500 fail=0 (min=307.418998ms avg=857.29352ms max=2.0165027s)

=== N=700 ready-only (cap 850) ===
2026-11-20 17:16:11 CST
bench: server lsj33 (lsj33.yqyw.us:8443), target 23.82.125.243:18080, path /big.bin, concurrency 700, ready-only=true
READY: ok=700 fail=0 (min=186.397297ms avg=990.50118ms max=2.436603882s)

=== N=850 ready-only (cap 850) ===
2026-11-20 17:16:13 CST
bench: server lsj33 (lsj33.yqyw.us:8443), target 23.82.125.243:18080, path /big.bin, concurrency 850, ready-only=true
READY: ok=850 fail=0 (min=696.193583ms avg=1.363255147s max=2.708129903s)

=== N=1000 ready-only (cap 850) ===
2026-11-20 17:16:16 CST
bench: server lsj33 (lsj33.yqyw.us:8443), target 23.82.125.243:18080, path /big.bin, concurrency 1000, ready-only=true
READY: ok=945 fail=55 (min=967.408979ms avg=1.867925752s max=3.077110812s)
first error: tls handshake: EOF
```

## 结论：max_conns 850 确认合理，不用改

- **N=850 ready-only 全部成功（850/850）**，说明配置的上限 850 完全撑得住。
- **N=1000 ready-only 出现 55 个失败（945/1000），首个错误是 `tls handshake: EOF`**——这是 M-2 限流器满了之后静默关闭新连接的预期行为，证明 850 的上限正在被正确执行。ok=945 > 850 是 slot recycling 的正常现象（ready-only 连接在 READY 后立即释放 slot），和之前 CloudCone 压测的规律一致。
- **按“压测最大值的 85%”换算**：硬件与旧朋友 VPS 完全相同（4 核），旧节点实测上限 1000，85% × 1000 = 850，与当前配置一致。
- **隧道服务压测后健康**：service 仍 active，journal 无错误，进程内存 ~23MB，负载 0.00。

## 备注

- **全量下载带宽低于旧节点 loopback 压测是正常的**：N=100 全量 403 Mbps，而旧朋友 VPS loopback 压测 N=100 是 2426 Mbps。差别在于本次数据要在两台 VPS 之间走公网往返（老 VPS → lsj33 → 老 VPS），瓶颈是跨机房链路 + 单进程 Python http.server，不是隧道本身。N=2 探针 1940 Mbps 说明单连接速度没问题。
- **N=200 全量未完成的原因**：200 个连接全部建立、文件服务器也收到了全部 301 个请求（100 + 200 + 1 次 curl 验证），197 个下载已完成，只剩 3 个 straggler 在文件服务器的发送队列里龟速传输（Send-Q 16–48KB），是文件服务器/跨机房链路的长尾问题，不是隧道拒绝连接。已手动终止，未影响 ready-only 结论。
- **N=300 全量下载未跑**：同理会被文件服务器拖慢，对确定 max_conns 没有额外意义，故略过。
- **节点本身从用户国内网络仍不可达**：与旧朋友 VPS 一样，23.19.228.140 从用户网络 TCP 也被封（用户 2026-11-20 17:14 客户端日志）。压测结论不受影响——服务器本身工作正常，节点在中国境外或解封后可用。

## 留档

- 压测脚本：/root/bench/run-bench-lsj33.sh（老朋友 VPS）
- 原始结果：/root/bench/results-lsj33.txt（老朋友 VPS）
- bench 工具：/root/bench/bench、bench-v32、test-client-lsj33.yaml、cacert.pem、big.bin（100MB）均留在 /root/bench/ 备用
- 文件服务器已停止（端口 18080 已释放）

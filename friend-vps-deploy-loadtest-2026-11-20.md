# 朋友 VPS 隧道部署 + 压测结果（2026-11-20）

## 部署

- 节点：朋友 VPS 23.82.125.243（4 核 / ~6GB / 99GB，Ubuntu 24.04）
- 域名：sanfo.655343.xyz（A 记录 → 23.82.125.243，用户 2026-11-20 11:31 提供）
- 端口：TCP 8443（已确认空闲；443 s-ui、80 下载站、8080 商城均未动）
- 服务端：tunnel-go v2.3（commit 10499bb，与 CloudCone 同一版本，8,496,024 B）
- 配置：/opt/tunnel/config.yaml（600），key_id `main`（新 PSK，与 v3.2/v3.3 客户端包里 friend-vps 节点同一把）
- 证书：Let's Encrypt ECDSA P-256，/etc/letsencrypt/live/sanfo.655343.xyz/，有效期 2026-11-20 → 2027-02-18，certbot 自动续期已配好
- 拿证书方式：certbot --webroot（走 80 端口 Nginx 下载站 webroot /var/www/download-site），**没有停 s-ui**
  - 注意：下载站 Nginx 有 `location ~ /\. { deny all; }`，会挡 ACME 挑战。已在 download-site 配置里加了 `location ^~ /.well-known/acme-challenge/`（优先于正则），并把误放进 sites-enabled 的 download-site.bak 移走（重复 server 块导致配置冲突）。验证：挑战文件返回 200，下载站仍 200，隐藏文件仍 403。
- Decoy：/opt/tunnel/files/（3 个文件，共 ~13GB，与 CloudCone 同名同大小）
  - ubuntu-22.04.5-desktop-amd64.iso（4,762,707,968 B，从 releases.ubuntu.com 下载）
  - encrypted-backup-2026-11.img（3,221,225,472 B，fallocate）
  - encrypted-backup-2026-11-b.img（5,368,709,120 B，fallocate）
  - 模板 /opt/tunnel/decoy.html（与服务端仓库一致，动态列出 files_dir）
- systemd：tunnel 服务，CPUQuota=300%（4 核机器，留 1 核给其他服务；CloudCone 1 核用的是 85%）
- 验证：服务 active；decoy 200；SOCKS5 与 HTTP 出口 IP 都是 23.82.125.243；下载站 80 与商城 8080 仍 200；s-ui/sing-box 进程正常（443 是 Reality，普通 curl 返回 000 是预期行为，未动过）

## 压测（bench 从朋友 VPS 本机跑，loopback，目标 0.0.0.0:18080 + 公网 IP）

说明：第一轮用的默认 max_conns=42（配置里未设置），N=85/N=150 都卡在 ok=42——那是默认值在限流，不是服务端真实能力。之后把上限临时调高重新测，才测到真实能力。

### 第一轮（max_conns 默认 42）
- N=2：READY ok=2，下载 ok=2，1482.28 Mbps
- N=85 完整下载：READY ok=42 fail=43，下载 ok=42，1691.83 Mbps
- N=150 完整下载：READY ok=42 fail=108，下载 ok=42，1843.02 Mbps
- N=200 ready-only：ok=108 fail=92
- N=250 ready-only：ok=82 fail=168

### 第二轮（max_conns 临时 500）
- N=100 完整下载：READY ok=100，下载 ok=100，2426.00 Mbps（34.6s）
- N=200 完整下载：READY ok=200，下载 ok=200，2354.77 Mbps（1m11s）
- N=300 ready-only：ok=300 fail=0
- N=400 ready-only：ok=400 fail=0

### 第三轮（max_conns 临时 1000）
- N=500 ready-only：ok=500 fail=0（avg 1.14s）
- N=300 完整下载：READY ok=300，下载 ok=300，446.96 Mbps（9m23s）
  - 吞吐比 N=200 的 2354 Mbps 低很多：瓶颈在 Python http.server 文件服务（单进程扛 300 并发下载），不是隧道服务端（服务端 CPU 仅 ~32%，内存 ~21MB）
- N=700 ready-only：ok=700 fail=0（avg 6.04s）
- N=1000 ready-only：ok=1000 fail=0（avg 2.81s）

### 结论
- 服务端在 cap 1000 下 1000 并发 READY 全部成功，未测到上限。按“压测最大值的 85%”定 **max_conns: 850**，已写进配置并重启验证（active、decoy 200）。
- 服务端资源占用很低（压测时 CPU ~32%、内存 ~21MB），850 这个值留有余量。
- 压测工具：bench-v32 + test-client.yaml + cacert.pem + run-bench*.sh + results*.txt 留在朋友 VPS /root/bench/，下次还能用。

## 客户端 v3.3

- 客户端仓库 commit aeafad0，tag **v3.3**（已 push）
- 改动：config.example.yaml 里 friend-vps 示例 host 从占位符换成 sanfo.655343.xyz；其余代码与 v3.2（501308d）相同
- 三个包（client.yaml 里 friend-vps 节点 host 已是 sanfo.655343.xyz，key_id main；cloudcone 节点 key_id main2；默认 active_server 是 cloudcone）：
  - Windows：custom-tunnel-go-client-windows-v3.3.zip，6,811,468 B
  - Android：custom-tunnel-go-client-android-v3.3.zip，6,279,131 B
  - 浏览器：custom-tunnel-go-client-browser-v3.3.zip，6,884,877 B
  - 普通版（不带版本号）文件名已同步刷新
- 注意：Android 二进制沿用 v3.2 的（Termux 正确格式，PIE + /system/bin/linker64）；本机 Go 交叉编译出的 PIE 用的是 /lib/ld-linux-aarch64.so.1，在安卓上跑不了，所以没换。代码与 v3.2 相同，二进制等价。
- CloudCone 未动：服务 active，key_id main（旧，过渡保留）+ main2 都在，max_conns 85，decoy 200。旧 main PSK 的删除等用户确认已更新到 v3.2/v3.3 后再做（另一步，不在此次任务内）。

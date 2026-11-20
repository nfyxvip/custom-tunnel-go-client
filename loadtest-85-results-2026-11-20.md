# 隧道压测复测结果（2026-11-20，朋友 VPS 跑 bench）

## 背景
- 用户要求改到朋友的 VPS（23.82.125.243）跑 bench，因为 Edison 所在的虚拟机有沙箱限制，bench 进程老是被杀。
- 之前两次都没跑出数字：第一次（11-19 晚）被虚拟机重启打断；第二次（今早 07:50）N=85 开始跑了但进程被终止。
- 这次 bench 在朋友 VPS 上跑，服务端仍在 CloudCone（103.232.95.47:8443，v2.3），下载目标是 CloudCone 上的文件服务（0.0.0.0:18080，/big.bin 100MB）。
- 注意：这次是跨公网（朋友 VPS → CloudCone），吞吐会受两台 VPS 之间网络影响，不能直接跟之前 loopback 的峰值比。

## 实测数据（results.txt，朋友 VPS /root/bench/results.txt）

### N=2 探针（前台，08:55 CST）
- READY: ok=2 fail=0（min 76.7ms，avg 78.1ms，max 79.4ms）
- download: ok=2 fail=0，total_bytes=209,715,614，elapsed=2.60s，aggregate=646.49 Mbps

### N=85 完整下载（08:58:31 CST，后台 nohup）
- READY: ok=85 fail=0（min 250ms，avg 677ms，max 3.5s）
- download: ok=85 fail=0，total_bytes=8,912,913,595（≈8.5GB），elapsed=3m2.09s，aggregate=391.58 Mbps

### N=100 ready-only（09:01:33 CST）
- READY: ok=86 fail=14（min 264ms，avg 321ms，max 1.18s）
- first error: tls handshake: read tcp 23.82.125.243:48860->103.232.95.47:8443: read: connection reset by peer

### N=120 ready-only（09:01:34 CST）
- READY: ok=96 fail=24（min 88.7ms，avg 315ms，max 401ms）
- first error: tls handshake: EOF

## 服务端状态（压测后）
- 服务 active，decoy 200，配置没变（max_conns: 85、idle_timeout_sec: 300、allow_private_targets: false）
- tunnel-go：PID 38745，CPU 1.5%，RSS ~17MB，已运行 9h38m，无崩溃、无 OOM
- VPS 内存：207/969MB used
- Journal 里只有预期噪音：旧 v1 客户端（125.71.58.80）的 auth bad key_id length（正确静默拒绝），以及我两次 N=2 探针用 127.0.0.1 目标触发的 L-3 回环拦截（正确行为）
- 出口 IP 验证：SOCKS5 和 HTTP 代理出口都是 103.232.95.47

## 关键解读

### N=100/N=120 的 ok 数为什么超过 85？
ready-only 连接在拿到 READY 后立刻关闭，释放名额；同一波 burst 里后面的连接能抢到刚释放的名额（名额回收）。所以总 ok 数（86、96）会超过 85，这不代表上限失效。证据：
- N=85 完整下载：连接全程占着名额 3 分钟，无法回收，正好 85/85，说明上限就是 85。
- N=100 有 14 个失败、N=120 有 24 个失败，说明名额满时多余连接确实被拒绝了。
- 拒绝方式干净：connection reset by peer / tls handshake: EOF（服务端静默关闭），服务端没崩，已有连接不受影响。

### 吞吐对比（要如实说明差异）
- 这次跨公网 N=85：391.58 Mbps（85 并发、持续 3 分钟、共 8.5GB）
- 之前 loopback 峰值：475 Mbps @ N=20（CloudCone 本机 loopback，无公网 hop）
- 392 < 475 是预期的：这次多了朋友 VPS→CloudCone 的公网一跳，且 85 并发比 20 并发更吃 1 核 CPU。N=2 探针跑到 646 Mbps，说明链路本身不慢，瓶颈在 85 并发下 1 核服务端的加密/转发。
- 结论：85 并发下 ~392 Mbps  sustained，表现是好的。

## 结论
- max_conns: 85 这个值合理：85 并发全部成功、吞吐 ~392 Mbps，超限连接被干净拒绝，服务端稳定（内存 ~17MB）。不用调。
- 上限工作正常，扩容的前提条件（压测跑完）已经满足。

## 过程中发现的要点
- L-3 回环拦截会挡 bench：bench 目标不能用 127.0.0.1:18080（服务端会报 target address is private or loopback）。改成文件服务绑 0.0.0.0:18080、目标用公网 IP 103.232.95.47:18080 就通了。以后压测都用这个办法，不用改服务端配置。
- SSH 会话会被后台进程拖住：启动后台服务时要用 setsid + stdin 重定向到 /dev/null + stdout/stderr 重定向到文件，否则 SSH 不退出。pkill -f 的模式如果匹配到 SSH 命令本身会把自己杀掉——以后杀进程用 PID，别用 pkill -f  broad 模式。

## 清理情况
- CloudCone：文件服务已停，/tmp/big.bin 已删，18080 端口已关，隧道服务仍 active。
- 朋友 VPS：bench、client.yaml（600）、cacert.pem、tunnel-client-linux、run-bench.sh、results.txt 都留在 /root/bench/，下次压测还能用。隧道客户端已停。

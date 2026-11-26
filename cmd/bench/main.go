// 隧道容量压测工具（不进 GitHub 的日常使用之外，供本机/CloudCone 压测服务端用）。
// 用法：
//
//	bench -config client.yaml -n 50 -target 127.0.0.1:18080 -path /big.bin
//
// 对目标（通常是服务端本机起的静态文件服务）并发开 N 条隧道连接，
// 每条下载 path，统计：READY 成功数、建连耗时、总字节数、总耗时、聚合吞吐。
// 注意：它直接连隧道服务端（TLS+认证），不经过 SOCKS5/HTTP 代理层。
package main

import (
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"sort"
	"strconv"
	"sync"
	"time"

	"tunnel-client/tunnel"
)

func main() {
	log.SetFlags(log.LstdFlags)
	cfgPath := flag.String("config", "client.yaml", "path to client config file (YAML)")
	server := flag.String("server", "", "use this server from the servers list (overrides active_server in config)")
	n := flag.Int("n", 20, "concurrent tunnel connections")
	target := flag.String("target", "127.0.0.1:18080", "target host:port to fetch through the tunnel")
	path := flag.String("path", "/big.bin", "HTTP path to GET on target")
	readyOnly := flag.Bool("ready-only", false, "only test READY (no download)")
	flag.Parse()

	cfg, err := tunnel.LoadConfigWithServer(*cfgPath, *server)
	if err != nil {
		log.Fatalf("load config: %v", err)
	}
	// 压测只测指定节点：故障转移关掉，避免上限打满时悄悄切到另一个节点、
	// 把数字算到别人头上。
	cfg.SetFailover(false)
	host, portStr, err := net.SplitHostPort(*target)
	if err != nil {
		log.Fatalf("bad target: %v", err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		log.Fatalf("bad target port: %v", err)
	}

	fmt.Printf("bench: server %s (%s:%d), target %s, path %s, concurrency %d, ready-only=%v\n",
		cfg.ActiveServerName(), cfg.ServerHost, cfg.ServerPort, *target, *path, *n, *readyOnly)

	var mu sync.Mutex
	var readyTimes []time.Duration
	var totalBytes int64
	var readyOK, readyFail, dlOK, dlFail int
	var firstErr error

	start := time.Now()
	var wg sync.WaitGroup
	for i := 0; i < *n; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			t0 := time.Now()
			tun, err := tunnel.DialTunnel(cfg, host, port)
			rt := time.Since(t0)
			mu.Lock()
			if err != nil {
				readyFail++
				if firstErr == nil {
					firstErr = err
				}
				mu.Unlock()
				return
			}
			readyOK++
			readyTimes = append(readyTimes, rt)
			mu.Unlock()
			defer tun.Close()

			if *readyOnly {
				return
			}
			// 最小 HTTP/1.0 请求，服务端响应完即关闭连接，读到 EOF 为止
			req := fmt.Sprintf("GET %s HTTP/1.0\r\nHost: %s\r\n\r\n", *path, *target)
			if _, err := tunnel.WriteAll(tun, []byte(req)); err != nil {
				mu.Lock()
				dlFail++
				mu.Unlock()
				return
			}
			buf := make([]byte, 65536)
			var got int64
			for {
				m, err := tun.Read(buf)
				if m > 0 {
					got += int64(m)
				}
				if err != nil {
					break
				}
			}
			mu.Lock()
			if got > 0 {
				dlOK++
				totalBytes += got
			} else {
				dlFail++
			}
			mu.Unlock()
		}(i)
	}
	wg.Wait()
	elapsed := time.Since(start)

	sort.Slice(readyTimes, func(i, j int) bool { return readyTimes[i] < readyTimes[j] })
	var minRT, maxRT, avgRT time.Duration
	if len(readyTimes) > 0 {
		minRT = readyTimes[0]
		maxRT = readyTimes[len(readyTimes)-1]
		var sum time.Duration
		for _, d := range readyTimes {
			sum += d
		}
		avgRT = sum / time.Duration(len(readyTimes))
	}
	mbps := float64(totalBytes) * 8 / elapsed.Seconds() / 1e6
	fmt.Printf("READY: ok=%d fail=%d (min=%v avg=%v max=%v)\n", readyOK, readyFail, minRT, avgRT, maxRT)
	if !*readyOnly {
		fmt.Printf("download: ok=%d fail=%d total_bytes=%d elapsed=%v aggregate=%.2f Mbps\n",
			dlOK, dlFail, totalBytes, elapsed, mbps)
	}
	if firstErr != nil {
		fmt.Fprintf(os.Stderr, "first error: %v\n", firstErr)
	}
	_ = io.Discard
}

// 自定义加密隧道 - Go 客户端：版本与协议常量（v4.37 集中定义）。
//
// 发布构建用 -ldflags 注入：
//
//	-X tunnel-client/tunnel.ClientVersion=v4.37
//	-X tunnel-client/tunnel.ClientCommit=<short>
//
// 不注入时用源码默认值 + Go VCS 戳。安卓内核版本（tunnel-mobile
// kernelVersion）与这里保持一致，release-check 脚本校验。
package tunnel

import (
	"log"
	"runtime/debug"
	"sync"
)

// ClientVersion 客户端版本号（与 git tag 一致）。
var ClientVersion = "v4.56-compat1"

// ClientCommit 构建 commit 短哈希（ldflags 注入，空=读 VCS 戳）。
var ClientCommit = ""

// 协议版本常量（与服务端 protocol.go 同名常量逐值一致）：
// proto 0=v2 单连接、3=v3 复用、4=v4 复用+AAD；
// 条带能力 caps 字符串 "stripe1" 即条带协议 v1；
// 半关闭能力 caps 字符串 "half1" 即半关闭协议 v1（half-close pilot）。
const (
	ProtoV2        = 0
	ProtoV3        = 3
	ProtoV4        = 4
	StripeCapV1    = "stripe1"
	HalfCloseCapV1 = "half1"
)

// VersionString 版本+commit（启动日志/控制台/握手 ver 共用）。
func VersionString() string {
	rev := ClientCommit
	if rev == "" {
		if bi, ok := debug.ReadBuildInfo(); ok {
			for _, kv := range bi.Settings {
				if kv.Key == "vcs.revision" && len(kv.Value) >= 7 {
					rev = kv.Value[:7]
				}
			}
		}
	}
	if rev == "" {
		return ClientVersion
	}
	return ClientVersion + "+" + rev
}

// sanitizePeerVer 清洗服务端自报版本串（日志注入防护，与服务端同口径）。
func sanitizePeerVer(v string) string {
	if len(v) > 32 {
		v = v[:32]
	}
	out := make([]byte, 0, len(v))
	for i := 0; i < len(v); i++ {
		c := v[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
			c == '.' || c == '+' || c == '_' || c == '-' {
			out = append(out, c)
		}
	}
	return string(out)
}

// peerVersionSeen 每节点已记录的服务端版本（握手日志去重：
// 池连接每条都握手，逐条打版本会刷屏；版本变化时再打一条）。
var peerVersionSeen sync.Map // server name -> version string

func notePeerVersion(server, peerVer string) {
	if peerVer == "" {
		return
	}
	if prev, ok := peerVersionSeen.Load(server); ok && prev == peerVer {
		return
	}
	peerVersionSeen.Store(server, peerVer)
	log.Printf("tunnel: server %s version %s (client %s)", server, peerVer, VersionString())
}

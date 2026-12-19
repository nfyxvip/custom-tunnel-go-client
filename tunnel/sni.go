package tunnel

// SNI 标签 + 对方合并配置兼容（sni-compat pilot）。
//
// 对方新线节点（home/sanfo-new）服务端 sni_auth=required：TLS
// 握手 SNI 必须带有效标签，否则连认证包都不解析、静默断开。
// 标签算法与对方 client/tunnel/sni.go + server/sni.go 逐字节一致
// （只读核对 nfyxvip/custom-tunnel-udp-workbuddy v1.21.2）：
//
//	SNI = <tag>.<key_id>.<base_domain>
//	tag = lower(base32(HMAC-SHA256(PSK[key_id], unix/300)))[:10]
//
// 窗口号 8 字节大端；服务端容忍前后各一窗（±300s 时钟偏差）。
// sni_tag 默认关：关时 SNI 就是节点 host，与正式版逐字节一致。
// 开时证书仍按真实 host 校验（tlsConfig 里 ServerName=标签 SNI、
// InsecureServerNameToVerify=host，InsecureSkipVerify 保持 false，
// 链+主机名由 uTLS 库正常校验，只是比对名字换成 host）。

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync/atomic"
	"time"
)

const (
	sniTagWindowSec = 300
	sniTagLen       = 10
)

// sniTag 计算某时刻所属时间窗的标签（与对方算法逐字节一致）。
func sniTag(psk []byte, unix int64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(unix/sniTagWindowSec))
	mac := hmac.New(sha256.New, psk)
	mac.Write(msg[:])
	enc := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(mac.Sum(nil))
	return strings.ToLower(enc[:sniTagLen])
}

// buildSNI 拼带标签的 SNI：<tag>.<key_id>.<base>。
// key_id 必须是单个 DNS 标签，否则对方服务端切分取错段。
func buildSNI(base, keyID string, psk []byte, now time.Time) (string, error) {
	base = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(base), "."))
	if base == "" {
		return "", errors.New("sni_tag: server host is empty")
	}
	keyID = strings.ToLower(strings.TrimSpace(keyID))
	if keyID == "" {
		keyID = "main"
	}
	if strings.Contains(keyID, ".") {
		return "", errors.New("sni_tag: key_id must be a single DNS label (no dots)")
	}
	if len(psk) == 0 {
		return "", errors.New("sni_tag: psk is empty")
	}
	return sniTag(psk, now.Unix()) + "." + keyID + "." + base, nil
}

// SNITagEnabled 顶层全局开关是否开。默认关。
func (c *Config) SNITagEnabled() bool {
	return c != nil && c.SNITag != nil && *c.SNITag
}

// Proto3Mode proto=3 手动开关是否开（split1，与 SNI 标签开关
// 独立）：开 = 认证 proto=3 + 不发我方 caps + v3 无 AAD 帧
// （对方 mux v3.2 期望，也可用于我方节点流头加密更隐蔽）；
// 关 = proto=4 + caps，与正式版一致。SNI 是否带标签由
// SNITagEnabledFor 独立决定，四组合：都关=真实SNI+proto4、
// 都开=标签+proto3（对方节点）、只开 proto3=真实SNI+proto3、
// 只开标签=标签+proto4。
func (c *Config) Proto3Mode() bool {
	return c != nil && atomic.LoadInt32(&c.proto3Override) == 2
}

// CompatMode 兼容旧名（compat1 单开关语义）：等价 Proto3Mode。
func (c *Config) CompatMode() bool { return c.Proto3Mode() }

// SetSNITagOverride 设置运行时 SNI 标签手动开关（split1 起只管
// SNI，不再绑 proto）：开=新拨号发标签 SNI，关=真实 host。
// 开关是最终决定权，配置 sni_tag（全局/节点级）被忽略。
// 新拨号立即生效，已建连接不强制断；切换清全部池 v2only。
func (c *Config) SetSNITagOverride(on bool) {
	if on {
		atomic.StoreInt32(&c.sniTagOverride, 2)
	} else {
		atomic.StoreInt32(&c.sniTagOverride, 1)
	}
	c.clearAllV2Only("sni tag switch toggled")
}

// SetProto3Override 设置运行时 proto=3 手动开关（split1）：
// 开=认证 proto=3 不发 caps，关=proto=4。独立于 SNI 标签开关。
// 新拨号立即生效，已建连接不强制断；切换清全部池 v2only。
func (c *Config) SetProto3Override(on bool) {
	if on {
		atomic.StoreInt32(&c.proto3Override, 2)
	} else {
		atomic.StoreInt32(&c.proto3Override, 1)
	}
	c.clearAllV2Only("proto3 switch toggled")
}

// ClearSNITagOverride 撤销 SNI 手动开关，回到按配置解析。
func (c *Config) ClearSNITagOverride() {
	atomic.StoreInt32(&c.sniTagOverride, 0)
}

// ClearProto3Override 撤销 proto=3 手动开关，回到 proto=4。
func (c *Config) ClearProto3Override() {
	atomic.StoreInt32(&c.proto3Override, 0)
}

// SNITagEnabledFor 本节点是否把认证标签放进 SNI（snin1 节点级）。
// 解析顺序：
//  0. 运行时手动开关已设 → 开关说了算（见 SetSNITagOverride）；
//  1. 节点显式设了 sni_tag（true/false）→ 用节点值，覆盖全局；
//  2. 任一节点显式 true（显式标记模式）→ 未设节点默认不发。
//     合并配置顶层 sni_tag:true 不用删，只在 home/sanfo-new
//     两节点各加一行 sni_tag: true，我方节点即回到真实 host；
//  3. 否则未设节点跟随顶层全局（sni1 旧行为：全局开全发、
//     全局关/未设全不发，正式配置无此字段与正式版逐字节一致）。
//
// 只设节点 false 不触发标记模式：全局开时其余未设节点仍发，
// false 只是单节点豁免，符合「覆盖」直觉。
func (c *Config) SNITagEnabledFor(s *Server) bool {
	if c != nil {
		switch atomic.LoadInt32(&c.sniTagOverride) {
		case 2:
			return true
		case 1:
			return false
		}
	}
	if s != nil && s.SNITag != nil {
		return *s.SNITag
	}
	if c == nil {
		return false
	}
	for i := range c.Servers {
		if c.Servers[i].SNITag != nil && *c.Servers[i].SNITag {
			return false
		}
	}
	return c.SNITagEnabled()
}

// sniTaggedNodeNames 返回实际发标签的节点名（日志用，空=全不发）。
func (c *Config) sniTaggedNodeNames() []string {
	var names []string
	for i := range c.Servers {
		if c.SNITagEnabledFor(&c.Servers[i]) {
			names = append(names, c.Servers[i].Name)
		}
	}
	return names
}

// sniName 返回本次连接该用的 SNI。关时节点 host（旧行为）；
// 开时现算标签（每 300 秒变，不能缓存）。
func (c *Config) sniName(s *Server) (string, error) {
	if !c.SNITagEnabledFor(s) {
		return s.Host, nil
	}
	return buildSNI(s.Host, s.KeyID, s.psk, time.Now())
}

// normalizeTransport 校验并归一 transport 兼容字段（顶层+节点级）。
// auto/tcp/空 = 我方 TCP mux；udp 我方不支持——警告并回落 tcp
// （合并配置可导入、我方节点可用，但日志明说）；其他值报错。
func (c *Config) normalizeTransport() error {
	norm := func(where, v string) (string, error) {
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "", "auto", "tcp":
			return strings.ToLower(strings.TrimSpace(v)), nil
		case "udp":
			log.Printf("WARNING: %s transport=udp not supported by this client, falling back to tcp mux", where)
			return "tcp", nil
		default:
			return "", fmt.Errorf("%s transport must be auto, tcp or udp", where)
		}
	}
	var err error
	if c.Transport, err = norm("config", c.Transport); err != nil {
		return err
	}
	for i := range c.Servers {
		if c.Servers[i].Transport, err = norm("server "+c.Servers[i].Name, c.Servers[i].Transport); err != nil {
			return err
		}
	}
	return nil
}

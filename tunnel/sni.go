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

// SNITagEnabled 是否把认证标签放进 SNI。默认关。
func (c *Config) SNITagEnabled() bool {
	return c != nil && c.SNITag != nil && *c.SNITag
}

// sniName 返回本次连接该用的 SNI。关时节点 host（旧行为）；
// 开时现算标签（每 300 秒变，不能缓存）。
func (c *Config) sniName(s *Server) (string, error) {
	if !c.SNITagEnabled() {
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

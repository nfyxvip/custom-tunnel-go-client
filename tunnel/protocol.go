// 自定义加密隧道 - Go 客户端：协议层（v2/v3/v4）
// 与服务端 ~/workspace/custom-tunnel-go/protocol.go 逐字节一致。
// v2 与 v1 不兼容：v2 客户端连不上 v1 服务端。
//
//	认证包: [u16 BE 总长][u8 key_id 长度][key_id][16B salt][24B nonce][密文]
//	        总长 = 1 + len(key_id) + 16 + 24 + len(密文)
//	        密文 JSON = {"t":"auth","ts":...,"host":"...","port":...,"ecdh":"<base64 客户端 X25519 临时公钥>","proto":4}
//	        认证密钥 = HKDF-SHA256(PSK, salt, info "tunnel-auth-v2")，32 字节
//	        加密 = XChaCha20-Poly1305（24 字节 nonce，无附加数据）
//	前向保密：客户端每次连接随机生成一对 X25519 临时密钥；服务端在 READY 帧里
//	        回自己的临时公钥（认证密钥加密，JSON {"t":"ready","ecdh":"..."}）；
//	        会话密钥 = HKDF-SHA256(共享秘密||PSK, salt, info "tunnel-c2s-v2"/"tunnel-s2c-v2")。
//	        临时私钥在派生完会话密钥后即丢弃。
//	数据帧: [u16 BE 长度][24 字节 nonce][密文]
//	        明文 = [u16 填充长度][0-255 字节随机填充][载荷]，用 v2 会话密钥加密。
//	目标连不上时服务端回载荷为 "ERROR" 的帧（认证密钥加密）。
//
//	协议 v4（M-18/L-1）：仅 proto 4 用 AAD（附加认证数据）。
//	  认证 JSON 发 "proto":4。READY 回 "proto":4 → v4 模式；回 3 → v3 无 AAD；
//	  不带 proto → v2 单连接模式（旧服务端，无 AAD）。
//	  mux 帧：[u16 totalLen][24B nonce][5B 流头（明文）][密文]，
//	    totalLen = 24+5+len(密文)；明文 = [u16 padLen][padding][body]
//	    （body 里不再含流头）；AAD = 这 5 字节流头。
//	    取舍：proto 4 下 5 字节流头在密文外明文传输（类型+流 ID 可见），
//	    这是用流头做 AAD 的代价——流头不再保密，但任何改写都会导致
//	    解密失败只丢弃该帧（坏帧降级，连续超限才断连接）。
//	  v2 单连接帧：[u16 totalLen][24B nonce][密文]，
//	    AAD = 2 字节大端 totalLen（帧头那两个字节）；解密失败只丢弃该帧。
//	  proto 3/v2 不用 AAD，行为与原来完全一致。
//	会话密钥派生不变（同一批 HKDF info 字符串）。
package tunnel

import (
	"bytes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"runtime"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
)

const (
	AuthWindowSec = 120   // 认证时间戳允许偏差（秒），与服务端一致
	MaxFrameLen   = 65535 // 数据帧最大长度（u16）
	minFrameLen   = 24 + 16 + 2
	RelayChunk    = 16000 // 转发时单帧最大载荷（Batch 4：32KB→16000，与服务端下行 downlinkChunk 同口径，整帧落在一个 TLS 记录内；帧长只是发送端分块，u16 长度头不变，旧服务端照常接收）
)

// zeroBytes 把字节切片清零（审计 v3 CRY-1：密钥材料用完即清，
// 与服务端 protocol.go 的 zeroBytes 一致）。
func zeroBytes(b []byte) {
	clear(b)
	// KeepAlive 保证 clear 不被当作死存储优化掉：清零后 b 仍被
	// 视为存活到此点，编译器不能省略上面的写。
	runtime.KeepAlive(b)
}

// hmacSHA256 手写 HMAC-SHA256（key-zero pilot）：crypto/hmac 内部
// ipad/opad 副本不对外暴露、清不掉；这里 pad 缓冲由自己持有、
// 用完即清，sha256 状态用 Reset 复位。输出与 crypto/hmac 一致。
func hmacSHA256(key []byte, parts ...[]byte) []byte {
	var keyBlock [sha256.BlockSize]byte
	if len(key) > sha256.BlockSize {
		sum := sha256.Sum256(key)
		copy(keyBlock[:], sum[:])
		zeroBytes(sum[:])
	} else {
		copy(keyBlock[:], key)
	}
	defer zeroBytes(keyBlock[:])
	var pad [sha256.BlockSize]byte
	defer zeroBytes(pad[:])
	for i := range pad {
		pad[i] = keyBlock[i] ^ 0x36
	}
	inner := sha256.New()
	inner.Write(pad[:])
	for _, p := range parts {
		inner.Write(p)
	}
	innerSum := inner.Sum(nil)
	inner.Reset()
	defer zeroBytes(innerSum)
	for i := range pad {
		pad[i] = keyBlock[i] ^ 0x5c
	}
	outer := sha256.New()
	outer.Write(pad[:])
	outer.Write(innerSum)
	out := outer.Sum(nil)
	outer.Reset()
	return out
}

// hkdfSHA256 手写 HKDF-SHA256（RFC 5869，key-zero pilot）：
// x/crypto/hkdf 的 reader 内部持有 PRK 副本且不暴露、清不掉；
// 这里 PRK 与每块 T 都由自己持有、用完即清。输出与
// hkdf.New(sha256.New, ikm, salt, info) 逐字节一致（单测对照）。
func hkdfSHA256(ikm, salt, info []byte, outLen int) []byte {
	if len(salt) == 0 {
		salt = make([]byte, sha256.Size)
		defer zeroBytes(salt)
	}
	prk := hmacSHA256(salt, ikm)
	defer zeroBytes(prk)
	out := make([]byte, 0, outLen)
	var t []byte
	for counter := byte(1); len(out) < outLen; counter++ {
		next := hmacSHA256(prk, t, info, []byte{counter})
		zeroBytes(t)
		t = next
		out = append(out, t...)
	}
	zeroBytes(t)
	return out[:outLen]
}

// deriveAuthKey 认证密钥：HKDF-SHA256，IKM=PSK，salt=每连接随机 16 字节，info "tunnel-auth-v2"。
func deriveAuthKey(psk, salt []byte) []byte {
	return hkdfSHA256(psk, salt, []byte("tunnel-auth-v2"), 32)
}

// deriveSessionKeys 会话密钥：HKDF-SHA256，IKM=共享秘密||PSK，salt=认证帧里的 salt，
// info 分别为 tunnel-c2s-v2 / tunnel-s2c-v2。
func deriveSessionKeys(shared, psk, salt []byte) (c2s, s2c []byte) {
	ikm := make([]byte, 0, len(shared)+len(psk))
	ikm = append(ikm, shared...)
	ikm = append(ikm, psk...)
	// CRY-1：ikm 是共享秘密与 PSK 的拼接副本，用完即清。
	defer zeroBytes(ikm)
	c2s = hkdfSHA256(ikm, salt, []byte("tunnel-c2s-v2"), 32)
	s2c = hkdfSHA256(ikm, salt, []byte("tunnel-s2c-v2"), 32)
	return c2s, s2c
}

// generateECDHKeypair 生成一对 X25519 临时密钥，返回私钥字节和
// 公钥字节（各 32 字节）。key-zero pilot：私钥以 []byte 持有
// （crypto/ecdh 的 PrivateKey 不暴露可清零字节），ecdhShared
// 用完即清；线上的公钥/共享秘密与 crypto/ecdh 逐字节一致。
func generateECDHKeypair() (priv, pub []byte, err error) {
	priv = make([]byte, curve25519.ScalarSize)
	if _, err := rand.Read(priv); err != nil {
		zeroBytes(priv)
		return nil, nil, err
	}
	pub, err = curve25519.X25519(priv, curve25519.Basepoint)
	if err != nil {
		zeroBytes(priv)
		return nil, nil, err
	}
	return priv, pub, nil
}

// ecdhShared 用己方私钥字节和对方公钥字节算共享秘密（32 字节）。
// 私钥被本函数消费：无论成败都清零，调用方不得再用。
// 对方公钥为低阶点时 curve25519.X25519 返回错误（与
// crypto/ecdh 一致），不产生全零共享秘密。
func ecdhShared(priv, pubBytes []byte) ([]byte, error) {
	defer zeroBytes(priv)
	if len(pubBytes) != curve25519.PointSize {
		return nil, errors.New("ecdh: bad public key length")
	}
	return curve25519.X25519(priv, pubBytes)
}

func aeadEncrypt(key, plaintext []byte) (nonce, ct []byte, err error) {
	return aeadEncryptAAD(key, plaintext, nil)
}

// aeadEncryptAAD XChaCha20-Poly1305 加密，aad 为附加认证数据（v4 用，v3/v2 传 nil）。
func aeadEncryptAAD(key, plaintext, aad []byte) (nonce, ct []byte, err error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, nil, err
	}
	nonce = make([]byte, chacha20poly1305.NonceSizeX) // 24 字节
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, err
	}
	ct = aead.Seal(nil, nonce, plaintext, aad)
	return nonce, ct, nil
}

func aeadDecrypt(key, nonce, ct []byte) ([]byte, error) {
	return aeadDecryptAAD(key, nonce, ct, nil)
}

// aeadDecryptAAD XChaCha20-Poly1305 解密，aad 须与加密时一致，否则失败。
func aeadDecryptAAD(key, nonce, ct, aad []byte) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	return aead.Open(nil, nonce, ct, aad)
}

type authData struct {
	T     string `json:"t"`
	Ts    int64  `json:"ts"`
	Host  string `json:"host"`
	Port  int    `json:"port"`
	ECDH  string `json:"ecdh"`            // base64 编码的客户端 X25519 临时公钥（32 字节）
	Proto int    `json:"proto,omitempty"` // 协议版本：v4 发 4，v3 发 3（复用模式）；v2 不发
	// 能力协商：proto 4 复用连接恒声明 caps 含 "half1"（半关闭
	// pilot）；条带池组连接另加 "stripe1" + sg（池组 ID，base64
	// 16 字节，Batch C）。旧服务端忽略未知字段、READY 不回 caps，
	// 客户端据此降级：永不发条带帧、永不发 HalfClose 帧。
	Caps []string `json:"caps,omitempty"`
	SG   string   `json:"sg,omitempty"`
	// Ver 客户端版本串（v4.34，可选）：仅供服务端日志排障。
	Ver string `json:"ver,omitempty"`
}

type readyData struct {
	T     string `json:"t"`
	ECDH  string `json:"ecdh"`            // base64 编码的服务端 X25519 临时公钥（32 字节）
	Proto int    `json:"proto,omitempty"` // 服务端支持的协议版本：v4 发 4，v3 发 3，v2 不发
	// M-17：v4 服务端回显认证时的 salt（base64）与 key_id，供客户端校验绑定。
	Salt  string `json:"salt,omitempty"` // base64 编码的 16 字节 salt
	KeyID string `json:"key_id,omitempty"`
	// 新服务端回授的能力（旧服务端不带）：caps 含 "stripe1"
	// 为条带回授（Batch C，另带 sw/swin/swin_up），含 "half1"
	// 为半关闭回授（half-close pilot）。
	Caps   []string `json:"caps,omitempty"`
	SW     int      `json:"sw,omitempty"`
	SWin   int      `json:"swin,omitempty"`
	SWinUp int      `json:"swin_up,omitempty"`
	// Ver 服务端版本串（v4.34，可选）：日志/控制台展示。
	Ver string `json:"ver,omitempty"`
}

// stripeGrant READY 回授的条带参数（已校验范围）。
type stripeGrant struct {
	maxWidth int
	downWin  int
	upWin    int
}

// ParseReady 解析 READY 帧的明文（认证密钥解密后的 JSON），
// 返回服务端临时公钥字节、服务端支持的协议版本（v2 服务端为 0）、
// 服务端回显的 salt（无回显时为 nil）与 key_id。
// L-2：proto 只接受 absent/0、3、4，其余直接失败。
func ParseReady(payload []byte) (sPub []byte, proto int, salt []byte, keyID string, err error) {
	sPub, proto, salt, keyID, _, err = parseReadyFull(payload)
	return
}

// parseReadyFull 同 ParseReady，另返回条带回授（无 caps 或参数畸形时
// grant=nil，按未授予降级，不报错——旧服务端 READY 本就不带）。
func parseReadyFull(payload []byte) (sPub []byte, proto int, salt []byte, keyID string, grant *stripeGrant, err error) {
	sPub, proto, salt, keyID, grant, _, _, err = parseReadyFullVer(payload)
	return
}

// parseReadyFullVer 同 parseReadyFull，另返回半关闭回授（READY caps
// 含 "half1" 且 proto=4 才为 true，旧服务端不带即 false）与服务端
// 自报版本（清洗后）。
func parseReadyFullVer(payload []byte) (sPub []byte, proto int, salt []byte, keyID string, grant *stripeGrant, halfCap bool, peerVer string, err error) {
	var r readyData
	if err := json.Unmarshal(payload, &r); err != nil {
		return nil, 0, nil, "", nil, false, "", errors.New("ready bad json")
	}
	if r.T != "ready" {
		return nil, 0, nil, "", nil, false, "", errors.New("ready bad type")
	}
	sPub, err = base64.StdEncoding.DecodeString(r.ECDH)
	if err != nil || len(sPub) != 32 {
		return nil, 0, nil, "", nil, false, "", errors.New("ready bad ecdh")
	}
	switch r.Proto {
	case 0, 3, 4:
		// 合法取值
	default:
		return nil, 0, nil, "", nil, false, "", errors.New("ready bad proto")
	}
	if r.Salt != "" {
		salt, err = base64.StdEncoding.DecodeString(r.Salt)
		if err != nil || len(salt) != 16 {
			return nil, 0, nil, "", nil, false, "", errors.New("ready bad salt")
		}
	}
	for _, c := range r.Caps {
		if c == HalfCloseCapV1 && r.Proto == ProtoV4 {
			halfCap = true
		}
		if c == StripeCapV1 && r.Proto == ProtoV4 &&
			r.SW >= 2 && r.SW <= 8 &&
			r.SWin >= 512<<10 && r.SWin <= 16<<20 &&
			r.SWinUp >= 512<<10 && r.SWinUp <= 16<<20 {
			grant = &stripeGrant{maxWidth: r.SW, downWin: r.SWin, upWin: r.SWinUp}
		}
	}
	return sPub, r.Proto, salt, r.KeyID, grant, halfCap, sanitizePeerVer(r.Ver), nil
}

// validateReadyBinding 校验 READY 回显的 salt 与 key_id 是否与发送的认证一致（M-17）：
//   - proto 4：两者缺失或不一致就失败连接；
//   - proto 3：有就校验、没有就接受（兼容旧服务端）；
//   - v2（proto 0）：忽略。
func validateReadyBinding(proto int, readySalt []byte, readyKeyID, sentKeyID string, sentSalt []byte) error {
	if proto == 0 {
		return nil
	}
	if proto == 4 {
		if len(readySalt) != 16 {
			return errors.New("ready missing salt")
		}
		if readyKeyID == "" {
			return errors.New("ready missing key_id")
		}
	}
	if len(readySalt) > 0 && !bytes.Equal(readySalt, sentSalt) {
		return errors.New("ready salt mismatch")
	}
	if readyKeyID != "" && readyKeyID != sentKeyID {
		return errors.New("ready key_id mismatch")
	}
	return nil
}

// BuildAuthPacket 构造 v2/v3/v4 认证包。proto=4 时认证帧里带 proto:4（v4 协商）；
// proto=3 时认证帧里带 proto 字段并允许 host/port 为空（目标改由 v3 OPEN 帧携带）；
// proto=0 时与 v2 完全相同。
// 返回：完整包体（[u16 总长][u8 key_id 长度][key_id][salt][nonce][密文]）、
// 认证密钥、客户端临时私钥（DialTunnel 收到 READY 后用它派生会话密钥，然后丢弃）、salt。
func BuildAuthPacket(psk []byte, keyID, host string, port, proto int) (packet, authKey []byte, cPriv []byte, salt []byte, err error) {
	return buildAuthPacketCaps(psk, keyID, host, port, proto, "")
}

// buildAuthPacketCaps 同 BuildAuthPacket：proto=4 时认证 JSON 里恒
// 声明 caps=["half1"]（半关闭 pilot）；stripeGroup 非空（base64 16
// 字节池组 ID）时另加 "stripe1"+sg。proto!=4 不声明任何 caps。
func buildAuthPacketCaps(psk []byte, keyID, host string, port, proto int, stripeGroup string) (packet, authKey []byte, cPriv []byte, salt []byte, err error) {
	if len(keyID) < 1 || len(keyID) > 64 {
		return nil, nil, nil, nil, errors.New("key_id length must be 1-64")
	}
	cPriv, cPub, err := generateECDHKeypair()
	if err != nil {
		return nil, nil, nil, nil, err
	}
	// key-zero pilot：失败路径清掉已生成的私钥/salt/authKey，
	// 不把密钥材料留在丢弃的切片里。成功时所有权移交调用方。
	fail := func(err error) ([]byte, []byte, []byte, []byte, error) {
		zeroBytes(cPriv)
		zeroBytes(salt)
		zeroBytes(authKey)
		return nil, nil, nil, nil, err
	}
	salt = make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return fail(err)
	}
	authKey = deriveAuthKey(psk, salt)
	a := authData{T: "auth", Ts: time.Now().Unix(), Host: host, Port: port, ECDH: base64.StdEncoding.EncodeToString(cPub), Proto: proto, Ver: VersionString()}
	if proto == 4 {
		a.Caps = []string{HalfCloseCapV1}
		if stripeGroup != "" {
			a.Caps = append(a.Caps, StripeCapV1)
			a.SG = stripeGroup
		}
	}
	pt, err := json.Marshal(a)
	if err != nil {
		return fail(err)
	}
	defer zeroBytes(pt) // 认证明文用完即清（含目标与临时公钥）
	nonce, ct, err := aeadEncrypt(authKey, pt)
	if err != nil {
		return fail(err)
	}
	body := make([]byte, 0, 1+len(keyID)+16+24+len(ct))
	body = append(body, byte(len(keyID)))
	body = append(body, []byte(keyID)...)
	body = append(body, salt...)
	body = append(body, nonce...)
	body = append(body, ct...)
	out := make([]byte, 2, 2+len(body))
	binary.BigEndian.PutUint16(out, uint16(len(body)))
	out = append(out, body...)
	return out, authKey, cPriv, salt, nil
}

// buildPaddedPlaintext 把载荷包成带随机填充的明文：[u16 填充长度][0-255 字节随机填充][载荷]。
// Batch 4 后热路径走 frameCodec.buildFrame 单缓冲原地构建，本函数只留给
// 兼容/测试路径；随机填充与 nonce 合并为一次 rand.Read（见 buildFrame）。
func buildPaddedPlaintext(payload []byte) ([]byte, error) {
	var rnd [3 + 1024]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return nil, err
	}
	padLen := paddingLen(len(payload), rnd[:])
	pt := make([]byte, 0, 2+padLen+len(payload))
	var tmp [2]byte
	binary.BigEndian.PutUint16(tmp[:], uint16(padLen))
	pt = append(pt, tmp[:]...)
	pt = append(pt, rnd[3:3+padLen]...)
	pt = append(pt, payload...)
	return pt, nil
}

// stealth-padding pilot: bucket padding for small frames, minimal for bulk.
// Wire format unchanged: padLen is u16 and baseline unpad accepts any padLen
// that fits the frame, so old peers decode padded frames without negotiation.
var paddingEnabled atomic.Bool

func SetPaddingEnabled(v bool) { paddingEnabled.Store(v) }
func PaddingEnabled() bool     { return paddingEnabled.Load() }
func paddingLen(bodyLen int, rnd []byte) int {
	if !paddingEnabled.Load() {
		return int(rnd[0])
	}
	pick := func(buckets []int) int {
		var cand []int
		for _, b := range buckets {
			if b > bodyLen {
				cand = append(cand, b)
			}
		}
		if len(cand) == 0 {
			return int(rnd[0]) % 64
		}
		target := cand[int(rnd[1])%len(cand)]
		// jitter inside bucket gap so exact sizes are not a new fingerprint
		pad := target - bodyLen
		if pad > 32 {
			pad -= int(rnd[2]) % 32
		}
		if pad < 0 {
			pad = 0
		}
		if pad > 1024 {
			pad = 1024
		}
		return pad
	}
	switch {
	case bodyLen <= 256:
		return pick([]int{256, 384, 512})
	case bodyLen <= 1024:
		return pick([]int{1024, 1280, 1536})
	case bodyLen <= 4096:
		return int(rnd[0]) // baseline 0-255
	default:
		return int(rnd[0]) % 64 // bulk: avg 31.5 vs baseline 127.5
	}
}

// unpadPlaintext 去掉填充，返回载荷。
func unpadPlaintext(pt []byte) ([]byte, error) {
	if len(pt) < 2 {
		return nil, errors.New("frame too short")
	}
	padLen := int(binary.BigEndian.Uint16(pt[:2]))
	if 2+padLen > len(pt) {
		return nil, errors.New("bad pad length")
	}
	return pt[2+padLen:], nil
}

// frameCodec 一条会话密钥的帧编解码器（Batch 4 性能）：AEAD 对象只建一次
// 并缓存（旧实现每帧 chacha20poly1305.NewX + 密钥拷贝），帧构建单缓冲
// 原地加密、nonce+填充长度+填充一次 rand.Read 取齐。线格式与旧实现
// 逐字节同构（随机填充长度分布不变），新旧端互通。
// 并发安全：AEAD 的 Seal/Open 本身并发安全；codec 被 Close 摘除后
// 在途帧仍持有引用、正常完成，不与清零竞态（见 TunnelConn.Close）。
type frameCodec struct {
	aead cipher.AEAD
}

func newFrameCodec(key []byte) (*frameCodec, error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	return &frameCodec{aead: aead}, nil
}

// aadKind 帧构建时 AAD 的取法。
type aadKind int

const (
	aadNone        aadKind = iota // v2/v3：无 AAD
	aadFrameLen                   // v4 单连接：AAD = 2 字节 totalLen
	aadOuterHeader                // v4 复用：AAD = 5 字节明文流头
)

// buildFrame 单缓冲构建一帧：[u16 totalLen][24B nonce][outerHeader][密文]，
// 明文 = [u16 padLen][padding][innerPrefix][body]，原地 Seal 进同一缓冲。
// outerHeader 为 v4 复用帧的明文流头（其余帧 nil）；innerPrefix 为 v3
// 复用帧在明文内的流头（其余帧 nil）。M-5：帧长 ≤65535 校验在分配前做
// （按实际 padLen 算，超了返回错误，不静默截断）。
func (c *frameCodec) buildFrame(outerHeader, innerPrefix, body []byte, aad aadKind) ([]byte, error) {
	// 一次 rand 取齐 nonce(24) + 填充选择(3) + 填充(≤1024)。
	var rnd [24 + 3 + 1024]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return nil, err
	}
	padLen := paddingLen(len(innerPrefix)+len(body), rnd[24:])
	// 大帧贴近上限时缩填充而非报错（填充不改变载荷语义）。
	if maxPad := MaxFrameLen - (24 + len(outerHeader) + 2 + len(innerPrefix) + len(body) + 16); padLen > maxPad {
		padLen = max(maxPad, 0)
	}
	ptLen := 2 + padLen + len(innerPrefix) + len(body)
	totalLen := 24 + len(outerHeader) + ptLen + 16 // 16 = Poly1305 tag
	if totalLen > MaxFrameLen {
		return nil, errors.New("frame too long")
	}
	out := make([]byte, 2+totalLen)
	binary.BigEndian.PutUint16(out[:2], uint16(totalLen))
	copy(out[2:26], rnd[:24]) // nonce
	copy(out[26:], outerHeader)
	ctOff := 26 + len(outerHeader)
	pt := out[ctOff : ctOff+ptLen]
	binary.BigEndian.PutUint16(pt[:2], uint16(padLen))
	copy(pt[2:], rnd[27:27+padLen])
	copy(pt[2+padLen:], innerPrefix)
	copy(pt[2+padLen+len(innerPrefix):], body)
	var aadBytes []byte
	switch aad {
	case aadFrameLen:
		aadBytes = out[:2]
	case aadOuterHeader:
		aadBytes = out[26:ctOff]
	}
	// 原地加密：Seal 把密文写回明文所在区域（dst 前缀 + 明文区），
	// 结果恰好填满 out，不再分配密文/拼接缓冲。
	return c.aead.Seal(out[:ctOff], out[2:26], pt, aadBytes), nil
}

// buildData v2 单连接帧（无 AAD）。
func (c *frameCodec) buildData(payload []byte) ([]byte, error) {
	return c.buildFrame(nil, nil, payload, aadNone)
}

// buildDataV4 v4 单连接帧（AAD = totalLen）。
func (c *frameCodec) buildDataV4(payload []byte) ([]byte, error) {
	return c.buildFrame(nil, nil, payload, aadFrameLen)
}

// buildMuxV4 v4 复用帧（流头明文在密文外做 AAD）。
func (c *frameCodec) buildMuxV4(typ byte, streamID uint32, body []byte) ([]byte, error) {
	var header [5]byte
	header[0] = typ
	binary.BigEndian.PutUint32(header[1:], streamID)
	return c.buildFrame(header[:], nil, body, aadOuterHeader)
}

// buildMuxV3 v3 复用帧（流头在明文内，无 AAD）：省掉旧路径先拼
// BuildMuxPayload 再整段拷贝进明文的一次分配+拷贝。
func (c *frameCodec) buildMuxV3(typ byte, streamID uint32, body []byte) ([]byte, error) {
	var header [5]byte
	header[0] = typ
	binary.BigEndian.PutUint32(header[1:], streamID)
	return c.buildFrame(nil, header[:], body, aadNone)
}

// openFrame 原地解密一帧帧体（body = [24B nonce][其余]，ctOff 为密文在
// body 内的偏移），返回去填充后的载荷（body 的子切片，容量已钳住）。
// 解密/去填充失败包 errFrameCorrupt（帧已完整消费，可只丢弃该帧续读）。
// Batch 4：不再拷贝载荷再清零明文——载荷本身就是要上交的明文，
// 填充区留在同一分配里但不可经返回切片触及（cap 钳制）。
func (c *frameCodec) openFrame(body []byte, ctOff int, aad []byte) ([]byte, error) {
	// Open 原地解密：返回值含 ctOff 字节前缀（nonce/流头），明文在其后。
	opened, err := c.aead.Open(body[:ctOff], body[:24], body[ctOff:], aad)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errFrameCorrupt, err)
	}
	pt := opened[ctOff:]
	payload, err := unpadPlaintext(pt)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errFrameCorrupt, err)
	}
	return payload[:len(payload):len(payload)], nil
}

// readData 读一个 v2（v4=false）或 v4 单连接数据帧并解密。
func (c *frameCodec) readData(r io.Reader, v4 bool) ([]byte, error) {
	lenb, body, err := readRawFrame(r)
	if err != nil {
		return nil, err
	}
	if v4 {
		return c.openFrame(body, 24, lenb[:])
	}
	return c.openFrame(body, 24, nil)
}

// readMuxV4 读一个 v4 复用帧并解密（AAD = 5 字节明文流头）。
func (c *frameCodec) readMuxV4(r io.Reader) (typ byte, streamID uint32, body []byte, err error) {
	_, raw, err := readRawFrame(r)
	if err != nil {
		return 0, 0, nil, err
	}
	if len(raw) < 24+5 {
		return 0, 0, nil, fmt.Errorf("%w: mux v4 frame too short", errFrameCorrupt)
	}
	header := raw[24 : 24+5]
	typ, streamID = header[0], binary.BigEndian.Uint32(header[1:5])
	body, err = c.openFrame(raw, 24+5, header)
	if err != nil {
		return 0, 0, nil, err
	}
	return typ, streamID, body, nil
}

// BuildDataFrame 生成一个带随机填充的数据帧（与服务端一致）。
// 兼容入口：每调用建一次 codec；热路径请用 TunnelConn 缓存的 codec。
func BuildDataFrame(key, payload []byte) ([]byte, error) {
	c, err := newFrameCodec(key)
	if err != nil {
		return nil, err
	}
	return c.buildData(payload)
}

// BuildDataFrameV4 生成 v4 单连接数据帧（AAD = 2 字节 totalLen）。兼容入口，同上。
func BuildDataFrameV4(key, payload []byte) ([]byte, error) {
	c, err := newFrameCodec(key)
	if err != nil {
		return nil, err
	}
	return c.buildDataV4(payload)
}

// BuildMuxFrameV4 生成 v4 复用帧（AAD = 5 字节流头）。兼容入口，同上。
func BuildMuxFrameV4(key []byte, typ byte, streamID uint32, body []byte) ([]byte, error) {
	c, err := newFrameCodec(key)
	if err != nil {
		return nil, err
	}
	return c.buildMuxV4(typ, streamID, body)
}

// errFrameCorrupt 帧损坏（解密失败或去填充失败）：帧本身已按长度头完整
// 读完，流位置停在下一帧的边界上，调用方可以只丢弃这一帧、继续读下一帧，
// 而不必断开整条连接（与服务端 H-6 坏帧降级同口径）。长度非法与 IO 错误
// 不包这个哨兵——那时帧边界已丢失，继续读只会错位，必须断连接。
var errFrameCorrupt = errors.New("frame corrupt (decrypt/unpad failed); framing intact")

// readRawFrame 从流中读一个完整帧的原始字节：返回长度字段（2 字节）与帧体
// （nonce + 其余部分），并校验长度范围。
func readRawFrame(r io.Reader) (lenb [2]byte, body []byte, err error) {
	if _, err := io.ReadFull(r, lenb[:]); err != nil {
		return lenb, nil, err
	}
	n := int(binary.BigEndian.Uint16(lenb[:]))
	if n < minFrameLen || n > MaxFrameLen {
		return lenb, nil, errors.New("bad frame length")
	}
	body = make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return lenb, nil, err
	}
	return lenb, body, nil
}

// ReadDataFrame 从流中读一个完整数据帧并解密，返回载荷（可能为空）。
// 兼容入口；热路径用 TunnelConn 缓存的 codec（见 frameCodec.readData）。
func ReadDataFrame(r io.Reader, key []byte) ([]byte, error) {
	c, err := newFrameCodec(key)
	if err != nil {
		return nil, err
	}
	return c.readData(r, false)
}

// ReadDataFrameV4 从流中读一个 v4 单连接数据帧并解密（AAD = 2 字节 totalLen）。
// 兼容入口，同上。
func ReadDataFrameV4(r io.Reader, key []byte) ([]byte, error) {
	c, err := newFrameCodec(key)
	if err != nil {
		return nil, err
	}
	return c.readData(r, true)
}

// ReadMuxFrameV4 从流中读一个 v4 复用帧并解密（AAD = 5 字节明文流头），
// 返回帧类型、流 ID 与帧体。兼容入口，同上。
func ReadMuxFrameV4(r io.Reader, key []byte) (typ byte, streamID uint32, body []byte, err error) {
	c, err := newFrameCodec(key)
	if err != nil {
		return 0, 0, nil, err
	}
	return c.readMuxV4(r)
}

// readFirstFrame 读握手后的第一帧（READY 或 ERROR）：
// v4 服务端可能用 AAD=totalLen 加密它，v3/v2 服务端不用 AAD；
// 客户端在解析 READY 之前还不知道对方的 proto，所以先试 AAD 再试无 AAD，
// 哪个能解密就用哪个（AEAD 认证失败即换下一种，两种都失败才报错）。
func readFirstFrame(r io.Reader, key []byte) ([]byte, error) {
	lenb, body, err := readRawFrame(r)
	if err != nil {
		return nil, err
	}
	if pt, err := aeadDecryptAAD(key, body[:24], body[24:], lenb[:]); err == nil {
		// L-3（v4.12）：解密明文用完即清（payload 是 pt 的子切片，先拷贝再清零）。
		if payload, err := unpadPlaintext(pt); err == nil {
			out := append([]byte(nil), payload...)
			zeroBytes(pt)
			return out, nil
		} else {
			zeroBytes(pt)
			return nil, err
		}
	}
	pt, err := aeadDecrypt(key, body[:24], body[24:])
	if err != nil {
		return nil, err
	}
	payload, err := unpadPlaintext(pt)
	if err != nil {
		zeroBytes(pt)
		return nil, err
	}
	out := append([]byte(nil), payload...)
	zeroBytes(pt)
	return out, nil
}

// ---- 协议 v3：多路复用 ----
// 外层数据帧与 v2 完全相同，v3 只在载荷里加 5 字节流头：
//
//	载荷 = [u8 帧类型][u32 BE 流 ID][帧体]
//
// v4 复用帧则把这 5 字节流头移到密文外做 AAD（见 BuildMuxFrameV4），
// 载荷里不再含流头。
const (
	FrameOpen    = 0x01 // 新建流，帧体 JSON {"host":"...","port":...}
	FrameData    = 0x02 // 流数据，帧体为原始字节
	FrameClose   = 0x03 // 优雅关闭本流，帧体为空
	FrameReset   = 0x04 // 立即中止本流，帧体可选 1 字节原因（见 ResetReason*；旧服务端无帧体）
	FramePing    = 0x05 // 保活，帧体为空
	FramePong    = 0x06 // 回复 PING，帧体为空
	FrameOpenAck = 0x07 // OPEN 确认：目标已拨通，帧体为空
	// HalfClose 半关闭（half-close pilot，仅 READY 回授 "half1" 的
	// proto 4 连接上使用，帧体为空）：发送方此后不再发 DATA，
	// 接收方排空尾部 DATA 后 Read 返回 EOF，但仍可反向发 DATA；
	// 流本身存活到任一端发 CLOSE/RESET 为止。条带流不使用。
	FrameHalfClose = 0x08
	// Batch C 条带化帧（仅协商授予的 proto 4 连接上使用，与服务端一致）。
	FrameStripeJoin   = 0x10 // c2s 辅助连接加入会话，帧体 JSON {"tok":...}
	FrameStripeBegin  = 0x11 // c2s 主连接请求升级，帧体 JSON {"tok":...,"width":n}
	FrameStripeData   = 0x12 // 双向分片，帧体 [u32 BE seq][载荷<=16000B]
	FrameStripeWindow = 0x13 // 双向信用，帧体 [u32 ackNext][u64 deliveredBytes][u32 nackSeq]
	FrameStripeAck    = 0x14 // s2c JOIN/BEGIN 确认，帧体 JSON
	FrameStripeEnd    = 0x15 // 双向优雅结束，帧体 [u32 totalSeq]
)

// stripeNackNone STRIPE_WINDOW 的 nackSeq 无缺口标记（与服务端一致）。
const stripeNackNone = 0xFFFFFFFF

// stripeMaxShardPayload 单分片载荷上限（与服务端一致）。
const stripeMaxShardPayload = 16000

type stripeJoinData struct {
	Tok string `json:"tok"`
}
type stripeBeginData struct {
	Tok   string `json:"tok"`
	Width int    `json:"width"`
}
type stripeAckData struct {
	Tok   string `json:"tok"`
	Width int    `json:"width"`
	DWin  int    `json:"dwin"`
	UWin  int    `json:"uwin"`
}

func encodeStripeWindow(ackNext uint32, delivered uint64, nack uint32) []byte {
	b := make([]byte, 16)
	binary.BigEndian.PutUint32(b[0:4], ackNext)
	binary.BigEndian.PutUint64(b[4:12], delivered)
	binary.BigEndian.PutUint32(b[12:16], nack)
	return b
}
func decodeStripeWindow(body []byte) (ackNext uint32, delivered uint64, nack uint32, ok bool) {
	if len(body) < 16 {
		return 0, 0, stripeNackNone, false
	}
	return binary.BigEndian.Uint32(body[0:4]), binary.BigEndian.Uint64(body[4:12]),
		binary.BigEndian.Uint32(body[12:16]), true
}

// RESET 帧体原因字节（Batch 2 严-1）：新服务端在 RESET 帧体首字节
// 给出原因，旧服务端发无帧体 RESET，按 ResetReasonTargetFailed 处理。
// 旧客户端忽略帧体（只看帧类型），新服务端发带原因的 RESET 不会
// 破坏旧客户端。
const (
	ResetReasonTargetFailed  = 0 // 目标连不上（或旧服务端无帧体）：快速失败，不重试
	ResetReasonBusy          = 1 // 服务端忙（流数/并发上限等）：可换连接退避重试
	ResetReasonProtocolError = 2 // 协议错误：快速失败，不重试
)

// ParseResetReason 解析 RESET 帧体原因字节：无帧体（旧服务端）返回
// ResetReasonTargetFailed，多余字节忽略。
func ParseResetReason(body []byte) byte {
	if len(body) == 0 {
		return ResetReasonTargetFailed
	}
	return body[0]
}

const MaxStreamsPerConn = 64 // 每条隧道连接的流上限（与服务端一致）

// MuxOpenData OPEN 帧的帧体。
type MuxOpenData struct {
	Host string `json:"host"`
	Port int    `json:"port"`
}

// BuildMuxPayload 把帧类型 + 流 ID + 帧体拼成 v3 载荷（再由 BuildDataFrame 加密打包）。
func BuildMuxPayload(typ byte, streamID uint32, body []byte) []byte {
	out := make([]byte, 0, 5+len(body))
	out = append(out, typ)
	var tmp [4]byte
	binary.BigEndian.PutUint32(tmp[:], streamID)
	out = append(out, tmp[:]...)
	out = append(out, body...)
	return out
}

// ParseMuxPayload 拆 v3 载荷，返回帧类型、流 ID、帧体。
func ParseMuxPayload(payload []byte) (typ byte, streamID uint32, body []byte, err error) {
	if len(payload) < 5 {
		return 0, 0, nil, errors.New("mux payload too short")
	}
	return payload[0], binary.BigEndian.Uint32(payload[1:5]), payload[5:], nil
}

func WriteAll(w io.Writer, b []byte) (int, error) {
	total := 0
	for len(b) > 0 {
		n, err := w.Write(b)
		total += n
		b = b[n:]
		if err != nil {
			return total, err
		}
		if n == 0 {
			return total, io.ErrShortWrite
		}
	}
	return total, nil
}

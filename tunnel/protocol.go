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
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

const (
	AuthWindowSec = 120   // 认证时间戳允许偏差（秒），与服务端一致
	MaxFrameLen   = 65535 // 数据帧最大长度（u16）
	minFrameLen   = 24 + 16 + 2
	RelayChunk    = 32768 // 转发时单帧最大载荷（留足填充+tag 空间，帧总长 < 65535）
)

// zeroBytes 把字节切片清零（审计 v3 CRY-1：密钥材料用完即清，
// 与服务端 protocol.go 的 zeroBytes 一致）。
func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// deriveAuthKey 认证密钥：HKDF-SHA256，IKM=PSK，salt=每连接随机 16 字节，info "tunnel-auth-v2"。
func deriveAuthKey(psk, salt []byte) []byte {
	out := make([]byte, 32)
	r := hkdf.New(sha256.New, psk, salt, []byte("tunnel-auth-v2"))
	if _, err := io.ReadFull(r, out); err != nil {
		panic(err)
	}
	return out
}

// deriveSessionKeys 会话密钥：HKDF-SHA256，IKM=共享秘密||PSK，salt=认证帧里的 salt，
// info 分别为 tunnel-c2s-v2 / tunnel-s2c-v2。
func deriveSessionKeys(shared, psk, salt []byte) (c2s, s2c []byte) {
	ikm := make([]byte, 0, len(shared)+len(psk))
	ikm = append(ikm, shared...)
	ikm = append(ikm, psk...)
	// CRY-1：ikm 是共享秘密与 PSK 的拼接副本，用完即清。
	defer zeroBytes(ikm)
	c2s = make([]byte, 32)
	s2c = make([]byte, 32)
	r := hkdf.New(sha256.New, ikm, salt, []byte("tunnel-c2s-v2"))
	if _, err := io.ReadFull(r, c2s); err != nil {
		panic(err)
	}
	r = hkdf.New(sha256.New, ikm, salt, []byte("tunnel-s2c-v2"))
	if _, err := io.ReadFull(r, s2c); err != nil {
		panic(err)
	}
	return c2s, s2c
}

// generateECDHKeypair 生成一对 X25519 临时密钥，返回私钥和公钥字节（32 字节）。
func generateECDHKeypair() (*ecdh.PrivateKey, []byte, error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	return priv, priv.PublicKey().Bytes(), nil
}

// ecdhShared 用己方私钥和对方公钥字节算共享秘密（32 字节）。
func ecdhShared(priv *ecdh.PrivateKey, pubBytes []byte) ([]byte, error) {
	pub, err := ecdh.X25519().NewPublicKey(pubBytes)
	if err != nil {
		return nil, err
	}
	return priv.ECDH(pub)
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
}

type readyData struct {
	T     string `json:"t"`
	ECDH  string `json:"ecdh"`            // base64 编码的服务端 X25519 临时公钥（32 字节）
	Proto int    `json:"proto,omitempty"` // 服务端支持的协议版本：v4 发 4，v3 发 3，v2 不发
	// M-17：v4 服务端回显认证时的 salt（base64）与 key_id，供客户端校验绑定。
	Salt  string `json:"salt,omitempty"` // base64 编码的 16 字节 salt
	KeyID string `json:"key_id,omitempty"`
}

// ParseReady 解析 READY 帧的明文（认证密钥解密后的 JSON），
// 返回服务端临时公钥字节、服务端支持的协议版本（v2 服务端为 0）、
// 服务端回显的 salt（无回显时为 nil）与 key_id。
// L-2：proto 只接受 absent/0、3、4，其余直接失败。
func ParseReady(payload []byte) (sPub []byte, proto int, salt []byte, keyID string, err error) {
	var r readyData
	if err := json.Unmarshal(payload, &r); err != nil {
		return nil, 0, nil, "", errors.New("ready bad json")
	}
	if r.T != "ready" {
		return nil, 0, nil, "", errors.New("ready bad type")
	}
	sPub, err = base64.StdEncoding.DecodeString(r.ECDH)
	if err != nil || len(sPub) != 32 {
		return nil, 0, nil, "", errors.New("ready bad ecdh")
	}
	switch r.Proto {
	case 0, 3, 4:
		// 合法取值
	default:
		return nil, 0, nil, "", errors.New("ready bad proto")
	}
	if r.Salt != "" {
		salt, err = base64.StdEncoding.DecodeString(r.Salt)
		if err != nil || len(salt) != 16 {
			return nil, 0, nil, "", errors.New("ready bad salt")
		}
	}
	return sPub, r.Proto, salt, r.KeyID, nil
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
func BuildAuthPacket(psk []byte, keyID, host string, port, proto int) (packet, authKey []byte, cPriv *ecdh.PrivateKey, salt []byte, err error) {
	if len(keyID) < 1 || len(keyID) > 64 {
		return nil, nil, nil, nil, errors.New("key_id length must be 1-64")
	}
	cPriv, cPub, err := generateECDHKeypair()
	if err != nil {
		return nil, nil, nil, nil, err
	}
	salt = make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return nil, nil, nil, nil, err
	}
	authKey = deriveAuthKey(psk, salt)
	a := authData{T: "auth", Ts: time.Now().Unix(), Host: host, Port: port, ECDH: base64.StdEncoding.EncodeToString(cPub), Proto: proto}
	pt, err := json.Marshal(a)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	nonce, ct, err := aeadEncrypt(authKey, pt)
	if err != nil {
		return nil, nil, nil, nil, err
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
func buildPaddedPlaintext(payload []byte) ([]byte, error) {
	var b [1]byte
	if _, err := rand.Read(b[:]); err != nil {
		return nil, err
	}
	padLen := int(b[0]) // 0-255
	var pad []byte
	if padLen > 0 {
		pad = make([]byte, padLen)
		if _, err := rand.Read(pad); err != nil {
			return nil, err
		}
	}
	pt := make([]byte, 0, 2+padLen+len(payload))
	var tmp [2]byte
	binary.BigEndian.PutUint16(tmp[:], uint16(padLen))
	pt = append(pt, tmp[:]...)
	pt = append(pt, pad...)
	pt = append(pt, payload...)
	return pt, nil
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

// BuildDataFrame 生成一个带随机填充的数据帧（与服务端一致）。
// M-5：入口校验帧长 ≤65535，超了返回错误（u16 长度字段装不下，静默截断会损坏帧）。
func BuildDataFrame(key, payload []byte) ([]byte, error) {
	pt, err := buildPaddedPlaintext(payload)
	if err != nil {
		return nil, err
	}
	nonce, ct, err := aeadEncrypt(key, pt)
	if err != nil {
		return nil, err
	}
	bodyLen := 24 + len(ct)
	if bodyLen > MaxFrameLen {
		return nil, errors.New("frame too long")
	}
	out := make([]byte, 0, 2+bodyLen)
	out = append(out, byte(bodyLen>>8), byte(bodyLen))
	out = append(out, nonce...)
	out = append(out, ct...)
	return out, nil
}

// BuildDataFrameV4 生成 v4 单连接数据帧：[u16 totalLen][24B nonce][密文]，
// AAD = 2 字节大端 totalLen（帧头那两个字节）。M-5：帧长 ≤65535 校验同上。
func BuildDataFrameV4(key, payload []byte) ([]byte, error) {
	pt, err := buildPaddedPlaintext(payload)
	if err != nil {
		return nil, err
	}
	// 密文长度 = 明文长度 + 16（Poly1305 tag）；totalLen 在加密前即可算出。
	totalLen := 24 + len(pt) + 16
	if totalLen > MaxFrameLen {
		return nil, errors.New("frame too long")
	}
	var aad [2]byte
	binary.BigEndian.PutUint16(aad[:], uint16(totalLen))
	nonce, ct, err := aeadEncryptAAD(key, pt, aad[:])
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, 2+totalLen)
	out = append(out, aad[:]...)
	out = append(out, nonce...)
	out = append(out, ct...)
	return out, nil
}

// BuildMuxFrameV4 生成 v4 复用帧：[u16 totalLen][24B nonce][5B 流头（明文）][密文]，
// totalLen = 24+5+len(密文)；AAD = 这 5 字节流头（类型 u8 + 流 ID u32 BE）。
// 明文 = [u16 padLen][padding][body]，body 里不再含流头。
// M-5：帧长 ≤65535 校验。
func BuildMuxFrameV4(key []byte, typ byte, streamID uint32, body []byte) ([]byte, error) {
	pt, err := buildPaddedPlaintext(body)
	if err != nil {
		return nil, err
	}
	totalLen := 24 + 5 + len(pt) + 16
	if totalLen > MaxFrameLen {
		return nil, errors.New("frame too long")
	}
	header := BuildMuxPayload(typ, streamID, nil) // 恰好 5 字节流头
	nonce, ct, err := aeadEncryptAAD(key, pt, header)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, 2+totalLen)
	var lenb [2]byte
	binary.BigEndian.PutUint16(lenb[:], uint16(totalLen))
	out = append(out, lenb[:]...)
	out = append(out, nonce...)
	out = append(out, header...)
	out = append(out, ct...)
	return out, nil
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
// 解密/去填充失败返回包 errFrameCorrupt 的错误（帧已完整消费，可续读）；
// 长度非法或 IO 错误返回普通错误（帧边界已丢，须断连接）。
func ReadDataFrame(r io.Reader, key []byte) ([]byte, error) {
	_, body, err := readRawFrame(r)
	if err != nil {
		return nil, err
	}
	pt, err := aeadDecrypt(key, body[:24], body[24:])
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errFrameCorrupt, err)
	}
	// L-3（v4.12）：解密明文用完即清。payload 是 pt 的子切片，先拷贝再清零。
	payload, err := unpadPlaintext(pt)
	if err != nil {
		zeroBytes(pt)
		return nil, fmt.Errorf("%w: %v", errFrameCorrupt, err)
	}
	out := append([]byte(nil), payload...)
	zeroBytes(pt)
	return out, nil
}

// ReadDataFrameV4 从流中读一个 v4 单连接数据帧并解密（AAD = 2 字节 totalLen）。
// 解密/去填充失败返回包 errFrameCorrupt 的错误（帧已完整消费，可只丢弃
// 该帧续读，连续坏帧超限才断连接，见 TunnelConn.Read）；长度非法或
// IO 错误返回普通错误（帧边界已丢，须断连接）。
func ReadDataFrameV4(r io.Reader, key []byte) ([]byte, error) {
	lenb, body, err := readRawFrame(r)
	if err != nil {
		return nil, err
	}
	pt, err := aeadDecryptAAD(key, body[:24], body[24:], lenb[:])
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errFrameCorrupt, err)
	}
	// L-3（v4.12）：解密明文用完即清（payload 是 pt 的子切片，先拷贝再清零）。
	payload, err := unpadPlaintext(pt)
	if err != nil {
		zeroBytes(pt)
		return nil, fmt.Errorf("%w: %v", errFrameCorrupt, err)
	}
	out := append([]byte(nil), payload...)
	zeroBytes(pt)
	return out, nil
}

// ReadMuxFrameV4 从流中读一个 v4 复用帧并解密（AAD = 5 字节明文流头），
// 返回帧类型、流 ID 与帧体。解密/去填充失败返回包 errFrameCorrupt 的
// 错误（帧已完整消费，调用方只丢弃该帧续读，连续坏帧超限才断连接，
// 见 MuxConn.readLoop）；长度非法或 IO 错误返回普通错误（须断连接）。
func ReadMuxFrameV4(r io.Reader, key []byte) (typ byte, streamID uint32, body []byte, err error) {
	lenb, raw, err := readRawFrame(r)
	if err != nil {
		return 0, 0, nil, err
	}
	_ = lenb
	if len(raw) < 24+5 {
		return 0, 0, nil, fmt.Errorf("%w: mux v4 frame too short", errFrameCorrupt)
	}
	header := raw[24 : 24+5]
	pt, err := aeadDecryptAAD(key, raw[:24], raw[24+5:], header)
	if err != nil {
		return 0, 0, nil, fmt.Errorf("%w: %v", errFrameCorrupt, err)
	}
	payload, err := unpadPlaintext(pt)
	if err != nil {
		zeroBytes(pt)
		return 0, 0, nil, fmt.Errorf("%w: %v", errFrameCorrupt, err)
	}
	// L-3（v4.12）：解密明文用完即清（payload 是 pt 的子切片，先拷贝再清零）。
	out := append([]byte(nil), payload...)
	zeroBytes(pt)
	return header[0], binary.BigEndian.Uint32(header[1:5]), out, nil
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
)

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

// 自定义加密隧道 - Go 客户端：协议层（v2）
// 与服务端 ~/workspace/custom-tunnel-go/protocol.go 逐字节一致。
// v2 与 v1 不兼容：v2 客户端连不上 v1 服务端。
//
//   认证包: [u16 BE 总长][u8 key_id 长度][key_id][16B salt][24B nonce][密文]
//           总长 = 1 + len(key_id) + 16 + 24 + len(密文)
//           密文 JSON = {"t":"auth","ts":...,"host":"...","port":...,"ecdh":"<base64 客户端 X25519 临时公钥>"}
//           认证密钥 = HKDF-SHA256(PSK, salt, info "tunnel-auth-v2")，32 字节
//           加密 = XChaCha20-Poly1305（24 字节 nonce，无附加数据）
//   前向保密：客户端每次连接随机生成一对 X25519 临时密钥；服务端在 READY 帧里
//           回自己的临时公钥（认证密钥加密，JSON {"t":"ready","ecdh":"..."}）；
//           会话密钥 = HKDF-SHA256(共享秘密||PSK, salt, info "tunnel-c2s-v2"/"tunnel-s2c-v2")。
//           临时私钥在派生完会话密钥后即丢弃。
//   数据帧: [u16 BE 长度][24 字节 nonce][密文]
//           明文 = [u16 填充长度][0-255 字节随机填充][载荷]，用 v2 会话密钥加密。
//   目标连不上时服务端回载荷为 "ERROR" 的帧（认证密钥加密）。
package tunnel

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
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
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, nil, err
	}
	nonce = make([]byte, chacha20poly1305.NonceSizeX) // 24 字节
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, err
	}
	ct = aead.Seal(nil, nonce, plaintext, nil)
	return nonce, ct, nil
}

func aeadDecrypt(key, nonce, ct []byte) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	return aead.Open(nil, nonce, ct, nil)
}

type authData struct {
	T     string `json:"t"`
	Ts    int64  `json:"ts"`
	Host  string `json:"host"`
	Port  int    `json:"port"`
	ECDH  string `json:"ecdh"` // base64 编码的客户端 X25519 临时公钥（32 字节）
	Proto int    `json:"proto,omitempty"` // 协议版本：v3 发 3（复用模式）；v2 不发
}

type readyData struct {
	T     string `json:"t"`
	ECDH  string `json:"ecdh"` // base64 编码的服务端 X25519 临时公钥（32 字节）
	Proto int    `json:"proto,omitempty"` // 服务端支持的协议版本：v3 服务端发 3
}

// BuildAuthPacket 构造 v2/v3 认证包。proto=3 时认证帧里带 proto 字段并允许
// host/port 为空（目标改由 v3 OPEN 帧携带）；proto=0 时与 v2 完全相同。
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

// ParseReady 解析 READY 帧的明文（认证密钥解密后的 JSON），
// 返回服务端临时公钥字节和服务端支持的协议版本（v2 服务端为 0）。
func ParseReady(payload []byte) ([]byte, int, error) {
	var r readyData
	if err := json.Unmarshal(payload, &r); err != nil {
		return nil, 0, errors.New("ready bad json")
	}
	if r.T != "ready" {
		return nil, 0, errors.New("ready bad type")
	}
	sPub, err := base64.StdEncoding.DecodeString(r.ECDH)
	if err != nil || len(sPub) != 32 {
		return nil, 0, errors.New("ready bad ecdh")
	}
	return sPub, r.Proto, nil
}

// BuildDataFrame 生成一个带随机填充的数据帧（与服务端一致）。
func BuildDataFrame(key, payload []byte) ([]byte, error) {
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
	nonce, ct, err := aeadEncrypt(key, pt)
	if err != nil {
		return nil, err
	}
	bodyLen := 24 + len(ct)
	out := make([]byte, 0, 2+bodyLen)
	out = append(out, byte(bodyLen>>8), byte(bodyLen))
	out = append(out, nonce...)
	out = append(out, ct...)
	return out, nil
}

// ReadDataFrame 从流中读一个完整数据帧并解密，返回载荷（可能为空）。
func ReadDataFrame(r io.Reader, key []byte) ([]byte, error) {
	var lenb [2]byte
	if _, err := io.ReadFull(r, lenb[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(lenb[:]))
	if n < minFrameLen || n > MaxFrameLen {
		return nil, errors.New("bad frame length")
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}
	pt, err := aeadDecrypt(key, body[:24], body[24:])
	if err != nil {
		return nil, err
	}
	if len(pt) < 2 {
		return nil, errors.New("frame too short")
	}
	padLen := int(binary.BigEndian.Uint16(pt[:2]))
	if 2+padLen > len(pt) {
		return nil, errors.New("bad pad length")
	}
	return pt[2+padLen:], nil
}

// ---- 协议 v3：多路复用 ----
// 外层数据帧与 v2 完全相同，v3 只在载荷里加 5 字节流头：
//   载荷 = [u8 帧类型][u32 BE 流 ID][帧体]
const (
	FrameOpen  = 0x01 // 新建流，帧体 JSON {"host":"...","port":...}
	FrameData  = 0x02 // 流数据，帧体为原始字节
	FrameClose = 0x03 // 优雅关闭本流，帧体为空
	FrameReset = 0x04 // 立即中止本流（目标连不上、协议错误），帧体为空
	FramePing  = 0x05 // 保活，帧体为空
	FramePong  = 0x06 // 回复 PING，帧体为空
	FrameOpenAck = 0x07 // OPEN 确认：目标已拨通，帧体为空
)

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

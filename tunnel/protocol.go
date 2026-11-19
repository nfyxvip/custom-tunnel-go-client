// 自定义加密隧道 - Go 客户端：协议层
// 与服务端 ~/workspace/custom-tunnel-go/protocol.go 及 PHP 版 common.php
// 逐字节一致的线协议。服务端改了这里必须同步改：
//   认证包: [u16 BE 长度][16 字节 salt][24 字节 nonce][密文]
//           明文 = JSON {"t":"auth","ts":...,"host":"...","port":...}
//           会话密钥 = HKDF-SHA256(PSK, salt, info "tunnel-c2s-v1"/"tunnel-s2c-v1")，各 32 字节
//           加密 = XChaCha20-Poly1305（24 字节 nonce，无附加数据）
//   数据帧: [u16 BE 长度][24 字节 nonce][密文]
//           明文 = [u16 填充长度][0-255 字节随机填充][载荷]
//   认证成功后服务端回一个载荷为 "READY" 的数据帧；目标连不上则回 "ERROR"。
package tunnel

import (
	"crypto/rand"
	"crypto/sha256"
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

// deriveKeys 与服务端一致：HKDF-SHA256，IKM=PSK，salt=每连接随机 16 字节。
func deriveKeys(psk, salt []byte) (c2s, s2c []byte) {
	c2s = make([]byte, 32)
	s2c = make([]byte, 32)
	r := hkdf.New(sha256.New, psk, salt, []byte("tunnel-c2s-v1"))
	if _, err := io.ReadFull(r, c2s); err != nil {
		panic(err)
	}
	r = hkdf.New(sha256.New, psk, salt, []byte("tunnel-s2c-v1"))
	if _, err := io.ReadFull(r, s2c); err != nil {
		panic(err)
	}
	return c2s, s2c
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
	T    string `json:"t"`
	Ts   int64  `json:"ts"`
	Host string `json:"host"`
	Port int    `json:"port"`
}

// BuildAuthPacket 构造认证包。返回：完整包体（[u16 长度][salt][nonce][密文]）、
// 客户端->服务端会话密钥、服务端->客户端会话密钥。
func BuildAuthPacket(psk []byte, host string, port int) (packet, c2s, s2c []byte, err error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return nil, nil, nil, err
	}
	c2s, s2c = deriveKeys(psk, salt)
	a := authData{T: "auth", Ts: time.Now().Unix(), Host: host, Port: port}
	pt, err := json.Marshal(a)
	if err != nil {
		return nil, nil, nil, err
	}
	nonce, ct, err := aeadEncrypt(c2s, pt)
	if err != nil {
		return nil, nil, nil, err
	}
	body := make([]byte, 0, 16+24+len(ct))
	body = append(body, salt...)
	body = append(body, nonce...)
	body = append(body, ct...)
	out := make([]byte, 2, 2+len(body))
	binary.BigEndian.PutUint16(out, uint16(len(body)))
	out = append(out, body...)
	return out, c2s, s2c, nil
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

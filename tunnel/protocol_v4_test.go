// 协议 v4 测试：AAD 加解密往返 + 篡改检测（M-18/L-1）、
// 帧长上限（M-5）、READY proto 校验（L-2）、READY 绑定校验（M-17）。
package tunnel

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"testing"
)

var v4TestKey = bytes.Repeat([]byte{0x5a}, 32) // 测试用会话密钥（不是真实密钥）

func TestV4SingleFrameRoundtrip(t *testing.T) {
	fr, err := BuildDataFrameV4(v4TestKey, []byte("hello v4"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := ReadDataFrameV4(bytes.NewReader(fr), v4TestKey)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "hello v4" {
		t.Fatalf("roundtrip = %q, want %q", got, "hello v4")
	}
	// 帧长字段即 AAD：totalLen = 24 + len(ct)，与帧总长一致。
	totalLen := int(binary.BigEndian.Uint16(fr[:2]))
	if totalLen != len(fr)-2 {
		t.Fatalf("totalLen %d != body %d", totalLen, len(fr)-2)
	}
}

func TestV4SingleFrameTamper(t *testing.T) {
	fr, err := BuildDataFrameV4(v4TestKey, []byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	// 篡改密文：解密必须失败。
	bad := append([]byte(nil), fr...)
	bad[len(bad)-1] ^= 0x01
	if _, err := ReadDataFrameV4(bytes.NewReader(bad), v4TestKey); err == nil {
		t.Fatal("tampered ciphertext must fail to decrypt")
	}
	// 篡改 nonce：解密必须失败。
	bad = append([]byte(nil), fr...)
	bad[2] ^= 0x01
	if _, err := ReadDataFrameV4(bytes.NewReader(bad), v4TestKey); err == nil {
		t.Fatal("tampered nonce must fail to decrypt")
	}
	// AAD 绑定：用错 totalLen 做 AAD 解密必须失败。
	lenb, body, err := readRawFrame(bytes.NewReader(fr))
	if err != nil {
		t.Fatal(err)
	}
	wrongAAD := []byte{0x00, 0x01}
	if _, err := aeadDecryptAAD(v4TestKey, body[:24], body[24:], wrongAAD); err == nil {
		t.Fatal("wrong AAD must fail to decrypt")
	}
	if _, err := aeadDecryptAAD(v4TestKey, body[:24], body[24:], lenb[:]); err != nil {
		t.Fatalf("correct AAD must decrypt: %v", err)
	}
	// 错密钥解不开。
	otherKey := bytes.Repeat([]byte{0x6b}, 32)
	if _, err := ReadDataFrameV4(bytes.NewReader(fr), otherKey); err == nil {
		t.Fatal("wrong key must fail to decrypt")
	}
}

func TestV4MuxFrameRoundtrip(t *testing.T) {
	fr, err := BuildMuxFrameV4(v4TestKey, FrameData, 42, []byte("stream-data"))
	if err != nil {
		t.Fatal(err)
	}
	typ, id, body, err := ReadMuxFrameV4(bytes.NewReader(fr), v4TestKey)
	if err != nil {
		t.Fatal(err)
	}
	if typ != FrameData || id != 42 || string(body) != "stream-data" {
		t.Fatalf("roundtrip = (%d,%d,%q), want (2,42,\"stream-data\")", typ, id, body)
	}
	// 流头在密文外明文传输（v4 用流头做 AAD 的代价）：帧里能直接读到它。
	if fr[2+24] != FrameData || binary.BigEndian.Uint32(fr[2+24+1:2+24+5]) != 42 {
		t.Fatal("v4 mux header must be visible outside the ciphertext")
	}
}

func TestV4MuxFrameTamper(t *testing.T) {
	fr, err := BuildMuxFrameV4(v4TestKey, FrameData, 7, []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	// 篡改明文流头（流 ID）：AAD 对不上，解密必须失败。
	bad := append([]byte(nil), fr...)
	bad[2+24+4] ^= 0x01 // 流 ID 最低位
	if _, _, _, err := ReadMuxFrameV4(bytes.NewReader(bad), v4TestKey); err == nil {
		t.Fatal("tampered stream header must fail to decrypt")
	}
	// 篡改帧类型同样失败。
	bad = append([]byte(nil), fr...)
	bad[2+24] = FrameClose
	if _, _, _, err := ReadMuxFrameV4(bytes.NewReader(bad), v4TestKey); err == nil {
		t.Fatal("tampered frame type must fail to decrypt")
	}
	// 篡改密文失败。
	bad = append([]byte(nil), fr...)
	bad[len(bad)-1] ^= 0x01
	if _, _, _, err := ReadMuxFrameV4(bytes.NewReader(bad), v4TestKey); err == nil {
		t.Fatal("tampered ciphertext must fail to decrypt")
	}
}

func TestV3FrameHeaderNotBound(t *testing.T) {
	// 对照：v3 帧的流头只在明文载荷内、不在 AAD 内，改写流头后仍能解密
	// （这正是 M-18/L-1 要修的缺口；v4 下同样改写会解密失败）。
	fr, err := BuildDataFrame(v4TestKey, BuildMuxPayload(FrameData, 7, []byte("x")))
	if err != nil {
		t.Fatal(err)
	}
	payload, err := ReadDataFrame(bytes.NewReader(fr), v4TestKey)
	if err != nil {
		t.Fatal(err)
	}
	// 改写载荷里的流 ID 再重新打包（模拟中间人改写）：仍能解密。
	tampered := BuildMuxPayload(FrameData, 99, []byte("x"))
	fr2, err := BuildDataFrame(v4TestKey, tampered)
	if err != nil {
		t.Fatal(err)
	}
	payload2, err := ReadDataFrame(bytes.NewReader(fr2), v4TestKey)
	if err != nil {
		t.Fatal(err)
	}
	_, id, _, err := ParseMuxPayload(payload2)
	if err != nil {
		t.Fatal(err)
	}
	if id != 99 {
		t.Fatalf("v3 tampered stream id = %d, want 99 (decrypt still succeeds)", id)
	}
	_ = payload
}

func TestReadFirstFrameBothModes(t *testing.T) {
	// v4 服务端用 AAD 加密 READY，v3/v2 服务端不用——readFirstFrame 两种都接受。
	pt, _ := json.Marshal(readyData{T: "ready", ECDH: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x01}, 32))})
	frAAD, err := BuildDataFrameV4(v4TestKey, pt)
	if err != nil {
		t.Fatal(err)
	}
	got, err := readFirstFrame(bytes.NewReader(frAAD), v4TestKey)
	if err != nil {
		t.Fatalf("AAD READY must parse: %v", err)
	}
	if !bytes.Equal(got, pt) {
		t.Fatal("AAD READY payload mismatch")
	}
	frPlain, err := BuildDataFrame(v4TestKey, pt)
	if err != nil {
		t.Fatal(err)
	}
	got, err = readFirstFrame(bytes.NewReader(frPlain), v4TestKey)
	if err != nil {
		t.Fatalf("plain READY must parse: %v", err)
	}
	if !bytes.Equal(got, pt) {
		t.Fatal("plain READY payload mismatch")
	}
	// 两种都解密失败时报错。
	bad := append([]byte(nil), frPlain...)
	bad[len(bad)-1] ^= 0x01
	if _, err := readFirstFrame(bytes.NewReader(bad), v4TestKey); err == nil {
		t.Fatal("tampered first frame must fail")
	}
}

func TestBuildDataFrameTooLong(t *testing.T) {
	// M-5：帧长 >65535 时返回错误，不静默截断。
	huge := bytes.Repeat([]byte{'x'}, 70000)
	if _, err := BuildDataFrame(v4TestKey, huge); err == nil {
		t.Fatal("oversize legacy frame must fail")
	}
	if _, err := BuildDataFrameV4(v4TestKey, huge); err == nil {
		t.Fatal("oversize v4 frame must fail")
	}
	if _, err := BuildMuxFrameV4(v4TestKey, FrameData, 1, huge); err == nil {
		t.Fatal("oversize v4 mux frame must fail")
	}
	// 正常大小仍能建帧。
	if _, err := BuildDataFrame(v4TestKey, []byte("ok")); err != nil {
		t.Fatalf("small frame must build: %v", err)
	}
}

func TestParseReadyProtoValidation(t *testing.T) {
	// L-2：proto 只接受 absent/0、3、4，其余直接失败。
	ecdh := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x01}, 32))
	for _, proto := range []int{0, 3, 4} {
		pt, _ := json.Marshal(readyData{T: "ready", ECDH: ecdh, Proto: proto})
		if _, p, _, _, err := ParseReady(pt); err != nil {
			t.Fatalf("proto %d must parse: %v", proto, err)
		} else if p != proto {
			t.Fatalf("proto = %d, want %d", p, proto)
		}
	}
	for _, proto := range []int{1, 2, 5, 99, -1} {
		pt, _ := json.Marshal(readyData{T: "ready", ECDH: ecdh, Proto: proto})
		if _, _, _, _, err := ParseReady(pt); err == nil {
			t.Fatalf("proto %d must fail", proto)
		}
	}
	// 不带 proto 字段（v2 服务端）→ 0。
	pt, _ := json.Marshal(readyData{T: "ready", ECDH: ecdh})
	if _, p, _, _, err := ParseReady(pt); err != nil || p != 0 {
		t.Fatalf("absent proto = %d, err = %v, want 0 nil", p, err)
	}
	// salt 回显：合法的 16 字节 base64 能解析，非法长度失败。
	salt := bytes.Repeat([]byte{0x02}, 16)
	pt, _ = json.Marshal(readyData{T: "ready", ECDH: ecdh, Proto: 4, Salt: base64.StdEncoding.EncodeToString(salt), KeyID: "main"})
	_, _, gotSalt, gotKeyID, err := ParseReady(pt)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotSalt, salt) || gotKeyID != "main" {
		t.Fatalf("salt/key_id = %x/%q, want %x/main", gotSalt, gotKeyID, salt)
	}
	pt, _ = json.Marshal(readyData{T: "ready", ECDH: ecdh, Proto: 4, Salt: base64.StdEncoding.EncodeToString([]byte{0x01, 0x02})})
	if _, _, _, _, err := ParseReady(pt); err == nil {
		t.Fatal("short salt must fail")
	}
}

func TestValidateReadyBinding(t *testing.T) {
	// M-17：proto 4 缺失或不一致就失败；proto 3 有就校验、没有就接受；v2 忽略。
	sentSalt := bytes.Repeat([]byte{0x03}, 16)
	otherSalt := bytes.Repeat([]byte{0x04}, 16)
	cases := []struct {
		name    string
		proto   int
		salt    []byte
		keyID   string
		wantErr bool
	}{
		{"v4 ok", 4, sentSalt, "main", false},
		{"v4 missing salt", 4, nil, "main", true},
		{"v4 missing key_id", 4, sentSalt, "", true},
		{"v4 salt mismatch", 4, otherSalt, "main", true},
		{"v4 key_id mismatch", 4, sentSalt, "other", true},
		{"v3 absent ok", 3, nil, "", false},
		{"v3 salt ok", 3, sentSalt, "main", false},
		{"v3 salt mismatch", 3, otherSalt, "main", true},
		{"v3 key_id mismatch", 3, sentSalt, "other", true},
		{"v2 ignore", 0, otherSalt, "other", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := validateReadyBinding(c.proto, c.salt, c.keyID, "main", sentSalt)
			if c.wantErr && err == nil {
				t.Fatal("expected error, got nil")
			}
			if !c.wantErr && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

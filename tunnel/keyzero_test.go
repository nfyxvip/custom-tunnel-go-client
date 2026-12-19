// key-zero pilot（v4.55-zero1）：密钥材料清零单测。
package tunnel

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/hkdf"
	"gopkg.in/yaml.v3"
)

func kzAllZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}

func TestKeyZeroZeroBytes(t *testing.T) {
	b := []byte{9, 8, 7}
	zeroBytes(b)
	if !kzAllZero(b) {
		t.Fatalf("zeroBytes did not clear: %v", b)
	}
	zeroBytes(nil)
}

// 手写 HKDF 与 x/crypto/hkdf 一致；derive 输出不变（与正式服务端互通）。
func TestKeyZeroHKDFEquivalence(t *testing.T) {
	for _, tc := range []struct{ ikmLen, saltLen, infoLen, outLen int }{
		{32, 16, 14, 32}, {64, 16, 14, 32}, {32, 0, 0, 32}, {100, 80, 20, 100},
	} {
		ikm := make([]byte, tc.ikmLen)
		salt := make([]byte, tc.saltLen)
		info := make([]byte, tc.infoLen)
		rand.Read(ikm)
		rand.Read(salt)
		rand.Read(info)
		want := make([]byte, tc.outLen)
		io.ReadFull(hkdf.New(sha256.New, ikm, salt, info), want)
		if got := hkdfSHA256(ikm, salt, info, tc.outLen); !bytes.Equal(got, want) {
			t.Fatalf("hkdf mismatch %+v", tc)
		}
	}
	psk := bytes.Repeat([]byte{0x42}, 32)
	salt := bytes.Repeat([]byte{0x07}, 16)
	wantAuth := make([]byte, 32)
	io.ReadFull(hkdf.New(sha256.New, psk, salt, []byte("tunnel-auth-v2")), wantAuth)
	if got := deriveAuthKey(psk, salt); !bytes.Equal(got, wantAuth) {
		t.Fatal("deriveAuthKey changed output")
	}
}

// 握手中间量：临时私钥被 ecdhShared 消费清零；与 crypto/ecdh
// 对端（正式服务端旧实现）互通；低阶公钥报错且私钥清零。
func TestKeyZeroECDHPrivZeroed(t *testing.T) {
	priv, pub, err := generateECDHKeypair()
	if err != nil {
		t.Fatal(err)
	}
	peer, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	shared, err := ecdhShared(priv, peer.PublicKey().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if !kzAllZero(priv) {
		t.Fatal("private key not zeroed after ecdhShared")
	}
	pubKey, _ := ecdh.X25519().NewPublicKey(pub)
	want, err := peer.ECDH(pubKey)
	if err != nil || !bytes.Equal(shared, want) {
		t.Fatal("shared secret differs from crypto/ecdh")
	}
	priv2, _, _ := generateECDHKeypair()
	if _, err := ecdhShared(priv2, make([]byte, 32)); err == nil {
		t.Fatal("low-order public key accepted")
	}
	if !kzAllZero(priv2) {
		t.Fatal("private key not zeroed on ecdh failure")
	}
}

// BuildAuthPacket 失败路径不返回密钥材料；成功后清 authKey/
// salt/私钥不影响共享 PSK。
func TestKeyZeroAuthPacketPaths(t *testing.T) {
	psk := bytes.Repeat([]byte{0x42}, 32)
	if packet, authKey, cPriv, salt, err := BuildAuthPacket(psk, "", "example.com", 443, 4); err == nil ||
		packet != nil || authKey != nil || cPriv != nil || salt != nil {
		t.Fatalf("bad key_id: packet=%v authKey=%v cPriv=%v salt=%v err=%v", packet, authKey, cPriv, salt, err)
	}
	_, authKey, cPriv, salt, err := BuildAuthPacket(psk, "main", "", 0, 4)
	if err != nil {
		t.Fatal(err)
	}
	zeroBytes(authKey)
	zeroBytes(salt)
	zeroBytes(cPriv)
	if !bytes.Equal(psk, bytes.Repeat([]byte{0x42}, 32)) {
		t.Fatal("shared PSK damaged")
	}
}

// 连接关闭清会话密钥；共享配置 PSK 与另一连接的会话密钥不受影响。
func TestKeyZeroConnCloseSharedPSK(t *testing.T) {
	cfg := &Config{psk: bytes.Repeat([]byte{0x42}, 32)}
	mk := func() (*TunnelConn, []byte, []byte) {
		c1, c2 := net.Pipe()
		go func() { _ = c2.Close() }()
		k1 := bytes.Repeat([]byte{0x11}, 32)
		k2 := bytes.Repeat([]byte{0x22}, 32)
		return &TunnelConn{conn: c1, keyC2S: k1, keyS2C: k2, cfg: cfg}, k1, k2
	}
	tc1, a1, a2 := mk()
	tc2, b1, b2 := mk()
	if err := tc1.Close(); err != nil {
		t.Fatal(err)
	}
	if !kzAllZero(a1) || !kzAllZero(a2) {
		t.Fatal("session keys not zeroed on conn close")
	}
	if kzAllZero(b1) || kzAllZero(b2) {
		t.Fatal("other conn session keys zeroed")
	}
	if kzAllZero(cfg.psk) {
		t.Fatal("shared config PSK zeroed by conn close")
	}
	_ = tc2.Close()
}

// 配置：PSKHex 加载后抹掉、MarshalYAML 再生且可重载、
// ZeroSecrets 清字节、RemoveServer 清被删节点。
func TestKeyZeroConfigLifecycle(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "client.yaml")
	body := "servers:\n" +
		"  - name: \"a\"\n    host: \"a.example.com\"\n    psk_hex: \"" + testPSKHex + "\"\n    key_id: \"main\"\n" +
		"  - name: \"b\"\n    host: \"b.example.com\"\n    psk_hex: \"" + testPSKHex2 + "\"\n    key_id: \"main\"\n" +
		"active_server: \"a\"\nsocks_listen: \"127.0.0.1:10808\"\nverify_peer: false\n"
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.PSKHex != "" || cfg.Servers[0].PSKHex != "" || cfg.Servers[1].PSKHex != "" {
		t.Fatal("PSKHex retained after load")
	}
	if hex.EncodeToString(cfg.PSK()) != testPSKHex {
		t.Fatal("decoded PSK wrong")
	}
	// Marshal 再生 hex（安卓 saveConfigFile 回写路径）。
	data, err := yaml.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), testPSKHex) || !strings.Contains(string(data), testPSKHex2) {
		t.Fatal("marshal did not regenerate psk_hex")
	}
	path2 := filepath.Join(dir, "roundtrip.yaml")
	if err := os.WriteFile(path2, data, 0600); err != nil {
		t.Fatal(err)
	}
	cfg2, err := LoadConfig(path2)
	if err != nil {
		t.Fatalf("roundtrip reload: %v", err)
	}
	if hex.EncodeToString(cfg2.PSK()) != testPSKHex {
		t.Fatal("roundtrip PSK wrong")
	}
	// RemoveServer 清被删节点字节，剩余节点完好。
	removed := cfg2.Servers[1].psk
	if !cfg2.RemoveServer("b") {
		t.Fatal("RemoveServer b failed")
	}
	if !kzAllZero(removed) {
		t.Fatal("removed node PSK not zeroed")
	}
	if kzAllZero(cfg2.Servers[0].psk) {
		t.Fatal("remaining node PSK zeroed")
	}
	// ZeroSecrets 清全部。
	rest := cfg2.Servers[0].psk
	cfg2.ZeroSecrets()
	if !kzAllZero(rest) || !kzAllZero(cfg2.psk) {
		t.Fatal("ZeroSecrets did not clear PSK bytes")
	}
	cfg.ZeroSecrets()
}

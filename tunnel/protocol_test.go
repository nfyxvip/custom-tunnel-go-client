package tunnel

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"os"
	"testing"
	"time"

	"golang.org/x/crypto/curve25519"
)

func writeFile(path string, data []byte) error { return os.WriteFile(path, data, 0600) }

var testPSK = bytes.Repeat([]byte{0x11}, 32) // 测试用 PSK（不是真实密钥）

// parseTestAuthPacket 在测试里模拟服务端解析 v2 认证包（与服务端 parseAuth 同逻辑）。
func parseTestAuthPacket(t *testing.T, psk []byte, body []byte) (host string, port int, cPub, authKey, salt []byte) {
	t.Helper()
	if len(body) < 1+1+16+24+16 {
		t.Fatal("auth too short")
	}
	keyIDLen := int(body[0])
	keyID := string(body[1 : 1+keyIDLen])
	if keyID != "main" {
		t.Fatalf("key_id = %q, want main", keyID)
	}
	off := 1 + keyIDLen
	salt = body[off : off+16]
	nonce := body[off+16 : off+40]
	ct := body[off+40:]
	authKey = deriveAuthKey(psk, salt)
	pt, err := aeadDecrypt(authKey, nonce, ct)
	if err != nil {
		t.Fatal(err)
	}
	var a authData
	if err := json.Unmarshal(pt, &a); err != nil {
		t.Fatal(err)
	}
	if a.T != "auth" || a.Host == "" || a.Port < 1 {
		t.Fatalf("bad auth json: %+v", a)
	}
	now := time.Now().Unix()
	diff := now - a.Ts
	if diff < 0 {
		diff = -diff
	}
	if diff > AuthWindowSec {
		t.Fatal("stale ts")
	}
	cPub, err = base64.StdEncoding.DecodeString(a.ECDH)
	if err != nil || len(cPub) != 32 {
		t.Fatal("bad ecdh")
	}
	return a.Host, a.Port, cPub, authKey, salt
}

func TestX25519SessionKeysMatch(t *testing.T) {
	cPriv, cPub, err := generateECDHKeypair()
	if err != nil {
		t.Fatal(err)
	}
	sPriv, sPub, err := generateECDHKeypair()
	if err != nil {
		t.Fatal(err)
	}
	sharedC, err := ecdhShared(cPriv, sPub)
	if err != nil {
		t.Fatal(err)
	}
	sharedS, err := ecdhShared(sPriv, cPub)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(sharedC, sharedS) {
		t.Fatal("ECDH shared secrets differ")
	}
	salt := bytes.Repeat([]byte{0x33}, 16)
	c2sC, s2cC := deriveSessionKeys(sharedC, testPSK, salt)
	c2sS, s2cS := deriveSessionKeys(sharedS, testPSK, salt)
	if !bytes.Equal(c2sC, c2sS) || !bytes.Equal(s2cC, s2cS) {
		t.Fatal("session keys differ between sides")
	}
	if bytes.Equal(c2sC, s2cC) {
		t.Fatal("c2s and s2c must differ")
	}
	if bytes.Equal(deriveAuthKey(testPSK, salt), c2sC) {
		t.Fatal("session key must not equal auth key")
	}
}

func TestBuildAuthPacketV2(t *testing.T) {
	packet, authKey, cPriv, salt, err := BuildAuthPacket(testPSK, "main", "example.com", 443, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(packet) < 2 {
		t.Fatal("packet too short")
	}
	totalLen := int(binary.BigEndian.Uint16(packet[0:2]))
	if totalLen != len(packet)-2 {
		t.Fatalf("total_len %d != body %d", totalLen, len(packet)-2)
	}
	if len(authKey) != 32 || len(salt) != 16 || cPriv == nil {
		t.Fatal("bad auth material lengths")
	}
	// 服务端视角解析，确认 key_id / host / port / 临时公钥都对。
	host, port, cPub, authKey2, salt2 := parseTestAuthPacket(t, testPSK, packet[2:])
	if host != "example.com" || port != 443 {
		t.Fatalf("host/port = %s:%d", host, port)
	}
	if !bytes.Equal(authKey, authKey2) || !bytes.Equal(salt, salt2) {
		t.Fatal("auth key / salt mismatch")
	}
	wantPub, err := curve25519.X25519(cPriv, curve25519.Basepoint)
	if err != nil || !bytes.Equal(cPub, wantPub) {
		t.Fatal("c_pub mismatch")
	}
}

func TestBuildAuthPacketBadKeyID(t *testing.T) {
	if _, _, _, _, err := BuildAuthPacket(testPSK, "", "example.com", 443, 0); err == nil {
		t.Fatal("empty key_id must fail")
	}
	longID := string(bytes.Repeat([]byte{'x'}, 65))
	if _, _, _, _, err := BuildAuthPacket(testPSK, longID, "example.com", 443, 0); err == nil {
		t.Fatal("key_id > 64 must fail")
	}
}

func TestFullHandshakeRoundtrip(t *testing.T) {
	// 完整 v2 握手模拟（只用客户端包里的函数，两边各走一遍）：
	// 客户端建认证包 -> 服务端解析 + 回 READY -> 客户端派生会话密钥 -> 数据帧往返。
	packet, authKey, cPriv, salt, err := BuildAuthPacket(testPSK, "main", "example.com", 443, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, _, cPub, _, _ := parseTestAuthPacket(t, testPSK, packet[2:])
	// 服务端：生成临时密钥对，算共享秘密，派生会话密钥，回 READY（认证密钥加密）。
	sPriv, sPub, err := generateECDHKeypair()
	if err != nil {
		t.Fatal(err)
	}
	sharedS, err := ecdhShared(sPriv, cPub)
	if err != nil {
		t.Fatal(err)
	}
	c2sS, s2cS := deriveSessionKeys(sharedS, testPSK, salt)
	readyPt, _ := json.Marshal(readyData{T: "ready", ECDH: base64.StdEncoding.EncodeToString(sPub)})
	readyFrame, err := BuildDataFrame(authKey, readyPt)
	if err != nil {
		t.Fatal(err)
	}
	// 客户端：用认证密钥读 READY，解析 s_pub，算共享秘密，派生会话密钥。
	payload, err := ReadDataFrame(bytes.NewReader(readyFrame), authKey)
	if err != nil {
		t.Fatal(err)
	}
	sPub2, _, _, _, err := ParseReady(payload)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(sPub2, sPub) {
		t.Fatal("s_pub mismatch")
	}
	sharedC, err := ecdhShared(cPriv, sPub2)
	if err != nil {
		t.Fatal(err)
	}
	c2sC, s2cC := deriveSessionKeys(sharedC, testPSK, salt)
	if !bytes.Equal(c2sC, c2sS) || !bytes.Equal(s2cC, s2cS) {
		t.Fatal("session keys differ between client and server")
	}
	// 数据帧往返：客户端 -> 服务端（c2s），服务端 -> 客户端（s2c）。
	fr, err := BuildDataFrame(c2sC, []byte("ping"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := ReadDataFrame(bytes.NewReader(fr), c2sS)
	if err != nil || string(got) != "ping" {
		t.Fatalf("c2s roundtrip: %v %q", err, got)
	}
	fr, err = BuildDataFrame(s2cS, []byte("pong"))
	if err != nil {
		t.Fatal(err)
	}
	got, err = ReadDataFrame(bytes.NewReader(fr), s2cC)
	if err != nil || string(got) != "pong" {
		t.Fatalf("s2c roundtrip: %v %q", err, got)
	}
}

func TestParseReadyBad(t *testing.T) {
	if _, _, _, _, err := ParseReady([]byte("not json")); err == nil {
		t.Fatal("bad json must fail")
	}
	if _, _, _, _, err := ParseReady([]byte(`{"t":"ready","ecdh":"!!!"}`)); err == nil {
		t.Fatal("bad ecdh must fail")
	}
	if _, _, _, _, err := ParseReady([]byte(`{"t":"error","ecdh":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}`)); err == nil {
		t.Fatal("wrong type must fail")
	}
	// 32 字节全零公钥是合法的 base64（虽然不是有效曲线点，解析只验长度）。
	if _, _, _, _, err := ParseReady([]byte(`{"t":"ready","ecdh":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}`)); err != nil {
		t.Fatalf("valid ready must parse: %v", err)
	}
}

func TestForwardSecrecyOnlyPSKCannotDecrypt(t *testing.T) {
	// 前向保密验证：只用 PSK（+ 录下的 salt / 认证包 / 数据帧），不用临时私钥，解不出会话数据。
	packet, authKey, cPriv, salt, err := BuildAuthPacket(testPSK, "main", "example.com", 443, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, _, cPub, _, _ := parseTestAuthPacket(t, testPSK, packet[2:])
	sPriv, sPub, err := generateECDHKeypair()
	if err != nil {
		t.Fatal(err)
	}
	shared, err := ecdhShared(sPriv, cPub)
	if err != nil {
		t.Fatal(err)
	}
	sharedC, err := ecdhShared(cPriv, sPub)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(shared, sharedC) {
		t.Fatal("shared mismatch")
	}
	_, s2c := deriveSessionKeys(shared, testPSK, salt)
	fr, err := BuildDataFrame(s2c, []byte("secret-payload"))
	if err != nil {
		t.Fatal(err)
	}
	// 攻击者只有 PSK + salt + 录下的帧：认证密钥解不开数据帧。
	if _, err := ReadDataFrame(bytes.NewReader(fr), authKey); err == nil {
		t.Fatal("data frame must not decrypt with auth key")
	}
	// 攻击者也推不出会话密钥（没有共享秘密）。
	if bytes.Equal(deriveAuthKey(testPSK, salt), s2c) {
		t.Fatal("session key must differ from auth key")
	}
	// 合法一方能解开。
	got, err := ReadDataFrame(bytes.NewReader(fr), s2c)
	if err != nil || string(got) != "secret-payload" {
		t.Fatalf("legit decrypt failed: %v %q", err, got)
	}
	_ = sPriv
}

func TestConfigKeyIDDefault(t *testing.T) {
	// key_id 为空时 LoadConfig 应默认 "main"；psk_hex 仍校验。
	dir := t.TempDir()
	path := dir + "/client.yaml"
	// 注意：LoadConfig 会初始化 geoip resolver（DoH），只测字段即可，不拨号。
	yamlData := "server_host: example.com\n" +
		"server_port: 8443\n" +
		"psk_hex: \"" + testPSKHex + "\"\n" +
		"socks_listen: \"127.0.0.1:10808\"\n"
	if err := writeFile(path, []byte(yamlData)); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.KeyID != "main" {
		t.Fatalf("KeyID = %q, want main", cfg.KeyID)
	}
	if len(cfg.PSK()) != 32 {
		t.Fatal("PSK must decode to 32 bytes")
	}
	// 显式 key_id 应保留。
	yamlData2 := "server_host: example.com\n" +
		"server_port: 8443\n" +
		"psk_hex: \"" + testPSKHex + "\"\n" +
		"key_id: \"user2\"\n" +
		"socks_listen: \"127.0.0.1:10808\"\n"
	path2 := dir + "/client2.yaml"
	if err := writeFile(path2, []byte(yamlData2)); err != nil {
		t.Fatal(err)
	}
	cfg2, err := LoadConfig(path2)
	if err != nil {
		t.Fatal(err)
	}
	if cfg2.KeyID != "user2" {
		t.Fatalf("KeyID = %q, want user2", cfg2.KeyID)
	}
}

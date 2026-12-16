package tunnel

// ALPN 一致性试点（v4.47-alpn1，配服务端 v2.11.1-alpn1）：
//
// 现状核实：HelloChrome_Auto 的 spec 本就带 ALPN 扩展
// [h2, http/1.1]（与 Chrome 一致），旧服务端只宣告 http/1.1、
// 协商结果一直是 http/1.1。试点服务端宣告 [h2, http/1.1] 后，
// 协商结果变 h2——隧道认证包在 TLS 之内、与 ALPN 无关，数据
// 路径不变；变化只在握手指纹与 nginx 式站点一致。
//
// alpn_h2_enabled（默认开）：
//   - 开：显式把 spec 的 ALPN 扩展与 config.NextProtos 都设为
//     [h2, http/1.1]（不依赖 preset 内部值，preset 升级改了
//     ALPN 也不会悄悄漂移）；
//   - 关：ALPN 只 offer [http/1.1]（并去掉 ALPS 扩展，若
//     preset 带的话），协商结果
//     回试点前（对试点服务端也强制 http/1.1），作 A/B 与回滚
//     开关。注意这与 Chrome 的 offer 不同，仅作回滚用。
//
// 只设 config.NextProtos 不够：uTLS 的 wire ALPN 来自 spec 扩展，
// NextProtos 只参与校验服务端选择——两者必须一致设置。

import (
	"net"

	utls "github.com/refraction-networking/utls"
)

// alpnH2 配置开关：不填默认开（试点），显式 false 关。
func (c *Config) alpnH2() bool {
	return c == nil || c.AlpnH2Enabled == nil || *c.AlpnH2Enabled
}

// alpnProtos 开关对应的 ALPN offer 列表。
func alpnProtos(enabled bool) []string {
	if enabled {
		return []string{"h2", "http/1.1"}
	}
	return []string{"http/1.1"}
}

// alpnSpec 取 HelloChrome_Auto spec 并把 ALPN 扩展显式设为
// protos；关 h2 时同时去掉 ALPS（ApplicationSettings，只对 h2
// 有意义，留着与 http/1.1-only offer 不一致）。
func alpnSpec(enabled bool) (*utls.ClientHelloSpec, error) {
	spec, err := utls.UTLSIdToSpec(utls.HelloChrome_Auto)
	if err != nil {
		return nil, err
	}
	protos := alpnProtos(enabled)
	exts := spec.Extensions[:0]
	found := false
	for _, e := range spec.Extensions {
		switch ext := e.(type) {
		case *utls.ALPNExtension:
			ext.AlpnProtocols = protos
			found = true
			exts = append(exts, e)
		case *utls.ApplicationSettingsExtension:
			if enabled {
				exts = append(exts, e)
			}
		default:
			exts = append(exts, e)
		}
	}
	if !found {
		exts = append(exts, &utls.ALPNExtension{AlpnProtocols: protos})
	}
	spec.Extensions = exts
	return &spec, nil
}

// newUTLSConn 按 ALPN 开关建 uTLS 连接（未握手）：spec 扩展与
// config.NextProtos 同步设置。tlsCfg 必须是调用方独占的拷贝
// （tlsConfig() 返回 Clone，满足）。
func newUTLSConn(raw net.Conn, tlsCfg *utls.Config, alpnH2 bool) (*utls.UConn, error) {
	tlsCfg.NextProtos = alpnProtos(alpnH2)
	spec, err := alpnSpec(alpnH2)
	if err != nil {
		return nil, err
	}
	conn := utls.UClient(raw, tlsCfg, utls.HelloCustom)
	if err := conn.ApplyPreset(spec); err != nil {
		return nil, err
	}
	return conn, nil
}

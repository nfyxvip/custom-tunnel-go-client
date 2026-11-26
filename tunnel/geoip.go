// 自定义加密隧道 - Go 客户端：GeoIP 数据（中国 IP 段）
//
// 数据来源：v2fly geoip.dat（https://github.com/v2fly/geoip/releases，
// 2026-11-19 下载，文件 23,876,117 字节）的 CN 条目，经提取、合并后生成。
// 生成工具（不在仓库里）：/tmp/geoip-gen/main.go —— 解析 geoip.dat 的 protobuf，
// 取 country_code == "CN" 的 CIDR，转成起止区间、排序、合并相邻/重叠段后写出。
// 原始 CN CIDR：IPv4 8161 条、IPv6 7028 条；合并后：IPv4 5314 段、IPv6 4661 段。
//
// 文件格式 geoip_cn.bin（小端序）：
//
//	magic "GCN1" | uint32 v4段数 | uint32 v6段数
//	v4 段：每段 8 字节（start uint32, end uint32），按 start 升序
//	v6 段：每段 32 字节（start 16B, end 16B），按 start 升序
//
// 文件共 191,676 字节，go:embed 进二进制，单文件发布。
//
// 查找用二分搜索 O(log n)，不做线性扫描。数据损坏时 lookup 返回 false
// （geoip 规则视为不匹配），不影响其他功能。
package tunnel

import (
	"bytes"
	_ "embed"
	"encoding/binary"
	"net"
	"sort"
)

//go:embed geoip_cn.bin
var geoipCNData []byte

type v4Range struct{ start, end uint32 }
type v6Range struct{ start, end [16]byte }

var (
	geoipV4 []v4Range
	geoipV6 []v6Range
)

func init() {
	geoipV4, geoipV6 = parseGeoIPData(geoipCNData)
}

func parseGeoIPData(data []byte) ([]v4Range, []v6Range) {
	if len(data) < 12 || string(data[:4]) != "GCN1" {
		return nil, nil
	}
	n4 := binary.LittleEndian.Uint32(data[4:8])
	n6 := binary.LittleEndian.Uint32(data[8:12])
	need := 12 + int(n4)*8 + int(n6)*32
	if len(data) < need {
		return nil, nil
	}
	v4 := make([]v4Range, 0, n4)
	off := 12
	for i := uint32(0); i < n4; i++ {
		v4 = append(v4, v4Range{
			start: binary.LittleEndian.Uint32(data[off : off+4]),
			end:   binary.LittleEndian.Uint32(data[off+4 : off+8]),
		})
		off += 8
	}
	v6 := make([]v6Range, 0, n6)
	for i := uint32(0); i < n6; i++ {
		var r v6Range
		copy(r.start[:], data[off:off+16])
		copy(r.end[:], data[off+16:off+32])
		v6 = append(v6, r)
		off += 32
	}
	return v4, v6
}

// IsCNIP 判断 IP 是否属于中国分配的地址段。
// IPv4 映射的 IPv6 地址（::ffff:a.b.c.d）按 IPv4 查。
func IsCNIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip4 := ip.To4(); ip4 != nil {
		v := binary.BigEndian.Uint32(ip4)
		// 找到第一个 start > v 的段，候选是它前一段
		i := sort.Search(len(geoipV4), func(i int) bool { return geoipV4[i].start > v })
		if i == 0 {
			return false
		}
		return v <= geoipV4[i-1].end
	}
	ip16 := ip.To16()
	if ip16 == nil {
		return false
	}
	var b [16]byte
	copy(b[:], ip16)
	i := sort.Search(len(geoipV6), func(i int) bool {
		return bytes.Compare(geoipV6[i].start[:], b[:]) > 0
	})
	if i == 0 {
		return false
	}
	return bytes.Compare(b[:], geoipV6[i-1].end[:]) <= 0
}

// GeoIPRangeCounts 返回内置 CN 段的数量（v4 段数，v6 段数），供日志/测试用。
func GeoIPRangeCounts() (int, int) { return len(geoipV4), len(geoipV6) }

// 自定义加密隧道 - Go 客户端：GeoSite 数据（中国域名清单）
//
// 数据来源：v2fly domain-list-community（https://github.com/v2fly/domain-list-community，
// release 20261118141523 的 dlc.dat_plain.yml）的 "cn" 分类，共 6760 条。
// 生成工具（不在仓库里）：/tmp/geosite-gen/main.go —— 解析 YAML 的 cn 分类，
// 按类型拆成 suffix（domain 型，后缀匹配）6713 条、full（精确）44 条、
// regexp 3 条；去掉 @ads/@cn/@telemetry 等属性标记（plain geosite:cn 匹配不
// 过滤属性，与 V2Ray 的 geosite:cn 语义一致）；keyword 型在该版本 cn 分类里
// 是 0 条，所以没有 keyword 数据。
//
// 文件格式 geosite_cn.bin（小端序，与 geoip_cn.bin 同风格）：
//
//	magic "GSN1" | uint32 nSuffix | uint32 nFull | uint32 nRegexp
//	suffix 条目：[uint8 len][bytes] * nSuffix，按字节升序
//	full 条目：  [uint8 len][bytes] * nFull，按字节升序
//	regexp 条目：[uint8 len][bytes] * nRegexp（Go regexp 语法，启动时编译）
//
// 文件共 89,869 字节，go:embed 进二进制，单文件发布。
//
// 匹配语义（与 V2Ray geosite:cn 一致）：
//
//	suffix：host 本身或任一按标签切分的后缀等于条目即命中，如 baidu.com 命中
//	  www.baidu.com 和 baidu.com；notbaidu.com 不命中（标签边界）；cn 条目
//	  使所有 .cn 域名命中。
//	full：仅精确相等命中，如 api.alibabacloud.com 只命中它自己，
//	  sub.api.alibabacloud.com 不命中。
//	regexp：Go regexp 匹配（条目自带 ^/$ 锚点），如 *.awsdns-cn-12.com。
//
// 只对域名生效，IP 字面量一律不命中。数据损坏时匹配全部返回 false
// （geosite 规则视为不匹配），不影响其他功能。
package tunnel

import (
	_ "embed"
	"encoding/binary"
	"net"
	"regexp"
	"sort"
	"strings"
)

//go:embed geosite_cn.bin
var geositeCNData []byte

var (
	geositeSuffix []string         // domain 型：后缀匹配，已排序
	geositeFull   []string         // full 型：精确匹配，已排序
	geositeRegexp []*regexp.Regexp // regexp 型：启动时编译，编译失败的跳过
)

func init() {
	geositeSuffix, geositeFull, geositeRegexp = parseGeositeData(geositeCNData)
}

func parseGeositeData(data []byte) ([]string, []string, []*regexp.Regexp) {
	if len(data) < 16 || string(data[:4]) != "GSN1" {
		return nil, nil, nil
	}
	nSuffix := binary.LittleEndian.Uint32(data[4:8])
	nFull := binary.LittleEndian.Uint32(data[8:12])
	nRegexp := binary.LittleEndian.Uint32(data[12:16])
	off := 16
	readList := func(n uint32) ([]string, bool) {
		list := make([]string, 0, n)
		for i := uint32(0); i < n; i++ {
			if off >= len(data) {
				return nil, false
			}
			l := int(data[off])
			off++
			if off+l > len(data) {
				return nil, false
			}
			list = append(list, string(data[off:off+l]))
			off += l
		}
		return list, true
	}
	suffix, ok := readList(nSuffix)
	if !ok {
		return nil, nil, nil
	}
	full, ok := readList(nFull)
	if !ok {
		return nil, nil, nil
	}
	res, ok := readList(nRegexp)
	if !ok {
		return nil, nil, nil
	}
	var compiled []*regexp.Regexp
	for _, r := range res {
		re, err := regexp.Compile(r)
		if err != nil {
			continue // 生成器已校验过，这里是防御：坏规则直接跳过
		}
		compiled = append(compiled, re)
	}
	return suffix, full, compiled
}

// MatchGeositeCN 判断域名是否在中国域名清单（GeoSite:CN）里。
// host 应已小写；这里再做一次小写与去空白，调用方直接传原始 host 也安全。
// IP 字面量一律返回 false（GeoSite 只匹配域名）。
func MatchGeositeCN(host string) bool {
	h := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(host, ".")))
	if h == "" || net.ParseIP(h) != nil {
		return false
	}
	// full：精确匹配，二分搜索
	if i := sort.SearchStrings(geositeFull, h); i < len(geositeFull) && geositeFull[i] == h {
		return true
	}
	// suffix：按标签逐级剥掉左端再查（标签边界，不会把 notbaidu.com 判成 baidu.com）
	for s := h; ; {
		if i := sort.SearchStrings(geositeSuffix, s); i < len(geositeSuffix) && geositeSuffix[i] == s {
			return true
		}
		if idx := strings.IndexByte(s, '.'); idx >= 0 {
			s = s[idx+1:]
		} else {
			break
		}
	}
	// regexp：只有 3 条，线性匹配即可
	for _, re := range geositeRegexp {
		if re.MatchString(h) {
			return true
		}
	}
	return false
}

// GeositeCounts 返回内置 CN 域名清单的数量（suffix 段数，full 段数，regexp 段数），供日志/测试用。
func GeositeCounts() (int, int, int) {
	return len(geositeSuffix), len(geositeFull), len(geositeRegexp)
}

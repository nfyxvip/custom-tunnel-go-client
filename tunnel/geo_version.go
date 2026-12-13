package tunnel

import (
	"log"
	"sync"
	"time"
)

// Geo 数据版本与更新通道（Batch 4）。
//
// 内置数据是 go:embed 的静态快照，没有自动更新通道——自动拉取需要
// 签名校验与回滚设计，仓促上线风险大于收益（数据过期只是分流命中率
// 缓慢下降，不影响连通性）。当前通道是手动更新，步骤：
//
//  1. GeoIP：从 https://github.com/v2fly/geoip/releases 下载最新
//     geoip.dat，提取 CN 条目 CIDR，转起止区间、排序、合并后按
//     geoip.go 头注释的 GCN1 格式写出 geoip_cn.bin；
//  2. GeoSite：从 https://github.com/v2fly/domain-list-community
//     下载最新 dlc.dat_plain.yml，取 cn 分类按类型拆分后按
//     geosite.go 头注释的 GSN1 格式写出 geosite_cn.bin；
//  3. 更新下面两个版本常量与日期，跑 go test ./tunnel/ -run Geo，
//     随新版客户端一起发布（Android 内核同步重编）。
//
// 启动时 LoadConfig 打一条版本日志，数据超过 geoDataStaleAfter
// 未更新再打一条过期警告，提醒走上面的手动流程。
const (
	// GeoIPDataVersion 内置 geoip_cn.bin 的数据版本（来源与日期）。
	GeoIPDataVersion = "v2fly geoip.dat CN, 2026-11-19"
	// GeositeDataVersion 内置 geosite_cn.bin 的数据版本（release 号）。
	GeositeDataVersion = "v2fly domain-list-community 20261118141523 CN"
)

// geoDataDate 内置数据的新旧基准日（两份数据取较旧者）。
var geoDataDate = time.Date(2026, 11, 18, 0, 0, 0, 0, time.UTC)

// geoDataStaleAfter 数据过期提醒阈值。
const geoDataStaleAfter = 180 * 24 * time.Hour

// GeoDataVersions 返回内置 geo 数据版本（控制台/日志用）。
func GeoDataVersions() (geoip, geosite string) {
	return GeoIPDataVersion, GeositeDataVersion
}

var geoVersionLogOnce sync.Once

// logGeoDataVersion 启动时打一次 geo 数据版本与段数，过期则警告。
// 只打一次：LoadConfig 可能被测试/重载多次调用。
func logGeoDataVersion() {
	geoVersionLogOnce.Do(func() {
		v4, v6 := GeoIPRangeCounts()
		suffix, full, re := GeositeCounts()
		log.Printf("geo data: geoip [%s] %d v4 + %d v6 ranges; geosite [%s] %d suffix + %d full + %d regexp",
			GeoIPDataVersion, v4, v6, GeositeDataVersion, suffix, full, re)
		if age := time.Since(geoDataDate); age > geoDataStaleAfter {
			log.Printf("WARNING: built-in geo data is %d days old; split-rule accuracy degrades over time, update geoip_cn.bin/geosite_cn.bin (see tunnel/geo_version.go) and ship a new client build",
				int(age.Hours()/24))
		}
	})
}

#!/usr/bin/env bash
# release-check.sh — 发布前一致性检查（v4.34）。
# 用法：bash scripts/release-check.sh v4.34 [--full]
# 检查：tunnel.ClientVersion、README 当前版本行、CHANGELOG 首条
# 与目标 tag 一致；示例配置不含真实拓扑域名；--full 再跑
# gofmt/vet/test -race，并（若同级服务端仓存在）构建服务端
# 跑条带生命周期集成测试（TestIntegrationStripe*）。
set -u
cd "$(dirname "$0")/.." || exit 1
TAG="${1:?usage: release-check.sh vX.Y.Z [--full]}"
fail=0
check() {
  if grep -q "$2" "$3"; then echo "OK   $1"; else echo "FAIL $1 ($3 缺 $2)"; fail=1; fi
}
check "ClientVersion" "var ClientVersion = \"$TAG\"" tunnel/version.go
check "README current version" "当前版本 \*\*$TAG\*\*" README.md
top=$(grep -m1 '^## v' CHANGELOG.md)
case "$top" in "## $TAG "*) echo "OK   CHANGELOG first entry is $TAG" ;;
  *) echo "FAIL CHANGELOG first entry: $top (want $TAG)"; fail=1 ;; esac
if grep -qE '655343|lsj33|sgun\.|sanfo|cloudcone|sgtx|lax1' config.example.yaml; then
  echo "FAIL config.example.yaml 含真实拓扑"; fail=1
else
  echo "OK   config.example.yaml scrubbed"
fi
if [ "${2:-}" = "--full" ]; then
  test -z "$(gofmt -l tunnel console proxy cmd)" || { echo "FAIL gofmt"; fail=1; }
  go vet ./tunnel/... ./proxy/... ./console/... ./cmd/client/... || fail=1
  go test -race -count=1 ./tunnel/... ./proxy/... ./console/... ./cmd/client/... || fail=1
  if [ -d ../custom-tunnel-go ]; then
    tmp=$(mktemp -d)
    (cd ../custom-tunnel-go && go build -o "$tmp/tunnel-server" .) || fail=1
    TUNNEL_SERVER_BIN="$tmp/tunnel-server" go test ./tunnel/ -run 'TestIntegrationStripe' -count=1 -v || fail=1
    rm -rf "$tmp"
  else
    echo "SKIP stripe integration: ../custom-tunnel-go not found"
  fi
fi
exit "$fail"

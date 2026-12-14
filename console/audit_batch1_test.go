package console

// 2026-12-14 审计第一批：连通性测试 innerHTML XSS 回归。
// exitIP/error 来自明文 HTTP 回显，前端不得拼 innerHTML。

import (
	"strings"
	"testing"
)

func TestAuditBatch1ConsoleNoInnerHTMLInjection(t *testing.T) {
	html := string(indexHTML)
	// testNode 区域不得再出现 innerHTML 拼接外部内容。
	start := strings.Index(html, "async function testNode()")
	end := strings.Index(html, "async function exitClient()")
	if start < 0 || end < 0 || end <= start {
		t.Fatal("testNode function not found in index.html")
	}
	section := html[start:end]
	if strings.Contains(section, ".innerHTML") {
		t.Fatal("testNode must not use innerHTML (exitIP/error are untrusted plaintext echoes)")
	}
	if !strings.Contains(section, "textContent") {
		t.Fatal("testNode must render via textContent")
	}
	// 全页 innerHTML 只剩静态内容两处（proxy 状态静态 span、
	// nodes 容器清空），新增拼接需重新审计。
	if n := strings.Count(html, ".innerHTML"); n > 3 {
		t.Fatalf("innerHTML occurrences = %d, want <= 3 (incl. comment)", n)
	}
}

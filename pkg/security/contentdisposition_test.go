package security

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestContentDispositionAttachment(t *testing.T) {
	// 纯 ASCII 名原样输出，不带 filename*
	assert.Equal(t, `attachment; filename="report.pdf"`,
		ContentDispositionAttachment("report.pdf"))

	// 非 ASCII 名：filename= 回退 ASCII 兜底 download，filename* 承载原名
	got := ContentDispositionAttachment("报表.pdf")
	assert.Equal(t, `attachment; filename="download"; filename*=UTF-8''%E6%8A%A5%E8%A1%A8.pdf`, got)

	// 含 ASCII 片段同样整体走 filename*（filename= 仍为 download）
	got = ContentDispositionAttachment("2026年度报告-v2.pdf")
	assert.Equal(t, `attachment; filename="download"; filename*=UTF-8''2026%E5%B9%B4%E5%BA%A6%E6%8A%A5%E5%91%8A-v2.pdf`, got)

	// 无扩展名纯中文
	assert.Equal(t, `attachment; filename="download"; filename*=UTF-8''%E5%B9%B4%E5%BA%A6%E6%80%BB%E7%BB%93`,
		ContentDispositionAttachment("年度总结"))

	// 引号/控制字符消毒（防头断义/头注入）
	got = ContentDispositionAttachment("a\"b\r\nX.pdf")
	assert.NotContains(t, got, "\r")
	assert.NotContains(t, got, "\n")
	assert.NotContains(t, got, `"b`)
	assert.Contains(t, got, `filename="a_b__X.pdf"`)

	// RFC5987 attr-char 外字符逐字节编码：裸 ';' 会截断头参数，必须 %3B
	got = ContentDispositionAttachment("报告;v2.pdf")
	assert.Contains(t, got, `filename*=UTF-8''%E6%8A%A5%E5%91%8A%3Bv2.pdf`)

	// 空名回退 download
	assert.Equal(t, `attachment; filename="download"`, ContentDispositionAttachment(""))
}

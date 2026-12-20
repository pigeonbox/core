package security

import "github.com/oekit/pkg/pathx"

// ContentDispositionAttachment 构造下载 Content-Disposition（RFC 6266 + 5987）。
//
// 安全转义收编 oekit/pkg/pathx.ContentDisposition：引号族/反斜杠/控制字符
// （含 CR/LF，防响应头注入）替换为下划线；纯 ASCII 名进 filename=；含非 ASCII
// 时 filename= 回退 ASCII 兜底名 "download"，精确名走 filename*=UTF-8” percent
// 编码（RFC 5987 attr-char 白名单，UTF-8 逐字节）。
func ContentDispositionAttachment(name string) string {
	return pathx.ContentDisposition("attachment", name)
}

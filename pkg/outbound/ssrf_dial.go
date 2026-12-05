package outbound

import (
	"context"
	"net"

	"github.com/pigeonbox/core/pkg/security"
)

// ssrfDialContext 拨号时刻 SSRF 复判（core#164 TOCTOU / DNS rebinding）。
//
// 实现已收编到 pkg/security.SSRFDialContext（core#250：storage/opendal 自建
// HTTP 驱动也要同一守卫，守卫不能住在 outbound 包里）；保留本薄包装是为了
// 出站注册表与既有测试的调用面不变。
func ssrfDialContext(base *net.Dialer) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return security.SSRFDialContext(base)
}

// httpclient.go 存储后端自建 HTTP 客户端的拨号期 SSRF 复判（core#250 收尾）。
//
// 背景：存储端点（onedrive / webhdfs / azblob）在保存期已过
// security.ValidateEndpointURL（allow_private_networks=off 时禁私网/回环/
// 链路本地）；但这些驱动不走 pkg/outbound，直连 net/http 默认拨号器 ⇒
// 「校验时解析」与「连接时解析」两次独立 DNS 之间的 rebinding 窗口仍在。
//
// 本包装把 security.SSRFDialContext（与出站注册表同一判据、同一开关）接到
// 传输层：拨号当场解析 → 逐 IP BlockedIP → 直连已判定 IP。
// 局域网 NAS 存储仍需 security.ssrf.allow_private_networks=true（与保存期
// 校验同一开关，不会误杀受支持的内网存储形态）。
package opendal

import (
	"net"
	"net/http"
	"time"

	"github.com/pigeonbox/core/pkg/security"
)

// newSSRFGuardedTransport 返回挂拨号复判的 Transport（克隆默认传输以保留
// 连接池参数/代理环境变量语义）。
func newSSRFGuardedTransport() *http.Transport {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.DialContext = security.SSRFDialContext(&net.Dialer{
		Timeout:   30 * time.Second,
		KeepAlive: 30 * time.Second,
	})
	return tr
}

// newSSRFGuardedClient 带客户端级超时的守卫客户端。
func newSSRFGuardedClient(timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout, Transport: newSSRFGuardedTransport()}
}

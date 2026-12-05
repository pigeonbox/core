package admin

// TestMain：本包孤儿清理用例用 httptest 在 127.0.0.1 起真 WebDAV 服务
// （模拟局域网 NAS 存储这一受支持的生产形态）⇒ 打开
// security.ssrf.allow_private_networks。core#250 起 WebDAV 驱动挂拨号期
// SSRF 复判，不打开该开关会把测试服务拒掉。

import (
	"os"
	"testing"

	"github.com/pigeonbox/core/conf"
)

func TestMain(m *testing.M) {
	conf.SetGlobalConfig(&conf.AppConfiguration{
		Security: conf.SecurityConfig{SSRF: conf.SSRFConfig{AllowPrivateNetworks: true}},
	})
	os.Exit(m.Run())
}

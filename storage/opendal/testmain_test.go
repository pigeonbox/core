package opendal

// TestMain：本包集成测试用 httptest 在 127.0.0.1 起真 WebDAV/HTTP 假服务，
// 模拟的就是「局域网 NAS 存储」这一受支持的生产形态 ⇒ 打开
// security.ssrf.allow_private_networks（与真实 NAS 部署所需的开关一致）。
// core#250 起存储驱动挂拨号期 SSRF 复判，不打开该开关会把测试服务拒掉。
// httpclient_test 里的严格口径用例自行 SetGlobalConfig 覆盖并在结束后还原。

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

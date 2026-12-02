package bootstrap

import (
	"testing"

	"github.com/cloudwego/hertz/pkg/app/server"

	"github.com/pigeonbox/core/conf"
	"github.com/pigeonbox/core/gen/router"
)

// TestBodyLimitClassCoversFileBodyRoutes 单请求体分级守卫（core#244 永久回归）：
//
//  1. 正向（死条目检测）：bodyLimitFor 的每个特殊分级前缀必须命中 ≥1 条真实
//     注册路由——前缀写错 ⇒ 该类端点落回 JSON 默认面 ⇒ 合法大表单/大分片被
//     upload_size 顶成 413（或反之，豁免面失守）；
//  2. 反向（漏登记检测）：**会读 multipart/FormFile 的端点**必须落在非默认
//     分级——新增此类端点漏登记会落到 JSON 默认面（upload_size），头部开销
//     与多文件总量被误杀；该清单是手工台账（路由表不携带 body 形态元数据），
//     新增文件体端点时必须同步维护 bootstrap/bodylimit.go 与本清单。
func TestBodyLimitClassCoversFileBodyRoutes(t *testing.T) {
	prev := config
	config = &conf.AppConfiguration{
		MCP:      conf.MCPConfig{Enabled: true},
		Security: conf.SecurityConfig{OIDC: conf.OIDCConfig{Enabled: true}},
		UI:       conf.UIConfig{ExposeOpenAPI: true},
	}
	defer func() { config = prev }()

	h := server.New(server.WithHostPorts("127.0.0.1:0"))
	router.GeneratedRegister(h)
	customizedRegister(h)

	type route struct{ method, path string }
	var actual []route
	for _, r := range h.Routes() {
		actual = append(actual, route{r.Method, r.Path})
	}
	if len(actual) == 0 {
		t.Fatal("路由表为空，测试环境装配失败")
	}

	// ---- 正向：分级前缀必须命中真实路由（死条目检测）----
	// 与 middleware.bodyLimitFor 的特殊分支一一对应。
	classPrefixes := []struct {
		method, prefix string
	}{
		{method: "PUT", prefix: "/api/v1/presign/upload-direct"},
		{method: "POST", prefix: "/chunk/upload/chunk/"},
		{method: "POST", prefix: "/share/file"},
		{method: "POST", prefix: "/api/v1/share/multi-direct"},
		{method: "POST", prefix: "/api/v1/request/"},
		{method: "POST", prefix: "/api/v1/federation/deliver"},
	}
	for _, cp := range classPrefixes {
		found := false
		for _, r := range actual {
			if r.method == cp.method && len(r.path) >= len(cp.prefix) && r.path[:len(cp.prefix)] == cp.prefix {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("bodyLimitFor 分级前缀 %s %q 未命中任何真实路由（死条目 ⇒ 该类端点实际走默认面），请修正前缀或删除",
				cp.method, cp.prefix)
		}
	}

	// ---- 反向：文件体端点必须非默认分级（漏登记检测）----
	// 台账：所有 c.FormFile / c.MultipartForm 消费端点（grep FormFile|MultipartForm）。
	fileBodyRoutes := []route{
		{method: "POST", path: "/share/file/"},
		{method: "POST", path: "/api/v1/share/multi-direct"},
		{method: "POST", path: "/api/v1/request/:token/upload"},
		{method: "POST", path: "/api/v1/federation/deliver"},
		{method: "POST", path: "/chunk/upload/chunk/:upload_id/:chunk_index"},
		{method: "PUT", path: "/api/v1/presign/upload-direct/:uploadID"},
	}
	// 默认面基准：同 method 下任意非特殊路径的分级值。
	for _, fr := range fileBodyRoutes {
		// 台账条目必须仍存在于真实路由表（路由改名 ⇒ 台账同步）。
		exists := false
		for _, r := range actual {
			if r == fr {
				exists = true
				break
			}
		}
		if !exists {
			t.Errorf("文件体端点 %s %s 不在真实路由表中（路由已改名/删除？请同步台账）", fr.method, fr.path)
			continue
		}
		classed := bodyLimitFor(fr.method, fr.path)
		def := bodyLimitFor(fr.method, "/__json_default_probe__")
		if classed == def {
			t.Errorf("%s %s 落在 JSON 默认分级（%d）——文件体端点必须显式分级（漏登记会让 multipart 头部开销/多文件总量被 upload_size 误杀）",
				fr.method, fr.path, def)
		}
	}
}

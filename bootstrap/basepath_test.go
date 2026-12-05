package bootstrap

// 二级路径部署（server.base_path）回归：规范化、路由前缀、SPA/静态回退、
// 探针根别名、前缀外 404。上游需求形态见 FileCodeBox #541。

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/cloudwego/hertz/pkg/app/server"
	"github.com/cloudwego/hertz/pkg/common/ut"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pigeonbox/core/conf"
	"github.com/pigeonbox/core/gen/router"
)

func TestNormalizeBasePath(t *testing.T) {
	cases := []struct {
		raw     string
		want    string
		wantErr bool
	}{
		{"", "", false},
		{"/", "", false},
		{"filecodebox", "/filecodebox", false},
		{"/filecodebox", "/filecodebox", false},
		{"/filecodebox/", "/filecodebox", false},
		{"/a/b/", "/a/b", false},
		{"/a//b", "/a/b", false},
		{" /pb ", "/pb", false},
		{"/../etc", "", true},
		{"/a/../b", "", true},
		{"/a b", "", true},
		{"/a?x=1", "", true},
		{"/a#frag", "", true},
		{"/a\\b", "", true},
	}
	for _, c := range cases {
		got, err := conf.NormalizeBasePath(c.raw)
		if c.wantErr {
			assert.Error(t, err, "raw=%q 应被拒绝", c.raw)
			continue
		}
		require.NoError(t, err, "raw=%q", c.raw)
		assert.Equal(t, c.want, got, "raw=%q", c.raw)
	}
}

// TestBasePathDeployment 以真实路由注册 + 内存执行验证「同一进程挂前缀」的
// 全部关键面。数据库/静态目录按现有测试惯例用包级变量注入。
func TestBasePathDeployment(t *testing.T) {
	prevConfig := config
	prevStatic := staticOpts
	t.Cleanup(func() {
		config = prevConfig
		staticOpts = prevStatic
	})

	dir := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "assets"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "assets", "a.js"), []byte("console.log(1)"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "index.html"), []byte("<html>spa</html>"), 0o644))
	staticOpts.StaticDir = dir

	config = &conf.AppConfiguration{
		Server:   conf.ServerConfig{BasePath: "/filecodebox"},
		UI:       conf.UIConfig{ExposeOpenAPI: true},
		Security: conf.SecurityConfig{},
	}

	h := server.New(server.WithHostPorts("127.0.0.1:0"), server.WithBasePath("/filecodebox"))
	sc := conf.ServerConfig{BasePath: "/filecodebox"}
	h.Use(basePathNormalize(sc.NormalizedBasePath()))
	router.GeneratedRegister(h)
	customizedRegister(h)

	// 1) IDL 生成路由挂前缀。
	w := ut.PerformRequest(h.Engine, "GET", "/filecodebox/health", nil)
	assert.Equal(t, 200, w.Code)
	assert.Contains(t, w.Body.String(), "ok")

	// 2) 手写路由挂前缀（database 未初始化 ⇒ 深度就绪 503，但路由必须命中）。
	w = ut.PerformRequest(h.Engine, "GET", "/filecodebox/readyz", nil)
	assert.Equal(t, 503, w.Code, "应命中前缀化 /readyz 而非 SPA/404")

	// 3) 探针根别名：探针不跟 base_path。
	w = ut.PerformRequest(h.Engine, "GET", "/readyz", nil)
	assert.Equal(t, 503, w.Code)
	w = ut.PerformRequest(h.Engine, "GET", "/health", nil)
	assert.Equal(t, 200, w.Code)
	w = ut.PerformRequest(h.Engine, "GET", "/ping", nil)
	assert.Equal(t, 200, w.Code)
	assert.Equal(t, "pong", w.Body.String())

	// 4) 静态资源：全路径剥段数随 base_path 变化（PathRewrite 回归点）。
	w = ut.PerformRequest(h.Engine, "GET", "/filecodebox/assets/a.js", nil)
	assert.Equal(t, 200, w.Code)
	assert.Equal(t, "console.log(1)", w.Body.String())

	// 5) SPA 回退只发生在前缀内。
	w = ut.PerformRequest(h.Engine, "GET", "/filecodebox/", nil)
	assert.Equal(t, 200, w.Code)
	assert.Contains(t, w.Body.String(), "<html>spa</html>")

	// 6) 前缀外：根路径 302 到前缀；其余 404（不吞成 index.html）。
	w = ut.PerformRequest(h.Engine, "GET", "/", nil)
	assert.Equal(t, 302, w.Code)
	assert.Equal(t, "/filecodebox/", string(w.Header().Peek("Location")))

	w = ut.PerformRequest(h.Engine, "GET", "/assets/a.js", nil)
	assert.Equal(t, 404, w.Code)

	// 7) 前缀内 API 未命中仍返回 JSON 404 与非 API 路径区分。
	w = ut.PerformRequest(h.Engine, "GET", "/filecodebox/api/v1/nope", nil)
	assert.Equal(t, 404, w.Code)

	// 8) OpenAPI 骨架路径不带部署前缀（契约/文档口径稳定）。
	for _, rt := range h.Routes() {
		assert.NotContains(t, stripBasePath(rt.Path, "/filecodebox"), "/filecodebox",
			"骨架路径不应残留部署前缀: %s", rt.Path)
	}
}

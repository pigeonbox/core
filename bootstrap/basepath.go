package bootstrap

// 职责：二级路径部署（server.base_path / PB_SERVER_BASE_PATH）的运行时支撑。
//
// 设计（上游 FileCodeBox #541 的等价能力）：
//   - 路由树统一挂前缀：server.New 时传 hertz server.WithBasePath，根 RouterGroup
//     的 basePath 生效 ⇒ 生成路由、手写路由、StaticFS 全部自动带前缀；
//   - 路径规范化：路由匹配**之后**由 basePathNormalize 中间件剥掉前缀，让后续
//     全部中间件与 handler 继续看到与根路径部署一致的规范路径（限流分桶、
//     部署面门卫、bodylimit、openapi 分类等零改动）；
//   - 探针不跟前缀：/health /live /ready /readyz /ping 保持根路径，K8s probe
//     与监控抓取无需迁移（见 routes_custom.go NoRoute 的根探针别名）；
//   - SPA/静态：前缀内的未命中路径回退 index.html，前缀外一律 404（除探针）。

import (
	"context"
	"strings"

	"github.com/cloudwego/hertz/pkg/app"

	genhealth "github.com/pigeonbox/core/gen/handler/health"
)

// basePathStrippedKey 标记「本请求的路由已按 base_path 剥前缀」。
// NoRoute 据此区分「前缀内的 SPA 页面」与「前缀外的杂散路径」。
const basePathStrippedKey = "pb.base_path_stripped"

// basePathNormalize 在路由匹配后把 URI.Path 剥回规范路径。
//
// 必须在业务中间件之前注册（路由匹配用的是原始带前缀路径，改写只影响
// 后续中间件/handler 的 path 读取，不影响路由结果）。
func basePathNormalize(basePath string) app.HandlerFunc {
	if basePath == "" {
		return func(ctx context.Context, c *app.RequestContext) { c.Next(ctx) }
	}
	return func(ctx context.Context, c *app.RequestContext) {
		p := string(c.Request.URI().Path())
		switch {
		case p == basePath:
			c.Request.URI().SetPath("/")
			c.Set(basePathStrippedKey, true)
		case strings.HasPrefix(p, basePath+"/"):
			c.Request.URI().SetPath(strings.TrimPrefix(p, basePath))
			c.Set(basePathStrippedKey, true)
		}
		c.Next(ctx)
	}
}

// stripBasePath 从前缀化路径里剥掉 basePath（供 OpenAPI 骨架等需要
// 规范路径的消费方使用；不在前缀内原样返回）。
func stripBasePath(path, basePath string) string {
	if basePath == "" {
		return path
	}
	if path == basePath {
		return "/"
	}
	if strings.HasPrefix(path, basePath+"/") {
		return strings.TrimPrefix(path, basePath)
	}
	return path
}

// serveRootProbe 处理「不跟 base_path」的根探针别名。
//
// 仅在 NoRoute 且 base_path 非空时被调用：前缀部署下这些路径不再有
// 注册路由（生成路由也挂到了前缀下），但探测语义要求它们保持根路径。
// 返回 false 表示 path 不是探针。
func serveRootProbe(ctx context.Context, c *app.RequestContext, path string) bool {
	switch path {
	case "/health":
		genhealth.Health(ctx, c)
	case "/live":
		genhealth.Liveness(ctx, c)
	case "/ready":
		genhealth.Readiness(ctx, c)
	case "/ping":
		genhealth.Ping(ctx, c)
	case "/readyz":
		readinessHandler(ctx, c)
	default:
		return false
	}
	return true
}

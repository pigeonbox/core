// bodylimit.go —— 单请求体上限中间件（core#244）。
//
// 问题陈述（2026-12-02 lab 实测，ghcr.io/pigeonbox/server:7.2.0）：
//
// 起服处 server.WithMaxRequestBodySize(gate.HTTPBodyLimit()) 在
// WithStreamBody(true) 下**不产生任何 413**：hertz v0.10.6
// ContinueReadBodyStream 对 errBodyTooLarge 的处理是「转成流式继续、
// 返回 nil」（pkg/protocol/http1/req/request.go），该选项在流式模式下只是
// 初始缓冲阈值（且被 maxContentLengthInStream=8KB 压住）——即
// 「应用层强制」在代码注释里存在、在 wire 上不存在。实测：
//
//   - presign 直传 PUT 11MB / 10MB+1 / 100MB 全部 HTTP=200；
//   - JSON 绑定走 Request.BodyE()（CopyZeroAlloc 全量拷贝）⇒ 未认证
//     POST /admin/login 发 90MB body 直接把 512Mi limit 的 pod 打成
//     OOMKilled（exit 137，kubectl 实录），且通用 API 块 60s 超时掐断后
//     后端 access log 无任何记录（请求未完成不落日志，排障盲区）。
//
// 本中间件在 handler 之前按 Content-Length 预判（流式模式下 body 尚未读入），
// 超限 413 typed error（CodeTooLarge=10010）且 body 零读入。multipart 依赖
// 起服处 WithDisablePreParseMultipartForm(true)（与 StreamBody 成对，hertz
// 文档点名的搭配）：否则 hertz 在分发**之前**就把 multipart 全量解析进内存/
// 临时文件，本中间件的 CL 预判对 multipart 面失效（解析先于中间件）。
//
// 为什么在 bootstrap 而不是 pkg/middleware：① 分级需要 route 感知（与
// rateLimitBucket 同族，放路由装配层）；② 容量读数必须走 pkg/gate 执行点
// （resource_entry_guard 层②：裸 utils.GetMax* 是红线；且 gate→middleware
// 已有 import，middleware→gate 会成环）；③ 分片面要与 storage.MaxChunkBytes
// 同源（internal/arch 规则1：pkg 不得 import storage，pkg/middleware 放不下）。
//
// 分级（bodyLimitFor，0 = 不限）：
//
//   - presign 直传（PUT /api/v1/presign/upload-direct/…）：body 即文件本体，
//     限 upload.max_file_size（0=不限——handler 流式落盘内存安全，物理上限
//     归 nginx PB_MAX_BODY_SIZE；Complete 阶段还有实际大小复查）；
//   - 分片 part（POST /chunk/upload/chunk/…）：storage.MaxChunkBytes + multipart
//     开销余量，与 app/chunk.ValidateChunkBytes 同一符号（无漂移面）；
//   - 单/多文件表单（/share/file/、/api/v1/share/multi-direct、
//     /api/v1/request/:token/upload）：upload.upload_size + 余量。前端
//     useUploadPlan 的 bodyCap（uploadSize−1MB，未配置时 8MB 兜底）保证
//     合法流量不超；upload_size 未配置/为 0 时回退 10MB——该面不存在
//     「无限表单」的合法场景（0=不限 的单请求语义不外延到本中间件，
//     内存面永远有界）；
//   - 联邦投递（POST /api/v1/federation/deliver）：federationBodyLimit 固定
//     256MB。多文件总量无法从 per-file 闸（max_file_size × N）推导出内存
//     安全值：multipart 中 ≤16MB 的分片常驻内存（hertz
//     DefaultMaxInMemoryFileSize），上限必须压在小内存 pod（512Mi）可承受
//     范围。代价：>256MB 的单发跨站投递被拒——已知牺牲，后续走分片化联邦
//     或按路由 nginx client_max_body_size（见 #244）；
//   - 其余（JSON/表单默认面）：upload.upload_size（未配置回退 10MB）。
//
// chunked（无 Content-Length，hertz ContentLength()==-1）一律拒绝：预判依赖
// CL，放行 chunked = 放行整个防线。前端 XHR/fetch 对 string/Blob/FormData
// 恒带 CL，不受影响；nginx 通用 API 块缓冲后转发也恒带 CL。
package bootstrap

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/cloudwego/hertz/pkg/app"
	"github.com/pigeonbox/contracts/errcode"

	"github.com/pigeonbox/core/pkg/gate"
	"github.com/pigeonbox/core/pkg/resp"
	"github.com/pigeonbox/core/storage"
)

const (
	// defaultAPIBodyLimit upload.upload_size 未配置（或为 0）时的兜底单请求体
	// 上限。与 pkg/gate 的历史 defaultHTTPBodyLimit 同值（10MB）——也是
	// mcp.max_file_size 出厂 6MB（base64 后约 8MB）所依赖的「默认请求体上限」。
	defaultAPIBodyLimit = 10 << 20

	// multipartSlack multipart 边界 + Content-Disposition 头 + 文件名 + 其余
	// 表单字段的开销余量。handler 侧闸的是 **file.Size**（不含开销），中间件
	// 闸的是整个 body ⇒ 必须留出头部空间，否则「恰好等于上限的合法文件」被
	// 开销顶成 413（边界错位）。64KB 对边界(≤60B)+头(<1KB)+字段值足够宽裕；
	// 余量不是攻击面——超限文件本身仍被 handler 的文件级闸拦下。
	multipartSlack = 64 << 10

	// federationBodyLimit 联邦投递单请求体上限（见文件头注释：多文件总量与
	// 内存安全无法兼得，取 256MB 固定值压住 512Mi pod 的 OOM 面）。
	federationBodyLimit = 256 << 20
)

// bodyLimit 单请求体上限中间件（core#244）。注册位置：限流之后、业务链之前
// （超限请求同样消耗限流桶，防止「廉价 413 洪水」绕过 QPS 约束）。
//
// ⚠️ hertz 断链语义：RequestContext.Next 是**循环**（index++ 遍历剩余
// handler），拒绝路径只 return **不断链**——handler 照跑、状态被 200 覆盖
// （单测实录：413 JSON 与 handler JSON 拼在同一响应体）。必须 c.Abort()
// （置 index=AbortIndex）后 return，与 auth/ratelimit 中间件同款。
func bodyLimit() app.HandlerFunc {
	return func(ctx context.Context, c *app.RequestContext) {
		limit := bodyLimitFor(string(c.Request.Method()), string(c.Request.URI().Path()))
		cl := c.Request.Header.ContentLength()
		switch {
		case cl < 0:
			// -1 = chunked（无 CL，预判失效 ⇒ 拒）；-2 = 无 CL 无 TE 的空体
			// （hertz 按空请求处理，无内存面，放行交给 handler 判参）。
			if cl == -1 {
				resp.NewErrorWithMessage(c, errcode.CodeInvalidParam,
					"缺少 Content-Length：该端点不接受 chunked 请求体")
				c.Abort()
				return
			}
		case limit > 0 && int64(cl) > limit:
			resp.NewErrorWithMessage(c, errcode.CodeTooLarge,
				fmt.Sprintf("请求体过大: 最大允许 %d 字节", limit))
			c.Abort()
			return
		}
		c.Next(ctx)
	}
}

// bodyLimitFor 路由 → 单请求体上限（0 = 不限）。纯函数，守卫测试对真实
// 路由表回归（bootstrap/bodylimit_route_guard_test.go）。
// 容量读数走 pkg/gate 执行点（resource_entry_guard 层②收口要求）。
func bodyLimitFor(method, path string) int64 {
	uploadSize := gate.MaxRequestSize() // upload.upload_size，0=未配置
	maxFile := gate.MaxFileSize()       // upload.max_file_size，0=不限
	single := uploadSize
	if single <= 0 {
		single = defaultAPIBodyLimit
	}

	switch {
	case method == http.MethodPut && strings.HasPrefix(path, "/api/v1/presign/upload-direct/"):
		// 文件本体直传：限整文件语义；0=不限（流式落盘，Complete 复查兜底）。
		return maxFile
	case method == http.MethodPost && strings.HasPrefix(path, "/chunk/upload/chunk/"):
		// 分片 part：与 app/chunk.ValidateChunkBytes 同源（storage.MaxChunkBytes）。
		return storage.MaxChunkBytes + multipartSlack
	case method == http.MethodPost && isSingleOrMultiFileForm(path):
		return single + multipartSlack
	case method == http.MethodPost && path == "/api/v1/federation/deliver":
		return federationBodyLimit
	default:
		return single
	}
}

// isSingleOrMultiFileForm 读 multipart 文件的表单端点（handler 闸 file.Size，
// 中间件闸 body=file+开销）。新增此类端点必须登记到这里——漏登记会落到
// 默认面（upload_size），把合法的大表单请求顶成 413（守卫测试点名）。
func isSingleOrMultiFileForm(path string) bool {
	switch {
	case path == "/share/file/" || path == "/share/file":
		return true
	case strings.HasPrefix(path, "/api/v1/share/multi-direct"):
		// multi-bind 是 JSON（绑定既有会话），不在此列。
		return true
	case strings.HasPrefix(path, "/api/v1/request/") && strings.HasSuffix(path, "/upload"):
		// 寄件码访客投递 /api/v1/request/:token/upload（multipart files[]）。
		return true
	}
	return false
}

package bootstrap

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/cloudwego/hertz/pkg/app"
	"github.com/cloudwego/hertz/pkg/app/server"
	"github.com/cloudwego/hertz/pkg/common/ut"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pigeonbox/core/conf"
	"github.com/pigeonbox/core/storage"
)

// withUploadSettings 注入 upload 配置段并在用例结束时还原。
func withUploadSettings(t *testing.T, s conf.UploadConfig) {
	t.Helper()
	old := conf.GetGlobalConfig()
	t.Cleanup(func() { conf.SetGlobalConfig(old) })
	conf.SetGlobalConfig(&conf.AppConfiguration{Upload: s})
}

// bodyOf 构造 ut.Body（Content-Length 由 Len 决定 ⇒ 中间件预判可测）。
func bodyOf(s string) *ut.Body {
	return &ut.Body{Body: strings.NewReader(s), Len: len(s)}
}

// TestBodyLimitFor_ClassMatrix 分级矩阵：路由 → 限值。core#244 判据——
// 每一类的限值语义（含 0=不限 与回退值）都钉死，改动分级必须先改本测试。
func TestBodyLimitFor_ClassMatrix(t *testing.T) {
	t.Run("配置齐全", func(t *testing.T) {
		withUploadSettings(t, conf.UploadConfig{UploadSize: 2048, MaxFileSize: 4096})
		cases := []struct {
			method, path string
			want         int64
		}{
			// presign 直传：整文件语义
			{http.MethodPut, "/api/v1/presign/upload-direct/up_x", 4096},
			// 分片 part：与 ValidateChunkBytes 同源 + 开销余量
			{http.MethodPost, "/chunk/upload/chunk/abc/0", storage.MaxChunkBytes + multipartSlack},
			// 单/多文件表单：upload_size + 余量
			{http.MethodPost, "/share/file/", 2048 + multipartSlack},
			{http.MethodPost, "/api/v1/share/multi-direct", 2048 + multipartSlack},
			{http.MethodPost, "/api/v1/request/tok123/upload", 2048 + multipartSlack},
			// 联邦投递：固定 256MB
			{http.MethodPost, "/api/v1/federation/deliver", federationBodyLimit},
			// 默认面（JSON/表单）：upload_size
			{http.MethodPost, "/admin/login", 2048},
			{http.MethodPost, "/api/v1/share/multi-bind", 2048}, // JSON，不进 multipart 分级
			{http.MethodGet, "/share/download", 2048},
		}
		for _, c := range cases {
			got := bodyLimitFor(c.method, c.path)
			assert.Equal(t, c.want, got, "bodyLimitFor(%s %s)", c.method, c.path)
		}
	})

	t.Run("未配置回退：JSON 面 10MB / presign 0=不限 / 表单面 10MB", func(t *testing.T) {
		withUploadSettings(t, conf.UploadConfig{}) // 全 0 = 出厂未配置
		assert.Equal(t, int64(defaultAPIBodyLimit), bodyLimitFor(http.MethodPost, "/admin/login"),
			"upload_size 未配置时 JSON 面必须回退 10MB（不存在无限 JSON 的合法场景）")
		assert.Equal(t, int64(0), bodyLimitFor(http.MethodPut, "/api/v1/presign/upload-direct/up_x"),
			"max_file_size=0 ⇒ presign 直传不限（流式落盘，物理上限归 nginx）")
		assert.Equal(t, int64(defaultAPIBodyLimit)+multipartSlack,
			bodyLimitFor(http.MethodPost, "/share/file/"),
			"表单文件面未配置时回退 10MB+余量（前端 bodyCap 8MB 兜底不超）")
		assert.EqualValues(t, federationBodyLimit, bodyLimitFor(http.MethodPost, "/api/v1/federation/deliver"),
			"联邦面固定上限不随配置漂移")
	})

	t.Run("显式 0（不限）语义只留给 presign 面", func(t *testing.T) {
		withUploadSettings(t, conf.UploadConfig{UploadSize: 0, MaxFileSize: 0})
		// upload_size=0 的「单请求不限」不外延到 JSON/表单面——内存面永远有界。
		assert.Equal(t, int64(defaultAPIBodyLimit), bodyLimitFor(http.MethodPost, "/admin/login"))
		assert.Equal(t, int64(0), bodyLimitFor(http.MethodPut, "/api/v1/presign/upload-direct/up_x"))
	})
}

// newBodyLimitServer 起一个挂了 bodyLimit 的最小服务器，handler 记录是否执行。
// StreamBody + DisablePreParseMultipartForm 与生产起服同款——CL 预判必须在
// 流式语义下成立（非流式路径 hertz 自己就会 413，测不出中间件行为）。
func newBodyLimitServer(t *testing.T, handlerRan *bool) *server.Hertz {
	t.Helper()
	h := server.New(server.WithHostPorts("127.0.0.1:0"),
		server.WithStreamBody(true),
		server.WithDisablePreParseMultipartForm(true))
	h.Use(bodyLimit())
	echo := func(ctx context.Context, c *app.RequestContext) {
		*handlerRan = true
		c.JSON(http.StatusOK, map[string]string{"ok": "1"})
	}
	h.POST("/admin/login", echo)
	h.POST("/share/file/", echo)
	h.POST("/chunk/upload/chunk/:id/:idx", echo)
	h.PUT("/api/v1/presign/upload-direct/:id", echo)
	return h
}

// parseBizCode 从响应体取业务 code（缺字段 ⇒ -1）。
func parseBizCode(t *testing.T, body []byte) int {
	t.Helper()
	var payload struct {
		Code int `json:"code"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		t.Fatalf("响应体非 JSON: %s (%v)", body, err)
	}
	return payload.Code
}

// TestBodyLimit_RejectOverLimitJSON 未认证 JSON 面超限：413 + CodeTooLarge，
// 且 handler 一次都不执行（body 零读入的可观测面）。
func TestBodyLimit_RejectOverLimitJSON(t *testing.T) {
	withUploadSettings(t, conf.UploadConfig{UploadSize: 1024})
	ran := false
	h := newBodyLimitServer(t, &ran)

	over := strings.Repeat("A", 1025)
	w := ut.PerformRequest(h.Engine, http.MethodPost, "/admin/login", bodyOf(over),
		ut.Header{Key: "Content-Type", Value: "application/json"})
	resp := w.Result()
	assert.Equal(t, http.StatusRequestEntityTooLarge, resp.StatusCode(), "超限必须 413")
	assert.Equal(t, 10010, parseBizCode(t, resp.Body()), "必须是 CodeTooLarge 业务码")
	assert.False(t, ran, "超限时业务 handler 不得执行（body 不得进 handler）")
}

// TestBodyLimit_AllowAtLimit 恰好等于上限：放行（边界不错杀）。
func TestBodyLimit_AllowAtLimit(t *testing.T) {
	withUploadSettings(t, conf.UploadConfig{UploadSize: 1024})
	ran := false
	h := newBodyLimitServer(t, &ran)

	atLimit := strings.Repeat("B", 1024)
	w := ut.PerformRequest(h.Engine, http.MethodPost, "/admin/login", bodyOf(atLimit),
		ut.Header{Key: "Content-Type", Value: "application/json"})
	assert.Equal(t, http.StatusOK, w.Result().StatusCode(), "恰好等于上限必须放行")
	assert.True(t, ran)
}

// TestBodyLimit_PresignClass presign 直传分级：max_file_size 管辖，0=不限。
func TestBodyLimit_PresignClass(t *testing.T) {
	t.Run("max_file_size=0 ⇒ 超默认 10MB 也放行", func(t *testing.T) {
		withUploadSettings(t, conf.UploadConfig{UploadSize: 1024, MaxFileSize: 0})
		ran := false
		h := newBodyLimitServer(t, &ran)
		body := strings.Repeat("C", 8192) // > upload_size(1024)，< 任何其他面限值
		w := ut.PerformRequest(h.Engine, http.MethodPut, "/api/v1/presign/upload-direct/up_1",
			bodyOf(body), ut.Header{Key: "Content-Type", Value: "application/octet-stream"})
		assert.Equal(t, http.StatusOK, w.Result().StatusCode())
		assert.True(t, ran)
	})
	t.Run("配置了 max_file_size ⇒ 按整文件限拒", func(t *testing.T) {
		withUploadSettings(t, conf.UploadConfig{UploadSize: 1024, MaxFileSize: 2048})
		ran := false
		h := newBodyLimitServer(t, &ran)
		body := strings.Repeat("D", 2049)
		w := ut.PerformRequest(h.Engine, http.MethodPut, "/api/v1/presign/upload-direct/up_1",
			bodyOf(body), ut.Header{Key: "Content-Type", Value: "application/octet-stream"})
		assert.Equal(t, http.StatusRequestEntityTooLarge, w.Result().StatusCode())
		assert.False(t, ran)
	})
}

// TestBodyLimit_ChunkPartClass 分片面按 MaxChunkBytes 分级：超过 upload_size
// 的合法分片（默认 50MB 闸）不得被 JSON 面的 upload_size 误杀。
func TestBodyLimit_ChunkPartClass(t *testing.T) {
	withUploadSettings(t, conf.UploadConfig{UploadSize: 1024})
	ran := false
	h := newBodyLimitServer(t, &ran)
	body := strings.Repeat("E", 8192) // > upload_size(1024)，< MaxChunkBytes+slack
	w := ut.PerformRequest(h.Engine, http.MethodPost, "/chunk/upload/chunk/u1/0",
		bodyOf(body), ut.Header{Key: "Content-Type", Value: "multipart/form-data; boundary=x"})
	assert.Equal(t, http.StatusOK, w.Result().StatusCode(), "合法分片不得被 upload_size 误杀")
	assert.True(t, ran)
}

// TestBodyLimit_MultipartFormClass 表单文件面：upload_size + 开销余量。
// 「恰好 upload_size 的文件 + multipart 头部」不被余量外的误杀；超余量拒。
func TestBodyLimit_MultipartFormClass(t *testing.T) {
	withUploadSettings(t, conf.UploadConfig{UploadSize: 1024})
	t.Run("upload_size+slack 内放行", func(t *testing.T) {
		ran := false
		h := newBodyLimitServer(t, &ran)
		body := strings.Repeat("F", 1024+multipartSlack)
		w := ut.PerformRequest(h.Engine, http.MethodPost, "/share/file/", bodyOf(body),
			ut.Header{Key: "Content-Type", Value: "multipart/form-data; boundary=x"})
		assert.Equal(t, http.StatusOK, w.Result().StatusCode())
		assert.True(t, ran)
	})
	t.Run("超 upload_size+slack 拒绝", func(t *testing.T) {
		ran := false
		h := newBodyLimitServer(t, &ran)
		body := strings.Repeat("G", 1024+multipartSlack+1)
		w := ut.PerformRequest(h.Engine, http.MethodPost, "/share/file/", bodyOf(body),
			ut.Header{Key: "Content-Type", Value: "multipart/form-data; boundary=x"})
		assert.Equal(t, http.StatusRequestEntityTooLarge, w.Result().StatusCode())
		assert.False(t, ran)
	})
}

// TestBodyLimit_ChunkedRejected chunked（ContentLength==-1）一律拒：预判依赖
// Content-Length，放行 chunked = 放行整个防线。直接构造 context 钉判据
// （拒路径在 c.Next 之前 Abort+return，响应直接落在 c.Response 上）。
func TestBodyLimit_ChunkedRejected(t *testing.T) {
	withUploadSettings(t, conf.UploadConfig{UploadSize: 1024})

	c := app.NewContext(0)
	c.Request.Header.SetMethod(http.MethodPost)
	c.Request.SetRequestURI("/admin/login")
	c.Request.Header.SetContentLength(-1) // 负值 ⇒ hertz 语义：TE chunked
	require.Equal(t, -1, c.Request.Header.ContentLength(), "前置：SetContentLength(-1) 必须呈现 chunked 语义")

	bodyLimit()(context.Background(), c)

	assert.Equal(t, http.StatusBadRequest, c.Response.StatusCode(), "chunked 必须 400")
	assert.Equal(t, 10001, parseBizCode(t, c.Response.Body()), "必须是 CodeInvalidParam")
}

// TestBodyLimit_GetRequestsUnaffected 无 body 的 GET（cl=0/-2 语义）不受影响。
func TestBodyLimit_GetRequestsUnaffected(t *testing.T) {
	withUploadSettings(t, conf.UploadConfig{UploadSize: 1024})
	ran := false
	h := newBodyLimitServer(t, &ran)
	h.GET("/share/download", func(ctx context.Context, c *app.RequestContext) {
		ran = true
		c.JSON(http.StatusOK, map[string]string{"ok": "1"})
	})
	w := ut.PerformRequest(h.Engine, http.MethodGet, "/share/download", nil)
	assert.Equal(t, http.StatusOK, w.Result().StatusCode())
	assert.True(t, ran)
}

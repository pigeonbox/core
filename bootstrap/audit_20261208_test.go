package bootstrap

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/cloudwego/hertz/pkg/app"
	"github.com/cloudwego/hertz/pkg/app/server"
	"github.com/cloudwego/hertz/pkg/common/ut"
	"github.com/glebarez/sqlite"
	"github.com/pigeonbox/core/conf"
	"github.com/pigeonbox/core/pkg/auth"
	"github.com/pigeonbox/core/pkg/middleware"
	"github.com/pigeonbox/core/repo/db/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

// TestMigrateUnescapeLegacyTextShares core#258：
// 存量被 html.EscapeString 转义的文本恢复原文；原输入就是字面量 &lt;（库中为 &amp;lt;）
// 精确还原回 &lt;；MCP 原文含裸 < > 不被修改；二次运行严格幂等。
func TestMigrateUnescapeLegacyTextShares(t *testing.T) {
	gdb, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	require.NoError(t, gdb.AutoMigrate(&model.FileCode{}))
	sqlDB, _ := gdb.DB()
	sqlDB.SetMaxOpenConns(1)

	rows := []model.FileCode{
		{Code: "LEGACY1", Text: `a &lt; b &amp;&amp; c &gt; d &#34;dq&#34; &amp; &#39;sq&#39;`},
		{Code: "LITENT1", Text: `literal &amp;lt; entity`},
		{Code: "MCPRAW1", Text: `a < b && literal &lt; kept`},
		{Code: "E2EENC1", Text: `a &lt; b`, Encrypted: true},
		{Code: "FILESH1", Text: `a &lt; b.txt`, FilePath: "uploads/x/a.txt"},
	}
	for i := range rows {
		require.NoError(t, gdb.Create(&rows[i]).Error)
	}

	require.NoError(t, MigrateUnescapeLegacyTextShares(gdb))

	getText := func(code string) string {
		var fc model.FileCode
		require.NoError(t, gdb.Where("code = ?", code).First(&fc).Error)
		return fc.Text
	}
	assert.Equal(t, `a < b && c > d "dq" & 'sq'`, getText("LEGACY1"))
	assert.Equal(t, `literal &lt; entity`, getText("LITENT1"), "旧数据原本含字面量 &lt;（库中 &amp;lt;）应还原为 &lt;")
	assert.Equal(t, `a < b && literal &lt; kept`, getText("MCPRAW1"), "MCP 原文行不得被改动")
	assert.Equal(t, `a &lt; b`, getText("E2EENC1"), "E2E 加密行不得被改动")
	assert.Equal(t, `a &lt; b.txt`, getText("FILESH1"), "文件分享名不得被改动")

	// 幂等性：再次执行绝不能把已还原的 `literal &lt; entity` 二次解成 `<`
	require.NoError(t, MigrateUnescapeLegacyTextShares(gdb))
	assert.Equal(t, `literal &lt; entity`, getText("LITENT1"))
}

// TestCreateDefaultAdmin_WeakEnvPasswordRejected core#259：
// PB_ADMIN_PASSWORD=a 或 admin123 必须启动失败且点名原因。
func TestCreateDefaultAdmin_WeakEnvPasswordRejected(t *testing.T) {
	gdb, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	require.NoError(t, gdb.AutoMigrate(&model.User{}))
	sqlDB, _ := gdb.DB()
	sqlDB.SetMaxOpenConns(1)

	prodCfg := &conf.AppConfiguration{}
	prodCfg.App.Production = true

	for _, weak := range []string{"a", "123456", "admin123", "password", "admin"} {
		t.Run("weak_"+weak, func(t *testing.T) {
			t.Setenv("PB_ADMIN_PASSWORD", weak)
			err := CreateDefaultAdmin(gdb, prodCfg)
			require.Error(t, err)
			assert.True(t, errors.Is(err, ErrInsecureDefaultAdmin))
		})
	}
}

// TestValidateSecrets_RejectsServerTemplatePlaceholders core#260：
// server 仓自带的两个占位值必须被 JWT 门禁拒绝。
func TestValidateSecrets_RejectsServerTemplatePlaceholders(t *testing.T) {
	for _, placeholder := range []string{
		"CHANGE_THIS_TO_A_SECURE_RANDOM_STRING_IN_PRODUCTION",
		"CHANGE_ME_TO_A_SECURE_RANDOM_STRING",
	} {
		cfg := &Config{}
		cfg.User.JWTSecret = placeholder
		err := validateSecrets(cfg)
		require.Error(t, err, "占位密钥 %q 必须被拒绝", placeholder)
		assert.Contains(t, err.Error(), "known default")
	}
}

// TestOptionalAuth_MCPRejectsHalfSessionAdmin core#261：
// mcp.allow_guest=true 使用 OptionalAuthMiddleware 时，携带 pending-2FA 半会话
// 管理员令牌必须降级为访客（不注入 admin 角色），禁止调用管理工具。
func TestOptionalAuth_MCPRejectsHalfSessionAdmin(t *testing.T) {
	auth.SetJWTSecret("test-secret-for-mcp-half-session-32chars")
	t.Cleanup(func() { auth.SetJWTSecret("") })

	pendingAdmin, err := auth.GeneratePendingMFAToken(1, "admin", "admin")
	require.NoError(t, err)

	h := server.New(server.WithHostPorts("127.0.0.1:0"))
	var seenRole string
	h.POST("/api/v1/mcp", middleware.OptionalAuthMiddleware(), func(ctx context.Context, c *app.RequestContext) {
		seenRole = middleware.RoleFromContext(ctx)
		c.String(http.StatusOK, "ok")
	})

	w := ut.PerformRequest(h.Engine, http.MethodPost, "/api/v1/mcp",
		&ut.Body{Body: strings.NewReader(`{}`), Len: 2},
		ut.Header{Key: "Authorization", Value: "Bearer " + pendingAdmin})
	assert.Equal(t, http.StatusOK, w.Code)
	assert.Empty(t, seenRole, "pending-2FA 半会话不得在 OptionalAuthMiddleware 下拿到 admin 角色")
}

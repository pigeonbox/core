// 登录用户「先出码」占位归属判据（2026-12-20 真机实测缺陷）：
// Web 端登录后上传走 presign 快通道，前端先调 /anonymous/generate 预铸 6 位
// 取件码占位，再绑定回填。此前该路由无 OptionalAuth 中间件、handler 硬编码
// 按匿名建占位（user_id=NULL）⇒ 绑定后的分享恒为匿名，「我的分享」为空。
// 判据：带身份（c.Set user_id）调 GenerateCode ⇒ 落库 user_id=本人 +
// upload_type=authenticated；匿名仍匿名；登录用户不受 open_upload=false 拦截。
package share_anonymous

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/cloudwego/hertz/pkg/app"
	"github.com/cloudwego/hertz/pkg/app/server"
	"github.com/cloudwego/hertz/pkg/common/ut"
	"github.com/glebarez/sqlite"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	anonapp "github.com/pigeonbox/core/app/anonymous"
	"github.com/pigeonbox/core/conf"
	"github.com/pigeonbox/core/repo/db/model"
)

func newIdentityEnv(t *testing.T) *gorm.DB {
	t.Helper()
	old := conf.GetGlobalConfig()
	conf.SetGlobalConfig(&conf.AppConfiguration{Upload: conf.UploadConfig{OpenUpload: true}})
	t.Cleanup(func() { conf.SetGlobalConfig(old) })

	g, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	require.NoError(t, g.AutoMigrate(&model.FileCode{}, &model.FileCodeFile{},
		&model.PickupCharge{}, &model.TransferLog{}))
	sqlDB, err := g.DB()
	require.NoError(t, err)
	sqlDB.SetMaxOpenConns(1)
	SetService(anonapp.NewService(nil, g))
	return g
}

func performGenerateWithIdentity(t *testing.T, uid uint, withIdentity bool, form string) (int, string) {
	t.Helper()
	h := server.New(server.WithHostPorts("127.0.0.1:0"))
	if withIdentity {
		h.POST("/anonymous/generate", func(ctx context.Context, c *app.RequestContext) {
			c.Set("user_id", uid)
			c.Next(ctx)
		}, GenerateCode)
	} else {
		h.POST("/anonymous/generate", GenerateCode)
	}
	w := ut.PerformRequest(h.Engine, http.MethodPost, "/anonymous/generate",
		&ut.Body{Body: strings.NewReader(form), Len: len(form)},
		ut.Header{Key: "Content-Type", Value: "application/x-www-form-urlencoded"},
		ut.Header{Key: "Host", Value: "test.local"})
	return w.Code, w.Body.String()
}

func TestGenerateCode_IdentityOwnership(t *testing.T) {
	g := newIdentityEnv(t)

	t.Run("匿名仍为匿名占位", func(t *testing.T) {
		code, body := performGenerateWithIdentity(t, 0, false, "file_name=anon-own.txt&file_size=10&expire_value=1&expire_style=day")
		require.Equalf(t, http.StatusOK, code, "%s", body)
		var r foreverGenResp
		require.NoError(t, json.Unmarshal([]byte(body), &r))
		assert.Equal(t, 0, r.Code, "%s", body)
		fc := rowByFileName(t, g, "anon-own.txt")
		assert.Nil(t, fc.UserID, "匿名占位不得凭空带属主")
		assert.Equal(t, "anonymous", fc.UploadType)
	})

	t.Run("登录用户预铸占位归属本人", func(t *testing.T) {
		code, body := performGenerateWithIdentity(t, 7, true, "file_name=login-own.txt&file_size=10&expire_value=1&expire_style=day")
		require.Equalf(t, http.StatusOK, code, "%s", body)
		fc := rowByFileName(t, g, "login-own.txt")
		require.NotNil(t, fc.UserID, "登录用户占位必须落 user_id")
		assert.Equal(t, uint(7), *fc.UserID)
		assert.Equal(t, "authenticated", fc.UploadType)
	})

	t.Run("open_upload=false 时匿名被拒、登录用户放行", func(t *testing.T) {
		old := conf.GetGlobalConfig()
		conf.SetGlobalConfig(&conf.AppConfiguration{Upload: conf.UploadConfig{OpenUpload: false}})
		t.Cleanup(func() { conf.SetGlobalConfig(old) })

		code, body := performGenerateWithIdentity(t, 0, false, "file_name=closed-anon.txt&file_size=10&expire_value=1&expire_style=day")
		assert.NotEqual(t, http.StatusOK, code, "匿名在 open_upload=false 下应被拒: %s", body)
		code, body = performGenerateWithIdentity(t, 7, true, "file_name=closed-login.txt&file_size=10&expire_value=1&expire_style=day")
		require.Equalf(t, http.StatusOK, code, "登录用户不受匿名总开关限制: %s", body)
		fc := rowByFileName(t, g, "closed-login.txt")
		require.NotNil(t, fc.UserID)
		assert.Equal(t, uint(7), *fc.UserID)
	})
}

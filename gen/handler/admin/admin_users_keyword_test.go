// /admin/users keyword 契约判据（2026-12-20 真机实测缺陷）：
// IDL 声明 AdminListUsersReq.keyword，但 handler 此前完全忽略它、恒走无筛选
// GetUsers ⇒ 带 keyword 查询返回全页无关用户。判据：keyword 命中子串才返回，
// total 为筛选后总数；无 keyword 仍回全量。
package admin

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/cloudwego/hertz/pkg/app/server"
	"github.com/cloudwego/hertz/pkg/common/ut"
	"github.com/glebarez/sqlite"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	adminsvc "github.com/pigeonbox/core/app/admin"
	"github.com/pigeonbox/core/repo/db/model"
)

func TestAdminListUsers_KeywordFilter(t *testing.T) {
	g, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	require.NoError(t, g.AutoMigrate(&model.User{}, &model.FileCode{}))
	sqlDB, err := g.DB()
	require.NoError(t, err)
	sqlDB.SetMaxOpenConns(1)
	adminService = adminsvc.NewService(g)
	t.Cleanup(func() { adminService = nil })

	for _, u := range []*model.User{
		{Username: "alice", Email: "alice@example.test", PasswordHash: "x", Nickname: "Alice", Role: "user", Status: "active"},
		{Username: "bob", Email: "bob@example.test", PasswordHash: "x", Nickname: "Bob", Role: "user", Status: "active"},
		{Username: "alicia", Email: "alicia@example.test", PasswordHash: "x", Nickname: "Alicia", Role: "user", Status: "active"},
	} {
		require.NoError(t, g.Create(u).Error)
	}

	h := server.New(server.WithHostPorts("127.0.0.1:0"))
	h.GET("/admin/users", AdminListUsers)

	type resp struct {
		Code int `json:"code"`
		Data struct {
			Total int64 `json:"total"`
			Items []struct {
				Username string `json:"username"`
			} `json:"items"`
		} `json:"data"`
	}
	call := func(path string) resp {
		w := ut.PerformRequest(h.Engine, http.MethodGet, path, nil)
		require.Equalf(t, http.StatusOK, w.Code, "%s", w.Body.String())
		var out resp
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &out))
		return out
	}

	filtered := call("/admin/users?page=1&page_size=10&keyword=ali")
	require.Equal(t, 0, filtered.Code)
	assert.Equal(t, int64(2), filtered.Data.Total, "keyword 命中 alice/alicia 共 2 人")
	names := map[string]bool{}
	for _, it := range filtered.Data.Items {
		names[it.Username] = true
	}
	assert.True(t, names["alice"] && names["alicia"])
	assert.False(t, names["bob"], "不命中 keyword 的用户不得返回")

	all := call("/admin/users?page=1&page_size=10")
	assert.Equal(t, int64(3), all.Data.Total, "无 keyword 仍回全量")
}

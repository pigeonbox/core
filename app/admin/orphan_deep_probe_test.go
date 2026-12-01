// orphan_deep_probe_test.go —— 深度测试探针：孤儿清理的引用面与边界。
//
// 由「深度测试找问题」驱动（2026-12-01）：在复现测试（core#243）的三条判据
// 之外，压引用集的**形态与来源**（软删行、子表、路径怪癖）与宽限期边界，
// 确认「活对象绝不被删」在所有已承诺的口径下都成立。
//
// 布局与 orphan_janitor_e2e_repro_test.go 同款：真 WebDAV + 真 sqlite + 真 Janitor。
package admin

import (
	"net/http/httptest"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"github.com/pigeonbox/core/repo/db/model"
	"github.com/pigeonbox/core/storage"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/webdav"
	"gorm.io/gorm"
)

// TestProbe_JanitorReferenceForms 引用集形态矩阵：七类对象同场，
// 一次清理跑完后逐类核对「该删的删了、该留的留着」。
func TestProbe_JanitorReferenceForms(t *testing.T) {
	// ── 真 WebDAV ──
	root := t.TempDir()
	srv := httptest.NewServer(&webdav.Handler{
		FileSystem: webdav.Dir(root),
		LockSystem: webdav.NewMemLS(),
	})
	t.Cleanup(srv.Close)

	svc, err := storage.NewStorageServiceE(&storage.StorageConfig{
		Type: storage.StorageTypeWebDAV, DataPath: t.TempDir(),
		BaseURL: "http://webdav.test", WebDAVURL: srv.URL, Root: "pigeonbox",
	})
	require.NoError(t, err)
	require.NoError(t, svc.InitError())

	// ── 七类对象（全部在 uploads/ 下，除注明外）──
	type item struct {
		key  string
		want bool // 清理后是否应仍存在
	}
	items := []item{
		{"uploads/live-main.bin", true},             // ① 主表引用（完整相对路径）
		{"uploads/live-soft.bin", true},             // ② **软删行**引用（回收站里的分享）
		{"uploads/live-child.bin", true},            // ③ **仅子表**引用（多文件分享非首文件）
		{"uploads/live-dot.bin", true},              // ④ DB 路径带 "./" 前缀
		{"uploads/live-slash.bin", true},            // ⑤ DB 路径带前导 "/"
		{"uploads/orphan-old.bin", false},           // ⑥ 无引用 + 宽限期已过 ⇒ 删
		{"uploads/nested/orphan-in-dir.bin", false}, // ⑦ 三层深无引用 ⇒ 删（递归面）
	}
	for _, it := range items {
		require.NoError(t, svc.SaveBytes(t.Context(), it.key, []byte("DATA-"+it.key)))
	}
	// 宽限期内对象（单独一轮 olderThan 覆盖）：fresh orphan 放最后单独验。

	// ── 真 sqlite DB：五种引用形态 ──
	g, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	require.NoError(t, g.AutoMigrate(&model.FileCode{}, &model.FileCodeFile{},
		&model.TransferLog{}, &model.AdminOperationLog{}, &model.UploadChunk{}))

	uid := uint(7)
	// ① 主表完整路径
	require.NoError(t, g.Create(&model.FileCode{Code: "REF01", FilePath: "uploads/live-main.bin", UserID: &uid}).Error)
	// ② 软删行（Delete 后行仍在，含 DeletedAt）
	soft := &model.FileCode{Code: "REF02", FilePath: "uploads/live-soft.bin", UserID: &uid}
	require.NoError(t, g.Create(soft).Error)
	require.NoError(t, g.Delete(&model.FileCode{}, soft.ID).Error)
	// ③ 仅子表引用
	parent := &model.FileCode{Code: "REF03", FilePath: "uploads/placeholder.bin", UserID: &uid}
	require.NoError(t, g.Create(parent).Error)
	require.NoError(t, g.Create(&model.FileCodeFile{
		FileCodeID: parent.ID, FileName: "live-child.bin", FilePath: "uploads/live-child.bin",
	}).Error)
	// ④ "./" 前缀形态
	require.NoError(t, g.Create(&model.FileCode{Code: "REF04", FilePath: "./uploads/live-dot.bin", UserID: &uid}).Error)
	// ⑤ 前导 "/" 形态
	require.NoError(t, g.Create(&model.FileCode{Code: "REF05", FilePath: "/uploads/live-slash.bin", UserID: &uid}).Error)
	// ⑥⑦ 不建引用（孤儿）

	// ── 真 janitor：grace=0（⑥⑦ 立即可清理）──
	j := NewJanitor(g, svc, 0)
	removed, err := j.CleanRemotePresignOrphans(t.Context(), 0)
	require.NoError(t, err, "janitor 清理报错")
	t.Logf("删除数=%d", removed)

	for _, it := range items {
		exists := svc.FileExists(t.Context(), it.key)
		status := "存在"
		if !exists {
			status = "已删"
		}
		t.Logf("%-40s 期望%s / 实际%s", it.key, map[bool]string{true: "存在", false: "已删"}[it.want], status)
		if exists != it.want {
			kind := "活对象被误删（数据丢失）"
			if !it.want {
				kind = "孤儿未被删（泄漏）"
			}
			t.Errorf("%s: %s（形态=%s）", it.key, kind, it.key)
		}
	}
}

// TestProbe_JanitorGraceBoundary 宽限期边界：fresh 对象保留、过期即删。
func TestProbe_JanitorGraceBoundary(t *testing.T) {
	root := t.TempDir()
	srv := httptest.NewServer(&webdav.Handler{
		FileSystem: webdav.Dir(root), LockSystem: webdav.NewMemLS(),
	})
	t.Cleanup(srv.Close)
	svc, err := storage.NewStorageServiceE(&storage.StorageConfig{
		Type: storage.StorageTypeWebDAV, DataPath: t.TempDir(),
		BaseURL: "http://webdav.test", WebDAVURL: srv.URL, Root: "pigeonbox",
	})
	require.NoError(t, err)
	require.NoError(t, svc.InitError())

	require.NoError(t, svc.SaveBytes(t.Context(), "uploads/fresh-orphan.bin", []byte("X")))

	g, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	require.NoError(t, g.AutoMigrate(&model.FileCode{}, &model.FileCodeFile{},
		&model.TransferLog{}, &model.AdminOperationLog{}, &model.UploadChunk{}))

	j := NewJanitor(g, svc, 0)
	// ① 1 小时宽限期内 ⇒ 保留
	removed, err := j.CleanRemotePresignOrphans(t.Context(), time.Hour)
	require.NoError(t, err)
	require.Equal(t, 0, removed, "宽限期内对象必须保留")
	require.True(t, svc.FileExists(t.Context(), "uploads/fresh-orphan.bin"), "宽限期内被删=正在直传的半成品被杀")

	// ② grace=0 ⇒ 立即删
	removed, err = j.CleanRemotePresignOrphans(t.Context(), 0)
	require.NoError(t, err)
	require.Equal(t, 1, removed, "过期孤儿必须真删")
	require.False(t, svc.FileExists(t.Context(), "uploads/fresh-orphan.bin"), "过期孤儿未删=泄漏")
}

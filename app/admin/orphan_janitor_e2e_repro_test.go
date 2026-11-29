// orphan_janitor_e2e_repro_test.go —— **端到端复现**：在**真 WebDAV 服务**
// + **真 sqlite DB** 上跑真实的 Janitor.CleanRemotePresignOrphans，
// 验证「Key 口径错位 ⇒ 删错对象」这条数据丢失风险。
//
// 这是设计稿 §1.2 根因 B 的**可执行证据**（不是读码推断）。2026-11-29 实测：
//   · 引用集里的 DB file_path = 完整相对路径（app/admin/janitor.go:385）
//     ⇒ referenced = {"uploads/shallow.bin"}
//   · WebDAV 驱动 List 返回**裸目录项名** ⇒ 扫描产出孤儿 key = {"shallow.bin"}
//   · 两者对不上 ⇒ **有引用的活对象被判成孤儿**
//   · 删除用同一个裸名 ⇒ 删掉的是**根目录下的同名文件**，
//     真身 uploads/shallow.bin 反而**没被删**（孤儿永久泄漏）
//
// ⚠️ 结论（实测修正了设计稿初版的推断）：当前形态是「**删错对象**」
// （误删根目录同名文件 = 数据丢失），**不是**「删掉活对象」——
// 因为裸名恰好指向根目录，而活对象在 uploads/ 子目录下。
// 修复后必须同时满足：活对象仍在 + 根目录同名文件仍在 + 孤儿真被删。
//
// ⚠️ 本文件不改任何生产代码。
package admin

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/glebarez/sqlite"
	"github.com/pigeonbox/core/repo/db/model"
	"github.com/pigeonbox/core/storage"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/webdav"
	"gorm.io/gorm"
)

// TestRepro_Janitor_DeletesWrongObject 真后端 + 真 DB 的端到端取证。
//
// 缺陷态期望：**红**（删掉了根目录同名文件）。
// 修复后期望：**绿**（三条同时成立：活对象在 / 同名文件在 / 孤儿被删）。
func TestRepro_Janitor_DeletesWrongObject(t *testing.T) {
	// ── 1. 真 WebDAV 服务（进程内 golang.org/x/net/webdav）──
	root := t.TempDir()
	inner := &webdav.Handler{
		FileSystem: webdav.Dir(root),
		LockSystem: webdav.NewMemLS(),
	}
	srv := httptest.NewServer(inner)
	t.Cleanup(srv.Close)

	// ── 2. 真 StorageService（WebDAV 后端，未降级）──
	svc, err := storage.NewStorageServiceE(&storage.StorageConfig{
		Type:      storage.StorageTypeWebDAV,
		DataPath:  t.TempDir(),
		BaseURL:   "http://webdav.test",
		WebDAVURL: srv.URL,
		Root:      "pigeonbox",
	})
	require.NoError(t, err, "WebDAV 后端构造失败")
	require.Equal(t, storage.StorageTypeWebDAV, svc.EffectiveType(), "后端被降级成 local（测试会失去意义）")
	require.NoError(t, svc.InitError())

	// ── 3. 三个对象 ──
	//  ① 活对象：有 DB 引用，**绝不可删**
	liveKey := "uploads/shallow.bin"
	require.NoError(t, svc.SaveBytes(t.Context(), liveKey, []byte("LIVE-DATA")))
	//  ② 根目录同名文件：裸名口径下会被误删 ⇒ 数据丢失
	rootTwin := "shallow.bin"
	require.NoError(t, svc.SaveBytes(t.Context(), rootTwin, []byte("ROOT-TWIN")))
	//  ③ 真孤儿：无引用、已过宽限期
	orphanKey := "uploads/orphan.bin"
	require.NoError(t, svc.SaveBytes(t.Context(), orphanKey, []byte("ORPHAN")))

	// ── 4. 真 sqlite DB：登记活对象的完整相对路径 ──
	g, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	require.NoError(t, g.AutoMigrate(&model.FileCode{}, &model.FileCodeFile{},
		&model.TransferLog{}, &model.AdminOperationLog{}, &model.UploadChunk{}))
	require.NoError(t, g.Create(&model.FileCode{
		Code:     "REPRO01",
		FilePath: liveKey,
	}).Error)

	// ── 5. 跑真实 janitor（宽限期 0 ⇒ 立即可清理）──
	j := NewJanitor(g, svc, 0)
	removed, err := j.CleanRemotePresignOrphans(t.Context(), 0)
	require.NoError(t, err, "janitor 清理报错")

	t.Logf("── 端到端实测（真 WebDAV + 真 DB）──")
	t.Logf("活对象 key     : %s（DB 有引用）", liveKey)
	t.Logf("根目录同名文件 : %s", rootTwin)
	t.Logf("真孤儿 key     : %s（无引用）", orphanKey)
	t.Logf("janitor 删除数 : %d", removed)

	liveExists := svc.FileExists(t.Context(), liveKey)
	twinExists := svc.FileExists(t.Context(), rootTwin)
	orphanExists := svc.FileExists(t.Context(), orphanKey)
	t.Logf("活对象仍在     : %v", liveExists)
	t.Logf("根目录同名仍在 : %v", twinExists)
	t.Logf("真孤儿仍在     : %v（修复后应为 false：孤儿必须真被删）", orphanExists)

	// 磁盘层面复核（真后端的真实后果）。
	for _, k := range []string{liveKey, rootTwin, orphanKey} {
		p := filepath.Join(root, "pigeonbox", k)
		_, err := os.Stat(p)
		t.Logf("磁盘 %-28s 存在=%v", k, err == nil)
	}

	// 判据 ①：活对象绝不可删。
	if !liveExists {
		t.Fatalf("缺陷复现：有 DB 引用的活对象 %q 被删 ⇒ 数据丢失", liveKey)
	}
	// 判据 ②：根目录同名文件绝不可被裸名误伤。
	if !twinExists {
		t.Fatalf("缺陷复现：根目录同名文件 %q 被误删 ⇒ 删错对象（数据丢失）", rootTwin)
	}
	// 判据 ③：孤儿必须真被删（口径统一后才有意义）。
	if orphanExists {
		t.Fatalf("缺陷复现：真孤儿 %q 未被删除 ⇒ 孤儿永久泄漏", orphanKey)
	}
}

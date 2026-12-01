// orphan_recursive_repro_test.go —— **复现测试**：远端 presign 孤儿清理
// 「扫不到对象」+「Key 口径错位」两个缺陷的当前行为取证。
//
// 本文件是**设计稿 2026-11-29-remote-orphan-recursive-list-design.md §1.2**
// 的可执行证据：在**真 WebDAV 服务**（进程内 golang.org/x/net/webdav）上
// 写入与生产同形态的三层深 key（uploads/YYYY/MM/DD/<id><ext>，见
// app/presign/presign.go:906 genObjectKey），实测 ListRemoteObjects 的返回。
//
// 用途：本轮**先钉住缺陷现状**（当前必红 ⇒ 证明断言不是空转），
// 修复后转绿即为闭环。改生产代码前不得删除本文件。
//
// ⚠️ 本文件只取证「行为」，不改动任何生产代码。
package storage

import (
	"os"
	"testing"
)

// TestRepro_ListRemoteObjects_MissesDeepKeys 真 WebDAV 上实测：
// 三层深 key 能否被 ListRemoteObjects 列举到。
//
// 期望（修复后）：能列举到，且 Key 是完整相对路径。
// 当前（缺陷态）：列举不到 ⇒ 返回空集或只见首层目录项。
func TestRepro_ListRemoteObjects_MissesDeepKeys(t *testing.T) {
	srv, root, _ := newWebDAVIntegrationServer(t)
	svc := newWebDAVIntegrationService(t, srv.URL)

	// 与生产同形态的三层深 key（presign genObjectKey 的真实形态）。
	deepKey := "uploads/2026/11/29/repro-deep-object.bin"
	if err := svc.SaveBytes(t.Context(), deepKey, []byte("payload")); err != nil {
		t.Fatalf("写入三层深 key 失败: %v", err)
	}

	// 确认对象真在磁盘上（排除「根本没写进去」这种平凡解释）。
	onDisk := root + "/pigeonbox/" + deepKey
	if _, err := readFileForRepro(onDisk); err != nil {
		t.Fatalf("对象未真落盘（后端根 %s）: %v", root, err)
	}

	objs, err := svc.ListRemoteObjects(t.Context(), "uploads/")
	if err != nil {
		t.Fatalf("ListRemoteObjects 报错: %v", err)
	}

	t.Logf("── 真 WebDAV 实测 ──")
	t.Logf("写入 key       : %s", deepKey)
	t.Logf("列举前缀       : uploads/")
	t.Logf("返回条目数     : %d", len(objs))
	for _, o := range objs {
		t.Logf("  · Key=%q Size=%d", o.Key, o.Size)
	}

	// 当前缺陷态：三层深对象**扫不到** ⇒ 这条断言在当前代码上必红。
	// （修复后转绿 ⇒ 断言有牙齿；再把列举退回单层 ⇒ 又转红）
	if !hasExactRemoteKey(objs, deepKey) {
		t.Fatalf("缺陷复现：三层深 key %q 未被列举到（返回 %d 条）⇒ 孤儿清理扫不到对象、孤儿永久泄漏",
			deepKey, len(objs))
	}
}

// TestRepro_ListRemoteObjects_KeyIsFullRelativePath 真 WebDAV 上实测：
// ListRemoteObjects 返回的 Key 是不是**完整相对路径**。
//
// 当前缺陷态：WebDAV 驱动的 List 返回**裸目录项名**（fi.Name()），
// 与 janitor 引用集口径（完整相对路径，见 app/admin/janitor.go:385）对不上。
func TestRepro_ListRemoteObjects_KeyIsFullRelativePath(t *testing.T) {
	srv, _, _ := newWebDAVIntegrationServer(t)
	svc := newWebDAVIntegrationService(t, srv.URL)

	// 浅层对象：裸名与完整路径的差别最直观（父目录只有一层）。
	shallowKey := "uploads/shallow.bin"
	if err := svc.SaveBytes(t.Context(), shallowKey, []byte("payload")); err != nil {
		t.Fatalf("写入失败: %v", err)
	}

	objs, err := svc.ListRemoteObjects(t.Context(), "uploads/")
	if err != nil {
		t.Fatalf("ListRemoteObjects 报错: %v", err)
	}
	for _, o := range objs {
		t.Logf("返回 Key=%q（期望形如 %q）", o.Key, shallowKey)
	}

	// 当前缺陷态：Key 是裸名 ⇒ 与 janitor 引用集匹配不上 ⇒ 活对象被判孤儿。
	if !hasExactRemoteKey(objs, shallowKey) {
		t.Fatalf("缺陷复现：Key 非完整相对路径（拿到 %v）⇒ 与 janitor 引用集口径错位，"+
			"活对象会被误判为孤儿并被误删", remoteKeyStrings(objs))
	}
}

// hasExactRemoteKey 精确匹配完整相对路径形态（**不做** base/后缀兼容——
// 兼容多口径正是这次缺陷对门禁隐形的成因，见设计稿 §1.3）。
func hasExactRemoteKey(objs []RemoteObjectInfo, key string) bool {
	for _, o := range objs {
		if o.Key == key {
			return true
		}
	}
	return false
}

func remoteKeyStrings(objs []RemoteObjectInfo) []string {
	out := make([]string, 0, len(objs))
	for _, o := range objs {
		out = append(out, o.Key)
	}
	return out
}

func readFileForRepro(path string) ([]byte, error) {
	return os.ReadFile(path)
}

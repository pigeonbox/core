// recursive_test.go —— 递归器的口径契约（设计稿 §4.2）+ 上限负对照。
//
// 设计稿 2026-11-29-remote-orphan-recursive-list-design：
//
//	「对每个后端的单层原语喂**同构**输入，断言经递归器 + 归一器产出的 Key
//	 **逐字相同** ⇒ 后端之间口径再漂移即红。」
//
// 三种形态覆盖 7 个驱动的真实返回形态（§1.2 表）：
//   - bare-name：WebDAV/FTP/SFTP/OneDrive（fi.Name() / List 裸目录项名）
//   - bare-name-slash-dir：AzBlob（首段 seg，目录带尾 "/"）
//   - rel-path：S3/HDFS（相对 prefix 的路径；直接子项即裸名，深层由本测试
//     在下钻后继续喂相对名验证拼接）
package opendal

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"testing"
)

// treeShape 一棵与生产同构的最小树（三层深 + 一个浅层对象）。
var treeShape = map[string][]*Metadata{
	"uploads": {
		{Path: "2026", IsDir: true},
		{Path: "shallow.bin", Size: 7},
	},
	"uploads/2026": {
		{Path: "11", IsDir: true},
	},
	"uploads/2026/11": {
		{Path: "29", IsDir: true},
	},
	"uploads/2026/11/29": {
		{Path: "deep.bin", Size: 9},
	},
}

// listOneForShape 按驱动形态把同一棵树渲染成该驱动的单层返回形态。
func listOneForShape(shape string) listOneFunc {
	return func(_ context.Context, key string) ([]*Metadata, error) {
		children, ok := treeShape[strings.TrimSuffix(key, "/")]
		if !ok {
			return nil, nil
		}
		out := make([]*Metadata, 0, len(children))
		for _, c := range children {
			m := *c
			switch shape {
			case "bare-name-slash-dir":
				// AzBlob：目录段带尾 "/"（seg = rel[:i+1]）。
				if m.IsDir {
					m.Path += "/"
				}
			case "bare-name", "rel-path":
				// WebDAV/FTP/SFTP/OneDrive/HDFS/S3 直接子项：裸名/相对名。
			default:
				panic("未知驱动形态: " + shape)
			}
			out = append(out, &m)
		}
		return out, nil
	}
}

// TestRecursiveList_KeyContractAcrossDriverShapes 口径契约：三种驱动形态
// 喂同构输入，产出的 Key 集合**逐字相同**且恒为完整相对路径。
func TestRecursiveList_KeyContractAcrossDriverShapes(t *testing.T) {
	shapes := []string{"bare-name", "bare-name-slash-dir", "rel-path"}
	want := []string{"uploads/2026/11/29/deep.bin", "uploads/shallow.bin"}

	var first []string
	for _, shape := range shapes {
		objs, err := recursiveList(context.Background(), listOneForShape(shape), "uploads/")
		if err != nil {
			t.Fatalf("[%s] recursiveList 报错: %v", shape, err)
		}
		got := make([]string, 0, len(objs))
		for _, o := range objs {
			got = append(got, o.Path)
		}
		sort.Strings(got)

		t.Logf("[%s] 产出: %v", shape, got)
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Errorf("[%s] Key 集合不符:\n got: %v\nwant: %v", shape, got, want)
		}
		// 形态①：恒为完整相对路径（无前导/尾随 "/"）。
		for _, k := range got {
			if strings.HasPrefix(k, "/") || strings.HasSuffix(k, "/") || strings.Contains(k, "//") {
				t.Errorf("[%s] Key %q 非规范完整相对路径", shape, k)
			}
		}
		// 形态②：目录项本身不产出。
		for _, k := range got {
			if strings.HasSuffix(k, "/") {
				t.Errorf("[%s] 目录项被产出: %q", shape, k)
			}
		}
		// 形态③：跨驱动逐字一致。
		if first == nil {
			first = got
		} else if strings.Join(first, ",") != strings.Join(got, ",") {
			t.Errorf("驱动形态间口径漂移: %v vs %v", first, got)
		}
	}
}

// TestRecursiveList_DepthLimit 深度上限负对照：病态深树必须**报错**，
// 不静默返回半截结果（截断 = 比不清理更危险，设计稿 §3.2）。
func TestRecursiveList_DepthLimit(t *testing.T) {
	// 造一条**固定 40 层**的单链目录（map 键 = 全路径——walk 下钻时传给
	// listOne 的 key 是累积路径 d0/d1/...，不是裸段名）。
	//
	// ⚠️ 深度必须是**与 maxListDepth 解耦的绝对值**（深度测试 M4 实录）：
	// 原来用 maxListDepth+3 构造 ⇒ 上限被改小时夹具跟着缩，永远"超限"
	// ⇒ 变异（16→1）下本测试恒绿 = 门禁对「上限被调小」失明。
	// 固定 40 层：对任何 ≤39 的上限都超限；若有人把上限抬到 ≥40，
	// 本测试转红逼其重新审视（上限是防病态后端的硬闸，不许静默放大）。
	deep := map[string][]*Metadata{}
	key := "d0"
	const fixtureDepth = 40
	for i := 1; i <= fixtureDepth; i++ {
		next := fmt.Sprintf("%s/d%d", key, i)
		deep[key] = []*Metadata{{Path: fmt.Sprintf("d%d", i), IsDir: true}}
		key = next
	}
	deep[key] = []*Metadata{{Path: "leaf.bin", Size: 1}}

	listOne := func(_ context.Context, k string) ([]*Metadata, error) {
		return deep[strings.TrimSuffix(k, "/")], nil
	}
	_, err := recursiveList(context.Background(), listOne, "d0")
	if err == nil {
		t.Fatalf("深度超过 %d 必须报错（静默截断=半个清理）", maxListDepth)
	}
	if !strings.Contains(err.Error(), "深度超过上限") {
		t.Errorf("错误信息应点名深度上限，实际: %v", err)
	}
}

// TestRecursiveList_ListErrorPropagates 列举报错必须向上抛——静默空集会让
// janitor 以为「扫过了、没孤儿」，正是本次缺陷的失败形态（设计稿 §6）。
func TestRecursiveList_ListErrorPropagates(t *testing.T) {
	listOne := func(_ context.Context, k string) ([]*Metadata, error) {
		if strings.TrimSuffix(k, "/") == "uploads" {
			return nil, fmt.Errorf("backend exploded")
		}
		return nil, nil
	}
	_, err := recursiveList(context.Background(), listOne, "uploads/")
	if err == nil || !strings.Contains(err.Error(), "backend exploded") {
		t.Fatalf("列举报错必须原样上抛，实际: %v", err)
	}
}

// TestNormalizeRemoteKey 归一器逐字判据（设计稿 §3.4）。
func TestNormalizeRemoteKey(t *testing.T) {
	cases := []struct{ prefix, name, want string }{
		{"uploads/", "shallow.bin", "uploads/shallow.bin"},
		{"uploads", "2026", "uploads/2026"},
		{"uploads/2026/", "11/", "uploads/2026/11"}, // 目录尾 "/" 必须去掉
		{"", "root.bin", "root.bin"},
		{"uploads", "/abs-looking.bin", "uploads/abs-looking.bin"}, // 不得产出前导 "/"
	}
	for _, c := range cases {
		if got := normalizeRemoteKey(c.prefix, c.name); got != c.want {
			t.Errorf("normalizeRemoteKey(%q, %q) = %q, want %q", c.prefix, c.name, got, c.want)
		}
	}
}

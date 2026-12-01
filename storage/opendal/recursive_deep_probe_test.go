// recursive_deep_probe_test.go —— 深度测试探针：递归器的边界与对抗性输入。
//
// 由「深度测试找问题」驱动（2026-12-01）：在设计稿验收判据 ①-⑥ 之外，
// 压边界形态与恶意/病态后端返回，确认修复面没有留下新的删除风险。
package opendal

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

// listFromMap 用固定表驱动单层列举（表缺项 ⇒ 空子集）。
func listFromMap(table map[string][]*Metadata) listOneFunc {
	return func(_ context.Context, key string) ([]*Metadata, error) {
		return table[strings.TrimSuffix(key, "/")], nil
	}
}

// TestProbe_PrefixForms 同一棵树，三种 prefix 形态（无尾斜杠 / 有 / 前导斜杠）
// 必须产出同一组完整相对路径——janitor 固定传 "uploads/"，但公共 API 不设限。
func TestProbe_PrefixForms(t *testing.T) {
	table := map[string][]*Metadata{
		"uploads": {{Path: "a.bin", Size: 1}},
	}
	want := "uploads/a.bin" // 完整相对路径（三种 prefix 形态产出必须一致）
	for _, prefix := range []string{"uploads", "uploads/", "/uploads/"} {
		objs, err := recursiveList(context.Background(), listFromMap(table), prefix)
		if err != nil {
			t.Fatalf("prefix=%q 报错: %v", prefix, err)
		}
		got := ""
		if len(objs) == 1 {
			got = objs[0].Path
		}
		t.Logf("prefix=%q → %v", prefix, objs)
		if got != want {
			t.Errorf("prefix=%q 产出 %q，want %q（形态不一致 ⇒ 引用集匹配随机化）", prefix, got, want)
		}
	}
}

// TestProbe_RootListing 根列举（prefix=""）：一切产出都合法，但空键仍须拦。
func TestProbe_RootListing(t *testing.T) {
	table := map[string][]*Metadata{
		"":    {{Path: "top.bin", Size: 1}, {Path: "dir", IsDir: true}},
		"dir": {{Path: "inner.bin", Size: 2}},
	}
	objs, err := recursiveList(context.Background(), listFromMap(table), "")
	if err != nil {
		t.Fatalf("根列举报错: %v", err)
	}
	keys := map[string]bool{}
	for _, o := range objs {
		if o.Path == "" || o.Path == "." {
			t.Errorf("根列举产出空/点键: %q", o.Path)
		}
		keys[o.Path] = true
	}
	for _, want := range []string{"top.bin", "dir/inner.bin"} {
		if !keys[want] {
			t.Errorf("根列举缺 %q，实际 %v", want, keys)
		}
	}
}

// TestProbe_AdversarialDotDotEscape **对抗性**：病态/恶意后端返回含 ".." 的
// 子项名时，归一结果不得逃出被扫描前缀——逃逸 ⇒ janitor 会把前缀外的对象
// 当孤儿删掉（与根因 B「删错对象」同类的数据丢失面）。
func TestProbe_AdversarialDotDotEscape(t *testing.T) {
	cases := []struct {
		name  string
		child string
	}{
		{"双点上跳", "../../root-twin.bin"},
		{"单点上跳", "../sibling.bin"},
		{"点段", "./weird.bin"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			table := map[string][]*Metadata{
				"uploads": {{Path: c.child, Size: 1}},
			}
			objs, err := recursiveList(context.Background(), listFromMap(table), "uploads/")
			if err != nil {
				t.Logf("报错上抛（同样可接受——拒绝而非误删）: %v", err)
				return
			}
			for _, o := range objs {
				t.Logf("产出 key=%q", o.Path)
				if o.Path != "" && !strings.HasPrefix(o.Path, "uploads/") {
					t.Errorf("逃逸前缀：产出 %q 不在 uploads/ 下 ⇒ 孤儿删除面越界", o.Path)
				}
				if o.Path == "" || o.Path == "." {
					t.Errorf("产出空/点键 %q ⇒ 下游 path.Base 判据失真", o.Path)
				}
			}
		})
	}
}

// TestProbe_DepthExactlyAtLimit 深度**恰好**在上限内必须成功（负对照在
// recursive_test.go：超限必红）——上限是16，16 层目录是合法深树。
func TestProbe_DepthExactlyAtLimit(t *testing.T) {
	// 夹具深度 = **绝对值 16**（设计上限契约），不随 maxListDepth 缩放——
	// 深度测试 M4 实录：用常量自引用构造 ⇒ 上限被改小时夹具跟着缩 ⇒ 恒绿。
	// 固定 16 层：上限一旦被调到 <16，本用例转红（上限是硬闸，不许静默收紧）。
	deep := map[string][]*Metadata{}
	key := "d0"
	const fixtureDepth = 16
	for i := 1; i <= fixtureDepth; i++ {
		next := fmt.Sprintf("%s/d%d", key, i)
		deep[key] = []*Metadata{{Path: fmt.Sprintf("d%d", i), IsDir: true}}
		key = next
	}
	deep[key] = []*Metadata{{Path: "leaf.bin", Size: 1}}

	objs, err := recursiveList(context.Background(), listFromMap(deep), "d0")
	if err != nil {
		t.Fatalf("深度恰好=%d 的合法深树不应报错: %v", fixtureDepth, err)
	}
	if len(objs) != 1 || objs[0].Path == "" {
		t.Fatalf("应恰好产出末层 leaf，实际 %d 条: %+v", len(objs), objs)
	}
	t.Logf("极限深度通过，leaf=%q", objs[0].Path)
}

// TestProbe_ObjectCountBoundary 对象数上限边界：恰好 maxListObjects 通过、
// 超 1 条报错（不静默截断——截断=半个清理=假象）。
func TestProbe_ObjectCountBoundary(t *testing.T) {
	mk := func(n int) listOneFunc {
		return func(_ context.Context, key string) ([]*Metadata, error) {
			if strings.TrimSuffix(key, "/") != "uploads" {
				return nil, nil
			}
			out := make([]*Metadata, 0, n)
			for i := 0; i < n; i++ {
				out = append(out, &Metadata{Path: fmt.Sprintf("f%06d.bin", i), Size: 1})
			}
			return out, nil
		}
	}
	objs, err := recursiveList(context.Background(), mk(maxListObjects), "uploads/")
	if err != nil {
		t.Fatalf("恰好 %d 条不应报错: %v", maxListObjects, err)
	}
	if len(objs) != maxListObjects {
		t.Fatalf("产出 %d，want %d", len(objs), maxListObjects)
	}
	_, err = recursiveList(context.Background(), mk(maxListObjects+1), "uploads/")
	if err == nil {
		t.Fatalf("超过上限必须报错（静默截断=半个清理）")
	}
	t.Logf("边界：%d 过 / %d 报错 ✓", maxListObjects, maxListObjects+1)
}

// TestProbe_DuplicateAndOddNames 重复子项名、反斜杠名、 unicode/空格名——
// 记录归一后的真实形态（重复不去重是**有意**的：后端给什么列什么，
// 去重会让「同名不同对象」的删除判定失真）。
func TestProbe_DuplicateAndOddNames(t *testing.T) {
	table := map[string][]*Metadata{
		"uploads": {
			{Path: "dup.bin", Size: 1},
			{Path: "dup.bin", Size: 2},
			{Path: `back\slash.bin`, Size: 3},
			{Path: "名字 空格.bin", Size: 4},
			{Path: "dir/", IsDir: true}, // 目录形态带尾斜杠（azblob 风格）
		},
		"uploads/dir": {{Path: "inner.bin", Size: 5}},
	}
	objs, err := recursiveList(context.Background(), listFromMap(table), "uploads/")
	if err != nil {
		t.Fatalf("报错: %v", err)
	}
	got := map[string]int{}
	for _, o := range objs {
		got[o.Path]++
		t.Logf("key=%q size=%d", o.Path, o.Size)
	}
	// 重复名：两条都产出（不去重），归一后同键——调用方按后端原样消费。
	if got["uploads/dup.bin"] != 2 {
		t.Errorf("重复子项名应两条都产出，实际 %d", got["uploads/dup.bin"])
	}
	// 反斜杠不是分隔符：保留原样，不许被改写成 "/"（改写会拼出假路径）。
	if _, ok := got[`uploads/back\slash.bin`]; !ok {
		t.Errorf("反斜杠名被错误改写，实际键集: %v", got)
	}
	// 目录归一后去尾斜杠并下钻。
	if _, ok := got["uploads/dir/inner.bin"]; !ok {
		t.Errorf("尾斜杠目录未被正确下钻/归一，实际键集: %v", got)
	}
	// unicode/空格原样保留。
	if _, ok := got["uploads/名字 空格.bin"]; !ok {
		t.Errorf("unicode/空格名丢失，实际键集: %v", got)
	}
}

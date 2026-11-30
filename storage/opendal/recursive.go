// recursive.go —— 远端列举的共享递归器 + Key 归一器。
//
// 设计稿：docs/specs/2026-11-29-remote-orphan-recursive-list-design.md（hub 仓）。
// 修的是矩阵稿 §5 两条已知缺口：
//
//	②「远端 presign 孤儿清理在 S3/WebDAV 后端几乎扫不到对象 ⇒ 孤儿永久泄漏」
//	⑤「ListRemoteObjects 的 Key 口径跨后端不一致 ⇒ 删错对象」
//
// 分层不变量（设计稿 §3.1）：
//   - 单层原语：各驱动 List 只列直接子项，Path = 相对该 key 的子项名（现状语义，不动）；
//   - 递归在聚合层：本文件负责下钻与 key 拼接 ⇒ 7 个后端共享同一份逻辑；
//   - Key 口径：产出的 Path 恒为**相对存储根的完整相对路径**，"/" 分隔，
//     无前导/尾随 "/" ⇒ 与 app/admin/janitor.go 引用集逐字对齐。
package opendal

import (
	"context"
	"fmt"
	"path"
	"strings"
)

// 两道硬上限（设计稿 §3.2）。
//
//   - 深度：生产 key 深度是 3（uploads/YYYY/MM/DD/<file>）⇒ 16 拦截病态后端目录树；
//   - 对象数：超出即**报错**，不静默截断——截断 = 半个清理 = 比不清理更危险
//     （漏判的那半会获得"已扫过"的假象）。
const (
	maxListDepth   = 16
	maxListObjects = 100000
)

// normalizeRemoteKey 归一远端对象 key：相对存储根的完整相对路径。
//
// 用 path.Join（**不是** filepath.Join）⇒ 恒 "/" 分隔、自动 Clean、无前导 "/"；
// 再 TrimSuffix 去尾 "/"（目录形态）。与 janitor 引用集构造
// （path.Clean(filepath.ToSlash(p))）同一口径 ⇒ 引用集比对逐字成立。
func normalizeRemoteKey(prefix, name string) string {
	return strings.TrimSuffix(path.Join(prefix, name), "/")
}

// listOneFunc 单层列举原语（各驱动 List 的现状语义，见不变量1）。
type listOneFunc func(ctx context.Context, key string) ([]*Metadata, error)

// recursiveList 递归列举 prefix 下的全部后代对象（**目录项本身不产出**，
// 与 ListRemoteObjects 既有的 md.IsDir 过滤语义一致）。
//
// 错误语义（设计稿 §6）：列举报错**向上抛**，不静默返回空集——空集会让
// janitor 以为"扫过了、没孤儿"，那正是本次缺陷的失败形态。
func recursiveList(ctx context.Context, listOne listOneFunc, prefix string) ([]*Metadata, error) {
	var out []*Metadata
	var walk func(key string, depth int) error
	walk = func(key string, depth int) error {
		if depth > maxListDepth {
			return fmt.Errorf("远端列举深度超过上限 %d（key=%q）：疑似病态目录树，拒绝继续", maxListDepth, key)
		}
		children, err := listOne(ctx, key)
		if err != nil {
			return err
		}
		for _, c := range children {
			if c == nil || c.Path == "" {
				continue // 空名防御（janitor 同款判据）
			}
			full := normalizeRemoteKey(key, c.Path)
			if c.IsDir {
				// 目录项不产出，只下钻（下钻结果的 Path 由下一层拼成完整路径）。
				if err := walk(full, depth+1); err != nil {
					return err
				}
				continue
			}
			leaf := *c
			leaf.Path = full
			out = append(out, &leaf)
			if len(out) > maxListObjects {
				return fmt.Errorf("远端对象数超过上限 %d（prefix=%q）：拒绝静默截断", maxListObjects, prefix)
			}
		}
		return nil
	}
	if err := walk(prefix, 0); err != nil {
		return nil, err
	}
	return out, nil
}

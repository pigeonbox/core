// page.go 分页样板的单一实现。
//
// 此前 8 个 List 方法各自内联 clamp + Count + Offset/Limit，且存在两套漂移
// 方言（pageSize 超限：回落 20 vs 截断到上限）。统一语义：
//
//	page < 1 → 1；pageSize < 1 → 20；pageSize > max → 截断为 max。
//
// 2026-10-27：归一化逻辑收编到 **oekit/pkg/pagination** 的 Policy
// （口径声明集中在 internal/paging），本文件不再自带归一化实现——
// 全仓口径表见 internal/paging 的包注释。
package dao

import (
	"strings"

	"gorm.io/gorm"

	"github.com/pigeonbox/core/internal/paging"
)

// normalizePage 按 dao 通用口径归一化分页参数（默认 20、上限 200、超限截断）。
func normalizePage(page, pageSize int) (int, int) {
	return paging.DAOPolicy.Normalize(page, pageSize)
}

// normalizeUserSharePage 按用户分享口径归一化（默认 20、上限 100、超限截断）。
//
// 与通用口径的差别**只在上限**（100 vs 200）⇒ 响应条数对消费方可见 ⇒ 不可合并。
func normalizeUserSharePage(page, pageSize int) (int, int) {
	return paging.UserSharePolicy.Normalize(page, pageSize)
}

// paginate 通用 count + 分页 find（q 已含 where 条件；排序由调用方先 Order）。
// 返回 (分页结果, 总数, error)。
func paginate[T any](q *gorm.DB, page, pageSize int) ([]*T, int64, error) {
	var total int64
	if err := q.Count(&total).Error; err != nil {
		return nil, 0, err
	}
	// 偏移走 oekit 的 Policy.Offset（core#104）：内含**乘法前**溢出保护 ——
	// page 来自外部可控的 query，超大页码会让手写乘法溢出回绕
	//（回绕后可能仍是**正数** ⇒ 旧判据放过去 ⇒ 偏移量完全错误）。
	//
	// ⚠️ 幂等前提：调用点必须已按 dao 域口径归一化（≤200）⇒
	//    DAOPolicy.Normalize 对已归一化输入是恒等 ⇒ 偏移量与旧实现逐条一致。
	//    （若将来引入**不限上限**的域并复用本函数，必须改签名传该域 Policy ——
	//      否则 DAOPolicy 会把超大页长悄悄截到 200 ⇒ 偏移量与旧实现不一致。）
	offset := paging.DAOPolicy.Offset(page, pageSize)
	var rows []*T
	if err := q.Offset(offset).Limit(pageSize).Find(&rows).Error; err != nil {
		return nil, 0, err
	}
	return rows, total, nil
}

// EscapeLike 转义 LIKE 模式中的通配符（%/ _）并用 ESCAPE 子句声明转义符。
// 用户可控搜索词直接拼 %...% 时，"%%%" 之类的输入会退化为全表扫描级 LIKE
// （成本注入 DoS），且越权语义上可被借做模糊探测。所有用户可控 LIKE 模式
// 必须经此包装：`q.Where("col LIKE ? ESCAPE '\\'", EscapeLike(input))`。
func EscapeLike(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return r.Replace(s)
}

// LikeContains 按 contains 语义构造安全的 LIKE 参数（含 ESCAPE 声明片段）。
// 返回 (pattern, escapeClause)，用法：
//
//	pattern, esc := LikeContains(search)
//	q.Where("col LIKE ? "+esc, pattern)
func LikeContains(s string) (string, string) {
	return "%" + EscapeLike(s) + "%", `ESCAPE '\'`
}

// LikeAny 构造多列 OR LIKE 条件，并在每一个 LIKE 分支后附加 ESCAPE '\'（core#265）。
//
// SQLite 没有默认的 LIKE 转义符，且 ESCAPE 子句在语法上只修饰紧邻的单个 LIKE；
// 此前只在整条 OR 链末尾挂一个 ESCAPE '\'，导致除最后一列外其余分支把 `\_` / `\%`
// 中的反斜杠当作字面量，搜索含下划线或百分号的用户名/邮箱/文件名全部误判无结果。
func LikeAny(cols []string, search string) (string, []interface{}) {
	pattern, esc := LikeContains(search)
	parts := make([]string, len(cols))
	args := make([]interface{}, len(cols))
	for i, col := range cols {
		parts[i] = col + " LIKE ? " + esc
		args[i] = pattern
	}
	return strings.Join(parts, " OR "), args
}

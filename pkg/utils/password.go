package utils

import (
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/bcrypt"
)

// MinPasswordLen 账号口令最小长度（core#259：PB_ADMIN_PASSWORD / /setup / 注册 / 改密 / 重置统一口径）。
const MinPasswordLen = 8

// knownWeakPasswords 公开文档/字典里最常见的弱口令（全小写匹配）。
var knownWeakPasswords = map[string]struct{}{
	"admin":         {},
	"admin123":      {},
	"admin1234":     {},
	"admin12345":    {},
	"administrator": {},
	"password":      {},
	"password123":   {},
	"pigeonbox":     {},
	"123456":        {},
	"1234567":       {},
	"12345678":      {},
	"123456789":     {},
	"1234567890":    {},
	"qwerty":        {},
	"qwerty123":     {},
	"root":          {},
	"root123":       {},
}

// ValidatePassword 账号口令强度校验单一真相源（core#259）：
//   - 长度不少于 MinPasswordLen（8 个字符）；
//   - 拒绝已知弱口令（如 admin123 / password / pigeonbox 等）；
//   - 若提供 username，拒绝与用户名相同（忽略大小写）。
func ValidatePassword(password, username string) error {
	if utf8.RuneCountInString(password) < MinPasswordLen {
		return fmt.Errorf("密码长度至少%d个字符", MinPasswordLen)
	}
	lower := strings.ToLower(strings.TrimSpace(password))
	if _, weak := knownWeakPasswords[lower]; weak {
		return errors.New("密码过于简单（禁止使用已知弱口令）")
	}
	if u := strings.TrimSpace(username); u != "" && strings.EqualFold(strings.TrimSpace(password), u) {
		return errors.New("密码不能与用户名相同")
	}
	return nil
}

// ErrPasswordRequired 开启密码保护但未提供密码（调用方映射为 400）。
var ErrPasswordRequired = errors.New("password required")

// ResolveSharePassword 分享密码守卫的统一收口：
// requireAuth=false 返回空哈希；requireAuth=true 时密码为空返回
// ErrPasswordRequired，否则返回 bcrypt 哈希（哈希失败返回底层错误）。
func ResolveSharePassword(requireAuth bool, password string) (string, error) {
	if !requireAuth {
		return "", nil
	}
	if password == "" {
		return "", ErrPasswordRequired
	}
	return HashPassword(password)
}

// HashPassword 用 bcrypt(cost=10) 哈希密码。
// 空密码返回空字符串（表示"无密码"），不哈希。
func HashPassword(pw string) (string, error) {
	if pw == "" {
		return "", nil
	}
	b, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.DefaultCost)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// CheckPassword 校验密码。
// 空 hash 一律拒绝:启用密码保护的分享若哈希缺失(配置错误/历史脏数据),
// 不允许任何密码(包括空密码)通过——防止"空哈希绕过"。
func CheckPassword(hash, pw string) bool {
	if hash == "" {
		return false
	}
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(pw)) == nil
}

package utils

import (
	"fmt"
	"io"
	"os"

	"github.com/oekit/pkg/encoding"
)

// HashReader 流式计算 reader 的 SHA-256，返回十六进制字符串。
// 用于大文件（分片合并后 / 上传落盘后）不占额外内存的完整性指纹。
//
// 实现收编 oekit/pkg/encoding（2026-12-11）：手写的 sha256.New + io.Copy +
// hex.EncodeToString 与上游 encoding.Sha256Tee 是同一口径的重复实现 ⇒
// 哈希算法口径收敛到上游单源，避免"有人改成 base64 / 有人多截一段"的漂移。
// 本仓保留薄封装：调用方只依赖"reader → hex 摘要"这一个形状，且本仓要求
// 错误文案带中文上下文（面向运维排查），上游原语不产出该文案。
func HashReader(r io.Reader) (string, error) {
	// 上游 Sha256Tee 需要一个写出目标；本场景不落第二份，用 io.Discard 承接，
	// 读取仍是**单遍**（不把大文件整个读进内存）。
	_, digest, err := encoding.Sha256Tee(r, io.Discard)
	if err != nil {
		return "", fmt.Errorf("计算文件哈希失败: %w", err)
	}
	return digest, nil
}

// HashFile 计算本地文件 SHA-256（分片合并完成后由 handler 调用，写入 file_codes.file_hash）。
func HashFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("打开文件失败: %w", err)
	}
	defer func() { _ = f.Close() }()
	return HashReader(f)
}

// HashBytes 计算字节切片 SHA-256（小内容场景，如分片数据）。
func HashBytes(data []byte) string {
	return encoding.Sha256Hex(data)
}

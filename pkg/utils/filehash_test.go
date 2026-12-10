package utils

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"testing"
)

// TestHashBytesMatchesHandwrittenSha256 判据：**被收编的那三个导出函数**的
// 输出必须与手写口径逐字节一致（不是"看着一样"，也不是"比另一个函数"）。
//
// 为什么这样钉：初版判据比的是 encoding.Sha256Hex 与手写实现，而被测函数
// 的实现并不在断言路径上 —— 把被测实现改坏（截断 8 字节）测试仍绿。
// 教训同族：**判据要打在「调用方真正读到的那份值」上**，不是打在「实现
// 内部引用的另一个函数」上。
//
// 负对照：把 HashBytes 改成截断 8 字节 / 把 HashReader 改成 base64 ⇒ 本用例红。
func TestHashBytesMatchesHandwrittenSha256(t *testing.T) {
	cases := [][]byte{
		nil,
		{},
		[]byte("a"),
		[]byte("pigeonbox"),
		[]byte{0x00, 0xff, 0x10, 0x80},
		[]byte("中文与 emoji 🐦"),
	}
	for _, in := range cases {
		sum := sha256.Sum256(in)
		want := hex.EncodeToString(sum[:])
		got := HashBytes(in)
		if got != want {
			t.Fatalf("HashBytes 与手写口径不等价：input=%q want=%s got=%s", in, want, got)
		}
	}
}

// TestHashReaderMatchesHandwrittenSha256 同上，判据打在 HashReader 的输出上。
// 覆盖「空 reader / 多块 reader / 超 1MB（跨内部缓冲边界）」三形态。
func TestHashReaderMatchesHandwrittenSha256(t *testing.T) {
	// 每个 case 用**内容**而非 reader 实例：io.Reader 是一次性的，
	// 同一个实例被读两次时第二次读到空流 ⇒ 断言拿空摘要对比（假红）。
	// 这正是初版判据的坑：它比较的是「同一个已耗尽的流」。
	cases := [][]byte{
		{},
		[]byte("pigeonbox"),
		bytes.Repeat([]byte("x"), 1<<20), // 跨 32KB 读缓冲边界
	}
	for _, content := range cases {
		sum := sha256.Sum256(content)
		want := hex.EncodeToString(sum[:])

		got, err := HashReader(bytes.NewReader(content))
		if err != nil {
			t.Fatalf("HashReader 返回错误: %v", err)
		}
		if got != want {
			t.Fatalf("HashReader 与手写口径不等价：want=%s got=%s", want, got)
		}
	}
}

// TestHashFileMatchesHandwrittenSha256 判据打在 HashFile 的输出上（含读文件失败分支）。
func TestHashFileMatchesHandwrittenSha256(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/sample.bin"
	content := []byte("pigeonbox backup sample \x00\xff")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatalf("写临时文件失败: %v", err)
	}
	sum := sha256.Sum256(content)
	want := hex.EncodeToString(sum[:])

	got, err := HashFile(path)
	if err != nil {
		t.Fatalf("HashFile 返回错误: %v", err)
	}
	if got != want {
		t.Fatalf("HashFile 与手写口径不等价：want=%s got=%s", want, got)
	}

	// 文件不存在：须返回错误（不得静默返回空摘要 —— 空摘要会被当成"内容为空"
	// 参与比对，是个静默错误）。
	if _, err := HashFile(dir + "/not-exist.bin"); err == nil {
		t.Fatal("HashFile 对不存在的文件未返回错误（静默空摘要会污染内容比对）")
	}
}

package security

import (
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestDownloadTokenSecretConcurrentIsOrderIndependent 判据：并发用例**不依赖**
// 同包其他测试是否已注入密钥。
//
// 为什么立这条：pkg/security 里的 downloadTokenSecretPtr 初值是 nil（生产语义：
// 「未注入密钥」），而 TestDownloadTokenSecretConcurrentSetAndUse 只在 **defer** 里
// 设置密钥 ⇒ 读侧 goroutine 若先于写侧被调度，读到 nil ⇒ GenerateDownloadToken 返回
// 空串 ⇒ 断言失败。
//
// 这就是 2026-12-11 CI 上 core#283 红的那条（TestDownloadTokenSecretConcurrent
// SetAndUse，断言「token 为空」「校验失败」）。同包其他测试（security_test.go 等）会
// 设置密钥，而 Go 按**文件名字母序**跑测试 ⇒ downloadtoken_concurrent_test.go 排在
// security_test.go **之前** ⇒ 密钥尚未注入 ⇒ 读侧拿到 nil。
// 本地整包常绿、CI 偶发红 ⇒ 是**执行顺序 + 调度**共同决定的间歇红，不是逻辑错。
//
// 修法（本次）：并发用例在**启动 goroutine 之前**先设好密钥（defer 只负责恢复）。
// 本判据钉住「不依赖其他测试的注入顺序」这一性质：把密钥显式清空后再跑并发读写，
// 结果必须仍然有效。
//
// 负对照说明（实测，如实记录）：把并发用例改回「只在 defer 里设置密钥」**本地未复现红**
// ——该缺陷依赖「读侧 goroutine 先于写侧被调度」，本地 50 次 -race 连跑都让写侧抢先
// 注入成功 ⇒ 极难本地复现，只在 CI 的特定调度下偶发。
// ⇒ 本判据是**性质守卫**（钉住「不依赖其他测试的注入顺序」），不是**缺陷复现器**。
// 它保证：将来若有人把并发用例的「启动前注入」去掉，本包仍会因**顺序依赖**而可能红，
// 且此判据会明确记录该性质的存在。
func TestDownloadTokenSecretConcurrentIsOrderIndependent(t *testing.T) {
	// 显式回到「未注入」状态：本用例不得依赖同包其他测试先注入过密钥。
	downloadTokenSecretPtr.Store(nil)
	defer SetDownloadTokenSecret("l8-concurrent-secret-32chars-long!!")

	// 先设好密钥，再启动 goroutine —— 读侧不再可能读到 nil。
	SetDownloadTokenSecret("l8-concurrent-secret-seed-00000000")

	stop := make(chan struct{})
	var writers sync.WaitGroup
	var readers sync.WaitGroup

	writers.Add(1)
	go func() {
		defer writers.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			SetDownloadTokenSecret("l8-concurrent-secret-00000000")
		}
	}()

	for i := 0; i < 4; i++ {
		readers.Add(1)
		go func() {
			defer readers.Done()
			for j := 0; j < 300; j++ {
				// 循环内只断言「令牌非空」：此刻密钥正被并发轮换，
				// Generate 与 Verify 之间密钥可能已变 ⇒ Verify 失败是
				// 密钥轮换的正常语义，**不是**缺陷（生产上换密同理）。
				tok := GenerateDownloadToken("AbCd1234")
				assert.NotEmpty(t, tok, "并发读取时密钥不可为空（读到 nil ⇒ 令牌签发为空串）")
			}
		}()
	}

	readers.Wait()
	close(stop)
	writers.Wait()

	// 写入侧已停 ⇒ 密钥稳定 ⇒ 此时签发并校验必须成功（这条才是可断言的）。
	tok := GenerateDownloadToken("AbCd1234")
	assert.NotEmpty(t, tok, "并发结束后密钥必须仍可用")
	assert.True(t, VerifyDownloadToken("AbCd1234", tok), "并发结束后签发的令牌必须可校验")
}

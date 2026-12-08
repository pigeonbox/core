package middleware

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// 本文件守 2026-12-07 的结构收编：限流桶托管只建一次，速率随请求热更
// （KeyedLimiter.AllowWithRate），不再「每次 UpdateConfig 全量重建」。
//
// 回退到重建实现时三条用例的判据：
//   - UnrelatedConfigChangeKeepsBuckets：重建 ⇒ 无关配置一改就把桶清零 ⇒ 红；
//   - BurstOnlyChangeTakesEffect：速率签名只带 qps 时 ⇒ 只改 burst 不生效 ⇒ 红；
//   - LimiterInstanceStableAcrossUpdates：重建 ⇒ 实例指针变化 ⇒ 红。

// noBlockCfg 造一份「命中即拒但不封禁」的配置：BlockSeconds=0 时 addBlock 直接
// 返回，用例不会因封禁表干扰后续判定。
func noBlockCfg(globalQPS, burst int) RateLimitConfig {
	return RateLimitConfig{
		GlobalQPS:    globalQPS,
		UploadQPS:    globalQPS,
		DownloadQPS:  globalQPS,
		LoginQPS:     globalQPS,
		Burst:        burst,
		Enabled:      true,
		BlockSeconds: 0,
	}
}

// TestRateLimiter_UnrelatedConfigChangeKeepsBuckets 保存与本 scope 无关的配置，
// 不得清空该 scope 已用额度。
func TestRateLimiter_UnrelatedConfigChangeKeepsBuckets(t *testing.T) {
	rl := NewRateLimiter(noBlockCfg(1, 1))
	defer rl.Stop()

	const ip = "203.0.113.10"
	require.True(t, rl.allow(t.Context(), scopeGlobal, ip), "首个请求应放行")
	require.False(t, rl.allow(t.Context(), scopeGlobal, ip), "burst 已用尽")

	cfg := rl.SnapshotConfig()
	cfg.LoginQPS = 9 // 只动登录档：与 global 无关
	rl.UpdateConfig(cfg)

	assert.False(t, rl.allow(t.Context(), scopeGlobal, ip),
		"无关配置变更不得重置 global 桶（重建实现下此处会放行）")
}

// TestRateLimiter_BurstOnlyChangeTakesEffect 只改 burst（qps 不变）也必须生效。
func TestRateLimiter_BurstOnlyChangeTakesEffect(t *testing.T) {
	rl := NewRateLimiter(noBlockCfg(1, 1))
	defer rl.Stop()

	const ip = "203.0.113.11"
	require.True(t, rl.allow(t.Context(), scopeGlobal, ip))
	require.False(t, rl.allow(t.Context(), scopeGlobal, ip), "burst=1 已用尽")

	cfg := rl.SnapshotConfig()
	cfg.Burst = 5
	rl.UpdateConfig(cfg)

	for i := 0; i < 5; i++ {
		assert.True(t, rl.allow(t.Context(), scopeGlobal, ip),
			"burst 抬到 5 后第 %d 个应放行", i+1)
	}
	assert.False(t, rl.allow(t.Context(), scopeGlobal, ip), "新 burst 同样会用尽")
}

// TestRateLimiter_LimiterInstanceStableAcrossUpdates 桶托管实例跨配置更新必须
// 稳定（结构判据：更新只换配置快照，不换托管）。
func TestRateLimiter_LimiterInstanceStableAcrossUpdates(t *testing.T) {
	rl := NewRateLimiter(noBlockCfg(10, 10))
	defer rl.Stop()

	for _, s := range allScopes {
		before := rl.limiterFor(s)
		require.NotNil(t, before)

		cfg := rl.SnapshotConfig()
		cfg.GlobalQPS = 20
		cfg.Burst = 20
		rl.UpdateConfig(cfg)

		assert.Same(t, before, rl.limiterFor(s), "scope %s 的桶托管不应被替换", s)
	}
}

// TestRateLimiter_LocalLimiterParamsNormalized 参数归一口径（qps<=0 ⇒ 1，
// burst<=0 ⇒ qps）与旧重建路径逐字一致。
func TestRateLimiter_LocalLimiterParamsNormalized(t *testing.T) {
	qps, burst := localLimiterParams(scopeUpload, RateLimitConfig{UploadQPS: 0, Burst: 0})
	assert.Equal(t, 1, qps)
	assert.Equal(t, 1, burst)

	qps, burst = localLimiterParams(scopeDownload, RateLimitConfig{DownloadQPS: 7, Burst: 0})
	assert.Equal(t, 7, qps)
	assert.Equal(t, 7, burst, "burst 缺省跟随 qps")

	// 速率签名：任一段变化都必须换签名（否则热更不生效）
	assert.NotEqual(t, localLimiterSig(10, 10), localLimiterSig(11, 10), "qps 变化必须换签名")
	assert.NotEqual(t, localLimiterSig(10, 10), localLimiterSig(10, 11), "burst 变化必须换签名")
	assert.Equal(t, localLimiterSig(10, 10), localLimiterSig(10, 10), "同参数签名稳定")
}

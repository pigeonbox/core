package middleware

import (
	"sync"
	"testing"
)

// TestInitDefaultRateLimiter_ReusesExistingInstance 装配期序错回归锁。
//
// 缺陷形态：GetDefaultRateLimiter 惰性造实例 A，InitDefaultRateLimiter 再造实例 B
// 并覆盖全局指针 ⇒ 管理端改 A、流量走 B ⇒ 配置改了不起作用（限流面形同虚设）。
//
// 回退到「总是新造」的旧实现时，本用例必红（a != b）。
func TestInitDefaultRateLimiter_ReusesExistingInstance(t *testing.T) {
	// 清干净全局态，保证用例可重复
	defaultLimiterMu.Lock()
	old := defaultLimiter
	defaultLimiter = nil
	defaultLimiterMu.Unlock()
	t.Cleanup(func() {
		defaultLimiterMu.Lock()
		defaultLimiter = old
		defaultLimiterMu.Unlock()
	})

	// 装配期序：先取（wiring 的 SetLimiter 走这条），后初始化（bootstrap 走这条）
	a := GetDefaultRateLimiter()
	b := InitDefaultRateLimiter(RateLimitConfig{GlobalQPS: 7, Enabled: true})

	if a != b {
		t.Fatalf("Init 造了新实例（%p ≠ %p）⇒ 装配期存在两个限流器，管理端与流量面将分属两者", a, b)
	}
	if got := GetDefaultRateLimiter(); got != a {
		t.Fatalf("全局单例不是同一个（%p ≠ %p）", got, a)
	}
	// 配置应落在同一个实例上
	if cfg := a.SnapshotConfig(); cfg.GlobalQPS != 7 {
		t.Fatalf("Init 的配置未落到实例上：global_qps=%d，期望 7", cfg.GlobalQPS)
	}
}

// TestInitDefaultRateLimiter_ConcurrentInitGet 单例在并发 Init/Get 下的唯一性
// （旧实现每次 Init 都换指针 ⇒ 并发读侧可能拿到旧实例）。
func TestInitDefaultRateLimiter_ConcurrentInitGet(t *testing.T) {
	defaultLimiterMu.Lock()
	old := defaultLimiter
	defaultLimiter = nil
	defaultLimiterMu.Unlock()
	t.Cleanup(func() {
		defaultLimiterMu.Lock()
		defaultLimiter = old
		defaultLimiterMu.Unlock()
	})

	var wg sync.WaitGroup
	got := make([]*RateLimiter, 64)
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if i%2 == 0 {
				got[i] = InitDefaultRateLimiter(RateLimitConfig{GlobalQPS: 5, Enabled: true})
			} else {
				got[i] = GetDefaultRateLimiter()
			}
		}(i)
	}
	wg.Wait()
	for i, g := range got {
		if g != got[0] {
			t.Fatalf("第 %d 个拿到的不是同一实例 ⇒ 单例被分裂", i)
		}
	}
}

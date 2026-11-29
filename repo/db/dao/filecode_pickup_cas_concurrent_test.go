// filecode_pickup_cas_concurrent_test.go core#234 登记缺陷①② 的并发语义（L5 层）
//
// ## 背景
//
// core#234 PR 描述「顺带查实但未修」的两条：
//
//	① SetPickupCode 无 CAS ⇒ 并发铸造同一分享只有最后一个码落库，前面的成幽灵码；
//	② 取件通知去重是读-判-写 ⇒ 并发风暴下 owner 收 N 条重复通知。
//
// 两条的根因同构：**判断与写入不是原子的**——修复都是把裁决下沉为条件 UPDATE
// （`pickup_code IS NULL` / `last_notified_at < 窗口外`），RowsAffected 即胜负。
//
// ## 为什么用临时文件 SQLite（同 filecode_pickup_charge_concurrent_test.go）
//
// `:memory:` 每连接独立库 ⇒ 必须钉单连接 ⇒ 全串行 ⇒ 并发用例碰不到真实争用。
// 这里 WAL + busy_timeout(10s) + MaxOpenConns(8) ⇒ 多连接真并发、写锁等待不 BUSY。
//
// ## 负对照（必须能变红）
//
//   - ① 把 SetPickupCode 的 `AND pickup_code IS NULL` 抽掉（回到无条件覆盖）⇒
//     TestSetPickupCode_ConcurrentSameShareExactlyOneMints 红：8 方全部
//     RowsAffected=1 ⇒ minted=true 计数 8（期望恰 1），且 DB 落的是「后写」的码。
//   - ② 把 ClaimNotifyWindow 的条件抽掉（无条件 UpdateColumn）⇒
//     TestClaimNotifyWindow_ConcurrentExactlyOneClaims 红：8 方全 true。
package dao

import (
	"context"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"github.com/pigeonbox/core/repo/db/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

// newPickupCASConcurrentTestDB 真并发 SQLite 测试库（见文件头）。
func newPickupCASConcurrentTestDB(t *testing.T) *gorm.DB {
	t.Helper()
	dsn := filepath.Join(t.TempDir(), "pickup_cas.db") +
		"?_pragma=busy_timeout(10000)&_pragma=journal_mode(WAL)"
	g, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{})
	require.NoError(t, err)
	require.NoError(t, g.AutoMigrate(&model.FileCode{}))
	sqlDB, err := g.DB()
	require.NoError(t, err)
	sqlDB.SetMaxOpenConns(8)
	sqlDB.SetMaxIdleConns(8)
	t.Cleanup(func() { _ = sqlDB.Close() })
	return g
}

// TestSetPickupCode_ConcurrentSameShareExactlyOneMints 缺陷①：
// 同分享 N 方并发铸不同码 ⇒ 恰好一方 set=true，DB 真相源=该方交付的码。
//
// 断言口径：
//   - minted 计数恰 1（其余 false 且无错——CAS 落空不是错误）；
//   - DB 回读的 pickup_code 必须等于 minted=true 那一方的入参
//     （若等于别人交付的码 ⇒ 幽灵码复现）。
func TestSetPickupCode_ConcurrentSameShareExactlyOneMints(t *testing.T) {
	g := newPickupCASConcurrentTestDB(t)
	repo := NewFileCodeRepository(g)
	ctx := context.Background()

	const share = "CAS00001"
	require.NoError(t, repo.Create(ctx, &model.FileCode{Code: share}))

	const n = 8
	minted := make([]bool, n)
	errs := make([]error, n)
	pcs := make([]string, n)
	for i := 0; i < n; i++ {
		pcs[i] = fmt.Sprintf("PCAS%02d", i) // 6 位形态，互不相同
	}

	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start // 同步起跑
			ok, err := repo.SetPickupCode(ctx, share, pcs[i])
			minted[i], errs[i] = ok, err
		}(i)
	}
	close(start)
	wg.Wait()

	winner := -1
	for i := 0; i < n; i++ {
		require.NoError(t, errs[i], "CAS 落空不得漏出错误（#%d）", i)
		if minted[i] {
			require.Equal(t, -1, winner, "只能有一方铸成（#%d 与 #%d 双双铸成）", winner, i)
			winner = i
		}
	}
	require.NotEqual(t, -1, winner, "一方都没铸成 ⇒ 铸造面整体失效")

	fc, err := repo.GetByCode(ctx, share)
	require.NoError(t, err)
	require.NotNil(t, fc.PickupCode)
	assert.Equal(t, pcs[winner], *fc.PickupCode,
		"DB 真相源必须是铸胜方交付的码——否则其余方交付的码全是幽灵")
}

// TestClaimNotifyWindow_ConcurrentExactlyOneClaims 缺陷②：
// 同行 N 方并发认领同一通知窗口 ⇒ 恰好一方拿到发送权。
func TestClaimNotifyWindow_ConcurrentExactlyOneClaims(t *testing.T) {
	g := newPickupCASConcurrentTestDB(t)
	repo := NewFileCodeRepository(g)
	ctx := context.Background()

	fc := &model.FileCode{Code: "NTF00001"}
	require.NoError(t, repo.Create(ctx, fc))

	const n = 8
	claimed := make([]bool, n)
	errs := make([]error, n)
	now := time.Now()

	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			ok, err := repo.ClaimNotifyWindow(ctx, fc.ID, 5*time.Minute, now)
			claimed[i], errs[i] = ok, err
		}(i)
	}
	close(start)
	wg.Wait()

	wins := 0
	for i := 0; i < n; i++ {
		require.NoError(t, errs[i])
		if claimed[i] {
			wins++
		}
	}
	assert.Equal(t, 1, wins, "窗口认领必须恰一方获胜（读-判-写旧实现会 N 方全放行）")
}

// TestClaimNotifyWindow_SequentialSemantics 窗口语义：首认领成功、窗口内拒绝、
// 窗口过期后可再次认领。
func TestClaimNotifyWindow_SequentialSemantics(t *testing.T) {
	g := newPickupCASConcurrentTestDB(t)
	repo := NewFileCodeRepository(g)
	ctx := context.Background()

	fc := &model.FileCode{Code: "NTF00002"}
	require.NoError(t, repo.Create(ctx, fc))
	const win = 5 * time.Minute

	t.Run("首认领成功", func(t *testing.T) {
		ok, err := repo.ClaimNotifyWindow(ctx, fc.ID, win, time.Now())
		require.NoError(t, err)
		assert.True(t, ok)
	})
	t.Run("窗口内拒绝", func(t *testing.T) {
		ok, err := repo.ClaimNotifyWindow(ctx, fc.ID, win, time.Now())
		require.NoError(t, err)
		assert.False(t, ok)
	})
	t.Run("窗口过期后可再认领", func(t *testing.T) {
		// 把已认领时间拨到窗口外（等价于 5 分钟过去）
		stale := time.Now().Add(-win - time.Minute)
		require.NoError(t, repo.UpdateColumns(ctx, fc.ID,
			map[string]interface{}{"last_notified_at": stale}))
		ok, err := repo.ClaimNotifyWindow(ctx, fc.ID, win, time.Now())
		require.NoError(t, err)
		assert.True(t, ok)
	})
}

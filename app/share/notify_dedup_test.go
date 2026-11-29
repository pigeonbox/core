// notify_dedup_test.go 取件通知去重的接线语义（core#234 登记缺陷②）。
//
// 并发原子性由 dao 层 TestClaimNotifyWindow_* 钉住；本文件钉**服务接线**：
// RecordViewerAndNotify 必须走原子认领——窗口内重复取件不再触发第二次通知，
// 窗口过期后恢复通知。
//
// 负对照：把 ClaimNotifyWindow 调用换回旧「读 LastNotifiedAt → 判断 → 无条件
// UpdateColumns」三段 ⇒ TestDedupWithinWindow 红（第二次调用照样 called++）。
package share

import (
	"context"
	"testing"
	"time"

	"github.com/pigeonbox/core/repo/db/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func seedNotifyShare(t *testing.T, svc *Service, code string) uint {
	t.Helper()
	uid := uint(7)
	require.NoError(t, svc.fileCodeRepo.Create(context.Background(), &model.FileCode{
		Code:         code,
		Text:         "hello",
		UserID:       &uid,
		ExpiredCount: -1,
	}))
	fc, err := svc.fileCodeRepo.GetByCode(context.Background(), code)
	require.NoError(t, err)
	return fc.ID
}

// TestRecordViewerAndNotify_DedupWithinWindow 窗口内 N 次取件 ⇒ 恰好 1 条通知。
func TestRecordViewerAndNotify_DedupWithinWindow(t *testing.T) {
	svc, _, _, notify := newTestService(t)
	ctx := context.Background()
	seedNotifyShare(t, svc, "DEDUP01")

	require.NoError(t, svc.RecordViewerAndNotify(ctx, "DEDUP01", "10.0.0.1", ""))
	require.NoError(t, svc.RecordViewerAndNotify(ctx, "DEDUP01", "10.0.0.2", ""))
	require.NoError(t, svc.RecordViewerAndNotify(ctx, "DEDUP01", "10.0.0.3", ""))

	assert.Equal(t, 1, notify.called, "5 分钟窗口内只允许 1 条 owner 通知（读-判-写旧实现会 3 条）")
}

// TestRecordViewerAndNotify_WindowExpiryRestores 窗口过期后恢复通知。
func TestRecordViewerAndNotify_WindowExpiryRestores(t *testing.T) {
	svc, _, _, _, notify := newTestServiceWithDB(t)
	ctx := context.Background()
	id := seedNotifyShare(t, svc, "DEDUP02")

	require.NoError(t, svc.RecordViewerAndNotify(ctx, "DEDUP02", "10.0.0.1", ""))
	require.Equal(t, 1, notify.called)

	// 把认领时间拨到窗口外（等价于 5 分钟过去）
	stale := time.Now().Add(-notifyDedupWindow - time.Minute)
	require.NoError(t, svc.fileCodeRepo.UpdateColumns(ctx, id,
		map[string]interface{}{"last_notified_at": stale}))

	require.NoError(t, svc.RecordViewerAndNotify(ctx, "DEDUP02", "10.0.0.4", ""))
	assert.Equal(t, 2, notify.called, "窗口过期后应恢复通知")
}

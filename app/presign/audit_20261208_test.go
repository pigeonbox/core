package presign

import (
	"context"
	"testing"

	"github.com/glebarez/sqlite"
	"github.com/pigeonbox/core/repo/db/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

type stubPickupBinder struct {
	shareCode string
	bound     bool
}

func (b *stubPickupBinder) ResolvePlaceholder(_ context.Context, _ string) (string, error) {
	return b.shareCode, nil
}
func (b *stubPickupBinder) BindFilePath(_ context.Context, _, _ string, _ int64, _ string) error {
	b.bound = true
	return nil
}

type stubFileMod struct {
	verdict ModerationVerdict
	called  int
}

func (m *stubFileMod) InspectFile(_ context.Context, _ FileModerationMeta) ModerationVerdict {
	m.called++
	return m.verdict
}

type stubFlagEmitter struct {
	flagged []string
}

func (e *stubFlagEmitter) EmitShareFlagged(code, _, _ string) {
	e.flagged = append(e.flagged, code)
}

type stubPresignStorage struct {
	deleted []string
}

func (s *stubPresignStorage) SaveBytes(_ context.Context, _ string, _ []byte) error { return nil }
func (s *stubPresignStorage) DeleteFile(_ context.Context, path string) error {
	s.deleted = append(s.deleted, path)
	return nil
}

// TestPickupBindChannel_EnforcesModeration core#263：
// 匿名取件码绑定通道必须过内容审核（reject / scan_unavailable 拒收删对象；pending 置待审并告警）。
func TestPickupBindChannel_EnforcesModeration(t *testing.T) {
	newDB := func(t *testing.T) *gorm.DB {
		t.Helper()
		gdb, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
		require.NoError(t, err)
		require.NoError(t, gdb.AutoMigrate(&model.FileCode{}))
		sqlDB, _ := gdb.DB()
		sqlDB.SetMaxOpenConns(1)
		require.NoError(t, gdb.Create(&model.FileCode{Code: "SHARE001", Status: model.StatusNormal}).Error)
		return gdb
	}

	t.Run("reject_blocks_bind_and_deletes_object", func(t *testing.T) {
		gdb := newDB(t)
		svc := NewService(gdb, nil, "http://box.test", "test-signing-key")
		binder := &stubPickupBinder{shareCode: "SHARE001"}
		st := &stubPresignStorage{}
		mod := &stubFileMod{verdict: ModerationReject}
		svc.SetPickupBinder(binder)
		svc.SetStorage(st)
		svc.SetModerator(mod)

		_, _, _, _, err := svc.createShareRecord(context.Background(), &InitMeta{
			UploadID:   "u1",
			PickupCode: "123456",
			ObjectKey:  "uploads/2026/eicar.com",
			FileName:   "eicar.com",
			FileSize:   68,
		}, "1.2.3.4")
		var rej *ContentRejectedError
		require.ErrorAs(t, err, &rej)
		assert.Equal(t, 1, mod.called)
		assert.False(t, binder.bound, "被审核拒绝的文件绝不能回填到占位分享")
		assert.Equal(t, []string{"uploads/2026/eicar.com"}, st.deleted)
	})

	t.Run("strict_scan_unavailable_fails_closed", func(t *testing.T) {
		gdb := newDB(t)
		svc := NewService(gdb, nil, "http://box.test", "test-signing-key")
		binder := &stubPickupBinder{shareCode: "SHARE001"}
		st := &stubPresignStorage{}
		mod := &stubFileMod{verdict: ModerationScanUnavailable}
		svc.SetPickupBinder(binder)
		svc.SetStorage(st)
		svc.SetModerator(mod)

		_, _, _, _, err := svc.createShareRecord(context.Background(), &InitMeta{
			UploadID:   "u2",
			PickupCode: "123456",
			ObjectKey:  "uploads/2026/a.bin",
			FileName:   "a.bin",
			FileSize:   100,
		}, "1.2.3.4")
		var unavail *ScanUnavailableError
		require.ErrorAs(t, err, &unavail)
		assert.False(t, binder.bound)
		assert.Equal(t, []string{"uploads/2026/a.bin"}, st.deleted)
	})

	t.Run("pending_marks_pending_review_and_emits_alert", func(t *testing.T) {
		gdb := newDB(t)
		svc := NewService(gdb, nil, "http://box.test", "test-signing-key")
		binder := &stubPickupBinder{shareCode: "SHARE001"}
		emitter := &stubFlagEmitter{}
		mod := &stubFileMod{verdict: ModerationPending}
		svc.SetPickupBinder(binder)
		svc.SetModerator(mod)
		svc.SetFlagEventEmitter(emitter)

		code, _, _, _, err := svc.createShareRecord(context.Background(), &InitMeta{
			UploadID:   "u3",
			PickupCode: "123456",
			ObjectKey:  "uploads/2026/suspect.bin",
			FileName:   "suspect.bin",
			FileSize:   100,
		}, "1.2.3.4")
		require.NoError(t, err)
		assert.Equal(t, "SHARE001", code)
		assert.True(t, binder.bound)
		assert.Equal(t, []string{"SHARE001"}, emitter.flagged)

		var fc model.FileCode
		require.NoError(t, gdb.Where("code = ?", "SHARE001").First(&fc).Error)
		assert.Equal(t, model.StatusPendingReview, fc.Status)
	})
}

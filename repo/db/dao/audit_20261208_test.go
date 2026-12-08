package dao

import (
	"context"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"github.com/pigeonbox/core/repo/db/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func newAuditDAODB(t *testing.T) *gorm.DB {
	t.Helper()
	gdb, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	require.NoError(t, gdb.AutoMigrate(&model.User{}, &model.FileCode{}, &model.PickupCharge{}, &model.TransferLog{}))
	sqlDB, _ := gdb.DB()
	sqlDB.SetMaxOpenConns(1)
	return gdb
}

// TestBatchExtendByCodes_PreservesExpiredCount core#262：
// 对「取 N 次」的分享做时间延期后，剩余取件次数不得被静默改成 -1（无限）。
func TestBatchExtendByCodes_PreservesExpiredCount(t *testing.T) {
	gdb := newAuditDAODB(t)
	ctx := context.Background()
	uid := uint(42)
	exp := time.Now().Add(time.Hour)
	require.NoError(t, gdb.Create(&model.FileCode{
		Code:         "CNT00001",
		UserID:       &uid,
		ExpiredAt:    &exp,
		ExpiredCount: 3,
		Status:       model.StatusNormal,
	}).Error)

	repo := NewFileCodeRepository(gdb)
	newExp := time.Now().Add(48 * time.Hour)
	n, err := repo.BatchExtendByCodes(ctx, uid, []string{"CNT00001"}, &newExp)
	require.NoError(t, err)
	assert.Equal(t, 1, n)

	got, err := repo.GetByCode(ctx, "CNT00001")
	require.NoError(t, err)
	assert.Equal(t, 3, got.ExpiredCount, "时间延期后剩余取件次数必须保持 3，不得静默改成 -1")
}

// TestSQLiteLikeEscapeAllBranches core#265：
// SQLite 下搜索含 _ / % 的关键字，第一列/中间列/最后一列都必须字面匹配，
// 且 _ 不得作为通配符误匹配其他字符。
func TestSQLiteLikeEscapeAllBranches(t *testing.T) {
	gdb := newAuditDAODB(t)
	ctx := context.Background()

	require.NoError(t, gdb.Create(&model.User{Username: "john_doe", Email: "alpha@example.com", Nickname: "plain1", Status: "active"}).Error)
	require.NoError(t, gdb.Create(&model.User{Username: "johnXdoe", Email: "beta_50%@example.com", Nickname: "plain2", Status: "active"}).Error)
	require.NoError(t, gdb.Create(&model.User{Username: "plain3", Email: "gamma@example.com", Nickname: "nick_99%", Status: "active"}).Error)

	uRepo := NewUserRepository(gdb)
	// 第一列 username 含 _（此前 ESCAPE 只挂在 nickname 导致此处 total=0）
	rows, total, err := uRepo.ListFiltered(ctx, UserFilter{Keyword: "john_doe", Page: 1, PageSize: 20})
	require.NoError(t, err)
	require.Equal(t, int64(1), total)
	assert.Equal(t, "john_doe", rows[0].Username)

	// 中间列 email 含 _ 和 %
	rows, total, err = uRepo.ListFiltered(ctx, UserFilter{Keyword: "beta_50%", Page: 1, PageSize: 20})
	require.NoError(t, err)
	require.Equal(t, int64(1), total)
	assert.Equal(t, "johnXdoe", rows[0].Username)

	// 最后一列 nickname 含 _ 和 %
	rows, total, err = uRepo.ListFiltered(ctx, UserFilter{Keyword: "nick_99%", Page: 1, PageSize: 20})
	require.NoError(t, err)
	require.Equal(t, int64(1), total)
	assert.Equal(t, "plain3", rows[0].Username)

	// _ 绝不能充当通配符匹配 johnXdoe
	_, total, err = uRepo.ListFiltered(ctx, UserFilter{Keyword: "pro_e2", Page: 1, PageSize: 20})
	require.NoError(t, err)
	assert.Equal(t, int64(0), total)
}

// TestDeleteOrphanPickupCharges_PreservesTrashShares core#266 ②：
// 分享进回收站（软删）后清理孤儿取件明细，其明细必须保留；硬删后才清理。
func TestDeleteOrphanPickupCharges_PreservesTrashShares(t *testing.T) {
	gdb := newAuditDAODB(t)
	ctx := context.Background()

	fc := &model.FileCode{Code: "TRASH001", Text: "hello", Status: model.StatusNormal}
	require.NoError(t, gdb.Create(fc).Error)
	require.NoError(t, gdb.Create(&model.PickupCharge{Code: "TRASH001", TokenHash: "h1", ChargedAt: time.Now()}).Error)
	require.NoError(t, gdb.Create(&model.PickupCharge{Code: "GONE0001", TokenHash: "h2", ChargedAt: time.Now()}).Error)

	// 软删进回收站
	require.NoError(t, gdb.Delete(fc).Error)

	repo := NewFileCodeRepository(gdb)
	deleted, err := repo.DeleteOrphanPickupCharges(ctx)
	require.NoError(t, err)
	assert.Equal(t, int64(1), deleted, "只应清理硬删/不存在的 GONE0001 明细，回收站 TRASH001 必须保留")

	var remain int64
	require.NoError(t, gdb.Model(&model.PickupCharge{}).Where("code = ?", "TRASH001").Count(&remain).Error)
	assert.Equal(t, int64(1), remain, "恢复后取件明细仍在")

	// 硬删后再清理
	require.NoError(t, gdb.Unscoped().Delete(fc).Error)
	deleted, err = repo.DeleteOrphanPickupCharges(ctx)
	require.NoError(t, err)
	assert.Equal(t, int64(1), deleted)
}

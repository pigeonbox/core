package admin

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"github.com/pigeonbox/core/repo/db/dao"
	"github.com/pigeonbox/core/repo/db/model"
	"github.com/pigeonbox/core/storage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

type stubRemoteStorage struct {
	storage.StorageService
	cleanErr map[string]error
	deleted  []string
	objects  map[string][]storage.RemoteObjectInfo
}

func (s *stubRemoteStorage) EffectiveType() storage.StorageType { return storage.StorageTypeS3 }

func (s *stubRemoteStorage) CleanChunks(_ context.Context, uploadID string) error {
	if err, ok := s.cleanErr[uploadID]; ok {
		return err
	}
	return nil
}

func (s *stubRemoteStorage) DeleteFile(_ context.Context, filePath string) error {
	s.deleted = append(s.deleted, filePath)
	return nil
}

func (s *stubRemoteStorage) ListRemoteObjects(_ context.Context, prefix string) ([]storage.RemoteObjectInfo, error) {
	return s.objects[prefix], nil
}

type stubNotExistGCStorage struct {
	calls int
}

func (s *stubNotExistGCStorage) DeleteFile(_ context.Context, _ string) error {
	s.calls++
	return os.ErrNotExist
}

// TestGCService_DedupAndNotExistDone core#266 ①：
// JobsForPaths 按 object_key 去重；对象已不存在按 done 处理而不进死信。
func TestGCService_DedupAndNotExistDone(t *testing.T) {
	gdb, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	require.NoError(t, gdb.AutoMigrate(&model.FileCode{}, &model.FileCodeFile{}, &model.GCJob{}))
	sqlDB, _ := gdb.DB()
	sqlDB.SetMaxOpenConns(1)

	st := &stubNotExistGCStorage{}
	gc := NewGCService(gdb, st)
	jobs := gc.JobsForPaths([]string{"uploads/2026/a.bin", "uploads/2026/a.bin", "uploads/2026/b.bin"}, model.GCReasonPurge)
	require.Len(t, jobs, 2, "重复 object_key 必须去重（多文件分享主表与子表首行同键）")

	fc := &model.FileCode{Code: "MULTI001", FilePath: "uploads/2026/a.bin", Status: model.StatusNormal}
	require.NoError(t, gdb.Create(fc).Error)
	require.NoError(t, gdb.Create(&model.FileCodeFile{FileCodeID: fc.ID, FilePath: "uploads/2026/a.bin", FileName: "a.bin"}).Error)

	_, err = gc.EnqueuePurge(context.Background(), []uint{fc.ID}, []string{"uploads/2026/a.bin", "uploads/2026/a.bin"})
	require.NoError(t, err)
	processed, err := gc.RunOnce(context.Background())
	require.NoError(t, err)
	assert.Equal(t, 1, processed)

	counts, err := dao.NewGCJobRepository(gdb).CountByState(context.Background())
	require.NoError(t, err)
	assert.Equal(t, int64(1), counts[model.GCStateDone], "对象已不存在必须落 done")
	assert.Equal(t, int64(0), counts[model.GCStateDead], "不得产生死信任务")
}

// TestJanitor_RemoteChunksOrphanReclaim core#267：
// CleanChunks 失败时不删会话行；远端对账覆盖 chunks/ 前缀并回收无活跃会话的孤儿分片。
func TestJanitor_RemoteChunksOrphanReclaim(t *testing.T) {
	gdb, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	require.NoError(t, gdb.AutoMigrate(&model.FileCode{}, &model.FileCodeFile{}, &model.UploadChunk{}))
	sqlDB, _ := gdb.DB()
	sqlDB.SetMaxOpenConns(1)

	oldTime := time.Now().Add(-48 * time.Hour)
	require.NoError(t, gdb.Create(&model.UploadChunk{
		UploadID: "keep-on-fail", ChunkIndex: -1, Status: "pending", Completed: false,
		Model: gorm.Model{CreatedAt: oldTime, UpdatedAt: oldTime},
	}).Error)
	require.NoError(t, gdb.Create(&model.UploadChunk{
		UploadID: "active-session", ChunkIndex: -1, Status: "pending", Completed: false,
	}).Error)

	st := &stubRemoteStorage{
		cleanErr: map[string]error{"keep-on-fail": errors.New("transient s3 503")},
		objects: map[string][]storage.RemoteObjectInfo{
			"uploads/": {},
			"chunks/": {
				{Key: "chunks/orphan-upload/chunk_0", ModTime: oldTime},
				{Key: "chunks/active-session/chunk_0", ModTime: oldTime},
			},
		},
	}

	j := NewJanitor(gdb, st, 30)
	_, err = j.CleanupStaleUploads(context.Background(), time.Hour)
	require.NoError(t, err)

	// CleanChunks 失败的会话必须保留在库中，等待重试
	var cnt int64
	require.NoError(t, gdb.Model(&model.UploadChunk{}).Where("upload_id = ?", "keep-on-fail").Count(&cnt).Error)
	assert.Equal(t, int64(1), cnt, "CleanChunks 失败时不得删掉会话行")

	// 远端对账：回收无活跃会话的 chunks/orphan-upload/chunk_0，保留活跃会话的 chunk
	removed, err := j.CleanRemotePresignOrphans(context.Background(), time.Hour)
	require.NoError(t, err)
	assert.Equal(t, 1, removed)
	assert.Equal(t, []string{"chunks/orphan-upload/chunk_0"}, st.deleted)
}

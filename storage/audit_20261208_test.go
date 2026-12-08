package storage

import (
	"bytes"
	"context"
	"mime/multipart"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestSaveFileAndHeadObject_RejectPathTraversal core#272：
// SaveFile 与 HeadObject 的本地分支必须经 localContain 校验，拒绝含 .. 的逃逸路径。
func TestSaveFileAndHeadObject_RejectPathTraversal(t *testing.T) {
	svc := NewStorageService(&StorageConfig{
		Type:     StorageTypeLocal,
		DataPath: t.TempDir(),
	})

	_, _, err := svc.HeadObject(context.Background(), "../../etc/passwd")
	require.Error(t, err, "HeadObject 必须拒绝 .. 路径逃逸")

	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	part, err := mw.CreateFormFile("file", "demo.txt")
	require.NoError(t, err)
	_, _ = part.Write([]byte("hello"))
	require.NoError(t, mw.Close())

	mr := multipart.NewReader(&body, mw.Boundary())
	form, err := mr.ReadForm(1 << 20)
	require.NoError(t, err)
	fh := form.File["file"][0]

	_, err = svc.SaveFile(context.Background(), fh, "../escape.txt")
	require.Error(t, err, "SaveFile 必须拒绝 .. 路径逃逸")
}

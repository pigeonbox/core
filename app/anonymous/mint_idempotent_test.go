// mint_idempotent_test.go 铸码幂等收敛（core#234 登记缺陷① 的调用方半边）。
//
// SetPickupCode 加 CAS（`pickup_code IS NULL`）后，「行已有取件码」的调用会拿
// false——调用方必须**幂等收敛到既有码**，而不是继续换码重试（行非 NULL ⇒ 重铸
// 必继续撞 CAS ⇒ 10 轮后伪故障报错）。
//
// 场景：MintForShare 对既有分享重复铸造（响应丢失后的客户端重试 / 并发双提交
// 落败方）——两条路径都应拿到**同一个**码，全系统只有一个真相源。
//
// 负对照：把 GenerateCode 里 CAS 未中的幂等收敛分支删掉（只留 continue）⇒
// 本用例红：既有码被忽略、重铸要么撞 CAS 报错、要么（旧无条件覆盖实现）换新码
// ⇒ 返回值 ≠ 已交付的 IDEM01。
package anonymous

import (
	"context"
	"testing"
	"time"

	"github.com/pigeonbox/core/repo/db/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMintForShare_IdempotentWhenAlreadyMinted(t *testing.T) {
	svc, _, _ := newTestService(t)
	ctx := context.Background()
	expireAt := time.Now().Add(time.Hour)

	existing := "IDEM01"
	require.NoError(t, svc.fileCodeRepo.Create(ctx, &model.FileCode{
		Code:         "idemshare",
		FilePath:     "uploads/x/idem.bin",
		UUIDFileName: "idem.bin",
		Size:         10,
		ExpiredCount: -1,
		PickupCode:   &existing, // 该分享已铸过码
	}))

	got, err := svc.MintForShare(ctx, "idemshare", "idem.bin", 10, false, &expireAt)
	require.NoError(t, err)
	assert.Equal(t, existing, got,
		"已铸成的分享必须幂等返回既有码——换新码会让已交付的旧码变幽灵")

	// 真相源不变：DB 仍是既有码
	fc, err := svc.fileCodeRepo.GetByCode(ctx, "idemshare")
	require.NoError(t, err)
	require.NotNil(t, fc.PickupCode)
	assert.Equal(t, existing, *fc.PickupCode)
}

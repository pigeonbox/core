package opendal

import (
	"context"
	"testing"

	"github.com/pigeonbox/core/conf"
	"github.com/stretchr/testify/require"
)

// TestS3Driver_BlocksPrivateNetworkOnDial core#272：
// S3 驱动必须接拨号期 SSRF 复判：allow_private_networks=false 时拨号回环/私网地址必被拒。
func TestS3Driver_BlocksPrivateNetworkOnDial(t *testing.T) {
	old := conf.GetGlobalConfig()
	cfg := &conf.AppConfiguration{}
	cfg.Security.SSRF.AllowPrivateNetworks = false
	conf.SetGlobalConfig(cfg)
	t.Cleanup(func() { conf.SetGlobalConfig(old) })

	drv, err := newS3Driver(map[string]string{
		"endpoint":   "http://127.0.0.1:19999",
		"access_key": "ak",
		"secret_key": "sk",
		"bucket":     "bkt",
		"path_style": "true",
	})
	require.NoError(t, err)

	_, err = drv.Stat(context.Background(), "uploads/a.bin")
	require.Error(t, err)
	require.Contains(t, err.Error(), "出站拨号被拒绝", "S3 拨号期应命中 SSRF 私网拦截而非直接拨通")
}

package bootstrap

import (
	"testing"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pigeonbox/core/conf"
)

// upload.max_file_size 出厂默认 1GB（core#245）：此前无 SetDefault ⇒ 出厂
// 0=不限，presign init/Complete 双双放行任意大小（lab 实测 declared 2GB 也过），
// 磁盘可被单文件灌满。0=不限 语义保留——但只在显式配置 0 时生效。
func TestSetDefaults_MaxFileSizeDefault1GB(t *testing.T) {
	v := viper.New()
	setDefaults(v)
	bindEnvironment(v)

	var cfg conf.AppConfiguration
	require.NoError(t, v.Unmarshal(&cfg))
	assert.EqualValues(t, int64(1)<<30, cfg.Upload.MaxFileSize,
		"零配置时整文件上限必须默认 1GB（对齐 storage.max_size 出厂值），不得是 0=不限")
}

// 显式 0 仍然生效（0=不限 的历史语义只属于显式配置方）。
func TestSetDefaults_MaxFileSizeExplicitZero(t *testing.T) {
	v := viper.New()
	setDefaults(v)
	v.Set("upload.max_file_size", 0)
	bindEnvironment(v)

	var cfg conf.AppConfiguration
	require.NoError(t, v.Unmarshal(&cfg))
	assert.EqualValues(t, 0, cfg.Upload.MaxFileSize,
		"显式配置 0 必须保留 0=不限（SetDefault 不得覆盖显式值）")
}

// env 注入通道 PB_UPLOAD_MAX_FILE_SIZE 生效（k8s configmap/env 形态的出厂配置入口）。
func TestSetDefaults_MaxFileSizeEnvOverride(t *testing.T) {
	t.Setenv("PB_UPLOAD_MAX_FILE_SIZE", "2048")
	v := viper.New()
	setDefaults(v)
	bindEnvironment(v)

	var cfg conf.AppConfiguration
	require.NoError(t, v.Unmarshal(&cfg))
	assert.EqualValues(t, 2048, cfg.Upload.MaxFileSize, "PB_UPLOAD_MAX_FILE_SIZE 必须覆盖默认值")
}

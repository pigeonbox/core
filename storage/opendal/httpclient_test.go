package opendal

// core#250：存储后端自建 HTTP 客户端必须带拨号期 SSRF 复判。
// 负对照：守卫缺失 ⇒ 环回拨号在严格口径下会连通（本测试转红）。

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pigeonbox/core/conf"
)

func TestSSRFGuardedClient_DialTimeBlock(t *testing.T) {
	old := conf.GetGlobalConfig()
	conf.SetGlobalConfig(&conf.AppConfiguration{})
	defer conf.SetGlobalConfig(old)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	c := newSSRFGuardedClient(2 * time.Second)
	resp, err := c.Get(srv.URL)
	if resp != nil {
		_ = resp.Body.Close()
	}
	require.Error(t, err, "严格口径下环回地址必须在拨号期被拒")
	assert.Contains(t, err.Error(), "出站拨号被拒绝")
}

func TestSSRFGuardedClient_AllowPrivatePasses(t *testing.T) {
	old := conf.GetGlobalConfig()
	conf.SetGlobalConfig(&conf.AppConfiguration{
		Security: conf.SecurityConfig{SSRF: conf.SSRFConfig{AllowPrivateNetworks: true}},
	})
	defer conf.SetGlobalConfig(old)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	c := newSSRFGuardedClient(2 * time.Second)
	resp, err := c.Get(srv.URL)
	require.NoError(t, err, "allow_private_networks 开启后局域网存储形态必须可用")
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusOK, resp.StatusCode)
}

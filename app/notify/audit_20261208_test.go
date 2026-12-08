package notify

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

// TestRedactWebhookURL_MasksPathAndQuery core#273：
// webhook 日志仅保留 scheme://host/***，隐藏路径与查询参数里的凭据。
func TestRedactWebhookURL_MasksPathAndQuery(t *testing.T) {
	got := redactWebhookURL("https://hooks.slack.com/services/T000/B000/SUPERSECRETTOKEN?key=abc")
	assert.Equal(t, "https://hooks.slack.com/***", got)
	assert.NotContains(t, got, "SUPERSECRETTOKEN")
	assert.NotContains(t, got, "key=abc")
	assert.Equal(t, "<redacted>", redactWebhookURL("not-a-url"))
}

// TestP2PInvitePushDedupe core#269：同一邀请码在去重窗口内只允许外推一次。
func TestP2PInvitePushDedupe(t *testing.T) {
	svc := &Service{}
	t0 := time.Now()
	assert.True(t, svc.allowP2PInvitePush("ABCD-EFGH-IJKL", t0))
	assert.False(t, svc.allowP2PInvitePush("ABCD-EFGH-IJKL", t0.Add(time.Minute)))
	assert.True(t, svc.allowP2PInvitePush("ABCD-EFGH-IJKL", t0.Add(p2pInviteNotifyDedupeWindow+time.Second)))
}

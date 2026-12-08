package notify

import (
	"sync"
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

// TestApplyChannels_AtomicSnapshotNoTearing 并发热重建验证（runtime/hotplug.Holder）：
// 两个世代的整包配置并发切换，读侧任一次 channelSnapshot() 恒拿到同一世代，永不见跨代撕裂。
func TestApplyChannels_AtomicSnapshotNoTearing(t *testing.T) {
	svc := &Service{}
	genA := ChannelBundle{
		WebhookURL: "https://gen-a.example.com/hook",
		Telegram:   &TelegramConfig{BotToken: "token-a-000", ChatID: "chat-a"},
		Bark:       &BarkConfig{ServerURL: "https://bark-a.example.com", DeviceKey: "key-a"},
	}
	genB := ChannelBundle{
		WebhookURL: "https://gen-b.example.com/hook",
		Telegram:   &TelegramConfig{BotToken: "token-b-000", ChatID: "chat-b"},
		Bark:       &BarkConfig{ServerURL: "https://bark-b.example.com", DeviceKey: "key-b"},
	}
	svc.ApplyChannels(genA)

	var wg sync.WaitGroup
	stop := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 500; i++ {
			if i%2 == 0 {
				svc.ApplyChannels(genA)
			} else {
				svc.ApplyChannels(genB)
			}
		}
		close(stop)
	}()

	for r := 0; r < 4; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					snap := svc.channelSnapshot()
					switch snap.WebhookURL {
					case genA.WebhookURL:
						if snap.Telegram == nil || snap.Telegram.ChatID != "chat-a" || snap.Bark == nil || snap.Bark.DeviceKey != "key-a" {
							t.Errorf("观测到跨代撕裂快照(A): %+v", snap)
							return
						}
					case genB.WebhookURL:
						if snap.Telegram == nil || snap.Telegram.ChatID != "chat-b" || snap.Bark == nil || snap.Bark.DeviceKey != "key-b" {
							t.Errorf("观测到跨代撕裂快照(B): %+v", snap)
							return
						}
					}
				}
			}
		}()
	}
	wg.Wait()
}

// p2_ppublic_service.go — 实例间推送邀请收件端点（P3，spec §14）。
// hz 首生成桩后转手写（模型引 contracts/gen/p2p）。公开无鉴权（口令即
// bearer——邀请体只有口令，资产即权限），归 download 限流桶；入箱幂等去重。
package p2p

import (
	"context"
	"sync"
	"time"

	"github.com/pigeonbox/contracts/errcode"

	"github.com/cloudwego/hertz/pkg/app"
	"github.com/cloudwego/hertz/pkg/protocol/consts"

	p2p "github.com/pigeonbox/contracts/gen/p2p"
	"github.com/pigeonbox/core/pkg/middleware"
	"github.com/pigeonbox/core/pkg/resp"
)

// p2pInviteBurstMu / p2pInviteBurstHits /api/v1/p2p/invite 每 IP 小时窗限流（core#269）：
// 防止公开匿名入口持续灌满 20 格邀请信箱并向管理员推送外部垃圾通知。
var (
	p2pInviteBurstMu   sync.Mutex
	p2pInviteBurstHits = map[string][]time.Time{}
	p2pInviteMaxPerHr  = 20
)

func p2pInviteAllowIP(ip string, now time.Time) bool {
	if ip == "" {
		ip = "unknown"
	}
	cutoff := now.Add(-time.Hour)
	p2pInviteBurstMu.Lock()
	defer p2pInviteBurstMu.Unlock()
	hits := p2pInviteBurstHits[ip]
	kept := hits[:0]
	for _, ts := range hits {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) >= p2pInviteMaxPerHr {
		p2pInviteBurstHits[ip] = kept
		return false
	}
	p2pInviteBurstHits[ip] = append(kept, now)
	return true
}

func resetP2PInviteLimiterForTest() {
	p2pInviteBurstMu.Lock()
	p2pInviteBurstHits = map[string][]time.Time{}
	p2pInviteBurstMu.Unlock()
}

// inviteNotifier 邀请到达通知（notify 域 webhook 事件；wiring 注入，nil=跳过）。
var inviteNotifier func(fromName, code, note string)

// SetInviteNotifier 注入邀请到达通知器（bootstrap/wiring 调用）。
func SetInviteNotifier(fn func(fromName, code, note string)) { inviteNotifier = fn }

// PostP2PInvite 接收来自其他实例的直传邀请。
// @router /api/v1/p2p/invite [POST]
func PostP2PInvite(ctx context.Context, c *app.RequestContext) {
	if !p2pInviteAllowIP(middleware.ClientIP(c), time.Now()) {
		resp.NewErrorWithMessage(c, errcode.CodeRateLimit, "邀请发送过于频繁，请稍后再试")
		return
	}
	var req p2p.PostP2PInviteReq
	if err := c.BindAndValidate(&req); err != nil {
		resp.NewErrorWithMessage(c, errcode.CodeInvalidParam, "请求体无效")
		return
	}
	inv, err := getFederationMailbox().AddInvite(req.GetCode(), req.GetFromName(), req.GetNote())
	if err != nil {
		resp.NewErrorWithMessage(c, errcode.CodeInvalidParam, err.Error())
		return
	}
	if inviteNotifier != nil {
		inviteNotifier(inv.FromName, inv.Code, inv.Note) // best-effort,失败不影响收件
	}
	c.JSON(consts.StatusOK, &p2p.PostP2PInviteResp{Code: 0, Message: "邀请已送达"})
}

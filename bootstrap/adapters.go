package bootstrap

// 职责：composition root 适配器——pkg 层持久化 dao 桥与域间窄接口适配器
// （mcp/request/user 消费侧），跨域依赖在此收口。

import (
	"context"
	"errors"
	"fmt"
	"time"

	adminApp "github.com/pigeonbox/core/app/admin"
	configApp "github.com/pigeonbox/core/app/config"
	federationApp "github.com/pigeonbox/core/app/federation"
	mcpApp "github.com/pigeonbox/core/app/mcp"
	moderationApp "github.com/pigeonbox/core/app/moderation"
	presignApp "github.com/pigeonbox/core/app/presign"
	previewApp "github.com/pigeonbox/core/app/preview"
	requestApp "github.com/pigeonbox/core/app/request"
	shareService "github.com/pigeonbox/core/app/share"
	"github.com/pigeonbox/core/pkg/audit"
	"github.com/pigeonbox/core/pkg/middleware"
	"github.com/pigeonbox/core/pkg/transfer"
	"github.com/pigeonbox/core/repo/db"
	"github.com/pigeonbox/core/repo/db/dao"
	"github.com/pigeonbox/core/repo/db/model"
	"gorm.io/gorm"
)

// ===== pkg 层持久化桥 =====
// pkg/middleware、pkg/transfer、pkg/audit 不直接依赖 repo 层（底层包方向纯净），
// 持久化能力由 composition root 在此以 dao 实现注入。

// daoAPIKeyStore pkg/middleware.APIKeyStore 的 dao 桥。
type daoAPIKeyStore struct{}

// presignModeratorAdapter app/presign.FileModerator 的 moderation 域适配器（core#263）。
type presignModeratorAdapter struct{ mod moderationApp.Moderator }

func (a presignModeratorAdapter) InspectFile(ctx context.Context, meta presignApp.FileModerationMeta) presignApp.ModerationVerdict {
	if a.mod == nil {
		return presignApp.ModerationAllow
	}
	switch a.mod.InspectFile(ctx, moderationApp.UploadMeta{
		Code:        meta.Code,
		FileName:    meta.FileName,
		ContentType: meta.ContentType,
		Size:        meta.Size,
		OwnerIP:     meta.OwnerIP,
		UserID:      meta.UserID,
		UploadID:    meta.UploadID,
		Channel:     meta.Channel,
		StoragePath: meta.StoragePath,
	}) {
	case moderationApp.VerdictReject:
		return presignApp.ModerationReject
	case moderationApp.VerdictPending:
		return presignApp.ModerationPending
	case moderationApp.VerdictScanUnavailable:
		return presignApp.ModerationScanUnavailable
	default:
		return presignApp.ModerationAllow
	}
}

func (daoAPIKeyStore) FindActiveByHash(ctx context.Context, hash string) (*middleware.APIKeyPrincipal, error) {
	key, err := dao.NewUserAPIKeyRepository(db.GetDB()).GetActiveByHash(ctx, hash) // 装配层显式句柄
	if err != nil {
		return nil, err
	}
	user, err := dao.NewUserRepository(db.GetDB()).GetByID(ctx, key.UserID)
	if err != nil || user.Status != "active" {
		// 封禁/停用用户的 Key 视为无效 Key（调用方计入防爆破，防枚举）
		return nil, fmt.Errorf("api key invalid")
	}
	return &middleware.APIKeyPrincipal{
		KeyID:    key.ID,
		UserID:   user.ID,
		Username: user.Username,
		Role:     user.Role,
		Scopes:   key.ScopesList(), // 空 = 全量（老 Key 无需重建）
	}, nil
}

func (daoAPIKeyStore) TouchLastUsed(ctx context.Context, keyID uint, ip string) error {
	return dao.NewUserAPIKeyRepository(db.GetDB()).TouchLastUsed(ctx, keyID, ip) // 装配层显式句柄
}

// daoTransferSink pkg/transfer.Sink 的 dao 桥。
type daoTransferSink struct{}

func (daoTransferSink) Create(ctx context.Context, e transfer.Entry) error {
	return dao.NewTransferLogRepository(db.GetDB()).Create(ctx, &model.TransferLog{ // 装配层显式句柄
		Operation: e.Operation, FileCodeID: e.FileCodeID, FileCode: e.Code,
		FileName: e.FileName, FileSize: e.FileSize, UserID: e.UserID,
		APIKeyID: e.APIKeyID, Username: e.Username, IP: e.IP, DurationMs: e.DurationMs,
	})
}

// daoAuditSink pkg/audit.Sink 的 dao 桥（core#173 第七片：审计执行点落盘）。
// 句柄由装配点注入（Bootstrap / NewOfflineBackupService 传入的 *gorm.DB——
// 离线路径传的是本进程独立库，不等于 repo 层全局句柄；全局 DB 棘轮规则10
// 只减不增，见 internal/arch/ratchet_test.go）。列与 Entry 一一对应；
// Message/LatencyMs 保持零值（现无写入方，行为零变化）。
type daoAuditSink struct{ db *gorm.DB }

func (s daoAuditSink) Create(ctx context.Context, e audit.Entry) error {
	return dao.NewAdminOperationLogRepository(s.db).Create(ctx, &model.AdminOperationLog{ // 装配层显式句柄
		Action: e.Action, Target: e.Target, Success: e.Success,
		ActorID: e.ActorID, ActorName: e.ActorName, IP: e.IP,
	})
}

// ===== 域间装配适配器 =====
// 消费侧窄接口（mcp.AdminAPI/ShareAPI、request.ShareGateway、user.DefaultsProvider）
// 的域适配器：跨域依赖收口到 composition root，各业务域互相零 import。

// mcpAdminAdapter mcp.AdminAPI 的 admin 域适配器（全站唯一实例）。
type mcpAdminAdapter struct{ svc *adminApp.Service }

func (a mcpAdminAdapter) DeleteShareByID(ctx context.Context, id uint) error {
	return a.svc.DeleteFile(ctx, id)
}

func (a mcpAdminAdapter) SystemStats(ctx context.Context) (*mcpApp.SystemStats, error) {
	st, err := a.svc.GetStats(ctx)
	if err != nil {
		return nil, err
	}
	return &mcpApp.SystemStats{
		TotalFiles: st.TotalFiles, TotalUsers: st.TotalUsers, TotalSize: st.TotalSize,
		TodayUploads: st.TodayUploads, ExpiredFiles: st.ExpiredFiles,
	}, nil
}

func (a mcpAdminAdapter) StorageStatus(ctx context.Context) (*mcpApp.StorageStatusInfo, error) {
	st, err := a.svc.GetStorageStatus(ctx)
	if err != nil {
		return nil, err
	}
	return &mcpApp.StorageStatusInfo{
		StorageType: st.StorageType, TotalSpace: st.TotalSpace, UsedSpace: st.UsedSpace,
		UsagePercent: st.UsagePercent, FileCount: st.FileCount,
	}, nil
}

func (a mcpAdminAdapter) Users(ctx context.Context, page, pageSize int) ([]mcpApp.UserRow, int64, error) {
	users, total, err := a.svc.GetUsers(ctx, page, pageSize)
	if err != nil {
		return nil, 0, err
	}
	rows := make([]mcpApp.UserRow, len(users))
	for i, u := range users {
		rows[i] = mcpApp.UserRow{ID: u.ID, Username: u.Username, Email: u.Email, Status: u.Status}
	}
	return rows, total, nil
}

func (a mcpAdminAdapter) CleanExpired(ctx context.Context) (int64, int64, error) {
	return a.svc.CleanExpiredFiles(ctx)
}

// mcpShareAdapter mcp.ShareAPI 的 share 域适配器。
type mcpShareAdapter struct{ svc *shareService.Service }

func (a mcpShareAdapter) ShareBytes(ctx context.Context, opts mcpApp.FileShareOpts) (mcpApp.ShareCreated, error) {
	resp, err := a.svc.ShareBytes(ctx, shareService.ShareBytesOpts{
		FileName: opts.FileName, Content: opts.Content,
		ExpireValue: opts.ExpireValue, ExpireStyle: opts.ExpireStyle,
		PasswordHash: opts.PasswordHash, CustomCode: opts.CustomCode,
		UserID: opts.UserID, OwnerIP: opts.OwnerIP,
	})
	if err != nil {
		return mcpApp.ShareCreated{}, err
	}
	return mcpApp.ShareCreated{Code: resp.Code, PickupCode: resp.PickupCode, FullShareURL: resp.FullShareURL}, nil
}

func (a mcpShareAdapter) CreateTextShare(ctx context.Context, text string, expireValue int, expireStyle string,
	requireAuth bool, passwordHash string, userID *uint, ownerIP, customCode string) (mcpApp.ShareCreated, error) {
	resp, err := a.svc.ShareTextWithAuth(ctx, text, expireValue, expireStyle, requireAuth, passwordHash, userID, ownerIP, false, customCode, "")
	if err != nil {
		return mcpApp.ShareCreated{}, err
	}
	return mcpApp.ShareCreated{Code: resp.Code, PickupCode: resp.PickupCode, FullShareURL: resp.FullShareURL}, nil
}

func (a mcpShareAdapter) ShareFiles(ctx context.Context, code string) ([]mcpApp.ShareFileInfo, error) {
	items, err := a.svc.ListShareFiles(ctx, code)
	if err != nil {
		return nil, err
	}
	out := make([]mcpApp.ShareFileInfo, len(items))
	for i, it := range items {
		out[i] = mcpApp.ShareFileInfo{Name: it.Name, Size: it.Size}
	}
	return out, nil
}

// mcpRequestAdapter mcp.RequestAPI 的 request 域适配器（create_request_code）。
type mcpRequestAdapter struct{ svc *requestApp.Service }

func (a mcpRequestAdapter) Create(ctx context.Context, userID uint, req mcpApp.RequestCreate) (string, time.Time, error) {
	fr, err := a.svc.Create(ctx, userID, requestApp.CreateReq{
		Title: req.Title, MaxFiles: req.MaxFiles, MaxBytes: req.MaxBytes,
		ExpireValue: req.ExpireValue, ExpireStyle: req.ExpireStyle,
	})
	if err != nil {
		return "", time.Time{}, err
	}
	exp := time.Time{}
	if fr.ExpiredAt != nil {
		exp = *fr.ExpiredAt
	}
	return fr.Token, exp, nil
}

// mcpPreviewAdapter mcp.PreviewAPI 的 preview 域适配器（preview_share）。
type mcpPreviewAdapter struct{ svc *previewApp.Service }

func (a mcpPreviewAdapter) Preview(ctx context.Context, req mcpApp.PreviewReq) (*mcpApp.PreviewResult, error) {
	fp, err := a.svc.GetOrCreate(ctx, previewApp.GetReq{
		Code: req.Code, UserID: req.UserID, ClientIP: req.ClientIP, Password: req.Password,
	})
	if err != nil {
		return nil, err
	}
	return &mcpApp.PreviewResult{
		PreviewType: fp.PreviewType, MimeType: fp.MimeType, TextContent: fp.TextContent,
		FileSize: fp.FileSize, Width: fp.Width, Height: fp.Height,
		PageCount: fp.PageCount, Duration: fp.Duration,
	}, nil
}

// mcpFederationAdapter mcp.FederationAPI 的 federation 域适配器。
// svc 为 nil（未启用/初始化失败）时上报"未启用"事实而非报错。
type mcpFederationAdapter struct{ svc *federationApp.Node }

func (a mcpFederationAdapter) Status() mcpApp.FederationStatus {
	if a.svc == nil {
		return mcpApp.FederationStatus{}
	}
	return mcpApp.FederationStatus{
		Enabled: true, NodeID: a.svc.NodeID(), Healthy: a.svc.Healthy(),
		Registries: a.svc.RegistryURLs(),
	}
}

func (a mcpFederationAdapter) Resolve(code string) (*mcpApp.FederationResolve, error) {
	if a.svc == nil {
		return nil, errors.New("联邦未启用")
	}
	info, err := a.svc.Resolve(code)
	if err != nil || info == nil {
		return nil, err
	}
	return &mcpApp.FederationResolve{
		NodeID: info.NodeID, URL: info.URL, Name: info.Name,
		ExpiresAt: info.ExpiresAt, SizeHint: info.SizeHint,
	}, nil
}

// mcpP2pAdapter mcp.P2pAPI 的联邦域适配器（Wave B' 后只剩联邦三工具：
// 在线名录 / 待收邀请 / 认领信封）。
//
// 2026-10-22 Wave B'：直传四工具（status/tasks/send/recv）随 Box 侧直传
// 编排层整体退役；p2p_accept 退化为**纯信封**（出箱 + 返回信封），与 HTTP
// 面 invites/accept 同语义 —— 不再 spawn p2pc。
type mcpP2pAdapter struct {
	mailbox   *federationApp.InviteMailbox
	directory *federationApp.PeerDirectory
}

// P2pPeers 在线名录透传（联邦节点名录；零敏感）。
func (a mcpP2pAdapter) P2pPeers(ctx context.Context) ([]mcpApp.P2pPeerInfo, error) {
	if a.directory == nil {
		return nil, errors.New("联邦名录未装配")
	}
	peers, err := a.directory.Peers(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]mcpApp.P2pPeerInfo, 0, len(peers))
	for _, p := range peers {
		out = append(out, mcpApp.P2pPeerInfo{
			NodeID: p.NodeID, Name: p.Name, URL: p.URL,
			BoxPub: p.BoxPub, OnlineSince: p.OnlineSince,
		})
	}
	return out, nil
}

// P2pInvites 待收邀请箱快照（联邦收件箱）。
func (a mcpP2pAdapter) P2pInvites(ctx context.Context) ([]mcpApp.P2pInviteInfo, error) {
	if a.mailbox == nil {
		return nil, errors.New("联邦收件箱未装配")
	}
	invites := a.mailbox.ListInvites()
	out := make([]mcpApp.P2pInviteInfo, 0, len(invites))
	for _, it := range invites {
		out = append(out, mcpApp.P2pInviteInfo{
			ID: it.ID, Code: it.Code, FromName: it.FromName,
			Note: it.Note, ExpiresIn: it.ExpiresIn,
		})
	}
	return out, nil
}

// P2pAccept 认领邀请（纯信封：出箱 + 返回信封；与 HTTP 面 invites/accept 同语义）。
//
// 失败即出箱失败——不发起任何直传运行时，故无需回箱（回箱是 p2pc 收件失败
// 时的补偿动作，Wave B' 后已无直传收件步骤）。
func (a mcpP2pAdapter) P2pAccept(ctx context.Context, inviteID string) (mcpApp.P2pInviteInfo, error) {
	if a.mailbox == nil {
		return mcpApp.P2pInviteInfo{}, errors.New("联邦收件箱未装配")
	}
	inv, err := a.mailbox.TakeInvite(inviteID)
	if err != nil {
		return mcpApp.P2pInviteInfo{}, err
	}
	return mcpApp.P2pInviteInfo{
		ID: inv.ID, Code: inv.Code, FromName: inv.FromName,
		Note: inv.Note, ExpiresIn: a.mailbox.ExpiresIn(inv),
	}, nil
}

// requestShareGateway request.ShareGateway 的 share 域适配器（访客投递 → 归属分享）。
type requestShareGateway struct{ svc *shareService.Service }

func (g requestShareGateway) CreateFromFileEntries(ctx context.Context, req *requestApp.ShareCreateRequest) (*requestApp.ShareResult, error) {
	ownerID := req.OwnerID
	// OwnerID = 0 ⇒ **无属主**（联邦投递槽位，2026-11-01）⇒ 落成**匿名分享**
	// （分享归本站柜子，不冒充某个用户；6 位取件码仍由本站 share 域铸）。
	//
	// ⚠️ 不能把 &0 当 user_id 传下去：那是「属于不存在的 0 号用户」的语义
	// （用户列表/配额/统计全按 0 号用户算 ⇒ 串账）。
	var userID *uint
	uploadType := "authenticated"
	if ownerID != 0 {
		userID = &ownerID
	} else {
		uploadType = "anonymous"
	}
	resp, err := g.svc.CreateMultiFileShare(ctx, &shareService.MultiShareReq{
		Entries:      req.Entries,
		ExpiredAt:    req.ExpiredAt,
		ExpiredCount: req.ExpiredCount,
		UserID:       userID,
		UploadType:   uploadType,
		OwnerIP:      req.OwnerIP,
		Channel:      req.Channel,
	})
	if err != nil {
		return nil, err
	}
	return &requestApp.ShareResult{ID: resp.ID, Code: resp.Code, PickupCode: resp.PickupCode, Size: resp.Size}, nil
}

// presignShareAdapter presign.ShareServiceInterface 的 share 域适配器
// （此前 presign 直接 import share.ShareFileReq/ShareResp 构成唯一约定
// app 跨域边，2026-10-10 消解——消费侧窄类型 + 装配点转换，与
// requestShareGateway/mcpShareAdapter 同款模式）。
type presignShareAdapter struct{ svc *shareService.Service }

func (a presignShareAdapter) CreateShare(ctx context.Context, req *presignApp.ShareCreateReq) (*presignApp.ShareCreateResp, error) {
	resp, err := a.svc.CreateShare(ctx, &shareService.ShareFileReq{
		Channel:      req.Channel,
		FilePath:     req.FilePath,
		Size:         req.Size,
		Text:         req.Text,
		ExpiredAt:    req.ExpiredAt,
		ExpiredCount: req.ExpiredCount,
		RequireAuth:  req.RequireAuth,
		PasswordHash: req.PasswordHash,
		UserID:       req.UserID,
		UploadType:   req.UploadType,
		OwnerIP:      req.OwnerIP,
		FileHash:     req.FileHash,
		UploadID:     req.UploadID,
		Note:         req.Note,
	})
	if err != nil {
		return nil, err
	}
	return &presignApp.ShareCreateResp{
		Code:         resp.Code,
		ShareURL:     resp.ShareURL,
		FullShareURL: resp.FullShareURL,
		PickupCode:   resp.PickupCode,
	}, nil
}

// FindShareByUploadIDOwnedBy 按上传会话 ID 回读**属于调用方**的已建分享
// （上传完成面幂等复用：同一 upload_id 二次 Complete 复用同一个分享，不新建
// ⇒ owner 的取件次数额度不被翻倍。2026-10-24 审计，core v0.32.6）。
//
// 属主限定为 2026-11-06 P0 修复：upload_id 可由 file_hash 推导 ⇒ 无限定回读
// 会把他人分享码交出去。判据落在 dao（登录按 user_id、匿名按 user_id IS NULL
// 且 owner_ip 相等），此处只做窄接口转接。
func (a presignShareAdapter) FindShareByUploadIDOwnedBy(ctx context.Context, uploadID string, userID *uint, ownerIP string) (string, error) {
	fc, err := a.svc.FindShareByUploadIDOwnedBy(ctx, uploadID, userID, ownerIP)
	if err != nil || fc == nil {
		return "", err
	}
	return fc.Code, nil
}

// adminDefaultsAdapter user.DefaultsProvider 的 admin 域适配器
// （管理后台持久化配置优先，无记录回退 yaml——EffectiveUserSettings 语义）。
type adminDefaultsAdapter struct{}

func (adminDefaultsAdapter) DefaultStorageQuota(ctx context.Context) int64 {
	return configApp.EffectiveUserSettings(ctx).UserStorageQuota
}

func (adminDefaultsAdapter) DefaultUploadSize(ctx context.Context) int64 {
	return configApp.EffectiveUserSettings(ctx).UserUploadSize
}

func (adminDefaultsAdapter) AllowUserRegistration(ctx context.Context) bool {
	return configApp.EffectiveUserSettings(ctx).AllowUserRegistration
}

// userEmailLookup notify.SMTPMailer.UserEmailLookup 的 dao 桥（SendToUser 查邮箱）。
type userEmailLookup struct{}

func (userEmailLookup) EmailByID(ctx context.Context, id uint) (string, error) {
	u, err := dao.NewUserRepository(db.GetDB()).GetByID(ctx, id) // 装配层显式句柄
	if err != nil {
		return "", err
	}
	return u.Email, nil
}

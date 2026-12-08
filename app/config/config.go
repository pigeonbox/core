// config.go 站点配置模型与校验:SystemConfig/UserSettings 类型、默认值、
// 写库前校验(纯函数簇,自 admin 域原样迁入)。
package config

import (
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"strings"

	"github.com/pigeonbox/core/conf"
	"github.com/pigeonbox/core/pkg/security"
	"github.com/pigeonbox/core/pkg/utils"
)

// ErrSharePolicyInvalid 目录策略段（share.directory_policies）的可操作错误。
//
// handler 据此回 400 + CodeInvalidParam + 具体文案（点名是哪个下标、哪个字段
// 非法）——运维能直接改，不必翻日志。与 ErrPolicyInvalid（策略模板）同款：
// 「管理员写错了」不是服务端故障，不该走 500 脱敏出口。
var ErrSharePolicyInvalid = errors.New("目录策略配置被拒绝")

// BaseConfig 站点基础信息段。指针语义与其余段一致：nil = 本次未提交，
// UpdateConfig 保留现状（值类型无法表达"未提交"，局部保存曾把整段清零）。
type BaseConfig struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	// Port 已删（2026-11-03）：死配置——监听端口实来自 ServerConfig.Port
	// （bootstrap 启动绑定），Base.Port 从拆分起只有校验、从未参与任何行为，
	// 且与 server.port 双旋钮互相矛盾。旧持久化记录里的 "port" 会被反序列化
	// 静默忽略（wire/DB 兼容），老壳继续提交也无害。

	// PublicURL 站点公网地址（2026-10-22 落地，可选）：用户可访问本柜的对外
	// 地址（如 https://box.example.com）。分享链接与「交付文本」按它拼；
	// 为空 = 未配置 = 前端回退浏览器当前 origin。
	//
	// 为什么需要：分享链接原先按**请求 origin** 拼（frontend-core
	// ShareResultDialog.vue），NAS/内网部署时管理员从内网访问 → 生成的链接
	// 带内网 IP（如 http://10.10.10.3:56789）→ 发给外部用户根本打不开。
	// 这是"多部署方式"下最隐蔽的易用性断点。
	PublicURL string `json:"public_url"`

	// BeamBaseURL PigeonBeam 设备直传客户端入口（2026-11-03 Phase 3 · 可选）：
	// 上传失败时前端给出「用 PigeonBeam 加速传」的跳转交接地址（web URL）。
	// 为空 = 未配置 = 前端**零渲染**该入口（不给必然打不开的坏按钮）。
	//
	// 与 /beam（NAS 平台适配器挂载的 web 面板，客户端探测）不是一回事——
	// 这里是管理员显式配置的**独立 Beam 客户端**地址，供浏览器端失败时交接。
	// ⚠️ 语义诚实：Beam 是设备直传客户端，入口只是**跳转交接**（携取件码/来源
	// 参数），浏览器端不编排 Beam 传输。校验口径同 public_url（http/https）。
	BeamBaseURL string `json:"beam_base_url"`
}

// StorageSettings 存储概览段（nil 语义同 BaseConfig；运行时存储后端走 runtime_storage）。
type StorageSettings struct {
	Type    string `json:"type"`
	MaxSize int64  `json:"max_size"`
}

// TransferSettings 分享传输默认值段（nil 语义同 BaseConfig）。
type TransferSettings struct {
	MaxCount      int `json:"max_count"`
	ExpireDefault int `json:"expire_default"`
}

type SystemConfig struct {
	Base     *BaseConfig       `json:"base,omitempty"`
	Storage  *StorageSettings  `json:"storage,omitempty"`
	Transfer *TransferSettings `json:"transfer,omitempty"`

	// RuntimeStorage 运行时存储配置（存储域经 RuntimePersister 接口读写，
	// 本域只负责持久化不解释其内容；nil 表示管理端从未在线改过存储后端）。
	RuntimeStorage *conf.StorageConfig `json:"runtime_storage,omitempty"`

	// User 用户设置（注册开关/上传限制/存储配额/会话时长）。
	// nil 表示从未在线保存过 → 运行时回退 yaml 全局配置（EffectiveUserSettings）。
	// JSON 键沿用前端 configForm.user 的既有键名，读写端点直传免转换。
	User *UserSettings `json:"user,omitempty"`

	// ===== v0.7.3 扩容的在线设置段（同 User 语义：nil = 未在线设置 → yaml 生效；
	// 非 nil = 保存时整体 overlay 到全局 conf 并热应用，重启由 restoreAdminSettings 恢复）=====
	// 外观（背景图/主题色/管理入口可见性）
	UI *conf.UIConfig `json:"ui,omitempty"`
	// 上传细项（文本上限/扩展名白黑名单/匿名日配额/整文件上限/全局过期上限/过期样式裁剪）
	UploadEx *conf.UploadConfig `json:"upload_ex,omitempty"`
	// 下载（S3 直下/超时/需登录）
	Download *conf.DownloadConfig `json:"download,omitempty"`
	// 通知（Webhook + SMTP；保存经 Reconfigurers 热重建 mailer）
	Notify *conf.NotifyConfig `json:"notify,omitempty"`
	// 本地导入（enabled/roots）
	LocalImport *conf.LocalImportConfig `json:"local_import,omitempty"`
	// OIDC 单点登录
	OIDC *conf.OIDCConfig `json:"oidc,omitempty"`
	// API Key 认证总开关与 per-Key 限流
	APIToken *conf.APITokenConfig `json:"api_token,omitempty"`

	// P2P P2P 能力段（2026-10-14 对称节点 spec §5）：Federation 控制面在线开关；
	// 直传数据面参数（enabled/send_roots/…）随 P2a 落地。nil = 未在线设置。
	P2P *P2PSection `json:"p2p,omitempty"`

	// Share 目录策略段（core#159）：按目录前缀的分享模式与配额。
	//
	// nil = **管理台从未配置过** ⇒ 生效值回落 yaml 的 share 段（见
	// conf.ShareConfig 的优先级说明）；非 nil = 管理台已配置 ⇒ 以管理台为准
	// （overlay 整段覆盖全局 conf 的 Share）。
	//
	// 语义（PUT /admin/config）：
	//   - 段缺省（提交体里没有 share 键）⇒ **不改该段**（不是清空！）。
	//     本段独立于 upload_ex/local_import ⇒ 管理员保存别的分区不会把目录
	//     策略冲掉（2026-10-05 UploadEx 冲掉 local_import.roots 的事故形态）。
	//   - 段存在 ⇒ **整段替换**（directory_policies 列表整体替换，不逐条 merge）。
	//   - 段存在但列表为空（[]）⇒ 清空该段的策略清单（回到"管理台已配置但无
	//     策略"的状态 ⇒ yaml 值不再生效）。
	Share *conf.ShareConfig `json:"share,omitempty"`

	// 新段是否发生变化的标记由「非 nil」即涵盖；保存走 UpdateConfig 既有持久化通道
}

// UserSettings 管理后台"用户配置"标签页的在线设置。
// 语义：作为对应运行时消费点的系统级默认值（用户级覆盖仍然优先）。
type UserSettings struct {
	// AllowUserRegistration 是否开放注册（/user/register 与 /api/config 同源读取）
	AllowUserRegistration bool `json:"allowuserregistration"`
	// UserUploadSize 用户单次上传大小默认上限（字节，0 = 不限）
	UserUploadSize int64 `json:"useruploadsize"`
	// UserStorageQuota 用户存储配额默认值（字节，0 = 不限）
	UserStorageQuota int64 `json:"userstoragequota"`
	// SessionExpiryHours 会话时长（小时，0 = auth 包默认 7 天）
	SessionExpiryHours int `json:"sessionexpiryhours"`
}

// userSettingsFromYAML 无持久化记录时回退 yaml 全局配置（与历史行为一致）。
func userSettingsFromYAML() *UserSettings {
	u := &UserSettings{SessionExpiryHours: 168}
	if cfg := conf.GetGlobalConfig(); cfg != nil {
		u.AllowUserRegistration = cfg.User.AllowUserRegistration
		u.UserUploadSize = cfg.User.UserUploadSize
		u.UserStorageQuota = cfg.User.UserStorageQuota
		if cfg.User.SessionExpiryHours > 0 {
			u.SessionExpiryHours = cfg.User.SessionExpiryHours
		}
	}
	return u
}

// defaultSystemConfig 站点配置默认值。
func defaultSystemConfig() *SystemConfig {
	cfg := &SystemConfig{}
	cfg.Base = &BaseConfig{Name: "PigeonBox", Description: "文件分享平台"}
	cfg.Storage = &StorageSettings{Type: "local", MaxSize: 1024 * 1024 * 1024} // 1GB
	cfg.Transfer = &TransferSettings{MaxCount: 100, ExpireDefault: 7}          // 7天
	cfg.User = userSettingsFromYAML()
	return cfg
}

// validateSystemConfig 基础有效性校验（写库前的最后一道防线）。
func validateSystemConfig(cfg *SystemConfig) error {
	if cfg == nil {
		return errors.New("config is nil")
	}
	// nil 段 = 本次未提交（保存时保留现状），不参与校验
	// base.public_url 站点公网地址（2026-10-22）：可选，空 = 未配置。
	if cfg.Base != nil {
		if u := strings.TrimSpace(cfg.Base.PublicURL); u != "" {
			if err := validatePublicSiteURL(u); err != nil {
				return fmt.Errorf("base.public_url 校验失败: %w", err)
			}
		}
		// base.beam_base_url PigeonBeam 入口（2026-11-03 Phase 3）：可选，空 = 不渲染。
		// 形态校验同 public_url（http/https 白名单）。
		if u := strings.TrimSpace(cfg.Base.BeamBaseURL); u != "" {
			if err := validatePublicSiteURL(u); err != nil {
				return fmt.Errorf("base.beam_base_url 校验失败: %w", err)
			}
		}
	}
	if cfg.Storage != nil && cfg.Storage.MaxSize < 0 {
		return errors.New("storage.max_size must be >= 0")
	}
	if cfg.Transfer != nil && cfg.Transfer.MaxCount < 0 {
		return errors.New("transfer.max_count must be >= 0")
	}
	if cfg.Transfer != nil && cfg.Transfer.ExpireDefault < 0 {
		return errors.New("transfer.expire_default must be >= 0")
	}
	// upload.allowed_expire_styles 校验（2026-10-22）：合法样式集合以
	// pkg/utils.AllExpireStyles 为准（唯一真相源）。
	//
	// 为什么要校验：管理台此前**没有**这个字段的编辑器（后端 API 接受、界面不暴露）
	// ⇒ 管理员改不动；更糟的是写入非法样式后，bootstrap 的
	// effectiveExpireStyles 会把它**静默过滤掉** ⇒ 管理员看到"保存成功"但设置
	// 没有任何效果，且无任何提示。现在保存即报错并列出合法值。
	if cfg.UploadEx != nil {
		for _, st := range cfg.UploadEx.AllowedExpireStyles {
			if !utils.IsValidExpireStyle(st) {
				return fmt.Errorf("upload.allowed_expire_styles 含非法样式 %q（合法值: %s）",
					st, strings.Join(utils.AllExpireStyles(), "/"))
			}
		}
	}
	if err := validateUserSettings(cfg.User); cfg.User != nil && err != nil {
		return err
	}
	// 出站目标保存期校验（2026-10-05 审计 P3：notify/oidc 段此前零校验，
	// 管理员级 SSRF 至少收紧 scheme/私网语义——与存储端点同一策略开关）
	if cfg.Notify != nil {
		if u := strings.TrimSpace(cfg.Notify.WebhookURL); u != "" {
			if err := security.ValidateEndpointURL(u); err != nil {
				return fmt.Errorf("notify.webhook_url 校验失败: %w", err)
			}
		}
		if h := strings.TrimSpace(cfg.Notify.SMTP.Host); h != "" {
			if err := security.ValidateEndpointHost(h); err != nil {
				return fmt.Errorf("notify.smtp.host 校验失败: %w", err)
			}
		}
		// TLS 策略白名单（core#222）：非法值在保存时拒绝，而不是运行时静默回落。
		if _, err := conf.NormalizeSMTPTLSMode(cfg.Notify.SMTP.TLSMode); err != nil {
			return err
		}
		// notify.bark.server_url 保存期校验（2026-11-01 Telegram/Bark 渠道；
		// telegram 目标 host 固定 api.telegram.org 无出站 URL 注入面，无需校验）
		if u := strings.TrimSpace(cfg.Notify.Bark.ServerURL); u != "" {
			if err := security.ValidateEndpointURL(u); err != nil {
				return fmt.Errorf("notify.bark.server_url 校验失败: %w", err)
			}
		}
	}
	if cfg.OIDC != nil {
		if u := strings.TrimSpace(cfg.OIDC.Issuer); u != "" {
			if err := security.ValidateEndpointURL(u); err != nil {
				return fmt.Errorf("security.oidc.issuer 校验失败: %w", err)
			}
		}
	}
	// local_import roots 白名单校验（2026-10-05 审计 P3：roots=["/"] 时任意
	// 登录用户可经 import-local 导入服务器任意可读文件）
	for _, li := range []*conf.LocalImportConfig{cfg.LocalImport, localImportOfUploadEx(cfg.UploadEx)} {
		if li == nil {
			continue
		}
		for _, root := range li.Roots {
			root = strings.TrimSpace(root)
			if root == "" {
				continue
			}
			if !filepath.IsAbs(root) {
				return fmt.Errorf("local_import.roots 需为绝对路径: %s", root)
			}
			if filepath.Clean(root) == "/" {
				return errors.New("local_import.roots 禁止配置根目录 /")
			}
		}
	}
	// share 段校验（core#159 目录策略）：
	//   - root 必须是绝对路径（相对路径会按 CWD 解析成错误的绝对路径 ⇒ 策略
	//     永不命中 ⇒ 静默失效——策略面最典型的坏法）；
	//   - quota_bytes 不能为负（负数没有语义，且会让"超限"判定恒真）；
	//   - share_mode 只允许 allow/deny/internal_only（空串=allow）——与运行期闸口
	//     同款 fail-closed：拼错的新模式在**保存时**就被拒，不等到导入时才炸。
	//     internal_only（core#233）=「仅站内」：不铸公网取件码 + 取件强制登录
	//     （语义与不变量见 docs/internal-only-share-mode.md）。
	// 校验失败 ⇒ ErrSharePolicyInvalid（handler 回 400 + 10001 + 点名字段）。
	if cfg.Share != nil {
		for i, p := range cfg.Share.DirectoryPolicies {
			root := strings.TrimSpace(p.Root)
			if root == "" {
				return fmt.Errorf("%w: share.directory_policies[%d].root 不能为空", ErrSharePolicyInvalid, i)
			}
			if !filepath.IsAbs(root) {
				return fmt.Errorf("%w: share.directory_policies[%d].root 需为绝对路径: %s", ErrSharePolicyInvalid, i, root)
			}
			if p.QuotaBytes < 0 {
				return fmt.Errorf("%w: share.directory_policies[%d].quota_bytes 不能为负（0=不限）", ErrSharePolicyInvalid, i)
			}
			switch strings.ToLower(strings.TrimSpace(p.ShareMode)) {
			case "", conf.ShareModeAllow, conf.ShareModeDeny, conf.ShareModeInternalOnly:
			default:
				return fmt.Errorf("%w: share.directory_policies[%d].share_mode 非法: %q（只允许 allow/deny/internal_only）",
					ErrSharePolicyInvalid, i, p.ShareMode)
			}
		}
	}
	// p2p.federation 段校验（2026-10-14 对称节点 P1）：URL 收紧 scheme/形态
	// （与 notify/oidc 同一策略），registry 支持逗号多主备
	if cfg.P2P != nil && cfg.P2P.Federation != nil {
		f := cfg.P2P.Federation
		if u := strings.TrimSpace(f.RegistryURL); u != "" {
			for _, one := range strings.Split(u, ",") {
				one = strings.TrimSpace(one)
				if one == "" {
					continue
				}
				if err := security.ValidateEndpointURL(one); err != nil {
					return fmt.Errorf("p2p.federation.registry_url 校验失败: %w", err)
				}
			}
		}
		if u := strings.TrimSpace(f.PublicURL); u != "" {
			if err := security.ValidateEndpointURL(u); err != nil {
				return fmt.Errorf("p2p.federation.public_url 校验失败: %w", err)
			}
		}
		if f.AnnounceMinEntropyBits < 0 || f.AnnounceMinEntropyBits > 256 {
			return errors.New("p2p.federation.announce_min_entropy_bits out of range (0-256)")
		}
		// 可投递对端（联邦前台化，2026-11-01）：URL 形态 + 口令必填 +
		// 私网**按对端粒度**放行（allow_private=true 的对端跳过私网判定，
		// 但 scheme/host 照样校验）。
		//
		// ⚠️ 不用全局 security.ssrf.allow_private_networks 兜底：全局一开 =
		// 所有出站点位都放行私网（面太大）；这里只放行管理员**明确配的那几个**。
		for i, peer := range f.DeliveryPeers {
			u := strings.TrimSpace(peer.URL)
			if u == "" {
				return fmt.Errorf("p2p.federation.delivery_peers[%d].url 不能为空", i)
			}
			if tok := strings.TrimSpace(peer.Token); tok == "" {
				// 口令即权限：没有口令的对端既无法被授权，也无法被对方柜认。
				return fmt.Errorf("p2p.federation.delivery_peers[%d].token 不能为空（口令即权限）", i)
			} else if tok != conf.SecretMask && len(tok) < 12 {
				// core#269：投递口令是公网可访问的共享 bearer，拒绝过短弱口令被穷猜。
				return fmt.Errorf("p2p.federation.delivery_peers[%d].token 长度至少 12 个字符", i)
			}
			if peer.AllowPrivate {
				if err := security.ValidateEndpointURLAllowPrivate(u); err != nil {
					return fmt.Errorf("p2p.federation.delivery_peers[%d].url 校验失败: %w", i, err)
				}
				continue
			}
			if err := security.ValidateEndpointURL(u); err != nil {
				return fmt.Errorf("p2p.federation.delivery_peers[%d].url 校验失败: %w", i, err)
			}
		}
		// p2p.federation.sync 段校验（core#32）：出站目标走 SSRF 基线，
		// 私网**按对端粒度**放行（allow_private=true 的对端跳过私网判定，
		// 与 delivery_peers 同口径；scheme/host 照样校验）——不为便利开
		// 全局 security.ssrf.allow_private_networks 后门。
		// 周期下界由 app/federation 的 SyncConfig.Interval 兜底夹取。
		for i, t := range f.Sync.Targets {
			one := strings.TrimSpace(t.URL)
			if one == "" {
				return fmt.Errorf("p2p.federation.sync.targets[%d].url 不能为空", i)
			}
			if t.AllowPrivate {
				if err := security.ValidateEndpointURLAllowPrivate(one); err != nil {
					return fmt.Errorf("p2p.federation.sync.targets[%d].url 校验失败: %w", i, err)
				}
				continue
			}
			if err := security.ValidateEndpointURL(one); err != nil {
				return fmt.Errorf("p2p.federation.sync.targets[%d].url 校验失败: %w", i, err)
			}
		}
	}
	return nil
}

// P2PSection P2P 能力配置段（spec 2026-10-14 §5）。
//
// 2026-10-22 Wave B'：直传段（direct）随 Box 侧直传编排层整体退役 —— 本段
// 只剩联邦段。存量 DB 里若仍有 p2p.direct.*（尤其 registry_url），该段被
// **忽略**并在启动日志响亮提示（见 stale.go）；注册中心请改配
// p2p.federation.registry_url。
type P2PSection struct {
	// Federation 联邦控制面（overlay → conf.Federation；nil = 保留现状）
	Federation *conf.FederationConfig `json:"federation,omitempty"`
}

// localImportOfUploadEx UploadEx 段内嵌的 local_import（同一配置两种提交形状）
func localImportOfUploadEx(u *conf.UploadConfig) *conf.LocalImportConfig {
	if u == nil {
		return nil
	}
	return &u.LocalImport
}

// validatePublicSiteURL 校验「站点公网地址」形态。
//
// 与 security.ValidateEndpointURL **刻意不同**：后者带 SSRF 私网拦截
// （那个 URL 会被服务端主动取回），而站点公网地址只被**展示与复制**，
// 服务端从不取它——局域网内的 NAS 填 http://192.168.1.10:12345 是正常用法，
// 不能被私网策略拦下。故这里只收紧 scheme 与 host 形态，挡掉
// javascript:/data: 这类可执行 scheme 与空 host。
func validatePublicSiteURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("URL 解析失败: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("仅支持 http/https 协议，当前为 %q", u.Scheme)
	}
	if u.Hostname() == "" {
		return errors.New("缺少 host")
	}
	return nil
}

// validateUserSettings 用户设置合法性（负数一律拒绝；0 语义为"不限/默认"）。
func validateUserSettings(u *UserSettings) error {
	if u == nil {
		return errors.New("user settings is nil")
	}
	if u.UserUploadSize < 0 || u.UserStorageQuota < 0 {
		return errors.New("user upload size / storage quota must be >= 0")
	}
	if u.SessionExpiryHours < 0 || u.SessionExpiryHours > 24*365 {
		return errors.New("session expiry hours out of range (0-8760)")
	}
	return nil
}

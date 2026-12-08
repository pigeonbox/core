package conf

import (
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"github.com/oekit/pkg/secretx"
)

// globalConfig 全局配置快照（原子持有）。
//
// 设计权衡：bootstrap 启动时 SetGlobalConfig 注入，各处用 GetGlobalConfig 读取。
// 采用全局单例避免配置在 service/handler 间层层透传。未来若迁移到 DI 容器，
// 可改为构造注入。
//
// # ⚠️ 运行期**会**改写（原注释写「运行期不可变（无写并发）」——与实现矛盾，
// 2026-10-31 更正）
//
// app/config 的「新段热应用」（applySystemConfigOverlayLocked）会在**管理员保存
// 配置时原地改写**本对象的字段（UI / Upload / Download / Notify /
// Security.OIDC / Security.APIToken / Federation……每段都是整段结构体赋值）。
//
// 而 GetGlobalConfig() 有 **45 处**读取点（上传白名单、magic check、下载过期、
// SMTP、OIDC、匿名配额……），分布在请求路径上，**无锁读**这些字段。
//
// ⇒ 原地改写 + 无锁读 = **结构体字段的数据竞争**：读者可能看到**撕裂的字段
// 组合**（如 Upload.ExUpload 已是新值、白名单还是旧值）⇒ 闸口按半新半旧的
// 配置判定。
//
// # 修法：copy-on-write + 原子换指针
//
//   - 写侧：UpdateGlobalConfig(mutator) —— **复制一份**当前快照，在副本上改，
//     再原子换指针。读者要么看到完整旧快照，要么看到完整新快照，**永不撕裂**；
//   - 读侧：GetGlobalConfig() 一次 Load()，拿到一致的快照指针。
//
// ⇒ 全局配置在运行期变成**不可变快照**，热生效靠换指针而不是改字段。
var globalConfig atomic.Pointer[AppConfiguration]

// AppConfiguration 完整应用配置
type AppConfiguration struct {
	Server        ServerConfig        `mapstructure:"server"`
	Database      DatabaseConfig      `mapstructure:"database"`
	Redis         RedisConfig         `mapstructure:"redis"`
	Log           LogConfig           `mapstructure:"log"`
	App           AppConfig           `mapstructure:"app"`
	User          UserConfig          `mapstructure:"user"`
	Upload        UploadConfig        `mapstructure:"upload"`
	Transfer      TransferConfig      `mapstructure:"transfer"`
	Download      DownloadConfig      `mapstructure:"download"`
	Storage       StorageConfig       `mapstructure:"storage"`
	UI            UIConfig            `mapstructure:"ui"`
	Observability ObservabilityConfig `mapstructure:"observability"`
	Security      SecurityConfig      `mapstructure:"security"`
	RateLimit     RateLimitSettings   `mapstructure:"rate_limit"`
	Notify        NotifyConfig        `mapstructure:"notify"`
	MCP           MCPConfig           `mapstructure:"mcp"`
	Moderation    ModerationConfig    `mapstructure:"moderation"`
	Share         ShareConfig         `mapstructure:"share"`
	Admin         AdminConfig         `mapstructure:"admin"`
	Federation    FederationConfig    `mapstructure:"federation"`
	Deployment    DeploymentConfig    `mapstructure:"deployment"`
	Update        UpdateConfig        `mapstructure:"update"`
	Backup        BackupConfig        `mapstructure:"backup"`
}

// 部署模式取值（deployment.mode / env PB_DEPLOY_MODE）。
// 详见 docs/specs/2026-10-06-multi-replica-deployment-modes.md。
const (
	// DeployModeStandalone 单进程全功能（默认，即历史形态：全部路由 + 后台任务 + 迁移）。
	DeployModeStandalone = "standalone"
	// DeployModePublic 公开面副本（可多副本横向扩容）：只注册公开路由，
	// 不跑后台任务/迁移，只读 system_configs 并订阅管理端变更广播。
	DeployModePublic = "public"
	// DeployModeAdmin 管理面单实例：admin/mcp/setup 等管理路由 + 后台任务 +
	// DB 迁移 + system_configs 唯一写者（变更后 Redis 广播）。
	DeployModeAdmin = "admin"
)

// DeploymentConfig 部署形态（多副本拆分，2026-10-06）。
// 同一镜像三种运行模式：public×N + admin×1 组成多副本拓扑；
// 单机部署保持默认 standalone，行为与历史版本完全一致。
type DeploymentConfig struct {
	// Mode standalone(默认) | public | admin。env: PB_DEPLOY_MODE
	Mode string `mapstructure:"mode"`
}

// NormalizedDeploymentMode 归一化部署模式（空值回退 standalone；
// 非法值由 bootstrap 的 applyDeploymentConstraints fail-fast 拒绝，此处不做校验）。
func (c *AppConfiguration) NormalizedDeploymentMode() string {
	if c == nil || c.Deployment.Mode == "" {
		return DeployModeStandalone
	}
	return c.Deployment.Mode
}

// IsStandalone 是否单机全功能模式（默认）。
func (c *AppConfiguration) IsStandalone() bool {
	return c.NormalizedDeploymentMode() == DeployModeStandalone
}

// IsPublicReplica 是否公开面副本（public 模式）。
func (c *AppConfiguration) IsPublicReplica() bool {
	return c.NormalizedDeploymentMode() == DeployModePublic
}

// IsAdminReplica 是否管理面单实例（admin 模式）。
func (c *AppConfiguration) IsAdminReplica() bool {
	return c.NormalizedDeploymentMode() == DeployModeAdmin
}

// ServesPublicPlane 是否注册公开面（standalone 与 public）。
func (c *AppConfiguration) ServesPublicPlane() bool {
	return !c.IsAdminReplica()
}

// ServesAdminPlane 是否注册管理面 + 后台任务 + 迁移（standalone 与 admin）。
func (c *AppConfiguration) ServesAdminPlane() bool {
	return !c.IsPublicReplica()
}

// FederationAllowedInMode 部署模式是否允许联邦。
//
// 多副本拓扑（public / admin）下联邦**架构上不可用**：联邦节点身份是**进程级**
// Ed25519 密钥（PB_FEDERATION_NODE_KEY_PATH），多副本各持各的身份 ⇒
// 注册/解析语义未定义（2026-10-30 拍板：暂不支持）⇒ 一律关闭。
//
// ⚠️ 这是**部署模式派生的硬约束**，不是配置项：管理台保存的联邦开关
// （DB 里 system_configs 的 p2p.federation）是**提交意图**，不是生效值——
// 它**不得**把多副本下的联邦打开。
//
// # 为什么放在 conf（单一真相源）
//
// 同一约束有两个触发点，口径必须一致，否则会漂：
//
//  1. bootstrap 的 applyDeploymentConstraints（**启动时**降级）；
//  2. app/config 的 applySystemConfigOverlayLocked（**运行期**热应用；
//     管理台保存 / 多副本配置广播都会走到）。
//
// 第 2 点曾经漏了这条约束 ⇒ overlay 的整段赋值（next.Federation = *sc.P2P.Federation）
// 把启动时的降级**复活** ⇒ 多副本下 /api/config 报 federationEnabled=true
// ⇒ 前端承诺了架构上不可用的跨站取件。两处都必须走本函数。
func FederationAllowedInMode(mode string) bool {
	// 空模式按 standalone 归一（与 NormalizedDeploymentMode 同一约定）——
	// 否则调用方传原始 mode（空串）时会与传归一值得到**相反**的结论。
	if mode == "" {
		mode = DeployModeStandalone
	}
	return mode == DeployModeStandalone
}

// FederationConfig P2P 联邦接入（M2；默认关闭。对端服务：github.com/pigeonbox/p2p）。
// 启用后本站注册进联邦注册中心，口令分享跨站可达（文件仍从本站直出，
// 注册中心不落盘不见明文）。详见 pigeonbox/pigeonbox 仓 docs/specs/2026-10-04-p2p-registry-service-design.md
// （https://github.com/pigeonbox/pigeonbox/blob/main/docs/specs/2026-10-04-p2p-registry-service-design.md ）。
type FederationConfig struct {
	// Enabled 总开关（默认 false）。env: PB_FEDERATION_ENABLED
	Enabled bool `mapstructure:"enabled" json:"enabled"`
	// RegistryURL 联邦注册中心基址，如 http://p2p:12346；支持逗号分隔多主备
	// （写路径全推、读路径依次 failover）。env: PB_FEDERATION_REGISTRY_URL
	RegistryURL string `mapstructure:"registry_url" json:"registry_url"`
	// PublicURL 本站对外可达基址（公告给取件方直连下载用；必须公网/局域网可达，
	// 一般与 server.base_url 一致）。env: PB_FEDERATION_PUBLIC_URL
	PublicURL string `mapstructure:"public_url" json:"public_url"`
	// NodeKeyPath 节点身份密钥（Ed25519 seed hex, 0600），首次启动自动生成。
	// 缺失/损坏会重新生成=联邦身份更换。env: PB_FEDERATION_NODE_KEY_PATH
	NodeKeyPath string `mapstructure:"node_key_path" json:"node_key_path"`
	// AnnounceMinEntropyBits 口令公告熵门槛（位），低于此熵的口令不出站
	// （6 位数字取件码默认只在本站有效，防 registry 侧枚举）。0=默认 40。
	// json 标签随 SystemConfig.p2p 段在线读写（2026-10-14 对称节点 P1）。
	AnnounceMinEntropyBits int `mapstructure:"announce_min_entropy_bits" json:"announce_min_entropy_bits"`
	// DeliveryPeers 可投递对端（联邦前台化，2026-11-01；跨站投递）。
	//
	// 双向登记才允许投递：A 柜登记 B ⇒ A 能往 B 投；B 柜登记 A ⇒ B 才认 A
	// 的铸槽位请求（口令即权限）。
	//
	// ⚠️ 段内含**共享口令明文** ⇒ 管理台不回显（只显示是否已配 + 名称）；
	// json 标签随 SystemConfig.p2p 段在线读写（同 AnnounceMinEntropyBits）。
	DeliveryPeers []FederationDeliveryPeer `mapstructure:"delivery_peers" json:"delivery_peers"`
	// Sync 联邦邀请定时同步（core#32）：周期把待推口令送给已配置对端。
	//
	// 默认零行为（Enabled=false ⇒ 不跑）——定时是手动推送的补充，不是替代。
	// 字段形状与 app/config 的 p2p 段一致（同一段在线读写）。
	Sync FederationSyncConfig `mapstructure:"sync" json:"sync"`
}

// FederationSyncConfig 联邦邀请的定时同步配置（core#32）。
//
// 语义：周期把 Codes 里的取件码推给 Targets 里的每个对端站 ⇒ 对端访客用
// 该码到对端柜取件（口令 bearer 即授权，信任级同手工交接）。
//
// 出站 URL **只来自管理员显式登记的 Targets**，不是调用方任意输入 ⇒
// SSRF 面从「任意 URL」收窄到「admin 配的 URL」；每个目标发请求前仍复跑
// SSRF 校验（与 core/app/notify 的 webhook 渠道同一基线）。
type FederationSyncConfig struct {
	// Enabled 是否启用定时同步（默认 false ⇒ 零行为）。
	Enabled bool `mapstructure:"enabled" json:"enabled"`
	// IntervalSeconds 同步周期（秒）。0 = 缺省 10min；小于 60 按 60 夹。
	IntervalSeconds int `mapstructure:"interval_seconds" json:"interval_seconds"`
	// Targets 已配置的对端站点（条目形状见 FederationSyncTarget）。
	Targets []FederationSyncTarget `mapstructure:"targets" json:"targets"`
	// Codes 待推送的邀请口令（XXXX-XXXX-XXXX）。
	Codes []string `mapstructure:"codes" json:"codes"`
}

// FederationSyncTarget 联邦邀请定时同步的对端条目（core#32）。
//
// 形状对齐 FederationDeliveryPeer 的**对端粒度**私网语义：URL 是管理员
// 登记的对端基址；AllowPrivate 允许该对端落在私网（自托管常态：对方柜常在
// 局域网）——**按对端粒度**开，不动全局 security.ssrf.allow_private_networks
// （全局一开 = 所有出站点位都放行私网 ⇒ 面太大；也不该为便利开全局后门）。
type FederationSyncTarget struct {
	// URL 对端站基址（如 https://box.example.com）。scheme 限 http/https。
	URL string `mapstructure:"url" json:"url"`
	// AllowPrivate 允许该对端落在私网（按对端粒度；见类型注释）。
	AllowPrivate bool `mapstructure:"allow_private" json:"allow_private"`
}

// FederationDeliveryPeer 可投递对端（联邦前台化，2026-11-01）。
//
// 寻址口径 = **对方站点基址 URL**（用户 2026-11-01 拍板）：访客在 A 柜前台
// 填 B 柜的基址，A 柜只认**管理员登记过的**基址 ⇒ 误投面与 SSRF 面同时收窄
// （出站 URL 只来自 admin 配置，不是访客任意输入）。
//
// 信任模型沿用现有联邦的「口令 bearer」（口令即权限，同手工交接信任级）⇒
// 不引入新的认证机制，也**不复用**管理员口令。
type FederationDeliveryPeer struct {
	// URL 对方柜基址（如 http://10.10.30.253:12345）。scheme 限 http/https。
	URL string `mapstructure:"url" json:"url"`
	// Token 共享口令 bearer（A 柜调 B 柜铸槽位时带上；B 柜比对登记对端的口令）。
	Token string `mapstructure:"token" json:"token"`
	// Name 前台展示名（如「张三的柜子」；访客在投递结果里看到）。
	Name string `mapstructure:"name" json:"name"`
	// AllowPrivate 允许该对端落在私网（自托管常态：对方柜常在局域网）。
	//
	// ⚠️ **按对端粒度**开，**不动**全局 security.ssrf.allow_private_networks
	//（全局开关一开 = 所有出站点位都放行私网 ⇒ 面太大）。
	AllowPrivate bool `mapstructure:"allow_private" json:"allow_private"`
}

// MCPConfig Model Context Protocol server（AI 客户端集成；上游没有的差异化能力）。
// 端点 POST /api/v1/mcp（Streamable HTTP / JSON-RPC 2.0），默认挂管理员 JWT 认证。
type MCPConfig struct {
	// Enabled 默认 true（认证已强制，无暴露风险）。env: PB_MCP_ENABLED
	Enabled bool `mapstructure:"enabled"`
	// AllowGuest 访客快速分享（2026-10-12，对标上游 v2.8 MCP quick share 并超出）：
	// true 时 /api/v1/mcp 不再强制管理员 JWT——游客仅 share_text/share_file
	// （与网页匿名寄件同链路、同限流、同审核/白名单），登录用户 += create_request_code/
	// preview_share，管理员 = 全量工具。默认 false（维持管理员专属）。
	// env: PB_MCP_ALLOW_GUEST
	AllowGuest bool `mapstructure:"allow_guest"`
	// MaxFileSize MCP 单文件上传/下载上限（字节）。默认 6MB——base64 膨胀 4/3 后
	// 约 8MB，低于默认请求体上限（max(10MB, upload.max_file_size)）；
	// 调大超过请求体上限时须同步调大 upload.max_file_size。env: PB_MCP_MAX_FILE_SIZE
	MaxFileSize int64 `mapstructure:"max_file_size"`
}

// AdminConfig 管理端运维配置（治理 2026-10-03）
type AdminConfig struct {
	// LogRetentionDays 审计/传输日志保留天数（0 = 永久）。env: PB_ADMIN_LOG_RETENTION_DAYS
	LogRetentionDays int `mapstructure:"log_retention_days"`
	// PickupDetailRetentionDays **取件明细**保留天数（0 = 永久）。
	// env: PB_ADMIN_PICKUP_DETAIL_RETENTION_DAYS
	//
	// 为什么与 LogRetentionDays 分开（2026-10-24）：取件计次记录表同时承担两个角色
	// ——①「同一令牌不重复计次」的去重键（令牌过期后即可丢）；② owner 侧「取件历史」
	// 的逐条明细（IP / 时间 / 交付面）⇒ ②的留存需求**远长于**①。
	// 此前两者共用一个「令牌 TTL + 1h」的清理窗口 ⇒ **owner 看到的明细最多只存在
	// 1 小时**（第二天打开取件历史，明细全空）⇒ 「逐条取件历史」形同虚设。
	PickupDetailRetentionDays int `mapstructure:"pickup_detail_retention_days"`
}

// ModerationConfig 内容审核配置（治理 2026-10-03；默认关闭，词表为空恒放行）
type ModerationConfig struct {
	// Enabled 审核钩子总开关（默认 false；env: PB_MODERATION_ENABLED）
	Enabled bool `mapstructure:"enabled"`
	// BlockedWords 敏感词表（子串匹配、大小写不敏感；env: PB_MODERATION_BLOCKED_WORDS，逗号分隔）
	BlockedWords []string `mapstructure:"blocked_words"`
	// BlockAction 命中处置策略：reject（默认，直接拒绝）| pending（建分享后置待审，进管理端队列）
	BlockAction string `mapstructure:"block_action"`
	// ClamAV 文件病毒扫描（clamd INSTREAM；启用后文件侧审核由扫描器接管）
	ClamAV ClamAVConfig `mapstructure:"clamav"`
}

// ClamAVConfig clamd 病毒扫描配置（默认关闭；详见 app/moderation/clamav.go）
type ClamAVConfig struct {
	Enabled        bool   `mapstructure:"enabled"`         // env: PB_MODERATION_CLAMAV_ENABLED
	Addr           string `mapstructure:"addr"`            // 默认 localhost:3310；env: PB_MODERATION_CLAMAV_ADDR
	TimeoutSeconds int    `mapstructure:"timeout_seconds"` // 单文件扫描超时，默认 60
	MaxScanBytes   int64  `mapstructure:"max_scan_bytes"`  // 超过跳过扫描，默认 512MB
	// Strict 扫描不可用时的失败策略（core#161）：false（默认）= fail-open 放行
	// （现状语义一字不改）；true = clamd 不可达/超时/内容超 max_scan_bytes 时
	// **拒收该次上传**并回可操作文案。env: PB_CLAMAV_STRICT
	Strict bool `mapstructure:"strict"`
}

// NotifyConfig 通知配置（站内信 + 外部 Webhook + SMTP 邮件渠道）
type NotifyConfig struct {
	// WebhookURL 外部推送地址：notify.created 事件以 JSON POST 推送（空 = 禁用）。
	// env: PB_WEBHOOK_URL
	WebhookURL string `mapstructure:"webhook_url" json:"webhook_url"`
	// SMTP 邮件通知（站内信创建后对登记邮箱异步补发；空 host = 禁用）
	SMTP SMTPConfig `mapstructure:"smtp" json:"smtp"`
	// Telegram 推送渠道（bot_token + chat_id 均非空 = 启用；缺省空 = 禁用）
	Telegram TelegramConfig `mapstructure:"telegram" json:"telegram"`
	// Bark 推送渠道（server_url + device_key 均非空 = 启用；缺省空 = 禁用）
	Bark BarkConfig `mapstructure:"bark" json:"bark"`
	// ExpiryReminder 分享到期提醒（5.5.0；默认关）。
	//
	// 与上面几个渠道是**两类东西**：渠道决定「消息从哪个管子出去」，本段决定
	// 「什么时候、要不要产生这条消息」。所以它不挂在某个渠道下，而是 notify 段
	// 的平级子段——关掉提醒时各渠道配置保持原样，不必重新填一遍。
	ExpiryReminder ExpiryReminderConfig `mapstructure:"expiry_reminder" json:"expiry_reminder"`
}

// ExpiryReminderConfig 分享到期提醒配置（5.5.0）。
//
// 语义：定期扫描「剩余有效期 ≤ advance_hours」的**用户分享**，给寄件人发一次
// 站内信（同时经已配置的 webhook / SMTP / Telegram / Bark 外推）。匿名分享没有
// 收件人，不在范围内；寿命本身就短于提前量的分享也不提醒（刚发出去就说
// 「还有 24 小时过期」是噪音，见 bootstrap/expiry_reminder.go 的判据说明）。
type ExpiryReminderConfig struct {
	// Enabled 开关（默认 false）。为什么默认关：这是一条**主动打扰**，
	// 与「更新检查」那种被动查询不同——站点管理员没打算要就不该发。
	// env: PB_NOTIFY_EXPIRY_REMINDER_ENABLED
	Enabled bool `mapstructure:"enabled" json:"enabled"`
	// AdvanceHours 提前量（小时，默认 24；有效区间 1..720，越界按边界收敛）。
	// env: PB_NOTIFY_EXPIRY_REMINDER_ADVANCE_HOURS
	AdvanceHours int `mapstructure:"advance_hours" json:"advance_hours"`
	// IntervalMinutes 巡检间隔（分钟，默认 60；有效区间 1..1440）。
	//
	// 可**热改**：轮询节拍固定 1 分钟，是否真扫由本值决定（见 bootstrap/expiry_reminder.go）。
	// env: PB_NOTIFY_EXPIRY_REMINDER_INTERVAL_MINUTES
	IntervalMinutes int `mapstructure:"interval_minutes" json:"interval_minutes"`
}

// TelegramConfig Telegram 推送渠道配置（2026-11-01 外部推送渠道扩展）。
// 目标 host 固定 api.telegram.org（不可由用户输入）；缺省空 = 禁用。
type TelegramConfig struct {
	BotToken string `mapstructure:"bot_token" json:"bot_token"` // env: PB_TELEGRAM_BOT_TOKEN
	ChatID   string `mapstructure:"chat_id" json:"chat_id"`     // env: PB_TELEGRAM_CHAT_ID
}

// BarkConfig Bark 推送渠道配置（2026-11-01 外部推送渠道扩展）。
// ServerURL 由用户填（自建 Bark）⇒ 出站前必过 security.ValidateEndpointURL（SSRF）；
// 缺省空 = 禁用。
type BarkConfig struct {
	ServerURL string `mapstructure:"server_url" json:"server_url"` // env: PB_BARK_SERVER_URL
	DeviceKey string `mapstructure:"device_key" json:"device_key"` // env: PB_BARK_DEVICE_KEY
}

// SMTP TLS 策略（core#222）。
//
// 此前只有「按端口猜加密」：465=隐式 TLS，其余先明文、服务器 advertise
// STARTTLS 才升级；认证固定 smtp.PlainAuth（非 TLS 非 localhost 直接拒绝）
// ⇒ 内网 25 端口中继（无 STARTTLS）整条发信链路恒失败且只留一行 warn。
const (
	// SMTPTLSRequired 强制 TLS（默认）：端口 465 走隐式 TLS，其余端口必须
	// STARTTLS；服务器不支持 ⇒ 显式报错（不再静默失败）。
	SMTPTLSRequired = "required"
	// SMTPTLSOpportunistic 机会式：465 隐式 TLS；其余明文连接、服务器支持
	// STARTTLS 则升级。若配置了认证但服务器不支持 STARTTLS ⇒ 显式报错
	// （绝不把凭据发到明文连接上）。
	SMTPTLSOpportunistic = "opportunistic"
	// SMTPTLSImplicit 强制隐式 TLS（不看端口；SMTPS 465/自建 TLS 端口）。
	SMTPTLSImplicit = "implicit"
	// SMTPTLSNone 允许明文（**显式危险 opt-in**）：不 STARTTLS；认证用
	// 无 TLS 校验的 PLAIN（仅用于可信内网中继）。
	SMTPTLSNone = "none"
)

// NormalizeSMTPTLSMode 归一化/校验 notify.smtp.tls_mode。
// 空值 = 默认 required（安全默认）；别名 starttls/tls/plain 便于迁移旧配置。
func NormalizeSMTPTLSMode(mode string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "", SMTPTLSRequired, "starttls":
		return SMTPTLSRequired, nil
	case SMTPTLSOpportunistic:
		return SMTPTLSOpportunistic, nil
	case SMTPTLSImplicit, "implicit_tls", "tls":
		return SMTPTLSImplicit, nil
	case SMTPTLSNone, "plain", "plaintext":
		return SMTPTLSNone, nil
	default:
		return "", fmt.Errorf("无效的 notify.smtp.tls_mode %q（合法值：%s/%s/%s/%s）",
			mode, SMTPTLSRequired, SMTPTLSOpportunistic, SMTPTLSImplicit, SMTPTLSNone)
	}
}

// SMTPConfig SMTP 邮件配置（P2；默认禁用）
type SMTPConfig struct {
	Host     string `mapstructure:"host" json:"host"`         // env: PB_SMTP_HOST
	Port     int    `mapstructure:"port" json:"port"`         // 465=隐式 TLS；25/587=STARTTLS；env: PB_SMTP_PORT
	Username string `mapstructure:"username" json:"username"` // env: PB_SMTP_USERNAME
	Password string `mapstructure:"password" json:"password"` // env: PB_SMTP_PASSWORD
	From     string `mapstructure:"from" json:"from"`         // 发件地址，空 = 取 Username；env: PB_SMTP_FROM
	// TLSMode 传输层安全策略（core#222）：required（默认）/opportunistic/
	// implicit/none。见上方常量；env: PB_SMTP_TLS_MODE
	TLSMode string `mapstructure:"tls_mode" json:"tls_mode"`
}

// SetGlobalConfig 设置全局配置
func SetGlobalConfig(cfg *AppConfiguration) {
	globalConfig.Store(cfg)
}

// GetGlobalConfig 获取全局配置
//
// 返回的是**当前快照**（不可变）：调用方拿到的指针在一次读取里是自洽的，
// 但**不要直接改它的字段**——要用 UpdateGlobalConfig 走 copy-on-write
// （否则会绕过原子换指针，重新引入撕裂读）。
func GetGlobalConfig() *AppConfiguration {
	return globalConfig.Load()
}

// Snapshot 取当前全局配置快照（**推荐入口**）。
//
// 与 GetGlobalConfig() 等价，但语义更明确：返回值是**不可变快照**，
// 调用方要么用它读、要么整段替换后再走 UpdateGlobalConfig，
// **不要直接改它的字段**（那会绕过原子换指针，重新引入撕裂读）。
//
// ⚠️ 取到快照后**不要长期持有**：热更新会换指针 ⇒ 长期持有的快照会过期。
// 需要长期持有就复制一份需要的内容。
func Snapshot() *AppConfiguration {
	return globalConfig.Load()
}

// UpdateGlobalConfig 以 copy-on-write 方式更新全局配置。
//
// mutator 在**当前快照的副本**上修改；返回后原子换指针。
// ⇒ 并发读者要么看到完整旧快照、要么看到完整新快照，**永不看到撕裂的中间态**。
//
// 之所以必须这样：热应用（管理台保存配置）会整段改写 Upload / Download /
// Notify / Security 等大段字段，而 45 处读取点在请求路径上无锁读它们 ⇒
// 原地改写即数据竞争。
//
// mutator 收到的副本是浅拷贝：段内若有引用类型字段（map/slice/指针），
// mutator 若要改它们的**内容**（而非整体替换），需自行深拷贝——
// 整体替换某个段（cfg.Upload = *newUpload）是安全的。
//
// 返回值是**换指针之后**的新快照：调用方若要读生效值，用它而不要再直读
// （避免多一个直读点，也避免读到换指针前的旧值）。
func UpdateGlobalConfig(mutator func(cfg *AppConfiguration)) *AppConfiguration {
	for {
		old := globalConfig.Load()
		if old == nil {
			return nil
		}
		// 浅拷贝一份：段内引用类型字段共享底层，但「整体替换某段」是原子的
		next := *old
		mutator(&next)
		// CAS：期间若有人换过快照，重试（避免丢掉别人的更新）
		if globalConfig.CompareAndSwap(old, &next) {
			return &next
		}
	}
}

// ServerConfig 服务器配置
// （ReadTimeout/WriteTimeout 两旋钮已删：定义后零消费、Hertz 语义接线会误杀
// 慢速大文件上传——2026-11-03 死配置清理第二批）
type ServerConfig struct {
	Host    string `mapstructure:"host"`
	Port    int    `mapstructure:"port"`
	Mode    string `mapstructure:"mode"`     // debug, release, test
	BaseURL string `mapstructure:"base_url"` // 对外可访问的基础 URL（用于生成分享链接等）
	// BasePath 部署前缀（二级路径部署，如 /filecodebox）。非空时本进程注册的
	// 全部路由、静态资源与 SPA 回退都挂在该前缀下；健康探针保持根路径
	// （K8s/监控抓取不跟前缀，见 bootstrap NoRoute 的根探针别名）。
	// 空 = 根路径部署（默认，行为不变）。仅启动期生效，改后需重启。
	BasePath string `mapstructure:"base_path"`
}

// DatabaseConfig 数据库配置
type DatabaseConfig struct {
	Driver      string `mapstructure:"driver"` // sqlite, mysql, postgres
	DBName      string `mapstructure:"db_name"`
	Host        string `mapstructure:"host"`
	Port        int    `mapstructure:"port"`
	User        string `mapstructure:"user"`
	Password    string `mapstructure:"password"`
	SSLMode     string `mapstructure:"sslmode"`      // postgres sslmode: disable|require|verify-ca|verify-full（默认 disable，生产建议 require/verify-full）
	TLS         string `mapstructure:"tls"`          // mysql tls 参数: true|false|skip-verify|preferred（空=不附加）
	LogSQL      bool   `mapstructure:"log_sql"`      // 显式排障开关：true 时开启 GORM Info 级 SQL 日志（仍强制 ParameterizedQueries=true 不打印参数值）
	AutoMigrate bool   `mapstructure:"auto_migrate"` // true=GORM AutoMigrate(开发友好,默认); false=跳过 AutoMigrate
	Migrate     bool   `mapstructure:"migrate"`      // 启动时执行版本化迁移(企业级)。与 AutoMigrate 可共存：先 migrate 后 AutoMigrate 兜底
}

// RedisConfig Redis配置
type RedisConfig struct {
	Host     string `mapstructure:"host"`
	Port     int    `mapstructure:"port"`
	Password string `mapstructure:"password"`
	DB       int    `mapstructure:"db"`
}

// Addr 返回 Redis 地址
func (c *RedisConfig) Addr() string {
	return fmt.Sprintf("%s:%d", c.Host, c.Port)
}

// PublicBaseURL 对外基础地址：base_url 优先，否则 host:port。
// fallback 供配置未加载（测试）兜底。修复：直传/分片通道此前在
// base_url 未配置时回落到写死的 localhost:12345 常量，反代/容器部署
// 下 API 返回的分享链接不可用。
func (c *ServerConfig) PublicBaseURL(fallback string) string {
	if c != nil {
		if c.BaseURL != "" {
			return c.BaseURL
		}
		if c.Port > 0 {
			return fmt.Sprintf("http://%s:%d", c.Host, c.Port)
		}
	}
	return fallback
}

// NormalizedBasePath 返回规范化后的部署前缀（无尾斜杠；根路径部署为空串）。
// 非法值在 InitConfig 阶段已被拒绝，这里兜底按空串处理（热更新快照同理）。
func (c *ServerConfig) NormalizedBasePath() string {
	if c == nil {
		return ""
	}
	p, err := NormalizeBasePath(c.BasePath)
	if err != nil {
		return ""
	}
	return p
}

// NormalizeBasePath 规范化部署前缀并校验。
//
// 接受：""、"/"（等价根路径）、"/filecodebox"、"filecodebox"、"filecodebox/"
// （后两者自动补/去斜杠）；返回无尾斜杠的绝对路径（根路径返回 ""）。
// 拒绝：含空白/控制字符/查询或片段符、出现 "."/".." 段、段内出现字母数字与
// - _ . ~ 之外的字符（避免 nginx/K8s path 注入歧义）。
func NormalizeBasePath(raw string) (string, error) {
	p := strings.TrimSpace(raw)
	if p == "" || p == "/" {
		return "", nil
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	for strings.Contains(p, "//") {
		p = strings.ReplaceAll(p, "//", "/")
	}
	p = strings.TrimSuffix(p, "/")
	if p == "" {
		return "", nil
	}
	for _, seg := range strings.Split(strings.TrimPrefix(p, "/"), "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "", fmt.Errorf("base_path 含非法路径段 %q", seg)
		}
		for _, r := range seg {
			switch {
			case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9',
				r == '-', r == '_', r == '.', r == '~':
			default:
				return "", fmt.Errorf("base_path 含非法字符 %q（仅允许字母/数字/-_.~）", r)
			}
		}
	}
	return p, nil
}

// LogConfig 日志配置
type LogConfig struct {
	Level      string `mapstructure:"level"`
	Filename   string `mapstructure:"filename"`
	MaxSize    int    `mapstructure:"max_size"`
	MaxBackups int    `mapstructure:"max_backups"`
	MaxAge     int    `mapstructure:"max_age"`
	Compress   bool   `mapstructure:"compress"`
}

// AppConfig 应用配置
type AppConfig struct {
	Name        string `mapstructure:"name"`
	Version     string `mapstructure:"version"`
	Description string `mapstructure:"description"`
	DataPath    string `mapstructure:"datapath"`
	Production  bool   `mapstructure:"production"`
}

// UserConfig 用户配置
type UserConfig struct {
	AllowUserRegistration bool   `mapstructure:"allow_user_registration"`
	UserUploadSize        int64  `mapstructure:"user_upload_size"`
	UserStorageQuota      int64  `mapstructure:"user_storage_quota"`
	SessionExpiryHours    int    `mapstructure:"session_expiry_hours"`
	JWTSecret             string `mapstructure:"jwt_secret"`
}

// TransferConfig 分享传输默认值（transfer 段；管理台 SystemConfig.Transfer 的运行时镜像）。
//
// 2026-11-02 接线：此前管理台「上传与分享」页的 transfer 段（传输次数上限/默认过期
// 天数）**存库不生效**——全局 conf 没有对应段，overlay 不到任何读取点 ⇒ 管理员改了
// 也不影响任何行为（用户可见的静默失效）。现在该段 overlay 进全局 conf，两个读取点：
//   - ExpireDefault：创建分享**未指定**过期时的站点默认（pkg/utils.CalculateExpireTime）；
//   - MaxCount：「按取件次数」过期的单分享取件次数上限（0 = 不限；超限**拒绝**，
//     不静默钳制）。
//
// 缺省值 100/7 由 bootstrap/config.go 的 SetDefault 种下（与管理台
// app/config.defaultConfig 的展示默认一致）。
type TransferConfig struct {
	// MaxCount 单分享可取件次数上限（expire_style=count 的 expire_value 上限；0 = 不限）。
	MaxCount int `mapstructure:"max_count" json:"max_count"`
	// ExpireDefault 站点默认过期天数（创建分享未指定过期参数时生效）。
	ExpireDefault int `mapstructure:"expire_default" json:"expire_default"`
}

// UploadConfig 上传配置
type UploadConfig struct {
	OpenUpload   bool  `mapstructure:"open_upload" json:"open_upload"`
	UploadSize   int64 `mapstructure:"upload_size" json:"upload_size"`
	EnableChunk  bool  `mapstructure:"enable_chunk" json:"enable_chunk"`
	ChunkSize    int64 `mapstructure:"chunk_size" json:"chunk_size"`
	RequireLogin bool  `mapstructure:"require_login" json:"require_login"`
	// TextMaxBytes 文本分享大小上限（字节）。<=0 时用默认 222KB（对齐上游）。
	TextMaxBytes int64 `mapstructure:"text_max_bytes" json:"text_max_bytes"`
	// AllowedExtensions 扩展名白名单（如 [".jpg",".png",".pdf"]）。
	// 非空时白名单优先：未命中的扩展名直接拒绝；空 = 黑名单模式。
	AllowedExtensions []string `mapstructure:"allowed_extensions" json:"allowed_extensions"`
	// BlockedExtensions 扩展名黑名单（如 [".exe",".bat"]）。
	// 非空时覆盖内置默认黑名单；空 = 使用内置默认（可执行文件类）。
	BlockedExtensions []string `mapstructure:"blocked_extensions" json:"blocked_extensions"`
	// EnableMagicCheck 是否启用魔数校验（默认 true）。
	EnableMagicCheck bool `mapstructure:"enable_magic_check" json:"enable_magic_check"`
	// MagicCheckSkipExts 魔数检查豁免扩展名**追加项**（如 [".fpk",".ipk"]）。
	// 内置事实性豁免（.appimage/.run/.bin/无扩展名等，见 pkg/utils/magic.go）
	// 恒生效，本字段只做补充；要禁传某类文件用 BlockedExtensions（永远优先）。
	MagicCheckSkipExts []string `mapstructure:"magic_check_skip_extensions" json:"magic_check_skip_extensions"`
	// AllowedExpireStyles 允许用户选择的过期样式
	// （minute/hour/day/week/month/year/forever/count —— count =「按取件次数」，
	// 2026-10-22 补入：此前注释漏了它，合法集合以 pkg/utils.AllExpireStyles 为准）。
	// 空 = 全部允许；管理员可裁剪（对标上游白名单裁剪能力）。
	AllowedExpireStyles []string `mapstructure:"allowed_expire_styles" json:"allowed_expire_styles"`
	// MaxSaveSecondsCap 全局过期时间上限（秒），0 = 不限（对标上游 max_save_seconds）。
	MaxSaveSecondsCap int64 `mapstructure:"max_save_seconds_cap" json:"max_save_seconds_cap"`
	// MaxFileSize 单个文件大小上限（字节），适用于分片/预签名/匿名登记等
	// "整文件"语义的通道；0 = 不限。upload_size 是"单请求体"上限，两者语义不同
	// （回归：分片 init 曾误用 upload_size，48MB 文件被 10MB 单请求限制拦截）。
	MaxFileSize int64 `mapstructure:"max_file_size" json:"max_file_size"`
	// AnonymousDailyCount 匿名上传 per-IP 日配额（次数），0 = 不限。
	// 仅约束匿名请求（登录用户走存储配额）；Redis 可用时多实例共享计数。
	AnonymousDailyCount int64 `mapstructure:"anonymous_daily_count" json:"anonymous_daily_count"`
	// AnonymousDailyBytes 匿名上传 per-IP 日配额（字节），0 = 不限。
	AnonymousDailyBytes int64 `mapstructure:"anonymous_daily_bytes" json:"anonymous_daily_bytes"`
	// LocalImport NAS 本地文件免上传导入（P3：服务器本地白名单目录内的文件
	// 直接登记为分享，服务端拷贝入存储；默认关闭）
	LocalImport LocalImportConfig `mapstructure:"local_import" json:"local_import"`
}

// LocalImportConfig 本地文件导入配置
type LocalImportConfig struct {
	Enabled bool     `mapstructure:"enabled" json:"enabled"` // env: PB_LOCAL_IMPORT_ENABLED
	Roots   []string `mapstructure:"roots" json:"roots"`     // 允许导入的绝对目录白名单；env: PB_LOCAL_IMPORT_ROOTS（逗号分隔）
}

// ShareConfig 分享域配置（core#159 目录策略）。
//
// 独立顶层段（不复用 upload.* 段）：upload.local_import 段是管理台**整段替换**
// 式 overlay（app/config 的 sc.LocalImport 覆盖），把目录策略挂在那里会在
// 管理员保存 enabled/roots 时被零值冲掉（同 2026-10-05 UploadEx 冲掉 roots
// 的事故形态）。本段自成一段 ⇒ 互不牵连。
//
// **生效优先级（管理台 vs yaml）**：管理台已配置 ⇒ 以管理台为准；管理台未配置
// ⇒ 用 yaml 的值。
//   - 管理台已配置 = SystemConfig.Share 段非 nil（DB 里有 share 段）；
//   - 未配置时 overlay 不写这一段 ⇒ 全局 conf 保留 yaml 的值。
//
// ⇒ 全局 conf 的 Share 字段恒是**生效值**（app/config 的 overlay 与
// app/share 的执行点读的是同一个字段 ⇒ 单一真相源，不存在两套口径）。
//   - 管理台读侧（GET /admin/config）回填生效值（app/admin 的 GetConfig），
//     所以后台看到的就是当前真正生效的策略清单。
//   - 段缺省 ≠ 清空：PUT 不带 share 段时该段原样保留（app/config 的
//     UpdateConfigJSON）；带了 share 段 ⇒ 整段替换（列表整体替换，不逐条 merge）。
//
// 结构体列表无法走 envBindings（env 只有标量/CSV 字符串）⇒ 仅 yaml 直配，
// 与 transfer.* 等既有 yaml-only 段同口径。
type ShareConfig struct {
	// DirectoryPolicies 按目录（路径前缀）的配额与分享策略（issue #159）。
	// 空 = 不启用（现状不变）。目录层是站点/用户配额**之上的策略层**，
	// 不改动 reserveUploadCaps 的原子预留账本本体（那是 core#196/#169 的地盘），
	// 而是在**同一把账本锁**上追加第三个维度（目录维度，见
	// app/share/quota_reserve.go 的 reserveDirectoryQuota）。
	DirectoryPolicies []DirectoryPolicyConfig `mapstructure:"directory_policies" json:"directory_policies"`
}

// DirectoryPolicyConfig 单条目录策略。
//
// 范围（core#159）：
//   - 已接线：ShareMode=deny ⇒ 本地导入（NAS 免上传导入）时按目录前缀拒收；
//   - 已接线：QuotaBytes ⇒ 本地导入时按目录判配额，**超限在落盘前拒绝**
//     （不落文件、不建行），返回 typed error（errcode.CodeStorageQuota/30002
//     ⇒ HTTP 507），错误文案点名具体目录与限额。
//
// 用量归因（QuotaBytes 的口径，core#159 拍板）：
//   - 归因靠 file_codes.dir_root 列（新增，带索引）：**只记命中的策略 root**，
//     **不记用户原始绝对路径**（少泄露面）。只有本地导入且命中策略时才写；
//     其它上传通道恒为空串 ⇒ 不计入任何目录。
//   - 落库的是**解析后**（EvalSymlinks）的 root ⇒ 同一策略的多次导入聚合到
//     同一个目录，软链目录不分裂成两份用量。
//   - 统计口径 = **存活**分享（未软删、未过期）：SUM(size) WHERE dir_root = ?
//     且行仍存活（见 dao.GetDirectoryUsage）。
//     ⚠️ 与**站点级物理配额刻意不同**：站点配额量的是物理占用（含回收站软删，
//     回答「盘上还占多少」），目录配额量的是存活分享的逻辑字节（回答「这个
//     目录对外分享出去多少」）——两者回答不同问题，勿「顺手对齐」。
//   - 并发语义：判定与在途预留发生在**与站点/用户维度同一把账本锁**的临界区内
//     ⇒ 同进程并发导入不超放（core#169 的预留-提交-回滚同款机制）。
//     覆盖面与既有账本同款：进程内互斥；**跨副本同刻并发不在此原语覆盖内**
//     （与 core#151 uploadlock 同一边界，勿吹成跨副本安全）。
//   - 边界：QuotaBytes=0 ⇒ 该目录不限额（只受 share_mode 约束）。
//   - 已接线：ShareMode=internal_only ⇒ **仅站内**（core#233；语义两环都约束）：
//     ① 生成环：本地导入命中该目录的分享**不铸造 6 位公网取件码**
//     （只留 8 位分享码作站内入口；铸码收口在 app/share/service.go 的 CreateShare）；
//     ② 取件环：该分享的**内容交付面**（取件查询/下载/预览/匿名取件）强制登录
//     ——匿名一律拒，登录用户正常取件（闸口在 pkg/gate.CheckInternalOnlyLogin）。
//     判定基准：**建行时定型**（model.FileCode.InternalOnly）⇒ 取件热路径零 I/O、
//     不受策略目录被删/改名影响（按当前配置查会有 fail-open：目录不可达 ⇒ 条目
//     被跳过 ⇒「仅站内」退化成公开）；与 deny 同款口径（只约束创建、不追溯存量——
//     core#233 正文第 3 条「策略变更即刻生效于存量分享」明确不在本单范围）。
type DirectoryPolicyConfig struct {
	// Root 目录前缀（绝对路径，与 upload.local_import.roots 同形态）。
	// 分隔符感知的前缀匹配：/data/music 匹配其自身与子路径，不匹配 /data/music2；
	// 多条重叠时取最长前缀（与配置顺序无关）。
	Root string `mapstructure:"root" json:"root"`
	// QuotaBytes 目录配额（字节，0=不限）。语义见类型注释（core#159 已接线）：
	// 该目录下**存活**分享总字节超限 ⇒ 本地导入在落盘前被拒（30002/507）。
	QuotaBytes int64 `mapstructure:"quota_bytes" json:"quota_bytes"`
	// ShareMode 分享策略：""/allow（默认，放行）| deny（该目录禁止生成分享）
	// | internal_only（仅站内：不铸公网取件码 + 内容交付面强制登录，core#233）。
	// 其余取值 fail-closed（配置拼错不得静默放行）。
	ShareMode string `mapstructure:"share_mode" json:"share_mode"`
}

// 目录策略的 share_mode 封闭词表（三档）。
const (
	// ShareModeAllow 放行（默认；空串等价于 allow）。
	ShareModeAllow = "allow"
	// ShareModeDeny 该目录禁止生成分享（本地导入在落盘前拒收）。
	ShareModeDeny = "deny"
	// ShareModeInternalOnly 仅站内：不铸公网取件码 + 内容交付面强制登录（core#233）。
	ShareModeInternalOnly = "internal_only"
)

// IsInternalOnly 该策略是否为「仅站内」（internal_only）。
// 大小写与首尾空白不敏感（与策略层的取值归一口径一致）。
func (p DirectoryPolicyConfig) IsInternalOnly() bool {
	return strings.EqualFold(strings.TrimSpace(p.ShareMode), ShareModeInternalOnly)
}

// DownloadConfig 下载配置
type DownloadConfig struct {
	DownloadTimeout int  `mapstructure:"download_timeout" json:"download_timeout"`
	RequireLogin    bool `mapstructure:"require_login" json:"require_login"`
	// S3DirectDownload s3 直下：存储后端为 s3 且开启时，文件下载 302 到短时效
	// 预签名 GET URL（下载流量不经过服务器）。env: PB_DOWNLOAD_S3_DIRECT
	S3DirectDownload bool `mapstructure:"s3_direct_download" json:"s3_direct_download"`
	// PresignPolicy 直传策略：everyone=所有人可直传 / authenticated=仅登录用户 /
	// disabled=完全关闭直传（全部走服务器中转）。空串=未设置，按 everyone 处理。
	// 旧开关 presign_anonymous_enabled 已退役（2026-10-26）：存量库该键的语义
	// （false⇒仅登录用户）已并入本字段，迁移由启动期数据迁移完成。
	PresignPolicy string `mapstructure:"presign_policy" json:"presign_policy"`
	// PresignExpireSeconds 直传签名时效（秒）。0=默认 600；钳位 60..3600。
	PresignExpireSeconds int `mapstructure:"presign_expire_seconds" json:"presign_expire_seconds"`
	// PresignThresholdMB 前端直传阈值（MB）。0=默认 100；经 /api/config 下发。
	PresignThresholdMB int `mapstructure:"presign_threshold_mb" json:"presign_threshold_mb"`
	// CodeCaseInsensitive 分享码/自定义口令查询是否不区分大小写（6 位取件码字符表
	// 全大写、天然不敏感，不受此开关影响）。指针三态：nil=未设置（默认不区分，
	// 口播/手抄场景更友好）。开启时自定义口令创建同步按折叠查重，失败锁定键同步
	// 归一。经 /api/config 以下发 codeCaseInsensitive 供前端提示联动。
	CodeCaseInsensitive *bool `mapstructure:"code_case_insensitive" json:"code_case_insensitive"`
}

// CodeFoldEnabled 分享码查询是否折叠大小写（nil 视为开启，兼容存量配置）。
func (c DownloadConfig) CodeFoldEnabled() bool {
	return c.CodeCaseInsensitive == nil || *c.CodeCaseInsensitive
}

// CodeFoldEnabledOrDefault 全局配置未初始化（单测/极早期启动）时按默认开。
func CodeFoldEnabledOrDefault() bool {
	cfg := globalConfig.Load()
	if cfg == nil {
		return true
	}
	return cfg.Download.CodeFoldEnabled()
}

// 直传策略取值（download.presign_policy）
const (
	PresignPolicyEveryone      = "everyone"      // 所有人可直传
	PresignPolicyAuthenticated = "authenticated" // 仅登录用户可直传
	PresignPolicyDisabled      = "disabled"      // 完全关闭直传
)

// PresignPolicyOrDefault 解析生效的直传策略：
// 显式 presign_policy 优先；空串=未设置 ⇒ everyone。
// 旧开关 presign_anonymous_enabled 已退役（2026-10-26）——存量库该键的语义
// （false⇒authenticated）由启动期数据迁移写入 presign_policy，本处不再回退读取。
func (c DownloadConfig) PresignPolicyOrDefault() string {
	switch c.PresignPolicy {
	case PresignPolicyEveryone, PresignPolicyAuthenticated, PresignPolicyDisabled:
		return c.PresignPolicy
	case "":
		return PresignPolicyEveryone
	default:
		return PresignPolicyEveryone // 未知值按开放处理（前端仍有 10015 兜底）
	}
}

// PresignTTLOrDefault 直传签名时效（钳位 60..3600，0=默认 600）。
func (c DownloadConfig) PresignTTLOrDefault() time.Duration {
	if c.PresignExpireSeconds <= 0 {
		return 600 * time.Second
	}
	switch {
	case c.PresignExpireSeconds < 60:
		return 60 * time.Second
	case c.PresignExpireSeconds > 3600:
		return time.Hour
	}
	return time.Duration(c.PresignExpireSeconds) * time.Second
}

// PresignThresholdMBOrDefault 前端直传阈值（0=默认 100MB）。
func (c DownloadConfig) PresignThresholdMBOrDefault() int {
	if c.PresignThresholdMB <= 0 {
		return 100
	}
	return c.PresignThresholdMB
}

// DownloadStallTimeout 下载停滞超时（download.download_timeout，秒）转时长。
// 语义：传输中连续 N 秒无任何字节流动即中断下载（回收挂死连接）；
// 值 <=0 或配置未加载返回 0（不限）。
//
// 动态语义：下载**开流时现读**——管理台保存后对新下载立即生效（与站点公网
// 地址 provider 同类）。全局读收在 conf/ 属主包内（规则8 棘轮的「定义处」豁免面），
// 消费方（app/share 停滞守卫）不各自直读全局配置。
func DownloadStallTimeout() time.Duration {
	c := globalConfig.Load()
	if c == nil || c.Download.DownloadTimeout <= 0 {
		return 0
	}
	return time.Duration(c.Download.DownloadTimeout) * time.Second
}

// StorageConfig 存储配置
// StorageConfig 存储配置。
// Type 支持：local / s3(含 MinIO) / oss(阿里云) / cos(腾讯云) / bos(百度云) /
// ks3(金山云) / obs(华为云) / webdav。云厂商均走 S3 兼容协议（endpoint 可由
// region 自动推导），各自配置段字段同 CloudStorageConfig。
type StorageConfig struct {
	Type        string `mapstructure:"type" json:"type"` // local, s3, oss, cos, bos, ks3, obs, webdav
	StoragePath string `mapstructure:"storage_path" json:"storage_path"`
	// Quota 站点级全局存储配额（字节，0=不限）。统计口径=存活 file_codes 尺寸合计；
	// 全通道统一闸口（直传/分片完成/预签名完成/本地导入/多文件）。env: PB_STORAGE_QUOTA
	Quota     int64               `mapstructure:"quota" json:"quota"`
	S3        *S3Config           `mapstructure:"s3" json:"s3"`
	WebDAV    *WebDAVConfig       `mapstructure:"webdav" json:"webdav"`
	FTP       *FTPConfig          `mapstructure:"ftp" json:"ftp"`
	SFTP      *SFTPConfig         `mapstructure:"sftp" json:"sftp"`
	AzureBlob *AzureBlobConfig    `mapstructure:"azureblob" json:"azureblob"`
	HDFS      *HDFSConfig         `mapstructure:"hdfs" json:"hdfs"`
	OneDrive  *OneDriveConfig     `mapstructure:"onedrive" json:"onedrive"`
	OSS       *CloudStorageConfig `mapstructure:"oss" json:"oss"`
	COS       *CloudStorageConfig `mapstructure:"cos" json:"cos"`
	BOS       *CloudStorageConfig `mapstructure:"bos" json:"bos"`
	KS3       *CloudStorageConfig `mapstructure:"ks3" json:"ks3"`
	OBS       *CloudStorageConfig `mapstructure:"obs" json:"obs"`
}

// CloudStorageConfig 云厂商对象存储通用配置（S3 兼容协议）。
// Endpoint 留空时按厂商 + Region 自动推导。
type CloudStorageConfig struct {
	Region    string `mapstructure:"region" json:"region"` // 厂商地域，如 ap-guangzhou / cn-hangzhou
	Bucket    string `mapstructure:"bucket" json:"bucket"`
	AccessKey string `mapstructure:"access_key" json:"access_key"`
	SecretKey string `mapstructure:"secret_key" json:"secret_key"`
	Endpoint  string `mapstructure:"endpoint" json:"endpoint"`     // 空 = 按厂商+Region 推导
	UseSSL    *bool  `mapstructure:"use_ssl" json:"use_ssl"`       // 缺省 true
	PathStyle *bool  `mapstructure:"path_style" json:"path_style"` // 缺省 false（各厂商均为 virtual-host 风格）
}

// S3Config S3 兼容对象存储配置（AWS S3 / 阿里云 OSS / 腾讯云 COS 等）
type S3Config struct {
	Endpoint  string `mapstructure:"endpoint" json:"endpoint"`
	Region    string `mapstructure:"region" json:"region"`
	Bucket    string `mapstructure:"bucket" json:"bucket"`
	AccessKey string `mapstructure:"access_key" json:"access_key"`
	SecretKey string `mapstructure:"secret_key" json:"secret_key"`
	UseSSL    bool   `mapstructure:"use_ssl" json:"use_ssl"`
	PathStyle bool   `mapstructure:"path_style" json:"path_style"`
}

// WebDAVConfig WebDAV 存储配置
type WebDAVConfig struct {
	Endpoint string `mapstructure:"endpoint" json:"endpoint"`
	Username string `mapstructure:"username" json:"username"`
	Password string `mapstructure:"password" json:"password"`
}

// FTPConfig FTP/FTPS 存储配置
type FTPConfig struct {
	Host     string `mapstructure:"host" json:"host"` // host[:port]（port 缺省 21）
	Username string `mapstructure:"username" json:"username"`
	Password string `mapstructure:"password" json:"password"`
	// TLS "true" = 显式 FTPS（AUTH TLS）
	TLS string `mapstructure:"tls" json:"tls"`
	// Root 远端子目录（所有对象挂其下；目录需已存在或可创建）
	Root string `mapstructure:"root" json:"root"`
}

// SFTPConfig SFTP 存储配置（password 与 private_key 二选一，前者优先）
type SFTPConfig struct {
	Host     string `mapstructure:"host" json:"host"` // host[:port]（port 缺省 22）
	Username string `mapstructure:"username" json:"username"`
	Password string `mapstructure:"password" json:"password"`
	// PrivateKey PEM 私钥内容（多行，env 注入友好）
	PrivateKey string `mapstructure:"private_key" json:"private_key"`
	// HostKey 可选；known_hosts 行或 base64 主机公钥（配置后严格校验，缺省宽松）
	HostKey string `mapstructure:"host_key" json:"host_key"`
	Root    string `mapstructure:"root" json:"root"`
}

// AzureBlobConfig Azure Blob 存储配置（共享密钥或 SAS 二选一）
type AzureBlobConfig struct {
	Account   string `mapstructure:"account" json:"account"`
	Container string `mapstructure:"container" json:"container"`
	// Key 共享密钥（account key）；SAS 非空时忽略
	Key string `mapstructure:"key" json:"key"`
	// SAS 容器级或账户级 SAS token（以 ? 开头的查询串）
	SAS      string `mapstructure:"sas" json:"sas"`
	Endpoint string `mapstructure:"endpoint" json:"endpoint"` // 可选；Azurite/主权云（缺省 https://<account>.blob.core.windows.net）
	Root     string `mapstructure:"root" json:"root"`
}

// HDFSConfig HDFS 存储配置（WebHDFS REST，NameNode http(s) 端口）
type HDFSConfig struct {
	// Endpoint WebHDFS 根地址，如 http://namenode:9870
	Endpoint string `mapstructure:"endpoint" json:"endpoint"`
	// User HDFS 代理用户（doAs）
	User string `mapstructure:"user" json:"user"`
	// Kerberos/Token 认证为扩展点（当前支持无认证/简单代理用户）
	Root string `mapstructure:"root" json:"root"`
}

// OneDriveConfig OneDrive（Microsoft Graph）存储配置。
// 授权：在 Azure AD 注册应用（Files.ReadWrite.All + offline_access），
// 走一次授权码流程拿 refresh_token 后配置至此，运行时自动刷新 access token。
type OneDriveConfig struct {
	ClientID     string `mapstructure:"client_id" json:"client_id"`
	ClientSecret string `mapstructure:"client_secret" json:"client_secret"`
	// RefreshToken 一次性授权获得，长期有效（轮换由服务端自动处理）
	RefreshToken string `mapstructure:"refresh_token" json:"refresh_token"`
	// Tenant common（个人+组织）或具体租户/消费者域
	Tenant string `mapstructure:"tenant" json:"tenant"` // 缺省 common
	// DriveID 缺省 me/drive；站点/共享库填对应 drive id
	DriveID string `mapstructure:"drive_id" json:"drive_id"`
	Root    string `mapstructure:"root" json:"root"`
}

// UIConfig 前端 UI 相关配置。
// Background/AccentColor 构成安全版主题：仅接受 http(s) 图片 URL 与 #RGB/#RRGGBB
// 颜色值（serve 时校验，非白名单内容整体忽略）——不接受自由 CSS，杜绝旧单体
// background 配置的 CSS 注入面（上游 2.6.0 同类修复）。showAdminAddr：公开页脚
// 是否展示管理后台入口（缺省展示，用 ShowAdminAddrEnabled 取值；/admin 始终可
// 直达，此键仅控制入口可见性）。
type UIConfig struct {
	RobotsText string `mapstructure:"robots_text" json:"robots_text"`
	// ShowAdminAddr 缺省（nil/未配置）= 展示页脚管理入口；显式 false 才隐藏。
	ShowAdminAddr *bool  `mapstructure:"show_admin_addr" json:"show_admin_addr"`
	Background    string `mapstructure:"background" json:"background"`
	AccentColor   string `mapstructure:"accent_color" json:"accent_color"`
	// ExposeOpenAPI 是否公开 /openapi.json（默认 true，前端 /api-docs 页依赖）；
	// 生产部署可置 false 收缩端点清单侦察面（env: PB_UI_EXPOSE_OPENAPI）。
	ExposeOpenAPI bool `mapstructure:"expose_openapi" json:"expose_openapi"`
	// AdminPath 自定义管理后台入口路径段（hash 路由，缺省 admin；env: PB_UI_ADMIN_PATH）。
	// 仅入口混淆（SPA 须知路径才能路由，会随公开配置下发）——防误触与批量扫描，
	// 不构成安全边界，安全靠登录鉴权。非法字符/超长自动回退 admin。
	AdminPath string `mapstructure:"admin_path" json:"admin_path"`
}

// ShowAdminAddrEnabled 页脚管理入口是否展示（nil 视为展示）。
func (c *UIConfig) ShowAdminAddrEnabled() bool {
	return c.ShowAdminAddr == nil || *c.ShowAdminAddr
}

// AdminPathOrDefault 管理后台入口路径段（缺省 "admin"）。
// 白名单消毒：仅字母/数字/-/_，长度 2~32；其余形态一律回退默认值。
func (c *UIConfig) AdminPathOrDefault() string {
	p := strings.TrimSpace(c.AdminPath)
	p = strings.Trim(p, "/")
	if len(p) < 2 || len(p) > 32 {
		return "admin"
	}
	for i := 0; i < len(p); i++ {
		ch := p[i]
		switch {
		case ch >= 'a' && ch <= 'z', ch >= 'A' && ch <= 'Z', ch >= '0' && ch <= '9', ch == '-', ch == '_':
		default:
			return "admin"
		}
	}
	return p
}

// ObservabilityConfig 可观测性配置（metrics；分布式追踪见路线图，未实现前不暴露配置）
type ObservabilityConfig struct {
	Metrics MetricsConfig `mapstructure:"metrics"`
}

// UpdateConfig 更新检查（2026-11-06，5.0.0）。
//
// 只回答「这台机器落后了没有」，**不执行**任何升级动作——下载、替换二进制、
// 重启都归各平台打包层（fpk / qpkg / ipk / 镜像）。
//
// ⚠️ 默认**开启**：安全修复的到达率比一次出站请求重要。请求只带公开版本号，
// 不含站点 id / 分享码 / 用户 / 部署模式。离线时结果退化为 `unknown`，
// 而不是故障（NAS 常常没有出站网络，把离线报成故障会让人以为部署坏了）。
type UpdateConfig struct {
	// CheckEnabled 是否启用更新检查。默认 true。env: PB_UPDATE_CHECK_ENABLED
	CheckEnabled bool `mapstructure:"check_enabled"`
	// Endpoint 上游查询地址，默认 GitHub Releases API。
	// 允许自建镜像（企业内网），但**必须 https**（localhost 例外）。
	// env: PB_UPDATE_ENDPOINT
	Endpoint string `mapstructure:"endpoint"`
	// ReportURL 可选的匿名安装分布上报地址（hub#385）。
	//
	// **默认空 = 关闭**。设为非空后，每次更新检查（默认 24h 一次）成功时，
	// 向该地址 POST 一条**只含** {version, platform, arch, upgrade_from,
	// schema_version, instance_id, checked_at} 的 JSON——用于聚合
	// 「安全修复到达率」（维护者侧看到版本分布），不含站点域名、文件内容、
	// 用户数据。instance_id 是数据目录下的随机标识（删文件即重置）。
	// 字段清单与隐私边界见 docs/DIAGNOSTICS.md。
	// env: PB_UPDATE_REPORT_URL
	ReportURL string `mapstructure:"report_url"`
}

// BackupConfig 定时自动备份（2026-11-06，5.1.0）。
//
// # 为什么要有
//
// 规划稿的主线判断是「功能面已不是瓶颈，版本到达率是」。备份同理：
// `pigeonbox backup export` 早就存在，但它要求**人**记住一条命令、挑一个停机
// 窗口、自己管保留份数 ⇒ 实际结果是「装了备份能力，却从来没跑过」，
// 灾备的价值等于零。
//
// ⇒ 把「备份」从一次运维动作，变成**默认可以一直开着**的定时任务：按天导出、
// 自动保留最近 N 份、失败告警但绝不删旧包。
//
// # 为什么默认关闭
//
// 它**写盘**（一个实例的完整对象副本，可能是几十 GB），且写在哪由部署形态决定
// （NAS 的卷、容器的可写层、K8s 的 emptyDir 语义完全不同）。默认开一个新的
// 大写入源，会让「升级到 5.1.0」变成一次风险动作 ⇒ 默认 false，文档里明确
// 建议开，并在管理台把「当前未启用」写清楚。
//
// # 与离线子命令的关系
//
// 同一套 app/backup 代码（同一个包格式、同一份 manifest 语义）⇒ 定时产出的
// 包与手工导出的包**可以互相恢复**，不存在「自动备份的包只有自动流程认」。
type BackupConfig struct {
	// Enabled 是否启用定时自动备份。默认 false。env: PB_BACKUP_ENABLED
	Enabled bool `mapstructure:"enabled"`
	// Dir 备份包落盘目录。留空 ⇒ `<app.datapath>/backups`（**绝对路径**，
	// 不按进程 CWD 解析——同 preview 缓存教训：NAS/容器/systemd 的 CWD 都
	// 不指向数据目录，相对路径必然 EACCES）。env: PB_BACKUP_DIR
	Dir string `mapstructure:"dir"`
	// Keep 保留最近多少份（按文件名里的时间戳倒序）。`0 或负数 = 不限`。
	// 默认 7。env: PB_BACKUP_KEEP
	//
	// ⚠️ 语义是「成功备份之后才清理」，且**绝不因为磁盘不足而删旧包**：
	// 旧包是唯一的退路，用退路换空间等于把灾备变成事故放大器。
	Keep int `mapstructure:"keep"`
	// At 每天的备份时刻（本地时区，`HH:MM`）。默认 03:00。env: PB_BACKUP_AT
	//
	// 用「目标时刻已过 + 当天还没有包」判定到期，而不是「每隔 24h 跑一次」：
	// 后者在实例重启后会漂移（每次都从头计时）⇒ 一台每天凌晨重启的机器
	// **永远不会备份**。前者靠文件名里的日期自证幂等，重启/补跑都收敛到
	// 「一天一份」。
	At string `mapstructure:"at"`
}

// MetricsConfig Prometheus 指标配置
type MetricsConfig struct {
	Enabled bool   `mapstructure:"enabled"`
	Path    string `mapstructure:"path"` // 指标暴露路径，默认 /metrics
}

// IsProduction 是否生产模式（综合 server.mode 与 app.production 判断）
func (c *AppConfiguration) IsProduction() bool {
	return c.App.Production || c.Server.Mode == "release"
}

// SecurityConfig 安全相关配置（CORS / 可信代理 / 下载令牌 / 防爆破锁定 / SSRF / API Key / OIDC）
type SecurityConfig struct {
	CORS           CORSConfig          `mapstructure:"cors"`
	TrustedProxies []string            `mapstructure:"trusted_proxies"` // 可信代理 CIDR 列表，如 ["10.0.0.0/8","173.245.48.0/20"]
	DownloadToken  DownloadTokenConfig `mapstructure:"download_token"`
	Lockout        LockoutConfig       `mapstructure:"lockout"`
	SSRF           SSRFConfig          `mapstructure:"ssrf"`
	APIToken       APITokenConfig      `mapstructure:"api_token"`
	OIDC           OIDCConfig          `mapstructure:"oidc"`
	// RequireAdminWebAuthn 管理员 Passkey 强制闸（core#160；env
	// PB_SECURITY_REQUIRE_ADMIN_WEBAUTHN；**默认 false = 不影响存量登录**）。
	// 开闸语义见 app/admin/webauthn.go：已登记 passkey 的管理员不再放行纯口令。
	// 删除最后一把 passkey（core#209）后计数归零 ⇒ 该管理员自动回到未登记态，
	// 纯口令重新放行（避免管理员把自己锁死）。
	RequireAdminWebAuthn bool `mapstructure:"require_admin_webauthn"`
	// WebAuthn 依赖方（RP）参数（core#160）。
	WebAuthn WebAuthnConfig `mapstructure:"webauthn"`
}

// WebAuthnConfig WebAuthn/RP 参数（core#160 管理员 Passkey）。
//
// 全部可留空：留空时按请求 Host/Origin 现场推导（自托管开箱即用）；
// 生产建议显式钉死 rp_id/rp_origins，避免反代改写 Host 时推导漂移。
type WebAuthnConfig struct {
	// RPID 依赖方 ID（不含 scheme/port，如 "share.example.com"）。空 = 取请求 Host 去端口。
	RPID string `mapstructure:"rp_id"`
	// RPOrigins 允许的来源白名单（完整 origin，如 "https://share.example.com"）。
	// 空 = 推导（配置 ∪ scheme://host ∪ 浏览器 Origin 头）。env 按 CSV 拆。
	RPOrigins []string `mapstructure:"rp_origins"`
	// DisplayName 认证器上展示的依赖方名。空 = "PigeonBox"。
	DisplayName string `mapstructure:"display_name"`
}

// OIDCConfig OIDC 单点登录配置（P2；默认关闭。启用需 issuer/client_id/client_secret，
// 回调地址 <base_url>/api/v1/user/oidc/callback）
//
// ⚠️ ClientSecret 是 secretx.SecureString 持有器（core#81，XOR 混淆存储）：
//   - 解码：bootstrap.InitConfig 经 conf.SecretStringDecodeHook 直接填持有器
//     （明文自解码起不在配置结构体驻留；core#73 试点「明文两份」的根源即此）；
//   - 读取：一律 Get()，持有器内含锁不得拷贝本体；
//   - JSON：wire 仍是字符串，Marshal/Unmarshal 在本类型上定制（见 secure.go）
//     ——落库/字段级合并要真值往返，管理台读响应的脱敏在 app/admin 门面。
type OIDCConfig struct {
	Enabled          bool                  `mapstructure:"enabled" json:"enabled"`                     // env: PB_OIDC_ENABLED
	Issuer           string                `mapstructure:"issuer" json:"issuer"`                       // env: PB_OIDC_ISSUER
	ClientID         string                `mapstructure:"client_id" json:"client_id"`                 // env: PB_OIDC_CLIENT_ID
	ClientSecret     *secretx.SecureString `mapstructure:"client_secret" json:"client_secret"`         // env: PB_OIDC_CLIENT_SECRET；nil/空 = 未配置
	Scopes           string                `mapstructure:"scopes" json:"scopes"`                       // 默认 "openid profile email"；env: PB_OIDC_SCOPES
	FrontendCallback string                `mapstructure:"frontend_callback" json:"frontend_callback"` // 默认 /#/oidc/callback
}

// APITokenConfig 用户级 API Key（个人访问令牌，pb_sk_）。
// Enabled 为认证总开关（env PB_API_TOKEN_ENABLED）：false 时携带 Key 的请求一律 401。
// PerKeyQPS 为单 Key 独立限流（令牌桶，进程内）：0 = 不限（默认 20，burst 默认 2×QPS）。
type APITokenConfig struct {
	Enabled     bool `mapstructure:"enabled" json:"enabled"`             // 默认 true
	PerKeyQPS   int  `mapstructure:"per_key_qps" json:"per_key_qps"`     // 默认 20；显式 0 = 不限
	PerKeyBurst int  `mapstructure:"per_key_burst" json:"per_key_burst"` // 默认 0 = 2×QPS
}

// DownloadTokenConfig 取件下载令牌（时间窗 HMAC）。
// 启用后 /share/download 必须携带取件查询接口下发的 token（防取件码扫描直下）。
type DownloadTokenConfig struct {
	Enabled         bool `mapstructure:"enabled"`          // 默认 true
	ValiditySeconds int  `mapstructure:"validity_seconds"` // 令牌有效期，默认 1000s（对齐上游）
}

// LockoutConfig 登录/取件失败计数锁定（防爆破，非 QPS 语义）。
type LockoutConfig struct {
	Enabled       bool `mapstructure:"enabled"`        // 默认 true
	MaxAttempts   int  `mapstructure:"max_attempts"`   // 窗口内最大失败次数，默认 10
	WindowSeconds int  `mapstructure:"window_seconds"` // 计数窗口，默认 300s
	LockSeconds   int  `mapstructure:"lock_seconds"`   // 触发后锁定时长，默认 600s
}

// SSRFConfig 存储端点 SSRF 防护。
type SSRFConfig struct {
	// AllowPrivateNetworks 是否允许 s3/webdav 端点指向私网地址。
	// 默认 false（阻止内网探测）；局域网 MinIO/WebDAV（飞牛 NAS）部署需显式开启。
	AllowPrivateNetworks bool `mapstructure:"allow_private_networks"`
}

// RateLimitSettings 限流配置（代码内默认值见 middleware.DefaultRateLimitConfig）。
// Enabled 用指针区分"未配置"（默认开）与"显式 false"。
type RateLimitSettings struct {
	Enabled     *bool `mapstructure:"enabled"`
	GlobalQPS   int   `mapstructure:"global_qps"`
	UploadQPS   int   `mapstructure:"upload_qps"`
	DownloadQPS int   `mapstructure:"download_qps"`
	LoginQPS    int   `mapstructure:"login_qps"`
	Burst       int   `mapstructure:"burst"`
	// BlockSeconds 三态（core#152）：nil=未配置（归默认 60）、显式 0=不封禁（契约
	// 口径）、负数=非法（归默认）。裸 int 分不清「未配置」与「显式 0」⇒ 旧合并
	// 守卫 `>0` 把显式 0 静默吞掉回落 60。对齐同结构 Enabled 的指针三态做法。
	BlockSeconds *int `mapstructure:"block_seconds"`
	UseRedis     bool `mapstructure:"use_redis"` // true=Redis 分布式计数（多实例共享），Redis 不可用自动回退内存
}

// CORSConfig 跨域配置。
//
// 安全说明：当 AllowCredentials=true 时，AllowOrigins 不可为 "*"（浏览器规范），
// 必须显式列出可信来源。若 AllowOrigins 为空且 AllowCredentials=true，
// 中间件会退化为反射 Origin（仅适合开发环境）。
type CORSConfig struct {
	AllowOrigins     []string `mapstructure:"allow_origins"`     // 可信来源列表，env: PB_CORS_ALLOW_ORIGINS（逗号分隔）
	AllowCredentials bool     `mapstructure:"allow_credentials"` // 是否允许携带凭证
	// EnableHSTS 三态（2026-10-08 加固）：nil（未配置）= 生产模式默认开/开发默认关；
	// 显式 true/false 恒以配置为准（自签证书等特殊拓扑的逃生开关）。
	// env: PB_ENABLE_HSTS
	EnableHSTS *bool `mapstructure:"enable_hsts"`
}

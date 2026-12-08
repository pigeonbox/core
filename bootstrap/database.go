package bootstrap

// 职责：数据库初始化与默认管理员——InitDatabase、CreateDefaultAdmin、
// restoreRuntimeStorage（DB 持久化存储配置恢复）。

import (
	"context"
	"errors"
	"fmt"
	"html"
	"log"
	"os"
	"strings"
	"time"

	"go.uber.org/zap"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"

	configApp "github.com/pigeonbox/core/app/config"
	"github.com/pigeonbox/core/conf"
	"github.com/pigeonbox/core/pkg/logger"
	"github.com/pigeonbox/core/pkg/middleware"
	"github.com/pigeonbox/core/pkg/utils"
	"github.com/pigeonbox/core/repo/db"
	"github.com/pigeonbox/core/repo/db/model"
)

// InitDatabase 初始化数据库。
//
// 迁移策略（按配置）：
//   - database.migrate=true：先执行版本化迁移(migrations/*.sql)，适合生产/需要版本控制
//   - database.auto_migrate（默认 true）：GORM AutoMigrate，开发友好、自动补表/列
//   - 两者可共存：版本化迁移建表后，AutoMigrate 兜底补充新字段
func InitDatabase(config *conf.DatabaseConfig) (*gorm.DB, error) {
	// 创建数据目录
	if config.Driver == "sqlite" {
		dbPath := config.DBName
		if dbPath != ":memory:" {
			log.Printf("SQLite database path: %s", dbPath)
		}
	}

	// 初始化数据库连接（db.Init 内部会执行 AutoMigrate 兜底）
	err := db.Init(config)
	if err != nil {
		return nil, fmt.Errorf("failed to connect database: %w", err)
	}

	database := db.GetDB()

	// 版本化迁移（企业级，可选）
	if config.Migrate {
		log.Println("Running versioned database migrations...")
		migrator, err := db.NewMigrator(database, config.Driver)
		if err != nil {
			return nil, fmt.Errorf("failed to create migrator: %w", err)
		}
		applied, err := migrator.Up()
		if err != nil {
			return nil, fmt.Errorf("versioned migration failed: %w", err)
		}
		if len(applied) > 0 {
			log.Printf("Applied %d migration(s): %v", len(applied), applied)
		} else {
			log.Println("No new migrations to apply (already up to date)")
		}
		// AutoMigrate 兜底：补充 baseline 未覆盖的表（如 file_previews/notifies）
		if err := database.AutoMigrate(
			&model.FilePreview{},
			&model.Notify{},
		); err != nil {
			logger.Error("AutoMigrate fallback for previews failed", zap.Error(err))
		}
	}

	log.Println("Database initialized successfully")
	return database, nil
}

// CreateDefaultAdmin 创建默认管理员。
//
// 密码来源（优先级）：PB_ADMIN_PASSWORD 环境变量 > 默认 admin123。
// 密码用 bcrypt 现场哈希（此前硬编码的哈希与 admin123 不匹配，导致管理员无法登录）。
// 生产模式（app.production 或 server.mode=release）下若未注入 PB_ADMIN_PASSWORD
// 且库中无管理员，返回 ErrInsecureDefaultAdmin 由调用方终止启动——已知弱口令
// 不允许上线（2026-10-08 审计：此前仅 Warn，与 JWT secret 的全环境 fail-fast 不对称）。
// 仅在"即将创建"时校验：库中已有 admin 的存量部署升级不受影响（每次启动都查会
// 打断未配 env 的老部署）。cfg 允许 nil（视为非生产，保持旧行为）。
func CreateDefaultAdmin(database *gorm.DB, cfg *conf.AppConfiguration) error {
	var count int64
	database.Model(&model.User{}).Where("role = ?", "admin").Count(&count)

	if count > 0 {
		log.Println("Admin user already exists")
		return nil
	}

	// 密码：env 注入优先，否则非生产默认 admin123。
	// core#259：显式传入 PB_ADMIN_PASSWORD 时必须过统一口令策略（与 /setup、注册、改密、重置同源），
	// 防止生产模式通过 PB_ADMIN_PASSWORD=a 或 PB_ADMIN_PASSWORD=admin123 绕过默认口令门禁。
	password := os.Getenv("PB_ADMIN_PASSWORD")
	if password == "" {
		if cfg != nil && cfg.IsProduction() {
			return fmt.Errorf("%w: set PB_ADMIN_PASSWORD env to a strong password, or set PB_DISABLE_DEFAULT_ADMIN=true to configure via the /setup wizard (known credentials admin/admin123 must not ship in production)", ErrInsecureDefaultAdmin)
		}
		password = "admin123"
	} else {
		if err := utils.ValidatePassword(password, "admin"); err != nil {
			return fmt.Errorf("%w: invalid PB_ADMIN_PASSWORD (%v)", ErrInsecureDefaultAdmin, err)
		}
	}

	// 现场生成 bcrypt 哈希（避免硬编码哈希与明文不一致）
	hashed, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return fmt.Errorf("failed to hash admin password: %w", err)
	}

	admin := &model.User{
		Username:     "admin",
		Email:        "admin@pigeonbox.local",
		PasswordHash: string(hashed),
		Nickname:     "Administrator",
		Role:         "admin",
		Status:       "active",
	}

	if err := database.Create(admin).Error; err != nil {
		return fmt.Errorf("failed to create admin user: %w", err)
	}

	if os.Getenv("PB_ADMIN_PASSWORD") == "" {
		logger.Warn("Default admin created with default password 'admin123' — change it immediately in production (set PB_ADMIN_PASSWORD for a custom one)")
	} else {
		logger.Info("Default admin created with password from PB_ADMIN_PASSWORD")
	}
	return nil
}

const legacyTextUnescapeMigrationName = "unescape_legacy_text_shares_v1"

// unescapeLegacyTextShare 判定单条文本是否为旧版 html.EscapeString 转义落库的文本并做一次反转义（core#258）。
//
// 数学判据：
//   - 旧版 html.EscapeString 输出绝不可能包含未转义的 `< > " '`；若原文含任意裸字符，
//     说明该行经 MCP 或新版原文入库，原样跳过；
//   - 旧版仅将 `< > & " '` 转为 `&lt; &gt; &amp; &#34; &#39;`（若用户原输入字面量 `&lt;`，
//     旧版落库为 `&amp;lt;`，做一次 UnescapeString 恰好还原回 `&lt;`，不会解成 `<`）。
func unescapeLegacyTextShare(s string) (string, bool) {
	if s == "" || strings.ContainsAny(s, `<>"'`) {
		return s, false
	}
	if !strings.Contains(s, "&lt;") &&
		!strings.Contains(s, "&gt;") &&
		!strings.Contains(s, "&amp;") &&
		!strings.Contains(s, "&#34;") &&
		!strings.Contains(s, "&#39;") {
		return s, false
	}
	out := html.UnescapeString(s)
	return out, out != s
}

// MigrateUnescapeLegacyTextShares 一次性幂等迁移：恢复旧版入库前被 html.EscapeString
// 转义的存量文本分享（core#258）。通过 pb_data_migrations 表确保全生命周期只跑一次，
// 避免二次运行误伤本身包含字面量实体（如 `&lt;`）的文本。
func MigrateUnescapeLegacyTextShares(database *gorm.DB) error {
	if database == nil {
		return nil
	}
	if err := database.Exec(`CREATE TABLE IF NOT EXISTS pb_data_migrations (
		name VARCHAR(128) PRIMARY KEY,
		applied_at TIMESTAMP NOT NULL
	)`).Error; err != nil {
		return fmt.Errorf("create pb_data_migrations: %w", err)
	}

	var applied int64
	if err := database.Raw("SELECT COUNT(1) FROM pb_data_migrations WHERE name = ?", legacyTextUnescapeMigrationName).Scan(&applied).Error; err != nil {
		return fmt.Errorf("check migration %s: %w", legacyTextUnescapeMigrationName, err)
	}
	if applied > 0 {
		return nil
	}

	return database.Transaction(func(tx *gorm.DB) error {
		var rows []model.FileCode
		if err := tx.Unscoped().
			Select("id", "text").
			Where("file_path = '' AND uuid_file_name = '' AND encrypted = ? AND text <> ''", false).
			Find(&rows).Error; err != nil {
			return fmt.Errorf("query legacy text shares: %w", err)
		}
		updated := 0
		for _, r := range rows {
			if next, ok := unescapeLegacyTextShare(r.Text); ok {
				if err := tx.Unscoped().Model(&model.FileCode{}).Where("id = ?", r.ID).Update("text", next).Error; err != nil {
					return fmt.Errorf("unescape text share id=%d: %w", r.ID, err)
				}
				updated++
			}
		}
		if err := tx.Exec("INSERT INTO pb_data_migrations (name, applied_at) VALUES (?, ?)", legacyTextUnescapeMigrationName, time.Now()).Error; err != nil {
			return fmt.Errorf("record migration %s: %w", legacyTextUnescapeMigrationName, err)
		}
		if updated > 0 {
			logger.Info("Migrated legacy HTML-escaped text shares to raw text", zap.Int("updated", updated))
		}
		return nil
	})
}

// EnvAdminPasswordResetFile 一次性「管理员口令原地重置」文件路径的环境变量名。
//
// 平台层（fnOS/QNAP 向导）投递：把新口令写进该文件，core 启动时消费。
// 平台层**不碰数据库**（此前是删 admin 行 ⇒ user id 变化 ⇒ 名下数据成孤儿）。
const EnvAdminPasswordResetFile = "PB_ADMIN_PASSWORD_RESET_FILE"

// ApplyPendingAdminPasswordReset 原地重置管理员口令（2026-11-04，fnos#182）。
//
// 背景：平台层此前的「重置管理员口令」= 删 users 表 admin 行 + core 启动时按
// PB_ADMIN_PASSWORD 重建 ⇒ admin 的 **user id 变化** ⇒ 名下 file_codes /
// user_api_keys 全部成孤儿（真机 88 份分享 + 3 把 Key）。
//
// ⇒ 口令哈希与「改密」语义归 core（bcrypt 唯一真相源）：平台层只投递新口令
// （一次性文件），core **原地**改哈希 ⇒
//
//	① admin 的 user id 不变 ⇒ 名下分享/Key 归属不变（不再孤儿化）；
//	② 旧 API Key 继续有效（API Key 鉴权不校验会话纪元，见 pkg/middleware/apikey.go）；
//	③ 旧 JWT 失效（会话纪元 +1，与 app/user.ChangePassword 同口径）。
//
// 一次性语义：消费后即删除该文件 ⇒ 不会把用户后来在管理台改的口令反复冲掉。
// 文件内容 = 新口令明文（末尾换行会被裁掉；空口令拒绝执行——否则管理员被锁在门外）。
//
// 无待处理文件 ⇒ 直接返回（正常启动路径）。
func ApplyPendingAdminPasswordReset(database *gorm.DB) error {
	if database == nil {
		return nil
	}
	path := strings.TrimSpace(os.Getenv(EnvAdminPasswordResetFile))
	if path == "" {
		return nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil // 没有待处理的重置 ⇒ 正常路径
		}
		return fmt.Errorf("read admin password reset file %s: %w", path, err)
	}
	password := strings.TrimRight(string(raw), "\r\n")
	if password == "" {
		return fmt.Errorf("admin password reset file %s is empty (refusing to lock the admin out)", path)
	}

	// 目标账号：优先 username='admin'（平台层重置的对象）；否则取最早的管理员。
	var admin model.User
	if err := database.Where("username = ?", "admin").First(&admin).Error; err != nil {
		if !errors.Is(err, gorm.ErrRecordNotFound) {
			return fmt.Errorf("query admin user: %w", err)
		}
		if err := database.Where("role = ?", "admin").Order("id ASC").First(&admin).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				// 库里还没有管理员：不凭空建号（PB_DISABLE_DEFAULT_ADMIN 的语义不许被绕过）
				// ⇒ 保留文件，等管理员被创建后自然生效。
				logger.Warn("admin password reset pending but no admin account exists; keeping the reset file",
					zap.String("file", path))
				return nil
			}
			return fmt.Errorf("query admin user: %w", err)
		}
	}

	hashed, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return fmt.Errorf("hash admin password: %w", err)
	}
	// 原地更新：只改 password_hash + 会话纪元，**不动 id**（id 不变 ⇒ 名下数据不孤儿）
	res := database.Model(&model.User{}).Where("id = ?", admin.ID).Updates(map[string]interface{}{
		"password_hash": string(hashed),
		"session_epoch": gorm.Expr("session_epoch + 1"),
	})
	if res.Error != nil {
		return fmt.Errorf("update admin password: %w", res.Error)
	}
	if res.RowsAffected == 0 {
		return fmt.Errorf("admin password reset matched no row (user id %d)", admin.ID)
	}

	// 消费一次性文件（删不掉只告警：下次启动会重复应用同一口令 ⇒ 幂等，纪元再 +1）
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		logger.Warn("admin password reset applied but the reset file could not be removed",
			zap.String("file", path), zap.Error(err))
	}
	middleware.InvalidateIdentity(admin.ID)
	logger.Info("admin password reset applied in place (user id preserved)",
		zap.Uint("user_id", admin.ID))
	return nil
}

// restoreRuntimeStorage 启动时把 system_configs.runtime_storage 恢复进全局配置。
// 优先级：env（PB_STORAGE_TYPE/PB_STORAGE_PATH）> DB（管理端在线修改的意图，
// 晚于 yaml）> yaml。DB 无记录时不动 conf（yaml/env 生效）。
// 2026-10-15 起 env>DB 已推广为全部托管段统一规则（见 env_reapply.go）。
// 返回值：换指针之后的**新快照**（调用方据此读生效值；nil = 未应用）。
func restoreRuntimeStorage() *conf.AppConfiguration {
	rs := configApp.Default().LoadRuntimeStorage(context.Background()) // DB 已于 InitDatabase 就绪
	if rs == nil {
		return nil
	}
	// ⚠️ **copy-on-write**（2026-10-31 更正）：本函数此前**原地改写**全局配置
	// 的 Storage 段（13 处字段赋值）。
	//
	// 它不只在启动时跑——applyPropagatedConfig()（**多副本配置广播**，运行期）
	// 也会调它 ⇒ 管理员在另一副本改存储配置时，本副本会**原地改写**全局快照
	// ⇒ 与 45 处无锁读取点并发 ⇒ **撕裂读**（读到「Type=s3 但 S3 还是旧值」）。
	//
	// 注意 `type Config = conf.AppConfiguration`（类型别名）⇒ bootstrap.config
	// 与 conf 包的全局快照读取指向**同一个对象**。
	//
	// 现在整段替换 + 原子换指针：读者要么看到完整旧快照、要么看到完整新快照。
	applied := conf.UpdateGlobalConfig(func(next *conf.AppConfiguration) {
		if rs.Type != "" {
			next.Storage.Type = rs.Type
		}
		if rs.StoragePath != "" {
			next.Storage.StoragePath = rs.StoragePath
		}
		if rs.S3 != nil {
			next.Storage.S3 = rs.S3
		}
		if rs.WebDAV != nil {
			next.Storage.WebDAV = rs.WebDAV
		}
		// 全段恢复（历史代码只回填 Type/StoragePath/S3/WebDAV，新类型段丢失会导致
		// 重启后构建失败 → 静默降级 local，与管理端已切换的状态不一致）
		if rs.FTP != nil {
			next.Storage.FTP = rs.FTP
		}
		if rs.SFTP != nil {
			next.Storage.SFTP = rs.SFTP
		}
		if rs.AzureBlob != nil {
			next.Storage.AzureBlob = rs.AzureBlob
		}
		if rs.HDFS != nil {
			next.Storage.HDFS = rs.HDFS
		}
		if rs.OneDrive != nil {
			next.Storage.OneDrive = rs.OneDrive
		}
		if rs.OSS != nil {
			next.Storage.OSS = rs.OSS
		}
		if rs.COS != nil {
			next.Storage.COS = rs.COS
		}
		if rs.BOS != nil {
			next.Storage.BOS = rs.BOS
		}
		if rs.KS3 != nil {
			next.Storage.KS3 = rs.KS3
		}
		if rs.OBS != nil {
			next.Storage.OBS = rs.OBS
		}
		// env 优先级最高：显式注入的环境变量覆盖 DB 恢复值
		if v := os.Getenv("PB_STORAGE_TYPE"); v != "" {
			next.Storage.Type = v
		}
		if v := os.Getenv("PB_STORAGE_PATH"); v != "" {
			next.Storage.StoragePath = v
		}
	})
	// 读**换指针之后**的生效快照（不是 config 这个旧对象——它已被 COW 换掉）
	if applied != nil {
		log.Println("runtime storage config restored from database, type =", applied.Storage.Type)
	}
	return applied
}

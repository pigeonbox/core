package db

import (
	"fmt"
	"io"
	"log"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/glebarez/sqlite"
	"github.com/oekit/gormx"
	"github.com/oekit/gormx/postgresdrv"
	"github.com/pigeonbox/core/conf"
	"github.com/pigeonbox/core/repo/db/model"
	"go.uber.org/zap"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// DB 全局数据库实例——**装配层显式句柄**（dao 去全局化终态）：
// dao 与 app/ 一律构造注入 *gorm.DB，不读全局；本句柄仅供 bootstrap 初始化
// 结果出口（identity loader/定时任务/库式下游 fnos·qnap SSO 显式取用）。
var DB *gorm.DB

// newGormLogger 构造安全的 GORM 日志器（core#257）：
//   - 默认 Warn 级别（不在 stdout 倾泻正常 SQL）；仅当显式开启 database.log_sql 或
//     PB_LOG_SQL=true 时升至 Info 便于排障；
//   - 无论何种级别一律启用 ParameterizedQueries=true，禁止把分享正文、TOTP 密钥、
//     bcrypt 哈希、SMTP/OIDC/存储凭据等参数值内插进日志；
//   - 一律开启 IgnoreRecordNotFoundError=true，消除正常查询未命中的噪声。
func newGormLogger(cfg *conf.DatabaseConfig, out io.Writer) logger.Interface {
	level := logger.Warn
	if (cfg != nil && cfg.LogSQL) || strings.EqualFold(strings.TrimSpace(os.Getenv("PB_LOG_SQL")), "true") {
		level = logger.Info
	}
	if out == nil {
		out = os.Stdout
	}
	return logger.New(
		log.New(out, "\r\n", log.LstdFlags),
		logger.Config{
			SlowThreshold:             200 * time.Millisecond,
			LogLevel:                  level,
			IgnoreRecordNotFoundError: true,
			ParameterizedQueries:      true,
			Colorful:                  false,
		},
	)
}

// quotePGConnValue 按 PostgreSQL libpq keyword/value 规范转义连接串值（core#268）：
// 单引号包裹，反斜杠与单引号前加反斜杠转义，安全承载含空格/反斜杠/引号/中文的密码。
func quotePGConnValue(v string) string {
	escaped := strings.ReplaceAll(v, `\`, `\\`)
	escaped = strings.ReplaceAll(escaped, `'`, `\'`)
	return "'" + escaped + "'"
}

// validPGSSLModes PostgreSQL libpq 支持的 sslmode 合法取值白名单。
var validPGSSLModes = map[string]bool{
	"disable":     true,
	"allow":       true,
	"prefer":      true,
	"require":     true,
	"verify-ca":   true,
	"verify-full": true,
}

// buildPostgresDSN 构造安全转义且支持 sslmode 的 PostgreSQL DSN（core#268）。
func buildPostgresDSN(cfg *conf.DatabaseConfig) (string, error) {
	sslMode := strings.ToLower(strings.TrimSpace(cfg.SSLMode))
	if sslMode == "" {
		sslMode = "disable"
	}
	if !validPGSSLModes[sslMode] {
		return "", fmt.Errorf("invalid postgres sslmode %q (allowed: disable, allow, prefer, require, verify-ca, verify-full)", cfg.SSLMode)
	}
	return fmt.Sprintf("host=%s port=%d user=%s password=%s dbname=%s sslmode=%s",
		quotePGConnValue(cfg.Host),
		cfg.Port,
		quotePGConnValue(cfg.User),
		quotePGConnValue(cfg.Password),
		quotePGConnValue(cfg.DBName),
		quotePGConnValue(sslMode),
	), nil
}

// buildMySQLDSN 构造安全编码 query 参数且支持 IPv6 / tls 选项的 MySQL DSN（core#268）。
func buildMySQLDSN(cfg *conf.DatabaseConfig) string {
	q := url.Values{}
	q.Set("charset", "utf8mb4")
	q.Set("parseTime", "True")
	q.Set("loc", "Local")
	if tlsVal := strings.TrimSpace(cfg.TLS); tlsVal != "" {
		q.Set("tls", tlsVal)
	}
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	return fmt.Sprintf("%s:%s@tcp(%s)/%s?%s",
		cfg.User, cfg.Password, addr, cfg.DBName, q.Encode())
}

func Init(cfg *conf.DatabaseConfig) error {
	var (
		db  *gorm.DB
		err error
	)

	gormConfig := &gorm.Config{
		Logger: newGormLogger(cfg, os.Stdout),
	}
	const (
		poolMaxOpen     = 100
		poolMaxIdle     = 10
		poolConnMaxLife = time.Hour
	)

	switch cfg.Driver {
	case "mysql":
		db, err = gormx.OpenMySQLDSN(buildMySQLDSN(cfg),
			gormx.WithGormOptions(gormConfig),
			gormx.WithConnectionPool(poolMaxOpen, poolMaxIdle, poolConnMaxLife))
	case "postgres":
		dsn, dsnErr := buildPostgresDSN(cfg)
		if dsnErr != nil {
			return dsnErr
		}
		db, err = postgresdrv.Open(dsn,
			gormx.WithGormOptions(gormConfig),
			gormx.WithConnectionPool(poolMaxOpen, poolMaxIdle, poolConnMaxLife))
	case "sqlite":
		db, err = gorm.Open(sqlite.Open(cfg.DBName), gormConfig)
	default:
		return fmt.Errorf("unsupported database driver: %s", cfg.Driver)
	}
	if err != nil {
		return fmt.Errorf("failed to connect database: %w", err)
	}
	DB = db

	// 自动迁移数据库表（core#264）：真正读取 cfg.AutoMigrate（viper 默认 true，
	// deployment.mode=public 或显式配置 database.auto_migrate=false 时跳过）；
	// 启用版本化迁移（cfg.Migrate=true）时同样跳过，由 bootstrap 接管避免与 baseline 冲突。
	if cfg.Migrate {
		zap.L().Info("Database connected (auto_migrate skipped, versioned migration will run)", zap.String("driver", cfg.Driver))
		return nil
	}
	if !cfg.AutoMigrate {
		zap.L().Info("Database connected (auto_migrate disabled)", zap.String("driver", cfg.Driver))
		return nil
	}
	if err := autoMigrate(); err != nil {
		return fmt.Errorf("failed to auto migrate: %w", err)
	}

	zap.L().Info("Database connected successfully", zap.String("driver", cfg.Driver))
	return nil
}

func Close() error {
	if DB != nil {
		sqlDB, err := DB.DB()
		if err != nil {
			return err
		}
		return sqlDB.Close()
	}
	return nil
}

// dbMu 保护全局 DB 指针的读写（生产启动写一次；测试逐用例替换 + 异步
// goroutine（取件通知等 fire-and-forget）并发读，-race 下曾报数据竞争）
var dbMu sync.RWMutex

func GetDB() *gorm.DB {
	dbMu.RLock()
	defer dbMu.RUnlock()
	return DB
}

func SetDatabaseInstance(db *gorm.DB) {
	dbMu.Lock()
	DB = db
	dbMu.Unlock()
}

// autoMigrate 自动迁移数据库表
//
// ⚠️ 清单**不在这里手写** ⇒ 统一取自 `model.AutoMigrateModels()`
// （`repo/db/model/registry.go` = 全部领域模型的**单一真相源**）。
//
// 为什么挪走：此前这里是一份**手写清单**，与模型定义文件**两处漂移**，
// 漂移的后果是**静默**的——漏登记 ⇒ 升级路径的老库上那张表永远缺失
// （v0.11.1 实录：漏登 FilePreview ⇒ 所有升级库预览域整体 404）。
// 而「换库」（SQLite→PG/MySQL）要**逐表**搬数据 ⇒ 漏一张表 = 那张表的数据
// 在换库后**静默丢失** ⇒ 两处漂移的风险从「功能缺失」升级为「数据丢失」。
//
// ⇒ 清单收敛到一处，且由 `model/registry_guard_test.go` 的 AST 守卫
// **强制**它与模型定义一致（新增模型没登记 ⇒ 提交即红）。
func autoMigrate() error {
	return DB.AutoMigrate(model.AutoMigrateModels()...)
}

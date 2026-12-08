package db

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"github.com/glebarez/sqlite"
	"github.com/pigeonbox/core/conf"
	"github.com/pigeonbox/core/repo/db/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

// TestGormLogger_NoSensitiveValuesInLogs core#257：
// 默认模式不倾泻正常 SQL，且即使开启 PB_LOG_SQL=true 也强制 ParameterizedQueries=true，
// 分享正文、TOTP 密钥、bcrypt 哈希、系统配置凭据永不以明文进日志，record not found 不刷噪声。
func TestGormLogger_NoSensitiveValuesInLogs(t *testing.T) {
	totpFixture := "totp-fixture-" + strings.Repeat("A", 16)
	runScenario := func(t *testing.T, logSQL bool) string {
		t.Helper()
		t.Setenv("PB_LOG_SQL", "")
		var buf bytes.Buffer
		cfg := &conf.DatabaseConfig{Driver: "sqlite", DBName: ":memory:", LogSQL: logSQL}
		gdb, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{
			Logger: newGormLogger(cfg, &buf),
		})
		require.NoError(t, err)
		require.NoError(t, gdb.AutoMigrate(&model.User{}, &model.FileCode{}, &model.SystemConfigRecord{}))

		// 1. 文本分享正文
		require.NoError(t, gdb.Create(&model.FileCode{
			Code: "TXT00001",
			Text: "TOP-SECRET-SHARE-BODY-987654",
		}).Error)
		// 2. 用户密码哈希与 TOTP 密钥
		require.NoError(t, gdb.Create(&model.User{
			Username:     "admin_audit",
			Email:        "audit@example.com",
			PasswordHash: "$2a$10$aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			TotpSecret:   totpFixture,
			TotpEnabled:  true,
		}).Error)
		// 3. 系统配置凭据
		require.NoError(t, gdb.Create(&model.SystemConfigRecord{
			Data: `{"notify":{"smtp":{"password":"smtp-test-fixture-value"}}}`,
		}).Error)
		// 4. 正常未命中查询（不应输出 record not found）
		var missing model.FileCode
		_ = gdb.Where("code = ?", "NOTEXIST").First(&missing).Error

		return buf.String()
	}

	t.Run("default_release_no_secret_and_no_notfound_noise", func(t *testing.T) {
		out := runScenario(t, false)
		for _, leak := range []string{
			"TOP-SECRET-SHARE-BODY-987654",
			totpFixture,
			"$2a$10$",
			"smtp-test-fixture-value",
			"record not found",
		} {
			assert.NotContains(t, out, leak)
		}
	})

	t.Run("explicit_log_sql_shows_sql_without_parameter_values", func(t *testing.T) {
		out := runScenario(t, true)
		assert.Contains(t, out, "INSERT INTO")
		for _, leak := range []string{
			"TOP-SECRET-SHARE-BODY-987654",
			totpFixture,
			"$2a$10$",
			"smtp-test-fixture-value",
			"record not found",
		} {
			assert.NotContains(t, out, leak, "开启 PB_LOG_SQL 时也必须 ParameterizedQueries=true 不打印明文参数")
		}
	})
}

// TestInit_RespectsAutoMigrateFlag core#264：
// database.auto_migrate=false（如 deployment.mode=public）时不得执行 AutoMigrate DDL。
func TestInit_RespectsAutoMigrateFlag(t *testing.T) {
	origDB := GetDB()
	t.Cleanup(func() { SetDatabaseInstance(origDB) })

	dbFile := t.TempDir() + "/public.db"
	require.NoError(t, Init(&conf.DatabaseConfig{
		Driver:      "sqlite",
		DBName:      dbFile,
		AutoMigrate: false,
		Migrate:     false,
	}))
	t.Cleanup(func() { _ = Close() })

	var tables []string
	require.NoError(t, GetDB().Raw("SELECT name FROM sqlite_master WHERE type='table'").Scan(&tables).Error)
	assert.Empty(t, tables, "auto_migrate=false 时不应创建任何表")

	// 对照：auto_migrate=true 正常建表
	require.NoError(t, Close())
	require.NoError(t, Init(&conf.DatabaseConfig{
		Driver:      "sqlite",
		DBName:      dbFile,
		AutoMigrate: true,
		Migrate:     false,
	}))
	require.NoError(t, GetDB().Raw("SELECT name FROM sqlite_master WHERE type='table'").Scan(&tables).Error)
	assert.NotEmpty(t, tables, "auto_migrate=true 应正常执行建表")
}

// TestBuildPostgresAndMySQLDSN core#268：
// 密码含空格/反斜杠/单引号/#/中文时正确转义，sslmode 与 MySQL tls 生效且拒绝非法 sslmode。
func TestBuildPostgresAndMySQLDSN(t *testing.T) {
	t.Run("postgres_special_chars_and_sslmode", func(t *testing.T) {
		dsn, err := buildPostgresDSN(&conf.DatabaseConfig{
			Host:     "pg.internal",
			Port:     5432,
			User:     "pb_user",
			Password: `p\a ss'w#ord中文`,
			DBName:   "pigeonbox",
			SSLMode:  "verify-full",
		})
		require.NoError(t, err)
		assert.Contains(t, dsn, `password='p\\a ss\'w#ord中文'`)
		assert.Contains(t, dsn, `sslmode='verify-full'`)
	})

	t.Run("postgres_invalid_sslmode_rejected", func(t *testing.T) {
		_, err := buildPostgresDSN(&conf.DatabaseConfig{
			Host: "localhost", Port: 5432, User: "u", Password: "p", DBName: "d",
			SSLMode: "bogus",
		})
		require.Error(t, err)
	})

	t.Run("mysql_tls_and_ipv6", func(t *testing.T) {
		dsn := buildMySQLDSN(&conf.DatabaseConfig{
			Host:     "::1",
			Port:     3306,
			User:     "pb",
			Password: `p\a ss#中文`,
			DBName:   "pigeonbox",
			TLS:      "true",
		})
		assert.Contains(t, dsn, "@tcp([::1]:3306)/pigeonbox?")
		assert.Contains(t, dsn, "tls=true")
	})
}

// TestAdaptMigrationsForPostgres core#268：
// 全部内嵌迁移文件经 postgres 方言翻译后，不得残留 SQLite 专属语法。
func TestAdaptMigrationsForPostgres(t *testing.T) {
	files, err := discoverUpMigrations()
	require.NoError(t, err)
	require.NotEmpty(t, files)

	for _, f := range files {
		raw, rerr := migrationsFS.ReadFile(f.path)
		require.NoError(t, rerr)
		for _, stmt := range splitSQLStatements(string(raw)) {
			stmt = strings.TrimSpace(stmt)
			if stmt == "" {
				continue
			}
			pg := adaptStatementForDialect(stmt, "postgres")
			assert.NotContains(t, strings.ToUpper(pg), "AUTOINCREMENT", "file %s", f.name)
			assert.NotContains(t, pg, "`", "file %s", f.name)
			assert.NotContains(t, strings.ToLower(pg), "datetime", "file %s", f.name)
			assert.NotContains(t, pg, `DEFAULT "`, "file %s", f.name)
		}
	}
	_ = os.DevNull
}

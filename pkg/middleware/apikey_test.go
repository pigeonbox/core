package middleware

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/cloudwego/hertz/pkg/app"
	"github.com/cloudwego/hertz/pkg/app/server"
	"github.com/cloudwego/hertz/pkg/common/ut"
	"github.com/glebarez/sqlite"
	"github.com/oekit/concurrency/async"
	"github.com/oekit/concurrency/ratelimit"
	"github.com/pigeonbox/core/conf"
	"github.com/pigeonbox/core/pkg/auth"
	"github.com/pigeonbox/core/repo/db/dao"
	"github.com/pigeonbox/core/repo/db/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/time/rate"
	"gorm.io/gorm"

	"github.com/oekit/pkg/encoding"
)

// =====================================================================
// API Key 中间件单测。
// sqlite :memory: 多连接各见独立库，必须钉死单连接（upload-governance 教训）。
// =====================================================================

// daoAPIKeyStore 测试桥：持久化能力接 dao（生产由 bootstrap 注入同形实现）。
type daoAPIKeyStore struct{ gormDB *gorm.DB }

func (s daoAPIKeyStore) FindActiveByHash(ctx context.Context, hash string) (*APIKeyPrincipal, error) {
	key, err := dao.NewUserAPIKeyRepository(s.gormDB).GetActiveByHash(ctx, hash)
	if err != nil {
		return nil, err
	}
	user, err := dao.NewUserRepository(s.gormDB).GetByID(ctx, key.UserID)
	if err != nil || user.Status != "active" {
		// 封禁/停用用户的 Key 视为无效 Key（同生产桥语义）
		return nil, errInvalidAPIKey
	}
	return &APIKeyPrincipal{
		KeyID:    key.ID,
		UserID:   user.ID,
		Username: user.Username,
		Role:     user.Role,
		Scopes:   key.ScopesList(), // 与生产桥同形：空 = 全量
	}, nil
}

func (s daoAPIKeyStore) TouchLastUsed(ctx context.Context, keyID uint, ip string) error {
	return dao.NewUserAPIKeyRepository(s.gormDB).TouchLastUsed(ctx, keyID, ip)
}

func newAPIKeyTestEnv(t *testing.T) *gorm.DB {
	t.Helper()
	g, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	require.NoError(t, g.AutoMigrate(&model.User{}, &model.UserAPIKey{}))
	sqlDB, err := g.DB()
	require.NoError(t, err)
	sqlDB.SetMaxOpenConns(1)
	SetAPIKeyStore(daoAPIKeyStore{gormDB: g})
	t.Cleanup(func() { SetAPIKeyStore(nil) })
	// 重置全局锁定器为纯内存实例 + 清空触碰节流/单Key限流表，测试间隔离（同包直取）
	InitDefaultLockout(nil)
	t.Cleanup(func() { InitDefaultLockout(nil) })
	touchThrottle = newTouchThrottle()
	perKeyLimiters = newPerKeyLimiters()
	return g
}

func newFixtureUser(t *testing.T, g *gorm.DB, status string) *model.User {
	t.Helper()
	u := &model.User{
		Username:     fmt.Sprintf("u_%d", time.Now().UnixNano()),
		Email:        fmt.Sprintf("u_%d@test.local", time.Now().UnixNano()),
		PasswordHash: "x",
		Status:       status,
		Role:         "user",
	}
	require.NoError(t, dao.NewUserRepository(g).Create(context.Background(), u))
	return u
}

func newFixtureKey(t *testing.T, g *gorm.DB, userID uint, mutate func(*model.UserAPIKey)) (string, *model.UserAPIKey) {
	t.Helper()
	plain := apiKeyPlainPrefix + fmt.Sprintf("%032x", time.Now().UnixNano())
	rec := &model.UserAPIKey{UserID: userID, Name: "test", Prefix: plain[:12], KeyHash: encoding.Sha256(plain)}
	if mutate != nil {
		mutate(rec)
	}
	require.NoError(t, dao.NewUserAPIKeyRepository(g).Create(context.Background(), rec))
	return plain, rec
}

// performProbe 起 hertz 测试引擎挂中间件链，返回 (状态码, 响应体, 注入的身份, handler 收到的 ctx)。
func performProbe(t *testing.T, mws []app.HandlerFunc, url string, headers ...ut.Header) (int, string, map[string]interface{}, context.Context) {
	t.Helper()
	h := server.New(server.WithHostPorts("127.0.0.1:0"))
	var captured context.Context
	var identity map[string]interface{}
	handler := func(ctx context.Context, c *app.RequestContext) {
		captured = ctx
		identity = map[string]interface{}{}
		for _, k := range []string{"user_id", "username", "role", "api_key_id", "auth_type"} {
			if v, ok := c.Get(k); ok {
				identity[k] = v
			}
		}
		c.JSON(http.StatusOK, map[string]string{"ok": "1"})
	}
	args := append([]app.HandlerFunc{}, mws...)
	args = append(args, handler)
	h.GET("/probe", args...)
	w := ut.PerformRequest(h.Engine, "GET", url, nil, headers...)
	return w.Code, w.Body.String(), identity, captured
}

func hdr(k, v string) ut.Header { return ut.Header{Key: k, Value: v} }

// --- 提取规则 ---

func TestOptionalAPIKey_NoKey_Anonymous(t *testing.T) {
	g := newAPIKeyTestEnv(t)
	u := newFixtureUser(t, g, "active")
	newFixtureKey(t, g, u.ID, nil)
	code, body, identity, _ := performProbe(t, []app.HandlerFunc{OptionalAPIKey()}, "/probe")
	assert.Equal(t, 200, code, body)
	assert.Empty(t, identity, "未携带 Key 必须匿名放行，不注入身份")
}

func TestOptionalAPIKey_QueryParamIgnored(t *testing.T) {
	g := newAPIKeyTestEnv(t)
	u := newFixtureUser(t, g, "active")
	plain, _ := newFixtureKey(t, g, u.ID, nil)
	// query 传 Key 必须被无视（防日志/Referer 泄露），按匿名处理
	code, body, identity, _ := performProbe(t, []app.HandlerFunc{OptionalAPIKey()}, "/probe?api_key="+plain)
	assert.Equal(t, 200, code, body)
	assert.Empty(t, identity)
}

func TestOptionalAPIKey_ValidKey_InjectsIdentity(t *testing.T) {
	g := newAPIKeyTestEnv(t)
	u := newFixtureUser(t, g, "active")
	plain, rec := newFixtureKey(t, g, u.ID, nil)

	code, body, identity, ctx := performProbe(t, []app.HandlerFunc{OptionalAPIKey()}, "/probe",
		hdr("X-API-Key", plain))
	assert.Equal(t, 200, code, body)
	assert.Equal(t, u.ID, identity["user_id"])
	assert.Equal(t, u.Username, identity["username"])
	assert.Equal(t, "user", identity["role"])
	assert.Equal(t, rec.ID, identity["api_key_id"])
	assert.Equal(t, "api_key", identity["auth_type"])
	// ctx 方言（service 层审计提取）
	gotID, ok := UserIDFromContext(ctx)
	assert.True(t, ok, "API Key 认证必须注入 ctx 身份供 service 层审计")
	assert.Equal(t, u.ID, gotID)
	// Key 粒度归因（transfer_logs 写入用）
	gotKeyID, ok := APIKeyIDFromContext(ctx)
	assert.True(t, ok, "API Key 认证必须注入 ctx Key 归因")
	assert.Equal(t, rec.ID, gotKeyID)
}

func TestOptionalAPIKey_BearerPbSkPrefix(t *testing.T) {
	g := newAPIKeyTestEnv(t)
	u := newFixtureUser(t, g, "active")
	plain, _ := newFixtureKey(t, g, u.ID, nil)
	code, body, identity, _ := performProbe(t, []app.HandlerFunc{OptionalAPIKey()}, "/probe",
		hdr("Authorization", "Bearer "+plain))
	assert.Equal(t, 200, code, body)
	assert.Equal(t, u.ID, identity["user_id"])
}

func TestOptionalAPIKey_ApiKeyScheme(t *testing.T) {
	g := newAPIKeyTestEnv(t)
	u := newFixtureUser(t, g, "active")
	plain, _ := newFixtureKey(t, g, u.ID, nil)
	code, body, identity, _ := performProbe(t, []app.HandlerFunc{OptionalAPIKey()}, "/probe",
		hdr("Authorization", "ApiKey "+plain))
	assert.Equal(t, 200, code, body)
	assert.Equal(t, u.ID, identity["user_id"])
}

// --- fail-closed：携带即校验 ---

func TestOptionalAPIKey_InvalidKey_401(t *testing.T) {
	g := newAPIKeyTestEnv(t)
	u := newFixtureUser(t, g, "active")
	newFixtureKey(t, g, u.ID, nil)
	code, body, identity, _ := performProbe(t, []app.HandlerFunc{OptionalAPIKey()}, "/probe",
		hdr("X-API-Key", apiKeyPlainPrefix+"wrongwrong"))
	assert.Equal(t, 401, code)
	assert.Empty(t, identity, "无效 Key 不得放行到 handler")
	assert.Contains(t, body, "Invalid API Key")
}

func TestOptionalAPIKey_ExpiredKey_401(t *testing.T) {
	g := newAPIKeyTestEnv(t)
	u := newFixtureUser(t, g, "active")
	plain, _ := newFixtureKey(t, g, u.ID, func(k *model.UserAPIKey) {
		past := time.Now().Add(-time.Hour)
		k.ExpiresAt = &past
	})
	code, _, _, _ := performProbe(t, []app.HandlerFunc{OptionalAPIKey()}, "/probe", hdr("X-API-Key", plain))
	assert.Equal(t, 401, code)
}

func TestOptionalAPIKey_RevokedKey_401(t *testing.T) {
	g := newAPIKeyTestEnv(t)
	u := newFixtureUser(t, g, "active")
	plain, _ := newFixtureKey(t, g, u.ID, func(k *model.UserAPIKey) { k.Revoked = true })
	code, _, _, _ := performProbe(t, []app.HandlerFunc{OptionalAPIKey()}, "/probe", hdr("X-API-Key", plain))
	assert.Equal(t, 401, code)
}

func TestOptionalAPIKey_BannedUser_401(t *testing.T) {
	g := newAPIKeyTestEnv(t)
	u := newFixtureUser(t, g, "banned")
	plain, _ := newFixtureKey(t, g, u.ID, nil)
	code, _, _, _ := performProbe(t, []app.HandlerFunc{OptionalAPIKey()}, "/probe", hdr("X-API-Key", plain))
	assert.Equal(t, 401, code, "封禁用户的 Key 必须失效")
}

// --- 总开关 ---

func TestOptionalAPIKey_DisabledSwitch_401(t *testing.T) {
	g := newAPIKeyTestEnv(t)
	conf.SetGlobalConfig(&conf.AppConfiguration{Security: conf.SecurityConfig{
		APIToken: conf.APITokenConfig{Enabled: false},
	}})
	t.Cleanup(func() { conf.SetGlobalConfig(nil) })
	u := newFixtureUser(t, g, "active")
	plain, _ := newFixtureKey(t, g, u.ID, nil)
	code, body, identity, _ := performProbe(t, []app.HandlerFunc{OptionalAPIKey()}, "/probe", hdr("X-API-Key", plain))
	assert.Equal(t, 401, code, "开关关闭后携带 Key 的请求必须 401")
	assert.Empty(t, identity)
	assert.Contains(t, body, "disabled")
}

// --- per-Key 独立限流 ---

func TestAllowPerKey_TokenBucket(t *testing.T) {
	// KeyedLimiterOf 工厂读取全局配置，测试经 conf.SetGlobalConfig 驱动
	conf.SetGlobalConfig(&conf.AppConfiguration{Security: conf.SecurityConfig{
		APIToken: conf.APITokenConfig{Enabled: true, PerKeyQPS: 1, PerKeyBurst: 1},
	}})
	t.Cleanup(func() { conf.SetGlobalConfig(nil) })
	// 假时钟确定性驱动（concurrency v0.12.0 TokenBucket WithTokenClock）。
	// 2026-12-08 起判定走 AllowWithRate（桶由本次判定现造）⇒ 注入点从「换托管
	// 实例」挪到 newPerKeyBucket（换实例已拦不住现造的桶）。
	cur := time.Now()
	clock := func() time.Time { return cur }
	origBucket := newPerKeyBucket
	newPerKeyBucket = func(qps, burst int) ratelimit.Limiter {
		return ratelimit.NewTokenBucket(rate.Limit(qps), burst, ratelimit.WithTokenClock(clock))
	}
	t.Cleanup(func() { newPerKeyBucket = origBucket })

	assert.True(t, allowPerKey(400001), "首次消耗桶内令牌")
	assert.False(t, allowPerKey(400001), "桶空即拒")
	cur = cur.Add(1100 * time.Millisecond)
	assert.True(t, allowPerKey(400001), "1s 后补充令牌")

	conf.SetGlobalConfig(&conf.AppConfiguration{Security: conf.SecurityConfig{
		APIToken: conf.APITokenConfig{Enabled: true},
	}})
	assert.True(t, allowPerKey(400002), "qps=0 视为不限")
}

// TestAllowPerKey_ConfigHotUpdateAppliesToExistingKey 配置热更对**已存在**的 Key
// 立即生效（2026-12-08 改 AllowWithRate 的回归锁）。
//
// 回退到 Allow（速率冻结在条目里）时：burst 从 1 调到 5 后既有条目仍按旧桶判，
// 后面的 5 连放行断言必红。
func TestAllowPerKey_ConfigHotUpdateAppliesToExistingKey(t *testing.T) {
	setCfg := func(qps, burst int) {
		conf.SetGlobalConfig(&conf.AppConfiguration{Security: conf.SecurityConfig{
			APIToken: conf.APITokenConfig{Enabled: true, PerKeyQPS: qps, PerKeyBurst: burst},
		}})
	}
	setCfg(1, 1)
	t.Cleanup(func() { conf.SetGlobalConfig(nil) })
	const keyID = uint(400101)

	require.True(t, allowPerKey(keyID))
	require.False(t, allowPerKey(keyID), "burst=1 已用尽")

	// 调高 burst：既有 Key 下一条请求即换新桶（旧实现要等空闲 1h 淘汰）
	setCfg(1, 5)
	for i := 0; i < 5; i++ {
		assert.True(t, allowPerKey(keyID), "burst 抬到 5 后第 %d 个应放行", i+1)
	}
	assert.False(t, allowPerKey(keyID), "新 burst 同样会用尽")

	// 调低：立即收紧（被盗 Key 的止损不再拖到空闲淘汰）
	setCfg(1, 1)
	assert.True(t, allowPerKey(keyID), "收紧后第一条按新桶放行")
	assert.False(t, allowPerKey(keyID), "收紧后第二条即拒")
}

func TestOptionalAPIKey_PerKeyRateLimit_429(t *testing.T) {
	g := newAPIKeyTestEnv(t)
	conf.SetGlobalConfig(&conf.AppConfiguration{Security: conf.SecurityConfig{
		APIToken: conf.APITokenConfig{Enabled: true, PerKeyQPS: 1, PerKeyBurst: 1},
	}})
	t.Cleanup(func() { conf.SetGlobalConfig(nil) })
	u := newFixtureUser(t, g, "active")
	plain, _ := newFixtureKey(t, g, u.ID, nil)

	code1, _, _, _ := performProbe(t, []app.HandlerFunc{OptionalAPIKey()}, "/probe", hdr("X-API-Key", plain))
	assert.Equal(t, 200, code1, "首次放行")
	code2, body2, _, _ := performProbe(t, []app.HandlerFunc{OptionalAPIKey()}, "/probe", hdr("X-API-Key", plain))
	assert.Equal(t, 429, code2, body2)
	assert.Contains(t, body2, "限流")
	// 匿名请求不受该 Key 的限流影响
	code3, _, _, _ := performProbe(t, []app.HandlerFunc{OptionalAPIKey()}, "/probe")
	assert.Equal(t, 200, code3)
}

// --- lockout 防爆破 ---

func TestOptionalAPIKey_LockoutAfterMaxFailures(t *testing.T) {
	g := newAPIKeyTestEnv(t)
	u := newFixtureUser(t, g, "active")
	plain, _ := newFixtureKey(t, g, u.ID, nil)
	bad := apiKeyPlainPrefix + "notarealkey000"
	// 默认 MaxAttempts=10：前 10 次 401，第 11 次起 429（连有效 Key 也拦）
	for i := 0; i < 10; i++ {
		code, _, _, _ := performProbe(t, []app.HandlerFunc{OptionalAPIKey()}, "/probe", hdr("X-API-Key", bad))
		assert.Equal(t, 401, code, "第 %d 次失败应仍为 401", i+1)
	}
	code, body, _, _ := performProbe(t, []app.HandlerFunc{OptionalAPIKey()}, "/probe", hdr("X-API-Key", bad))
	assert.Equal(t, 429, code, body)
	assert.Contains(t, body, "锁定")
	// 锁定期间有效 Key 也被拦（CheckLocked 前置）
	code, _, _, _ = performProbe(t, []app.HandlerFunc{OptionalAPIKey()}, "/probe", hdr("X-API-Key", plain))
	assert.Equal(t, 429, code)
}

// --- TouchLastUsed 写合并节流（ratelimit.Throttle[K]）---

// countingKeyStore 只关心 TouchLastUsed 的桩：能注入失败/panic，用来验证窗口回滚。
// FindActiveByHash 走不生效路径（本组用例直接调 touchLastUsed，不经认证链）。
type countingKeyStore struct {
	writes int
	fail   error
	boom   bool
}

func (s *countingKeyStore) FindActiveByHash(context.Context, string) (*APIKeyPrincipal, error) {
	return nil, errInvalidAPIKey
}

func (s *countingKeyStore) TouchLastUsed(context.Context, uint, string) error {
	s.writes++
	if s.boom {
		panic("touch boom")
	}
	return s.fail
}

// withFakeThrottle 用假时钟替换全局节流器与持久化桩，测试结束还原。
// 时钟可注入是换用 Throttle[K] 的直接收益：窗口边界可确定性断言，不必再造
// 令牌桶 + 拨令牌的组合动作。
func withFakeThrottle(t *testing.T, cur *time.Time, store APIKeyStore) *ratelimit.Throttle[uint] {
	t.Helper()
	origThrottle, origStore := touchThrottle, apiKeyStore
	touchThrottle = ratelimit.NewThrottle[uint](touchInterval,
		ratelimit.WithThrottleClock(func() time.Time { return *cur }),
		ratelimit.WithThrottleMaxEntries(touchMaxEntries),
	)
	apiKeyStore = store
	t.Cleanup(func() { touchThrottle, apiKeyStore = origThrottle, origStore })
	return touchThrottle
}

// 判据 1/3：窗口内合并，且抑制次数可观测。
func TestTouchLastUsed_ThrottleWindow(t *testing.T) {
	cur := time.Now()
	store := &countingKeyStore{}
	th := withFakeThrottle(t, &cur, store)
	ctx := context.Background()

	ran, err := touchLastUsed(ctx, 400003, "203.0.113.7")
	require.NoError(t, err)
	assert.True(t, ran, "首次必须写")
	assert.Equal(t, 1, store.writes)
	assert.Equal(t, uint64(0), th.Suppressed())

	ran, err = touchLastUsed(ctx, 400003, "203.0.113.7")
	require.NoError(t, err)
	assert.False(t, ran, "窗口内不得重复写")
	assert.Equal(t, 1, store.writes, "窗口内只能落库一次")
	assert.Equal(t, uint64(1), th.Suppressed(), "被合并的调用必须可观测（令牌桶给不出这一笔）")

	cur = cur.Add(touchInterval + time.Second)
	ran, err = touchLastUsed(ctx, 400003, "203.0.113.7")
	require.NoError(t, err)
	assert.True(t, ran, "超窗口再写")

	ran, _ = touchLastUsed(ctx, 400004, "203.0.113.7")
	assert.True(t, ran, "不同 Key 互不影响")
}

// 判据 2：写失败撤销窗口，下一个请求立即补写（自愈）。
func TestTouchLastUsed_WriteFailureRetriesImmediately(t *testing.T) {
	cur := time.Now()
	store := &countingKeyStore{fail: errors.New("sqlite: database is locked")}
	withFakeThrottle(t, &cur, store)
	ctx := context.Background()

	ran, err := touchLastUsed(ctx, 400005, "203.0.113.7")
	assert.True(t, ran)
	require.Error(t, err, "写失败必须如实返回给观测面")
	assert.Equal(t, 1, store.writes)

	// 旧实现（KeyedLimiterOf.Allow 先消费窗口）在这里返回 false ⇒ last_used_at
	// 整整一个窗口不更新，没有任何自愈路径。这就是本条收编的主要动机。
	ran, _ = touchLastUsed(ctx, 400005, "203.0.113.7")
	assert.True(t, ran, "写失败要撤销窗口，下一个请求立即补写")
	assert.Equal(t, 2, store.writes)

	store.fail = nil
	_, err = touchLastUsed(ctx, 400005, "203.0.113.7")
	require.NoError(t, err, "这次写入成功")
	ran, _ = touchLastUsed(ctx, 400005, "203.0.113.7")
	assert.False(t, ran, "写成功之后窗口才真正被消费")
	assert.Equal(t, 3, store.writes)
}

// 判据 3：fn panic 同样撤销窗口，且收编为 *async.PanicError（不打死认证链路）。
func TestTouchLastUsed_PanicRollsBackStamp(t *testing.T) {
	cur := time.Now()
	store := &countingKeyStore{boom: true}
	withFakeThrottle(t, &cur, store)
	ctx := context.Background()

	ran, err := touchLastUsed(ctx, 400006, "203.0.113.7")
	assert.True(t, ran)
	require.Error(t, err)
	var pe *async.PanicError
	assert.ErrorAs(t, err, &pe, "panic 必须收编成 *async.PanicError")

	ran, _ = touchLastUsed(ctx, 400006, "203.0.113.7")
	assert.True(t, ran, "panic 与返回 error 同等对待：撤销窗口")
	assert.Equal(t, 2, store.writes)
}

func TestOptionalAPIKey_TouchLastUsedThrottled(t *testing.T) {
	g := newAPIKeyTestEnv(t)
	u := newFixtureUser(t, g, "active")
	plain, rec := newFixtureKey(t, g, u.ID, nil)
	repo := dao.NewUserAPIKeyRepository(g)
	ctx := context.Background()

	_, _, _, _ = performProbe(t, []app.HandlerFunc{OptionalAPIKey()}, "/probe", hdr("X-API-Key", plain))
	after1, err := repo.GetByID(ctx, rec.ID)
	require.NoError(t, err)
	require.NotNil(t, after1.LastUsedAt, "首次使用必须写 last_used_at")

	_, _, _, _ = performProbe(t, []app.HandlerFunc{OptionalAPIKey()}, "/probe", hdr("X-API-Key", plain))
	after2, err := repo.GetByID(ctx, rec.ID)
	require.NoError(t, err)
	assert.Equal(t, after1.LastUsedAt.Unix(), after2.LastUsedAt.Unix(), "60s 内第二次使用不得再写库")
}

// --- UserOrAPIKey ---

func TestUserOrAPIKey_ValidJWT(t *testing.T) {
	g := newAPIKeyTestEnv(t)
	auth.SetJWTSecret("test-secret-for-apikey")
	t.Cleanup(func() { auth.SetJWTSecret("") })
	u := newFixtureUser(t, g, "active")
	token, err := auth.GenerateToken(u.ID, u.Username, u.Role)
	require.NoError(t, err)
	code, body, identity, captured := performProbe(t, []app.HandlerFunc{UserOrAPIKey()}, "/probe",
		hdr("Authorization", "Bearer "+token))
	assert.Equal(t, 200, code, body)
	assert.Equal(t, u.ID, identity["user_id"])
	// JWT 路径不得带 Key 归因
	_, hasKeyID := APIKeyIDFromContext(captured)
	assert.False(t, hasKeyID, "JWT 认证不应有 API Key 归因")
}

func TestUserOrAPIKey_ValidKey(t *testing.T) {
	g := newAPIKeyTestEnv(t)
	u := newFixtureUser(t, g, "active")
	plain, _ := newFixtureKey(t, g, u.ID, nil)
	code, body, identity, _ := performProbe(t, []app.HandlerFunc{UserOrAPIKey()}, "/probe", hdr("X-API-Key", plain))
	assert.Equal(t, 200, code, body)
	assert.Equal(t, u.ID, identity["user_id"])
	assert.Equal(t, "api_key", identity["auth_type"])
}

func TestUserOrAPIKey_NoCredentials_401(t *testing.T) {
	newAPIKeyTestEnv(t)
	code, _, identity, _ := performProbe(t, []app.HandlerFunc{UserOrAPIKey()}, "/probe")
	assert.Equal(t, 401, code)
	assert.Empty(t, identity)
}

func TestUserOrAPIKey_InvalidJWT_401(t *testing.T) {
	newAPIKeyTestEnv(t)
	auth.SetJWTSecret("test-secret-for-apikey")
	t.Cleanup(func() { auth.SetJWTSecret("") })
	code, _, _, _ := performProbe(t, []app.HandlerFunc{UserOrAPIKey()}, "/probe",
		hdr("Authorization", "Bearer not.a.jwt"))
	assert.Equal(t, 401, code)
}

// --- OptionalIdentity（JWT 路为既有语义：无效 JWT 降级匿名） ---

func TestOptionalIdentity_MixedCredentials(t *testing.T) {
	g := newAPIKeyTestEnv(t)
	u := newFixtureUser(t, g, "active")
	plain, _ := newFixtureKey(t, g, u.ID, nil)

	// 有效 Key → 身份注入
	code, _, identity, _ := performProbe(t, OptionalIdentity(), "/probe", hdr("X-API-Key", plain))
	assert.Equal(t, 200, code)
	assert.Equal(t, u.ID, identity["user_id"])

	// 无效 JWT → 匿名放行（既有 OptionalAuth 语义，不 401）
	code, _, identity, _ = performProbe(t, OptionalIdentity(), "/probe", hdr("Authorization", "Bearer junk.token.here"))
	assert.Equal(t, 200, code)
	assert.Empty(t, identity)

	// 无凭证 → 匿名
	code, _, identity, _ = performProbe(t, OptionalIdentity(), "/probe")
	assert.Equal(t, 200, code)
	assert.Empty(t, identity)
}

// TestSanitizeHeaderValue 回显头消毒（2026-10-08 加固）：legacy 用户名未经
// 新白名单校验，出响应头前剥离控制字符（防 CR/LF 注入响应）。
func TestSanitizeHeaderValue(t *testing.T) {
	cases := map[string]string{
		"alice":       "alice",
		"a\r\nX-Evil": "aX-Evil",
		"a\x00b\x1fc": "abc",
		"空格 ok":       "空格 ok",
	}
	for in, want := range cases {
		if got := sanitizeHeaderValue(in); got != want {
			t.Errorf("sanitizeHeaderValue(%q) = %q, want %q", in, got, want)
		}
	}
}

// --- AdminOrAdminKey（2026-10-14 P3：pb CLI 直传自动化通道）---

func TestAdminOrAdminKey_AdminKeyPass(t *testing.T) {
	g := newAPIKeyTestEnv(t)
	u := newFixtureUser(t, g, "active")
	require.NoError(t, g.Model(&model.User{}).Where("id = ?", u.ID).Update("role", "admin").Error)
	plain, _ := newFixtureKey(t, g, u.ID, nil)
	code, body, identity, _ := performProbe(t, []app.HandlerFunc{AdminOrAdminKey()}, "/probe", hdr("X-API-Key", plain))
	assert.Equal(t, 200, code, body)
	assert.Equal(t, u.ID, identity["user_id"])
	assert.Equal(t, "api_key", identity["auth_type"])
}

func TestAdminOrAdminKey_NonAdminKey403(t *testing.T) {
	g := newAPIKeyTestEnv(t)
	u := newFixtureUser(t, g, "active") // role=user——普通 Key 绝不进管理自动化面
	plain, _ := newFixtureKey(t, g, u.ID, nil)
	code, _, _, _ := performProbe(t, []app.HandlerFunc{AdminOrAdminKey()}, "/probe", hdr("X-API-Key", plain))
	assert.Equal(t, 403, code)
}

func TestAdminOrAdminKey_AdminJWTPass(t *testing.T) {
	g := newAPIKeyTestEnv(t)
	auth.SetJWTSecret("test-secret-for-apikey")
	t.Cleanup(func() { auth.SetJWTSecret("") })
	u := newFixtureUser(t, g, "active")
	require.NoError(t, g.Model(&model.User{}).Where("id = ?", u.ID).Update("role", "admin").Error)
	token, err := auth.GenerateToken(u.ID, u.Username, "admin")
	require.NoError(t, err)
	code, body, identity, _ := performProbe(t, []app.HandlerFunc{AdminOrAdminKey()}, "/probe",
		hdr("Authorization", "Bearer "+token))
	assert.Equal(t, 200, code, body)
	assert.Equal(t, u.ID, identity["user_id"])
}

func TestAdminOrAdminKey_NoCredentials401(t *testing.T) {
	newAPIKeyTestEnv(t)
	code, _, _, _ := performProbe(t, []app.HandlerFunc{AdminOrAdminKey()}, "/probe")
	assert.Equal(t, 401, code)
}

// =====================================================================
// 权限范围（scopes）的端到端强制。
// =====================================================================

// TestOptionalAPIKey_ScopeEnforcement 受限 Key 访问超范围路径 ⇒ 403。
func TestOptionalAPIKey_ScopeEnforcement(t *testing.T) {
	g := newAPIKeyTestEnv(t)
	u := newFixtureUser(t, g, "active")
	// 只给寄件权限的 Key
	plain, _ := newFixtureKey(t, g, u.ID, func(k *model.UserAPIKey) {
		k.Scopes = model.EncodeUserAPIKeyScopes([]string{ScopeShare})
	})

	// ① 范围内（/share/**）⇒ 放行
	code, body := performProbeAt(t, []app.HandlerFunc{OptionalAPIKey()}, "/share/file/",
		hdr("X-API-Key", plain))
	assert.Equal(t, 200, code, body)

	// ② 超范围（/admin/**）⇒ 403（不是 401：Key 本身有效，只是能力不够）
	code, body = performProbeAt(t, []app.HandlerFunc{OptionalAPIKey()}, "/admin/config",
		hdr("X-API-Key", plain))
	assert.Equal(t, 403, code, "超范围必须 403："+body)
	assert.Contains(t, body, ScopeAdmin, "错误文案要说明缺哪个能力")

	// ③ 超范围（/user/**）⇒ 403
	code, body = performProbeAt(t, []app.HandlerFunc{OptionalAPIKey()}, "/user/api-keys",
		hdr("X-API-Key", plain))
	assert.Equal(t, 403, code, "只给寄件权限的 Key 不该碰用户自有资源："+body)

	// ④ 不在范围表里的路径（/api/config）⇒ 不受范围限制
	code, body = performProbeAt(t, []app.HandlerFunc{OptionalAPIKey()}, "/api/config",
		hdr("X-API-Key", plain))
	assert.Equal(t, 200, code, "范围外的路径不受限制（否则受限 Key 连公开面都读不到）："+body)
}

// TestOptionalAPIKey_NoScopesMeansFullAccess 老 Key（无范围列）⇒ 全量（零影响）。
func TestOptionalAPIKey_NoScopesMeansFullAccess(t *testing.T) {
	g := newAPIKeyTestEnv(t)
	u := newFixtureUser(t, g, "active")
	plain, _ := newFixtureKey(t, g, u.ID, nil) // Scopes 空串 = 全量

	for _, path := range []string{"/admin/config", "/user/api-keys", "/share/file/"} {
		code, body := performProbeAt(t, []app.HandlerFunc{OptionalAPIKey()}, path,
			hdr("X-API-Key", plain))
		assert.Equal(t, 200, code, "无范围的 Key 必须全量放行（老 Key 零影响）："+path+" "+body)
	}
}

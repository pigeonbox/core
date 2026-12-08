// janitor.go 存储对账与日志保留（治理 2026-10-03）。
//
// 此前代码注释多次声称"孤儿文件由清理任务兜底"但该任务并不存在：
// 物理文件在 DB 无引用（写库失败/分片中断/老 bug 遗留）时永不回收。
// 本文件补上两个低频后台任务：
//   - ReconcileOrphans：物理文件 vs DB 引用差集清理。local 后端真删除；
//     远端后端（s3/webdav/多云）只统计报告不删除（远端误删代价不对称，
//     且全量 List 成本高，等真实需求出现再做远端对账）。
//   - CleanupLogs：transfer_log / admin_operation_log 按保留天数清理
//     （此前审计表无限膨胀）。
package admin

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/pigeonbox/core/pkg/logger"
	"github.com/pigeonbox/core/repo/db/dao"
	"github.com/pigeonbox/core/repo/db/dao_preview"
	"github.com/pigeonbox/core/storage"
	"go.uber.org/zap"
	"gorm.io/gorm"
)

// StorageProvider janitor 所需存储能力：通用操作 + 本地后端判定/根目录。
// EffectiveType/DataPath 是 *storage.StorageService 的扩展能力（不在
// StorageInterface 内），按消费侧窄接口收窄依赖，bootstrap 传具体实现即可。
type StorageProvider interface {
	storage.StorageInterface
	EffectiveType() storage.StorageType
	DataPath() string
	// ListRemoteObjects 远端对象列举（presign 孤儿清理；本地后端返回错误）。
	ListRemoteObjects(ctx context.Context, prefix string) ([]storage.RemoteObjectInfo, error)
}

// Janitor 存储对账 + 日志保留。svc 为 nil 或非 local 时对账自动跳过。
type Janitor struct {
	svc           StorageProvider
	retentionDays int // 0 = 永久保留日志

	fileCodeRepo *dao.FileCodeRepository
	fileFileRepo *dao.FileCodeFileRepository
	// blobRepo 文件生命周期账本 DAO（core#172：ReclaimBlobs 回收面）。
	blobRepo     *dao.BlobRepository
	chunkRepo    *dao.ChunkRepository
	transferRepo *dao.TransferLogRepository
	adminLogRepo *dao.AdminOperationLogRepository
	previewRepo  *dao_preview.FilePreviewRepository
}

// NewJanitor 创建 janitor。
func NewJanitor(gormDB *gorm.DB, svc StorageProvider, retentionDays int) *Janitor {
	return &Janitor{
		svc:           svc,
		retentionDays: retentionDays,
		fileCodeRepo:  dao.NewFileCodeRepository(gormDB),
		fileFileRepo:  dao.NewFileCodeFileRepository(gormDB),
		blobRepo:      dao.NewBlobRepository(gormDB),
		chunkRepo:     dao.NewChunkRepository(gormDB),
		transferRepo:  dao.NewTransferLogRepository(gormDB),
		adminLogRepo:  dao.NewAdminOperationLogRepository(gormDB),
		previewRepo:   dao_preview.NewFilePreviewRepository(gormDB),
	}
}

// ReconcileOrphans 物理文件对账。返回 (扫描文件数, 清理文件数, error)。
func (j *Janitor) ReconcileOrphans(ctx context.Context) (int, int, error) {
	if j.svc == nil {
		return 0, 0, fmt.Errorf("存储实例未就绪")
	}
	if j.svc.EffectiveType() != storage.StorageTypeLocal {
		logger.Info("orphan reconcile skipped: non-local backend (report-only policy)")
		return 0, 0, nil
	}
	root := j.svc.DataPath()
	if root == "" {
		return 0, 0, fmt.Errorf("存储根目录未配置")
	}

	// 1. 收集 DB 引用集（含软删记录——可恢复的分享其物理文件不算孤儿）
	rows, err := j.fileCodeRepo.ListAllIncludingDeleted(ctx)
	if err != nil {
		return 0, 0, err
	}
	referenced := make(map[string]bool, len(rows))
	for _, r := range rows {
		if p := r.GetFilePath(); p != "" {
			referenced[strings.TrimPrefix(filepath.ToSlash(filepath.Clean(p)), "/")] = true
		}
	}
	// 子表路径（2026-10-12 修复）：多文件分享的非首文件只存在于 file_code_files，
	// 引用集漏掉会被对账误当孤儿删除。取集失败直接放弃本轮（引用集不全=误删风险）
	childPaths, cerr := j.fileFileRepo.ListAllPathsIncludingDeleted(ctx)
	if cerr != nil {
		return 0, 0, cerr
	}
	for _, p := range childPaths {
		referenced[strings.TrimPrefix(filepath.ToSlash(filepath.Clean(p)), "/")] = true
	}

	// 2. 收集分片会话集合
	uploadIDs, err := j.chunkRepo.ListSessionIDs(ctx)
	if err != nil {
		return 0, 0, err
	}
	activeChunks := make(map[string]bool, len(uploadIDs))
	for _, id := range uploadIDs {
		activeChunks[id] = true
	}

	// 3. 遍历物理目录（只看 uploads/ 与 chunks/ 两个受管子树）。
	// mtime 宽限期（默认 24h）：在途 presign 直传/新建分片文件的 DB 引用要等
	// Complete 才落库，先取快照再扫盘存在竞态窗口——只清理"无引用且足够老"的
	// 文件，正在写入/刚写完的文件一律放过（回归：曾误删在途 presign 直传）。
	grace := 24 * time.Hour
	olderThan := time.Now().Add(-grace)
	scanned, removed := 0, 0
	cleanFile := func(path string) {
		scanned++
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return
		}
		rel = filepath.ToSlash(filepath.Clean(rel))
		if referenced[rel] {
			return
		}
		if fi, serr := os.Stat(path); serr == nil && fi.ModTime().After(olderThan) {
			return // 太新，可能是正在上传的文件
		}
		if err := j.svc.DeleteFile(ctx, rel); err != nil {
			logger.Warn("orphan file delete failed", zap.String("path", rel), zap.Error(err))
			return
		}
		removed++
	}

	uploadsDir := filepath.Join(root, "uploads")
	if entries, err := os.Stat(uploadsDir); err == nil && entries.IsDir() {
		_ = filepath.WalkDir(uploadsDir, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			cleanFile(path)
			return nil
		})
	}

	// 分片目录：chunks/<uploadID> 整目录粒度对账
	chunksDir := filepath.Join(root, "chunks")
	if entries, err := os.ReadDir(chunksDir); err == nil {
		for _, e := range entries {
			if !e.IsDir() || activeChunks[e.Name()] {
				continue
			}
			dir := filepath.Join(chunksDir, e.Name())
			if fi, serr := os.Stat(dir); serr == nil && fi.ModTime().After(olderThan) {
				continue // 太新，可能是活跃会话
			}
			if err := os.RemoveAll(dir); err != nil {
				logger.Warn("orphan chunk dir delete failed", zap.String("dir", dir), zap.Error(err))
				continue
			}
			removed++
		}
	}

	if removed > 0 {
		logger.Info("orphan reconcile done",
			zap.Int("scanned", scanned), zap.Int("removed", removed))
	}
	return scanned, removed, nil
}

// CleanupLogs 按保留天数清理传输日志与审计日志。返回删除行数。
func (j *Janitor) CleanupLogs(ctx context.Context) (int64, error) {
	if j.retentionDays <= 0 {
		return 0, nil // 0 = 永久保留
	}
	cutoff := time.Now().AddDate(0, 0, -j.retentionDays)
	var total int64
	n, err := j.transferRepo.DeleteOlderThan(ctx, cutoff)
	if err != nil {
		return total, err
	}
	total += n
	if n, err = j.adminLogRepo.DeleteOlderThan(ctx, cutoff); err != nil {
		return total, err
	}
	total += n
	if total > 0 {
		logger.Info("log retention cleanup done",
			zap.Int64("deleted", total), zap.Int("retention_days", j.retentionDays))
	}
	return total, nil
}

// CleanupPickupCharges 清理取件记录（2026-10-24）。
//
// 这张表有两个角色：**去重键**（同一令牌不重复计次，令牌过期后即可丢）与
// **owner 侧取件历史的逐条明细**（IP/时间/交付面，要留很久）。
// ⇒ 清理窗口**必须按明细的留存需求**给（默认 30 天），不能跟着令牌 TTL 走
// （此前取 TTL+1h ⇒ owner 看到的明细最多存在 1 小时 ⇒ 逐条历史形同虚设）。
//
// retentionDays = 0 ⇒ 永久保留（不按时间删）。
//
// 另清「孤儿」：分享被硬删后其明细没有主人可看 ⇒ 一并删除（软删/回收站不算）。
func (j *Janitor) CleanupPickupCharges(ctx context.Context, retentionDays int) (int64, error) {
	var total int64
	if retentionDays > 0 {
		cutoff := time.Now().AddDate(0, 0, -retentionDays)
		n, err := j.fileCodeRepo.DeleteExpiredPickupCharges(ctx, cutoff)
		if err != nil {
			return 0, err
		}
		total += n
	}
	orphan, err := j.fileCodeRepo.DeleteOrphanPickupCharges(ctx)
	if err != nil {
		return total, err
	}
	total += orphan
	if total > 0 {
		logger.Info("pickup record cleanup done",
			zap.Int64("deleted", total), zap.Int("retention_days", retentionDays))
	}
	return total, nil
}

// PickupFailureRetentionDays 取件失败事件留存天数（frontend-core#93 拍板）：
// **7 天**，与分享过期语义对齐——过期即清，不进留存配置（失败事件是
// 短命观测面，不是审计日志；owner 能看到的失败窗口与「分享还活着」同窗）。
const PickupFailureRetentionDays = 7

// CleanupPickupFailures 清理取件失败事件（frontend-core#93）。
//
// 两段清理：超 7 天的行 + 「分享已不存在」的孤儿行（与
// CleanupPickupCharges 的孤儿口径一致，硬删、软删不算孤儿）。
// 返回删除总行数。
func (j *Janitor) CleanupPickupFailures(ctx context.Context) (int64, error) {
	var total int64
	cutoff := time.Now().AddDate(0, 0, -PickupFailureRetentionDays)
	n, err := j.fileCodeRepo.DeleteExpiredPickupFailures(ctx, cutoff)
	if err != nil {
		return 0, err
	}
	total += n
	orphan, err := j.fileCodeRepo.DeleteOrphanPickupFailures(ctx)
	if err != nil {
		return total, err
	}
	total += orphan
	if total > 0 {
		logger.Info("pickup failure cleanup done",
			zap.Int64("deleted", total), zap.Int("retention_days", PickupFailureRetentionDays))
	}
	return total, nil
}

// CleanupStaleUploads 清理弃管的分片会话（治理 2026-10-03）：
// init 后永不 complete 的会话此前永久滞留（目录 + DB 行），且唯一的
// 手动清理在非 SQLite 库上直接 SQL 报错。incomplete 超龄 → 删目录 + 删行；
// 已完成会话旧行单独清理（防 upload_chunks 表无限膨胀）。
func (j *Janitor) CleanupStaleUploads(ctx context.Context, maxAge time.Duration) (dirsRemoved int, err error) {
	repo := j.chunkRepo

	stale, err := repo.GetIncompleteUploads(ctx, maxAge)
	if err != nil {
		return 0, err
	}
	// core#267：仅删除物理分片清理成功的弃管会话行；CleanChunks 失败的会话保留在库中，
	// 下一轮巡检可继续重试且不会提前失去登记成为无主孤儿。
	cleanedIDs := make([]string, 0, len(stale))
	for _, c := range stale {
		if j.svc != nil {
			if cerr := j.svc.CleanChunks(ctx, c.UploadID); cerr != nil {
				logger.Warn("stale chunk dir cleanup failed (keeping session for retry)",
					zap.String("upload_id", c.UploadID), zap.Error(cerr))
				continue
			}
			dirsRemoved++
		}
		cleanedIDs = append(cleanedIDs, c.UploadID)
	}
	if len(cleanedIDs) > 0 {
		if _, err := repo.DeleteChunksByUploadIDs(ctx, cleanedIDs); err != nil {
			return dirsRemoved, err
		}
	}
	// 已完成会话的旧行（7 天）只删 DB 行，物理目录已在合并成功时清理（失败时由远端 chunks/ 对账兜底）
	if _, err := repo.DeleteStaleSessions(ctx, 7*24*time.Hour, true); err != nil {
		return dirsRemoved, err
	}
	// 软删的会话行**硬清理**（30 天）——否则 upload_chunks 表只增不减：
	// DeleteStaleSessions 是软删（会话复活语义需要，见 dao/chunk.go 的
	// GetByUploadIDUnscoped/ReviveSession）⇒ 长期累积的软删行会把表撑大。
	// ⚠️ 窗口取 30 天：软删行在窗口内**仍占用 (upload_id, chunk_index) 唯一键**
	// ⇒ 复活路径正是靠这一点把「同文件重传」接回来；硬清理后该键释放，
	// 新建路径也能走通（两条路径互补）。
	if purged, err := repo.PurgeSoftDeletedChunks(ctx, 30*24*time.Hour); err != nil {
		logger.Warn("purged soft-deleted chunk rows failed", zap.Error(err))
	} else if purged > 0 {
		logger.Info("purged soft-deleted chunk rows", zap.Int64("rows", purged))
	}
	if len(stale) > 0 {
		logger.Info("stale chunk sessions cleaned",
			zap.Int("sessions", len(stale)), zap.Int("dirs_removed", dirsRemoved))
	}
	return dirsRemoved, nil
}

// CleanRemotePresignOrphans 清理远端后端的 uploads/ 孤儿对象：
// Init 后未 Complete 的直传残留（uploads/日期/up_<uuid>.ext）与 uuid 命名的
// 分片/直传对象（uploads/日期/<uuid>.<ext>），无 DB 引用且超过宽限期的删除。
// 远端后端此前完全不对账（ReconcileOrphans 对远端只报告），孤儿只增不减——
// 且匿名 presign Init 可被滥用为免费网盘（2026-10-06 审计确认），此方法为其兜底。
// 本地后端不适用（ReconcileOrphans 磁盘对账已覆盖）。
// 评审 D03 起扫描面从 basename up_ 前缀扩到 uploads/ 前缀全量（方法名保留）。
func (j *Janitor) CleanRemotePresignOrphans(ctx context.Context, olderThan time.Duration) (int, error) {
	keys, referenced, err := j.scanRemotePresignOrphans(ctx, olderThan)
	if err != nil {
		return 0, err
	}
	removed := 0
	for _, key := range keys {
		// 删除前二次确认（设计稿 §3.6 fail-safe 硬闸）：删除用的 key 必须与
		// 扫描判定同源；命中引用集 ⇒ 跳过——**宁可漏删，不可误删**。
		// 扫描阶段已按同一引用集过滤过一遍，这里是防「口径回归」的独立防线：
		// 将来任何人改扫描侧判定而漏改删除侧时，本闸仍能兜住活对象。
		if referenced[strings.TrimSuffix(key, "/")] {
			logger.CtxWarn(ctx, "remote orphan delete skipped: key now referenced", "key", key)
			continue
		}
		if err := j.svc.DeleteFile(ctx, key); err != nil {
			logger.CtxWarn(ctx, "remote presign orphan delete failed", "key", key, "err", err)
			continue
		}
		removed++
	}
	if removed > 0 {
		logger.Info("remote presign orphan objects removed", zap.Int("count", removed))
	}
	return removed, nil
}

// CountRemotePresignOrphans 只读统计：当前满足清理判定的 uploads/ 孤儿数
// （存储洞察 /admin/storage/insights 用，不删除任何对象）。
func (j *Janitor) CountRemotePresignOrphans(ctx context.Context, olderThan time.Duration) (int, error) {
	keys, err := j.ScanRemotePresignOrphans(ctx, olderThan)
	if err != nil {
		return 0, err
	}
	return len(keys), nil
}

// ScanRemotePresignOrphans 列举满足清理判定的远端孤儿对象 key（只读）：
// uploads/ 前缀全量（评审 D03 起不再限定 basename up_——uuid 命名的分片/直传
// 对象在远端无 ReconcileOrphans 兜底，漏扫=永久泄漏）+ 无 DB 引用（含软删行）
// + 超过 olderThan 宽限期。本地后端返回空集（磁盘对账 ReconcileOrphans 已覆盖）。
// 方法名保留：bootstrap/tasks.go 与 admin storage insights 调用方依赖，且在途
// a3 分支同名冲突面最小化。
func (j *Janitor) ScanRemotePresignOrphans(ctx context.Context, olderThan time.Duration) ([]string, error) {
	keys, _, err := j.scanRemotePresignOrphans(ctx, olderThan)
	return keys, err
}

// scanRemotePresignOrphans 扫描实现（返回引用集供删除侧二次确认，见
// CleanRemotePresignOrphans 的 fail-safe 硬闸）。公开签名保持不变。
func (j *Janitor) scanRemotePresignOrphans(ctx context.Context, olderThan time.Duration) ([]string, map[string]bool, error) {
	if j.svc == nil {
		return nil, nil, fmt.Errorf("存储实例未就绪")
	}
	if j.svc.EffectiveType() == storage.StorageTypeLocal {
		return nil, nil, nil // 本地由 ReconcileOrphans 覆盖
	}
	lister, ok := j.svc.(interface {
		ListRemoteObjects(ctx context.Context, prefix string) ([]storage.RemoteObjectInfo, error)
	})
	if !ok {
		return nil, nil, fmt.Errorf("存储实例不支持远端列举")
	}

	objs, err := lister.ListRemoteObjects(ctx, "uploads/")
	if err != nil {
		return nil, nil, err
	}

	// 引用集：file_codes.file_path + **file_code_files.file_path**（均含软删行
	// ——与 ReconcileOrphans 同口径）。
	// ⚠️ 2026-10-26 审计修复：原实现**只**收主表 ⇒ 多文件分享中「非首个文件」
	// （只存在于子表）被当孤儿**删掉** ⇒ 仍在被引用的活对象数据丢失。
	// 评审 D03 起扫描面放开到 uploads/ 全量 ⇒ 判定孤儿的唯一口径就是本引用集
	//（含软删行）+ 宽限期两道闸，误删风险与原 up_ 过滤同级。
	//
	// 口径（设计稿 §3.5）：远端 key 恒 "/" 分隔 ⇒ 用 path.Clean（不是
	// filepath.Clean）——Linux 上两者等价，Windows 上 filepath.Clean 会把
	// "/" 折成 "\\" ⇒ 与远端 key 永远对不上（跨平台误删面）。
	referenced := make(map[string]bool)
	rows, err := j.fileCodeRepo.ListAllIncludingDeleted(ctx)
	if err != nil {
		return nil, nil, err
	}
	for _, r := range rows {
		if p := r.GetFilePath(); p != "" {
			// TrimPrefix "/"（深度测试 F5）：DB 前导斜杠形态与远端 key 永不匹配
			// ⇒ 活对象被判孤儿误删；两侧同口径。
			referenced[strings.TrimPrefix(path.Clean(filepath.ToSlash(p)), "/")] = true
		}
	}
	// 子表路径（多文件分享的非首文件只在这里）
	childPaths, cerr := j.fileFileRepo.ListAllPathsIncludingDeleted(ctx)
	if cerr != nil {
		return nil, nil, cerr
	}
	for _, p := range childPaths {
		if p != "" {
			// TrimPrefix "/"（深度测试 F5）：DB 前导斜杠形态与远端 key 永不匹配
			// ⇒ 活对象被判孤儿误删；两侧同口径。
			referenced[strings.TrimPrefix(path.Clean(filepath.ToSlash(p)), "/")] = true
		}
	}

	cutoff := time.Now().Add(-olderThan)
	var orphanKeys []string
	for _, o := range objs {
		// 原仅 up_ 前缀（presign 残留）——uploads/ 下 uuid 命名的分片/直传对象
		// 在远端后端无 ReconcileOrphans 兜底，漏扫=永久泄漏（评审 D03）。
		// 宽限期 + 引用集（含软删）双闸不变，误删风险与 up_ 同级。
		if path.Base(o.Key) == "" {
			continue
		}
		if referenced[strings.TrimSuffix(o.Key, "/")] {
			continue
		}
		if o.ModTime.After(cutoff) {
			continue // 宽限期内（可能正在直传）
		}
		orphanKeys = append(orphanKeys, o.Key)
	}

	// core#267：远端对账同步覆盖 chunks/ 前缀——此前合并后异步 CleanChunks 失败
	// 或弃管清理失败时，远端 chunks/<uploadID>/chunk_N 永久成为孤儿对象。
	// 引用集 = upload_chunks 中现存分片会话的 upload_id。
	if chunkObjs, cerr := lister.ListRemoteObjects(ctx, "chunks/"); cerr != nil {
		logger.CtxWarn(ctx, "list remote chunks/ objects failed", "err", cerr)
	} else if len(chunkObjs) > 0 {
		activeSessions := make(map[string]bool)
		if j.chunkRepo != nil {
			if ids, lerr := j.chunkRepo.ListSessionIDs(ctx); lerr != nil {
				// 查不到活跃会话时宁可本轮跳过 chunks/，绝不误删在途分片
				logger.CtxWarn(ctx, "list active chunk sessions failed, skipping remote chunks/ orphan scan", "err", lerr)
				return orphanKeys, referenced, nil
			} else {
				for _, id := range ids {
					if id != "" {
						activeSessions[id] = true
					}
				}
			}
		}
		chunkOrphans := 0
		for _, o := range chunkObjs {
			cleanKey := strings.TrimPrefix(path.Clean(filepath.ToSlash(o.Key)), "/")
			if !strings.HasPrefix(cleanKey, "chunks/") {
				continue
			}
			rest := strings.TrimPrefix(cleanKey, "chunks/")
			uploadID, _, hasSub := strings.Cut(rest, "/")
			if uploadID == "" || !hasSub {
				continue
			}
			if activeSessions[uploadID] {
				// 写进 referenced 供 CleanRemotePresignOrphans 删除前二次复核同源拦截
				referenced[strings.TrimSuffix(o.Key, "/")] = true
				continue
			}
			if o.ModTime.After(cutoff) {
				continue
			}
			orphanKeys = append(orphanKeys, o.Key)
			chunkOrphans++
		}
		if chunkOrphans > 0 {
			logger.Info("remote chunks/ orphan objects detected", zap.Int("count", chunkOrphans))
		}
	}
	return orphanKeys, referenced, nil
}

// CleanupPreviewCache 预览缩略图缓存对账（core#117）。返回 (清理文件数, 清理孤儿行数, error)。
//
// 此前缩略图缓存**只写不删**：三个生成器往 PreviewCachePath 写 *_thumb.*，
// 全仓无任何淘汰调用方 ⇒ 分享 purge 后缩略图仍占盘，长期运行的 NAS/单盘部署
// 持续吃盘。
//
// 判据（对账式，**不是** TTL）：缩略图对存活分享**不可再生**——file_previews 行
// 存在即走缓存命中（GetOrCreate 不校验文件是否还在、GetThumb 缺文件直接不可用），
// 删掉活分享的缩略图 = 永久 404。所以只能「无主才删」：
//   - 缓存文件被 file_previews 行引用，且该行的 file_code_id 在 file_codes 里
//     存在（**含软删/回收站**——恢复后还要出图）⇒ 保留；
//   - 其余（分享已 purge、生成后行写失败的落盘残留、历史遗留）⇒ 超宽限期即删。
//
// 顺带清理 file_previews 孤儿行（file_code_id 无主；core#62 同款「子行与主表
// 同生共死」纪律），其缓存文件同轮回收。
//
// ⚠️ 缩略图文件名与源文件名**无映射**：生成链路拿到的是 pb-preview-* 暂存名
// （app/preview/service.go generatePreview 先落临时盘再生成）⇒ 唯一可靠映射是
// file_previews.thumbnail 列，本方法不猜文件名（issue 里「baseName 反查源文件」
// 的方案不成立，见 A3 报告）。
//
// 只动缓存目录下的**平铺文件**（不递归）；文件名不含 "_thumb" 的不动
// （非生成器产物，宁可漏删不误删）。cacheDir 为空 = 预览引擎未初始化
// （无写入方即无回收需求）⇒ 静默跳过。
func (j *Janitor) CleanupPreviewCache(ctx context.Context, cacheDir string, olderThan time.Duration) (filesRemoved int, rowsRemoved int64, err error) {
	if cacheDir == "" {
		return 0, 0, nil
	}
	entries, err := os.ReadDir(cacheDir)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, 0, nil // 缓存目录尚未建过（预览从未使用）
		}
		return 0, 0, err
	}

	// 引用集：file_previews.thumbnail（Base 归一）∩ file_code_id 仍存在（含软删）。
	// 引用集取失败直接放弃本轮（引用集不全 = 误删风险），与 ReconcileOrphans 同纪律。
	rows, err := j.previewRepo.ListThumbnailRefs(ctx)
	if err != nil {
		return 0, 0, err
	}
	fileCodes, err := j.fileCodeRepo.ListAllIncludingDeleted(ctx)
	if err != nil {
		return 0, 0, err
	}
	existing := make(map[uint]bool, len(fileCodes))
	for _, fc := range fileCodes {
		existing[fc.ID] = true
	}
	keep := make(map[string]bool, len(rows))
	for _, ref := range rows {
		if ref.Thumbnail == "" || !existing[ref.FileCodeID] {
			continue
		}
		keep[filepath.Base(ref.Thumbnail)] = true
	}

	// mtime 宽限期：生成先落盘、file_previews 行后落库，太新的先放过（在途预览）。
	cutoff := time.Now().Add(-olderThan)
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if !strings.Contains(name, "_thumb") || keep[name] {
			continue
		}
		fi, ierr := e.Info()
		if ierr != nil {
			continue
		}
		if fi.ModTime().After(cutoff) {
			continue
		}
		if rerr := os.Remove(filepath.Join(cacheDir, name)); rerr != nil {
			logger.Warn("preview cache delete failed", zap.String("name", name), zap.Error(rerr))
			continue
		}
		filesRemoved++
	}

	rowsRemoved, err = j.previewRepo.DeleteOrphanRows(ctx)
	if err != nil {
		return filesRemoved, 0, err
	}
	if filesRemoved > 0 || rowsRemoved > 0 {
		logger.Info("preview cache reconcile done",
			zap.Int("files_removed", filesRemoved), zap.Int64("rows_removed", rowsRemoved))
	}
	return filesRemoved, rowsRemoved, nil
}

package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math/rand/v2"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aran-fs/aran-core/aran"
	arancache "github.com/aran-fs/aran-core/cache"
)

const (
	defaultBestEffortMaxFiles = 20_000
	usageFlushMinInterval     = 15 * time.Second
)

// FileUsageRecord tracks read frequency and recency for usage-prioritized best-effort caching.
type FileUsageRecord struct {
	Vault        string    `json:"vault"`
	Path         string    `json:"path"`
	AccessCount  int64     `json:"access_count"`
	LastAccessed time.Time `json:"last_accessed"`
}

// UsageTracker records file read accesses and persists them alongside the local cache directory.
type UsageTracker struct {
	mu        sync.RWMutex
	filePath  string
	entries   map[string]FileUsageRecord
	dirty     bool
	lastFlush time.Time
}

func NewUsageTracker(cacheDir string) *UsageTracker {
	t := &UsageTracker{
		entries: make(map[string]FileUsageRecord),
	}
	if strings.TrimSpace(cacheDir) != "" {
		t.filePath = filepath.Join(cacheDir, "usage_stats.json")
		t.load()
	}
	return t
}

func (t *UsageTracker) load() {
	if t.filePath == "" {
		return
	}
	raw, err := os.ReadFile(t.filePath)
	if err != nil {
		return
	}
	var list []FileUsageRecord
	if json.Unmarshal(raw, &list) != nil {
		return
	}
	t.mu.Lock()
	for _, r := range list {
		if r.Path != "" {
			t.entries[r.Vault+":"+r.Path] = r
		}
	}
	t.mu.Unlock()
}

func (t *UsageTracker) RecordAccess(vault, filePath string) {
	if t == nil || filePath == "" || filePath == "/" {
		return
	}
	now := time.Now().UTC()
	key := vault + ":" + filePath
	var shouldFlush bool
	t.mu.Lock()
	rec := t.entries[key]
	rec.Vault = vault
	rec.Path = filePath
	rec.AccessCount++
	rec.LastAccessed = now
	t.entries[key] = rec
	t.dirty = true
	if t.filePath != "" && time.Since(t.lastFlush) >= usageFlushMinInterval {
		shouldFlush = true
	}
	t.mu.Unlock()
	if shouldFlush {
		t.Flush()
	}
}

func (t *UsageTracker) Score(vault, filePath string, now time.Time) float64 {
	if t == nil {
		return 0
	}
	t.mu.RLock()
	rec, ok := t.entries[vault+":"+filePath]
	t.mu.RUnlock()
	if !ok || rec.AccessCount <= 0 {
		return 0
	}
	hours := now.Sub(rec.LastAccessed).Hours()
	if hours < 0 {
		hours = 0
	}
	// Combine total access count with recency weight (half-life ~24h boost).
	return float64(rec.AccessCount) * (1.0 + 1.0/(1.0+hours/24.0))
}

func (t *UsageTracker) Snapshot(vault string) []FileUsageRecord {
	if t == nil {
		return nil
	}
	t.mu.RLock()
	out := make([]FileUsageRecord, 0, len(t.entries))
	for _, r := range t.entries {
		if vault == "" || r.Vault == vault {
			out = append(out, r)
		}
	}
	t.mu.RUnlock()
	now := time.Now().UTC()
	sort.Slice(out, func(i, j int) bool {
		si := t.Score(out[i].Vault, out[i].Path, now)
		sj := t.Score(out[j].Vault, out[j].Path, now)
		if si != sj {
			return si > sj
		}
		return out[i].LastAccessed.After(out[j].LastAccessed)
	})
	return out
}

func (t *UsageTracker) Flush() {
	if t == nil || t.filePath == "" {
		return
	}
	t.mu.Lock()
	if !t.dirty {
		t.mu.Unlock()
		return
	}
	list := make([]FileUsageRecord, 0, len(t.entries))
	for _, r := range t.entries {
		list = append(list, r)
	}
	t.dirty = false
	t.lastFlush = time.Now()
	t.mu.Unlock()

	if err := os.MkdirAll(filepath.Dir(t.filePath), 0o700); err != nil {
		return
	}
	raw, err := json.Marshal(list)
	if err != nil {
		return
	}
	tmp := t.filePath + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err == nil {
		_ = os.Rename(tmp, t.filePath)
	}
}

// NormalizeBestEffortStrategy validates and normalizes a best-effort cache strategy name.
func NormalizeBestEffortStrategy(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "head", "first", "first_block", "first-block":
		return BestEffortStrategyHead, nil
	case "usage", "hot", "lfu", "lru", "freq":
		return BestEffortStrategyUsage, nil
	case "random", "rand":
		return BestEffortStrategyRandom, nil
	default:
		return "", fmt.Errorf("unsupported best-effort strategy %q (expected head, usage, or random)", raw)
	}
}

// ComputeBestEffortTargetBytes computes the effective disk cache capacity and target bytes
// for a desired fill percentage (e.g. 80% of the disk cache limit).
func ComputeBestEffortTargetBytes(st arancache.CacheStats, targetPercent float64) (budgetBytes int64, targetBytes int64) {
	if targetPercent <= 0 {
		targetPercent = 80
	}
	if targetPercent > 95 {
		targetPercent = 95
	}
	if st.DiskMaxBytes > 0 {
		budgetBytes = st.DiskMaxBytes
	} else if st.DiskMaxPercent > 0 && st.DiskVolumeTotalBytes > 0 {
		// Available volume budget up to DiskMaxPercent of total volume capacity, plus bytes already occupied by our cache.
		maxVolumeUsed := int64(float64(st.DiskVolumeTotalBytes) * (st.DiskMaxPercent / 100.0))
		headroom := maxVolumeUsed - st.DiskVolumeUsedBytes
		if headroom < 0 {
			headroom = 0
		}
		budgetBytes = st.DiskBytes + headroom
	}
	if budgetBytes <= 0 {
		return 0, 0
	}
	targetBytes = int64(float64(budgetBytes) * (targetPercent / 100.0))
	if targetBytes > budgetBytes {
		targetBytes = budgetBytes
	}
	return budgetBytes, targetBytes
}

// BestEffortCacheStatus reports live configuration, progress, and last run telemetry.
type BestEffortCacheStatus struct {
	Config              BestEffortCacheConfig `json:"config"`
	Running             bool                  `json:"running"`
	Phase               string                `json:"phase"` // idle | scanning | filling | done | cancelled | failed
	Vault               string                `json:"vault,omitempty"`
	BudgetBytes         int64                 `json:"budget_bytes"`
	TargetBytes         int64                 `json:"target_bytes"`
	CurrentBytes        int64                 `json:"current_bytes"`
	FillPercent         float64               `json:"fill_percent"`
	FilesScanned        int                   `json:"files_scanned"`
	BlocksAlreadyCached int                   `json:"blocks_already_cached"`
	BlocksFetched       int                   `json:"blocks_fetched"`
	BlocksFailed        int                   `json:"blocks_failed"`
	BytesFetched        int64                 `json:"bytes_fetched"`
	CurrentPath         string                `json:"current_path,omitempty"`
	StartedAt           *time.Time            `json:"started_at,omitempty"`
	FinishedAt          *time.Time            `json:"finished_at,omitempty"`
	LastError           string                `json:"last_error,omitempty"`
}

// BestEffortCacheManager runs background and on-demand best-effort cache filling for a LocalServer.
type BestEffortCacheManager struct {
	srv *LocalServer

	mu         sync.Mutex
	cfg        BestEffortCacheConfig
	closed     bool
	running    bool
	runCancel  context.CancelFunc
	loopCancel context.CancelFunc
	scanOffset int
	status     BestEffortCacheStatus
}

func NewBestEffortCacheManager(srv *LocalServer, initial BestEffortCacheConfig) *BestEffortCacheManager {
	initial.Normalize()
	m := &BestEffortCacheManager{
		srv: srv,
		cfg: initial,
		status: BestEffortCacheStatus{
			Config: initial,
			Phase:  "idle",
		},
	}
	m.Reconcile(initial)
	return m
}

func (m *BestEffortCacheManager) Reconcile(cfg BestEffortCacheConfig) {
	cfg.Normalize()
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	prev := m.cfg
	m.cfg = cfg
	m.status.Config = cfg

	needRestartLoop := prev.Enabled != cfg.Enabled || prev.IntervalMinutes != cfg.IntervalMinutes
	var oldLoopCancel context.CancelFunc
	if needRestartLoop {
		oldLoopCancel = m.loopCancel
		m.loopCancel = nil
	}
	var loopCtx context.Context
	if cfg.Enabled && m.loopCancel == nil {
		loopCtx, m.loopCancel = context.WithCancel(context.Background())
	}
	m.mu.Unlock()

	if oldLoopCancel != nil {
		oldLoopCancel()
	}
	if loopCtx != nil {
		go m.backgroundLoop(loopCtx, time.Duration(cfg.IntervalMinutes)*time.Minute)
	}
}

func (m *BestEffortCacheManager) Close() {
	m.mu.Lock()
	m.closed = true
	loopCancel := m.loopCancel
	runCancel := m.runCancel
	m.loopCancel = nil
	m.runCancel = nil
	m.mu.Unlock()

	if loopCancel != nil {
		loopCancel()
	}
	if runCancel != nil {
		runCancel()
	}
}

func (m *BestEffortCacheManager) backgroundLoop(ctx context.Context, interval time.Duration) {
	// Wait briefly after startup so initial tree/config settles before filling.
	select {
	case <-ctx.Done():
		return
	case <-time.After(15 * time.Second):
	}
	_, _ = m.RunOnce(ctx, nil)

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			_, _ = m.RunOnce(ctx, nil)
		}
	}
}

func (m *BestEffortCacheManager) TriggerAsync(override *BestEffortCacheConfig) (BestEffortCacheStatus, error) {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return BestEffortCacheStatus{}, errors.New("best-effort cache manager is closed")
	}
	if m.running {
		st := m.statusLocked()
		m.mu.Unlock()
		return st, errors.New("已有正在进行的尽力缓存任务，请先等待完成或取消")
	}
	cfg := m.cfg
	if override != nil {
		cfg = *override
		cfg.Normalize()
	}
	ctx, cancel := context.WithCancel(context.Background())
	m.running = true
	m.runCancel = cancel
	now := time.Now().UTC()
	m.status = BestEffortCacheStatus{
		Config:    cfg,
		Running:   true,
		Phase:     "scanning",
		StartedAt: &now,
	}
	st := m.statusLocked()
	m.mu.Unlock()

	go func() {
		defer cancel()
		_, _ = m.executeRun(ctx, cfg)
	}()
	return st, nil
}

func (m *BestEffortCacheManager) Cancel() bool {
	m.mu.Lock()
	cancel := m.runCancel
	running := m.running
	m.mu.Unlock()
	if running && cancel != nil {
		cancel()
		return true
	}
	return false
}

func (m *BestEffortCacheManager) Status() BestEffortCacheStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.statusLocked()
}

func (m *BestEffortCacheManager) statusLocked() BestEffortCacheStatus {
	st := m.status
	targetPct := m.cfg.TargetPercent
	if m.running && st.Config.TargetPercent > 0 {
		targetPct = st.Config.TargetPercent
	} else if !m.running {
		st.Config = m.cfg
	}
	st.Running = m.running
	if m.srv != nil && m.srv.cache != nil {
		cs := m.srv.cache.Stats()
		budget, target := ComputeBestEffortTargetBytes(cs, targetPct)
		st.BudgetBytes = budget
		st.TargetBytes = target
		st.CurrentBytes = cs.DiskBytes
		if budget > 0 {
			st.FillPercent = float64(cs.DiskBytes) * 100.0 / float64(budget)
		}
	}
	return st
}

// RunOnce executes a single synchronous best-effort cache fill pass up to TargetPercent.
func (m *BestEffortCacheManager) RunOnce(ctx context.Context, override *BestEffortCacheConfig) (BestEffortCacheStatus, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return BestEffortCacheStatus{}, errors.New("best-effort cache manager is closed")
	}
	if m.running {
		st := m.statusLocked()
		m.mu.Unlock()
		return st, errors.New("已有正在进行的尽力缓存任务")
	}
	cfg := m.cfg
	if override != nil {
		cfg = *override
		cfg.Normalize()
	}
	runCtx, cancel := context.WithCancel(ctx)
	m.running = true
	m.runCancel = cancel
	now := time.Now().UTC()
	m.status = BestEffortCacheStatus{
		Config:    cfg,
		Running:   true,
		Phase:     "scanning",
		StartedAt: &now,
	}
	m.mu.Unlock()
	defer cancel()

	return m.executeRun(runCtx, cfg)
}

func (m *BestEffortCacheManager) executeRun(ctx context.Context, cfg BestEffortCacheConfig) (BestEffortCacheStatus, error) {
	finish := func(phase string, err error) (BestEffortCacheStatus, error) {
		fin := time.Now().UTC()
		m.mu.Lock()
		m.running = false
		m.runCancel = nil
		m.status.Running = false
		m.status.Phase = phase
		m.status.FinishedAt = &fin
		if err != nil {
			m.status.LastError = err.Error()
		}
		st := m.status
		st.Config = cfg
		if m.srv != nil && m.srv.cache != nil {
			cs := m.srv.cache.Stats()
			budget, target := ComputeBestEffortTargetBytes(cs, cfg.TargetPercent)
			st.BudgetBytes = budget
			st.TargetBytes = target
			st.CurrentBytes = cs.DiskBytes
			if budget > 0 {
				st.FillPercent = float64(cs.DiskBytes) * 100.0 / float64(budget)
			}
		}
		m.status = st
		m.mu.Unlock()
		return st, err
	}

	if m.srv == nil || m.srv.api == nil || m.srv.cache == nil || m.srv.fetcher == nil {
		return finish("failed", errors.New("local server or disk cache is not initialized"))
	}

	cs := m.srv.cache.Stats()
	budget, target := ComputeBestEffortTargetBytes(cs, cfg.TargetPercent)
	if budget <= 0 || target <= 0 {
		return finish("done", nil)
	}
	if cs.DiskBytes >= target {
		return finish("done", nil)
	}

	m.srv.mu.RLock()
	vault := m.srv.vaultSlug
	m.srv.mu.RUnlock()
	if vault == "" {
		vault = "default"
	}

	m.mu.Lock()
	m.status.Vault = vault
	m.status.BudgetBytes = budget
	m.status.TargetBytes = target
	m.status.CurrentBytes = cs.DiskBytes
	m.mu.Unlock()

	files, err := m.walkVaultFiles(ctx, vault, defaultBestEffortMaxFiles)
	if err != nil {
		if ctx.Err() != nil {
			return finish("cancelled", ctx.Err())
		}
		return finish("failed", err)
	}

	m.mu.Lock()
	m.status.FilesScanned = len(files)
	m.status.Phase = "filling"
	m.mu.Unlock()

	if len(files) == 0 {
		return finish("done", nil)
	}

	// Order files according to strategy.
	switch cfg.Strategy {
	case BestEffortStrategyRandom:
		rand.Shuffle(len(files), func(i, j int) {
			files[i], files[j] = files[j], files[i]
		})
	case BestEffortStrategyUsage:
		now := time.Now().UTC()
		sort.SliceStable(files, func(i, j int) bool {
			si := m.srv.usageTracker.Score(vault, files[i].Path, now)
			sj := m.srv.usageTracker.Score(vault, files[j].Path, now)
			if si != sj {
				return si > sj
			}
			if !files[i].UpdatedAt.Equal(files[j].UpdatedAt) {
				return files[i].UpdatedAt.After(files[j].UpdatedAt)
			}
			return files[i].Path < files[j].Path
		})
	case BestEffortStrategyHead:
		// Deterministic order (most recently updated first so new media gets instant first-block playback).
		sort.SliceStable(files, func(i, j int) bool {
			if !files[i].UpdatedAt.Equal(files[j].UpdatedAt) {
				return files[i].UpdatedAt.After(files[j].UpdatedAt)
			}
			return files[i].Path < files[j].Path
		})
	}

	// Build prioritized block queue with estimated per-block sizes from manifest metadata.
	type blockTask struct {
		hash     string
		filePath string
		estBytes int64
	}
	extractManifestBlocks := func(mf *aran.Manifest) []blockTask {
		if mf == nil {
			return nil
		}
		sizeByHash := make(map[string]int64, len(mf.BlockList))
		for _, ent := range mf.BlockList {
			h := strings.ToUpper(strings.TrimSpace(ent.Hash))
			if h == "" {
				continue
			}
			sz := int64(ent.DataSize)
			if sz <= 0 {
				sz = int64(mf.BlockSize)
			}
			// Reserve space once per unique stored ciphertext block (not the sum of repeated logical references).
			if sz > sizeByHash[h] {
				sizeByHash[h] = sz
			}
		}
		uniq := mf.UniqueHashes()
		out := make([]blockTask, 0, len(uniq))
		for _, rawH := range uniq {
			h := strings.ToUpper(strings.TrimSpace(rawH))
			if h == "" {
				continue
			}
			est := sizeByHash[h]
			if est <= 0 {
				est = int64(mf.BlockSize)
			}
			if est <= 0 {
				est = 1
			}
			out = append(out, blockTask{hash: h, estBytes: est})
		}
		return out
	}

	seen := make(map[string]struct{}, len(files)*2)
	var queue []blockTask

	if cfg.Strategy == BestEffortStrategyHead {
		// Pass 1: First N blocks of EVERY file (首包优先), Pass 2: Remaining blocks if space remains.
		type fileManifest struct {
			path   string
			blocks []blockTask
		}
		loaded := make([]fileManifest, 0, len(files))
		for i := range files {
			if ctx.Err() != nil {
				return finish("cancelled", ctx.Err())
			}
			raw, err := m.srv.loadManifestForVault(ctx, vault, &files[i])
			if err != nil {
				continue
			}
			mf, err := aran.ParseManifest(raw)
			if err != nil {
				continue
			}
			blks := extractManifestBlocks(mf)
			if len(blks) > 0 {
				loaded = append(loaded, fileManifest{path: files[i].Path, blocks: blks})
			}
		}
		// Pass 1: Head blocks (0..HeadBlocks-1)
		for _, fm := range loaded {
			limit := cfg.HeadBlocks
			if limit > len(fm.blocks) {
				limit = len(fm.blocks)
			}
			for _, bt := range fm.blocks[:limit] {
				if _, dup := seen[bt.hash]; dup {
					continue
				}
				seen[bt.hash] = struct{}{}
				bt.filePath = fm.path
				queue = append(queue, bt)
			}
		}
		// Pass 2: Remaining blocks to continue approaching TargetPercent
		for _, fm := range loaded {
			if len(fm.blocks) <= cfg.HeadBlocks {
				continue
			}
			for _, bt := range fm.blocks[cfg.HeadBlocks:] {
				if _, dup := seen[bt.hash]; dup {
					continue
				}
				seen[bt.hash] = struct{}{}
				bt.filePath = fm.path
				queue = append(queue, bt)
			}
		}
	} else {
		// Usage-first or Random: walk ordered files and enqueue all their blocks.
		for i := range files {
			if ctx.Err() != nil {
				return finish("cancelled", ctx.Err())
			}
			raw, err := m.srv.loadManifestForVault(ctx, vault, &files[i])
			if err != nil {
				continue
			}
			mf, err := aran.ParseManifest(raw)
			if err != nil {
				continue
			}
			for _, bt := range extractManifestBlocks(mf) {
				if _, dup := seen[bt.hash]; dup {
					continue
				}
				seen[bt.hash] = struct{}{}
				bt.filePath = files[i].Path
				queue = append(queue, bt)
			}
		}
	}

	if len(queue) == 0 {
		return finish("done", nil)
	}

	// Execute bounded worker pool with incremental headroom reservation (avoiding O(N^2) directory scans
	// and never overshooting budget), O(1) disk residency check (persisting RAM-only hits), and isolated
	// fetches so fill cancellation cannot interrupt active WebDAV/SMB/NFS foreground reads.
	workers := cfg.Concurrency
	if workers <= 0 {
		workers = 4
	}
	if workers > 16 {
		workers = 16
	}

	fillCtx, fillCancel := context.WithCancel(ctx)
	defer fillCancel()

	diskDir := cs.DiskDir
	isOnDisk := func(hash string) bool {
		if diskDir == "" {
			return false
		}
		info, err := os.Stat(filepath.Join(diskDir, hash))
		return err == nil && !info.IsDir()
	}

	var budgetMu sync.Mutex
	estDiskBytes := cs.DiskBytes
	inflightBytes := int64(0)
	writesSinceSync := 0

	type reserveResult int
	const (
		reserveOK reserveResult = iota
		reserveSkipTooLarge
		reserveInflightFull
		reserveTargetReached
	)
	tryReserve := func(est int64) reserveResult {
		if est <= 0 {
			est = 1
		}
		budgetMu.Lock()
		defer budgetMu.Unlock()
		if estDiskBytes >= target {
			return reserveTargetReached
		}
		if estDiskBytes+inflightBytes >= target {
			return reserveInflightFull
		}
		if estDiskBytes+inflightBytes+est > budget {
			return reserveSkipTooLarge
		}
		inflightBytes += est
		return reserveOK
	}

	commitBlock := func(reserved int64, actual int64) (admitted bool, reached bool, needResync bool) {
		budgetMu.Lock()
		defer budgetMu.Unlock()
		inflightBytes -= reserved
		if inflightBytes < 0 {
			inflightBytes = 0
		}
		if estDiskBytes+actual > budget {
			return false, estDiskBytes >= target, false
		}
		estDiskBytes += actual
		writesSinceSync++
		needResync = writesSinceSync >= 64
		if needResync {
			writesSinceSync = 0
		}
		return true, estDiskBytes >= target, needResync
	}

	resyncDiskBytes := func() (reached bool) {
		cur := m.srv.cache.Stats().DiskBytes
		budgetMu.Lock()
		estDiskBytes = cur
		reached = estDiskBytes >= target
		budgetMu.Unlock()
		return reached
	}

	releaseReserve := func(reserved int64) {
		budgetMu.Lock()
		inflightBytes -= reserved
		if inflightBytes < 0 {
			inflightBytes = 0
		}
		budgetMu.Unlock()
	}

	taskCh := make(chan blockTask, workers*2)
	var alreadyCached atomic.Int64
	var fetched atomic.Int64
	var failed atomic.Int64
	var bytesFetched atomic.Int64
	var reachedTarget atomic.Bool

	acquireReservation := func(est int64) (admitted bool, done bool) {
		for {
			if fillCtx.Err() != nil || reachedTarget.Load() {
				return false, true
			}
			switch tryReserve(est) {
			case reserveOK:
				return true, false
			case reserveSkipTooLarge:
				return false, false
			case reserveTargetReached:
				reachedTarget.Store(true)
				fillCancel()
				return false, true
			case reserveInflightFull:
				// Another worker's in-flight write may finish and reach target (or fail); wait briefly instead of exiting.
				select {
				case <-fillCtx.Done():
					return false, true
				case <-time.After(15 * time.Millisecond):
				}
			}
		}
	}

	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for task := range taskCh {
				if fillCtx.Err() != nil || reachedTarget.Load() {
					return
				}
				if isOnDisk(task.hash) {
					alreadyCached.Add(1)
					continue
				}

				// If block is already in RAM (e.g. after disk eviction or disk-only purge), persist it directly
				// to disk when headroom permits instead of skipping or re-downloading over the network.
				var data []byte
				if memData, ok := m.srv.cache.Get(task.hash); ok {
					reserved := int64(len(memData))
					admit, done := acquireReservation(reserved)
					if done {
						return
					}
					if !admit {
						continue
					}
					okCommit, doneNow, resync := commitBlock(reserved, int64(len(memData)))
					if !okCommit {
						if doneNow {
							reachedTarget.Store(true)
							fillCancel()
							return
						}
						continue
					}
					m.srv.cache.Put(task.hash, memData)
					fetched.Add(1)
					bytesFetched.Add(int64(len(memData)))
					if resync && resyncDiskBytes() {
						doneNow = true
					}
					m.mu.Lock()
					m.status.CurrentPath = task.filePath
					m.status.BlocksAlreadyCached = int(alreadyCached.Load())
					m.status.BlocksFetched = int(fetched.Load())
					m.status.BlocksFailed = int(failed.Load())
					m.status.BytesFetched = bytesFetched.Load()
					m.mu.Unlock()
					if doneNow {
						reachedTarget.Store(true)
						fillCancel()
						return
					}
					continue
				}

				reserved := task.estBytes
				admit, done := acquireReservation(reserved)
				if done {
					return
				}
				if !admit {
					continue
				}

				var err error
				data, err = m.srv.fetcher.FetchBlockRawForFill(fillCtx, task.hash)
				if err != nil {
					releaseReserve(reserved)
					if fillCtx.Err() != nil {
						return
					}
					failCount := failed.Add(1)
					m.mu.Lock()
					m.status.BlocksFailed = int(failCount)
					m.status.LastError = fmt.Sprintf("block %s (%s): %v", shortHash(task.hash), task.filePath, err)
					m.mu.Unlock()
					if failCount <= 5 {
						log.Printf("[aran-client] best-effort cache block %s (%s) failed: %v", shortHash(task.hash), task.filePath, err)
					}
					continue
				}

				okCommit, doneNow, resync := commitBlock(reserved, int64(len(data)))
				if !okCommit {
					if doneNow {
						reachedTarget.Store(true)
						fillCancel()
						return
					}
					continue
				}
				m.srv.cache.Put(task.hash, data)
				fetched.Add(1)
				bytesFetched.Add(int64(len(data)))
				if resync && resyncDiskBytes() {
					doneNow = true
				}

				m.mu.Lock()
				m.status.CurrentPath = task.filePath
				m.status.BlocksAlreadyCached = int(alreadyCached.Load())
				m.status.BlocksFetched = int(fetched.Load())
				m.status.BlocksFailed = int(failed.Load())
				m.status.BytesFetched = bytesFetched.Load()
				m.mu.Unlock()

				if doneNow {
					reachedTarget.Store(true)
					fillCancel()
					return
				}
			}
		}()
	}

FeedLoop:
	for _, task := range queue {
		if fillCtx.Err() != nil || reachedTarget.Load() {
			break FeedLoop
		}
		select {
		case <-fillCtx.Done():
			break FeedLoop
		case taskCh <- task:
		}
	}
	close(taskCh)
	wg.Wait()

	m.mu.Lock()
	m.status.BlocksAlreadyCached = int(alreadyCached.Load())
	m.status.BlocksFetched = int(fetched.Load())
	m.status.BlocksFailed = int(failed.Load())
	m.status.BytesFetched = bytesFetched.Load()
	m.status.CurrentPath = ""
	m.mu.Unlock()

	if ctx.Err() != nil {
		return finish("cancelled", ctx.Err())
	}

	log.Printf("[aran-client] best-effort cache pass done (strategy=%s target=%.0f%% fetched=%d cached=%d failed=%d bytes=%d)",
		cfg.Strategy, cfg.TargetPercent, fetched.Load(), alreadyCached.Load(), failed.Load(), bytesFetched.Load())
	return finish("done", nil)
}

func (m *BestEffortCacheManager) walkVaultFiles(ctx context.Context, vault string, windowSize int) ([]TreeNode, error) {
	m.mu.Lock()
	startOffset := m.scanOffset
	m.mu.Unlock()

	queue := []string{"/"}
	visited := map[string]bool{"/": true}
	var files []TreeNode
	var skipped int
	truncated := false

	for len(queue) > 0 {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		dir := queue[0]
		queue = queue[1:]

		entries, err := m.srv.api.ListTree(ctx, vault, dir, false)
		if err != nil {
			if dir == "/" {
				return nil, err
			}
			continue
		}
		for _, e := range entries {
			if e.IsDir {
				if !visited[e.Path] {
					visited[e.Path] = true
					queue = append(queue, e.Path)
				}
				continue
			}
			if skipped < startOffset {
				skipped++
				continue
			}
			files = append(files, e)
			if windowSize > 0 && len(files) >= windowSize {
				truncated = true
				break
			}
		}
		if truncated {
			break
		}
	}

	// Advance rotating cursor across passes so vaults with >20,000 files cover every file over subsequent passes.
	m.mu.Lock()
	if truncated {
		m.scanOffset = startOffset + len(files)
	} else {
		m.scanOffset = 0
	}
	m.mu.Unlock()

	// If cursor wrapped past end of a shrunken vault, re-scan once from offset 0.
	if len(files) == 0 && startOffset > 0 {
		return m.walkVaultFiles(ctx, vault, windowSize)
	}
	return files, nil
}

package client

import (
	"context"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aran-fs/aran-core/aran"
	arancache "github.com/aran-fs/aran-core/cache"
	"github.com/aran-fs/aran-core/protocol"
)

const (
	WarmModeLocal = "local"
	WarmModeCDN   = "cdn"
	WarmModeBoth  = "both"

	defaultWarmConcurrency = 4
	maxWarmConcurrency     = 16
	defaultWarmMaxFiles    = 50_000
	maxWarmErrorDetails    = 50
)

// NormalizeWarmMode normalizes and validates a warm-up mode ("local", "cdn", or "both").
func NormalizeWarmMode(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "local", "cache":
		return WarmModeLocal, nil
	case "cdn", "head", "edge":
		return WarmModeCDN, nil
	case "both", "all":
		return WarmModeBoth, nil
	default:
		return "", fmt.Errorf("unsupported warm mode %q (expected local, cdn, or both)", raw)
	}
}

// WarmProgress reports live scan / block-warming counters.
type WarmProgress struct {
	Phase        string `json:"phase"` // "scanning" | "warming" | "done" | "cancelled" | "failed"
	Target       string `json:"target"`
	Vault        string `json:"vault,omitempty"`
	Mode         string `json:"mode"`
	CurrentPath  string `json:"current_path,omitempty"`
	DirsScanned  int    `json:"dirs_scanned"`
	FilesTotal   int    `json:"files_total"`
	FilesFailed  int    `json:"files_failed"`
	BlocksTotal  int    `json:"blocks_total"`
	BlocksDone   int    `json:"blocks_done"`
	BlocksCached int    `json:"blocks_cached"`
	BlocksFetched int   `json:"blocks_fetched"`
	BlocksHeaded int    `json:"blocks_headed"`
	BlocksFailed int    `json:"blocks_failed"`
	BytesCached  int64  `json:"bytes_cached"`
	BytesFetched int64  `json:"bytes_fetched"`
	ElapsedMs    int64  `json:"elapsed_ms"`
	LastError    string `json:"last_error,omitempty"`
}

// WarmResult summarizes a completed file/folder warm-up operation.
type WarmResult struct {
	Target        string        `json:"target"`
	Vault         string        `json:"vault,omitempty"`
	Mode          string        `json:"mode"`
	Recursive     bool          `json:"recursive"`
	DirsScanned   int           `json:"dirs_scanned"`
	FilesTotal    int           `json:"files_total"`
	FilesFailed   int           `json:"files_failed"`
	TotalEntries  int           `json:"total_entries"`
	UniqueBlocks  int           `json:"unique_blocks"`
	BlocksCached  int           `json:"blocks_cached"`
	BlocksFetched int           `json:"blocks_fetched"`
	BlocksHeaded  int           `json:"blocks_headed"`
	BlocksFailed  int           `json:"blocks_failed"`
	BytesCached   int64         `json:"bytes_cached"`
	BytesFetched  int64         `json:"bytes_fetched"`
	Errors        []string      `json:"errors,omitempty"`
	Duration      time.Duration `json:"-"`
	DurationMs    int64         `json:"duration_ms"`
}

// WarmVaultOptions configures warming a MetaServer vault file or directory.
type WarmVaultOptions struct {
	Vault       string
	Path        string // remote vault file or directory path (default "/")
	Recursive   bool   // recurse into subdirectories when Path is a directory
	Mode        string // "local" (default) | "cdn" | "both"
	Concurrency int    // worker count (default 4, max 16)
	MaxFiles    int    // safety cap on walked files (default 50,000)
	Progress    io.Writer
	OnProgress  func(WarmProgress)
}

// WarmSourceOptions configures warming a standalone .Aran file, local folder of .Aran files, HTTP URL, or aran:// link.
type WarmSourceOptions struct {
	Source      string
	Recursive   bool
	Mode        string // "local" (default) | "cdn" | "both"
	CDNEndpoint string
	BlockServer string
	PublicMeta  bool
	APIKey      string
	CacheDir    string
	CacheDisk   string
	CacheMem    string
	Concurrency int
	HTTPClient  *http.Client
	Progress    io.Writer
	OnProgress  func(WarmProgress)
}

// WarmJobStatus describes a background warm-up task managed by the local Web UI/API server.
type WarmJobStatus struct {
	ID         string       `json:"id,omitempty"`
	Running    bool         `json:"running"`
	Vault      string       `json:"vault,omitempty"`
	Target     string       `json:"target,omitempty"`
	Mode       string       `json:"mode,omitempty"`
	Recursive  bool         `json:"recursive"`
	StartedAt  time.Time    `json:"started_at,omitempty"`
	FinishedAt *time.Time   `json:"finished_at,omitempty"`
	Progress   WarmProgress `json:"progress"`
	Result     *WarmResult  `json:"result,omitempty"`
	Error      string       `json:"error,omitempty"`
}

// WarmVault warms a MetaServer vault file or directory using credentials and sources from prof.
func WarmVault(ctx context.Context, prof *Profile, opts WarmVaultOptions) (*WarmResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	api, bundle, vault, _, err := resolveProfileSession(ctx, prof, opts.Vault)
	if err != nil {
		return nil, err
	}
	fetcher := buildProfileFetcher(api, prof, bundle, vault)
	defer fetcher.Close()

	opts.Vault = vault
	return warmVaultCore(ctx, api, bundle, fetcher, nil, vault, opts)
}

// WarmVaultWithServer warms a MetaServer vault file or directory reusing the active LocalServer's cache and manifest cache.
func WarmVaultWithServer(ctx context.Context, ls *LocalServer, opts WarmVaultOptions) (*WarmResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if ls == nil || ls.api == nil {
		return nil, fmt.Errorf("not logged in")
	}

	ls.mu.RLock()
	bundle := ls.bundle
	defaultVault := ls.vaultSlug
	lsCache := ls.cache
	lsFetcher := ls.fetcher
	ls.mu.RUnlock()

	vault := strings.TrimSpace(opts.Vault)
	if vault == "" {
		vault = defaultVault
	}
	if vault == "" {
		vault = "default"
	}
	opts.Vault = vault

	var fetcher *CachingBlockFetcher
	if lsFetcher != nil && strings.EqualFold(vault, defaultVault) {
		fetcher = lsFetcher
	} else {
		fetcher = NewCachingBlockFetcher(ls.api, lsCache, vault, bundle)
		fetcher.InheritAutonomyFrom(lsFetcher)
		defer fetcher.Close()
	}

	return warmVaultCore(ctx, ls.api, bundle, fetcher, ls, vault, opts)
}

func warmVaultCore(
	ctx context.Context,
	api *APIClient,
	bundle *ConfigBundle,
	fetcher *CachingBlockFetcher,
	ls *LocalServer,
	vault string,
	opts WarmVaultOptions,
) (*WarmResult, error) {
	start := time.Now()
	mode, err := NormalizeWarmMode(opts.Mode)
	if err != nil {
		return nil, err
	}
	if mode == WarmModeLocal {
		if err := ensureWarmCacheEnabled(fetcher.Cache()); err != nil {
			return nil, err
		}
	}

	targetPath, err := protocol.NormalizePath(opts.Path)
	if err != nil {
		return nil, fmt.Errorf("invalid vault path %q: %w", opts.Path, err)
	}
	maxFiles := opts.MaxFiles
	if maxFiles <= 0 {
		maxFiles = defaultWarmMaxFiles
	}

	scan, hashes, err := collectVaultBlocks(ctx, api, ls, vault, targetPath, opts.Recursive, maxFiles, mode, start, opts.OnProgress)
	if err != nil {
		return nil, err
	}

	res, err := warmBlocks(ctx, warmRunParams{
		Target:       scan.Target,
		Vault:        vault,
		Mode:         mode,
		Recursive:    opts.Recursive,
		DirsScanned:  scan.DirsScanned,
		FilesTotal:   scan.FilesTotal,
		FilesFailed:  scan.FilesFailed,
		TotalEntries: scan.TotalEntries,
		Hashes:       hashes,
		InitialErrs:  scan.Errors,
		Start:        start,
		Concurrency:  opts.Concurrency,
		Fetcher:      fetcher,
		ProgressOut:  opts.Progress,
		OnProgress:   opts.OnProgress,
	})
	return res, err
}

type warmScanResult struct {
	Target       string
	DirsScanned  int
	FilesTotal   int
	FilesFailed  int
	TotalEntries int
	Errors       []string
}

func collectVaultBlocks(
	ctx context.Context,
	api *APIClient,
	ls *LocalServer,
	vault, targetPath string,
	recursive bool,
	maxFiles int,
	mode string,
	start time.Time,
	onProg func(WarmProgress),
) (*warmScanResult, []string, error) {
	scan := &warmScanResult{Target: targetPath}
	seenHashes := make(map[string]struct{})
	var uniqueHashes []string
	var dirQueue []string
	visitedDirs := make(map[string]bool)

	addManifest := func(filePath string, node *TreeNode, raw []byte) {
		m, err := aran.ParseManifest(raw)
		if err != nil {
			scan.FilesFailed++
			appendBoundedErr(&scan.Errors, fmt.Sprintf("%s: %v", filePath, err))
			return
		}
		scan.TotalEntries += len(m.BlockList)
		for _, h := range m.UniqueHashes() {
			norm := strings.ToUpper(strings.TrimSpace(h))
			if norm == "" {
				continue
			}
			if _, ok := seenHashes[norm]; !ok {
				seenHashes[norm] = struct{}{}
				uniqueHashes = append(uniqueHashes, norm)
			}
		}
		_ = node
	}

	loadEntryManifest := func(node *TreeNode) ([]byte, error) {
		if len(node.Manifest) > 0 {
			raw := []byte(node.Manifest)
			if ls != nil {
				ls.cacheManifestBytes(vault, node, raw)
			}
			return raw, nil
		}
		if ls != nil {
			return ls.loadManifestForVault(ctx, vault, node)
		}
		return api.GetManifest(ctx, vault, node.Path)
	}

	emitScan := func(cur string) {
		if onProg == nil {
			return
		}
		onProg(WarmProgress{
			Phase:       "scanning",
			Target:      scan.Target,
			Vault:       vault,
			Mode:        mode,
			CurrentPath: cur,
			DirsScanned: scan.DirsScanned,
			FilesTotal:  scan.FilesTotal,
			FilesFailed: scan.FilesFailed,
			BlocksTotal: len(uniqueHashes),
			ElapsedMs:   time.Since(start).Milliseconds(),
		})
	}

	if targetPath == "/" {
		dirQueue = append(dirQueue, "/")
	} else {
		parentPath, _ := protocol.SplitPath(targetPath)
		entries, listErr := api.ListTree(ctx, vault, parentPath, true)
		var matched *TreeNode
		if listErr == nil {
			stripped, hasAran := protocol.StripAranSuffix(targetPath)
			for i := range entries {
				if entries[i].Path == targetPath || (hasAran && entries[i].Path == stripped) {
					cp := entries[i]
					matched = &cp
					break
				}
			}
		}
		if matched != nil {
			scan.Target = matched.Path
			if matched.IsDir {
				dirQueue = append(dirQueue, matched.Path)
			} else {
				scan.FilesTotal = 1
				emitScan(matched.Path)
				raw, mErr := loadEntryManifest(matched)
				if mErr != nil {
					return nil, nil, fmt.Errorf("fetch manifest %s: %w", matched.Path, mErr)
				}
				addManifest(matched.Path, matched, raw)
			}
		} else {
			// Fallback: target might be a file whose parent listing is unavailable or exact path is needed.
			raw, mErr := api.GetManifest(ctx, vault, targetPath)
			if mErr == nil {
				scan.FilesTotal = 1
				emitScan(targetPath)
				addManifest(targetPath, &TreeNode{Path: targetPath}, raw)
			} else if listErr != nil {
				return nil, nil, fmt.Errorf("list %s: %w", parentPath, listErr)
			} else {
				return nil, nil, fmt.Errorf("warm target not found: %s", targetPath)
			}
		}
	}

	for len(dirQueue) > 0 {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		dir := dirQueue[0]
		dirQueue = dirQueue[1:]
		if visitedDirs[dir] {
			continue
		}
		visitedDirs[dir] = true
		scan.DirsScanned++
		emitScan(dir)

		entries, err := api.ListTree(ctx, vault, dir, true)
		if err != nil {
			if dir == scan.Target && len(visitedDirs) == 1 && scan.FilesTotal == 0 {
				return nil, nil, fmt.Errorf("list %s: %w", dir, err)
			}
			scan.FilesFailed++
			appendBoundedErr(&scan.Errors, fmt.Sprintf("list %s: %v", dir, err))
			continue
		}
		for i := range entries {
			if err := ctx.Err(); err != nil {
				return nil, nil, err
			}
			e := &entries[i]
			if e.IsDir {
				if recursive && !visitedDirs[e.Path] {
					dirQueue = append(dirQueue, e.Path)
				}
				continue
			}
			if scan.FilesTotal >= maxFiles {
				return nil, nil, fmt.Errorf("directory %s exceeds maximum file limit (%d)", scan.Target, maxFiles)
			}
			scan.FilesTotal++
			raw, mErr := loadEntryManifest(e)
			if mErr != nil {
				scan.FilesFailed++
				appendBoundedErr(&scan.Errors, fmt.Sprintf("%s: %v", e.Path, mErr))
				continue
			}
			addManifest(e.Path, e, raw)
		}
	}

	return scan, uniqueHashes, nil
}

// WarmSource warms a local .Aran file, a directory of .Aran files, an HTTPS manifest URL, or an aran:// link.
func WarmSource(ctx context.Context, opts WarmSourceOptions) (*WarmResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	start := time.Now()
	src := strings.TrimSpace(opts.Source)
	if src == "" {
		return nil, fmt.Errorf("source path, URL, or aran:// link is required")
	}
	mode, err := NormalizeWarmMode(opts.Mode)
	if err != nil {
		return nil, err
	}

	httpClient := opts.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 60 * time.Second}
	}

	var diskMax int64 = 4 << 30
	var diskMaxPct float64
	if strings.TrimSpace(opts.CacheDisk) != "" {
		d, pct, err := protocol.ParseDiskCacheLimit(opts.CacheDisk)
		if err != nil {
			return nil, fmt.Errorf("invalid cache-disk %q: %w", opts.CacheDisk, err)
		}
		diskMax = d
		diskMaxPct = pct
	}
	var memMax int64 = 64 << 20
	if strings.TrimSpace(opts.CacheMem) != "" {
		m, err := protocol.ParseByteSize(opts.CacheMem)
		if err != nil || m < 0 {
			return nil, fmt.Errorf("invalid cache-mem %q", opts.CacheMem)
		}
		memMax = m
	}

	var blkCache *arancache.TieredCache
	if mode != WarmModeCDN {
		cacheDir := strings.TrimSpace(opts.CacheDir)
		if cacheDir == "" {
			cacheDir = DefaultCacheDir()
		}
		if cacheDir != "-" {
			blkCache = arancache.NewTieredCache(memMax, cacheDir, diskMax)
			if diskMaxPct > 0 {
				blkCache.SetDiskLimit(0, diskMaxPct)
			}
		} else {
			blkCache = arancache.NewTieredCache(memMax, "", 0)
		}
		if err := ensureWarmCacheEnabled(blkCache); err != nil {
			return nil, err
		}
	}

	var urlInfo *AranURLInfo
	fetchSrc := src
	if IsAranURL(src) {
		parsed, err := ParseAranURL(src)
		if err != nil {
			return nil, err
		}
		urlInfo = parsed
		fetchSrc = parsed.ManifestURL
	}

	targetLabel := redactSourceURL(src)
	scan := &warmScanResult{Target: targetLabel}
	seenHashes := make(map[string]struct{})
	var uniqueHashes []string

	addManifestBytes := func(label string, raw []byte) error {
		m, err := aran.ParseManifest(raw)
		if err != nil {
			return fmt.Errorf("parse %s: %w", label, err)
		}
		scan.TotalEntries += len(m.BlockList)
		for _, h := range m.UniqueHashes() {
			norm := strings.ToUpper(strings.TrimSpace(h))
			if norm == "" {
				continue
			}
			if _, ok := seenHashes[norm]; !ok {
				seenHashes[norm] = struct{}{}
				uniqueHashes = append(uniqueHashes, norm)
			}
		}
		return nil
	}

	if strings.HasPrefix(fetchSrc, "http://") || strings.HasPrefix(fetchSrc, "https://") {
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, fetchSrc, nil)
		if reqErr != nil {
			return nil, fmt.Errorf("build manifest request: %w", reqErr)
		}
		resp, doErr := httpClient.Do(req)
		if doErr != nil {
			return nil, fmt.Errorf("download manifest %s: %w", targetLabel, doErr)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
			return nil, fmt.Errorf("download manifest %s: HTTP %d: %s", targetLabel, resp.StatusCode, strings.TrimSpace(string(body)))
		}
		rawManifest, err := readBoundedManifest(resp.Body)
		if err != nil {
			return nil, fmt.Errorf("read manifest %s: %w", targetLabel, err)
		}
		scan.FilesTotal = 1
		if err := addManifestBytes(targetLabel, rawManifest); err != nil {
			return nil, err
		}
	} else {
		fi, err := os.Stat(fetchSrc)
		if err != nil {
			return nil, fmt.Errorf("stat %s: %w", fetchSrc, err)
		}
		if fi.IsDir() {
			rootClean := filepath.Clean(fetchSrc)
			walkErr := filepath.WalkDir(rootClean, func(p string, d fs.DirEntry, wErr error) error {
				if err := ctx.Err(); err != nil {
					return err
				}
				if wErr != nil {
					scan.FilesFailed++
					appendBoundedErr(&scan.Errors, fmt.Sprintf("%s: %v", p, wErr))
					return nil
				}
				if d.IsDir() {
					if p != rootClean && !opts.Recursive {
						return filepath.SkipDir
					}
					scan.DirsScanned++
					if opts.OnProgress != nil {
						opts.OnProgress(WarmProgress{
							Phase:       "scanning",
							Target:      targetLabel,
							Mode:        mode,
							CurrentPath: p,
							DirsScanned: scan.DirsScanned,
							FilesTotal:  scan.FilesTotal,
							FilesFailed: scan.FilesFailed,
							BlocksTotal: len(uniqueHashes),
							ElapsedMs:   time.Since(start).Milliseconds(),
						})
					}
					return nil
				}
				if !d.Type().IsRegular() || !protocol.HasAranSuffix(d.Name()) {
					return nil
				}
				if scan.FilesTotal >= defaultWarmMaxFiles {
					return fmt.Errorf("directory %s exceeds maximum file limit (%d)", rootClean, defaultWarmMaxFiles)
				}
				scan.FilesTotal++
				f, oErr := os.Open(p)
				if oErr != nil {
					scan.FilesFailed++
					appendBoundedErr(&scan.Errors, fmt.Sprintf("%s: %v", p, oErr))
					return nil
				}
				raw, rErr := readBoundedManifest(f)
				_ = f.Close()
				if rErr != nil {
					scan.FilesFailed++
					appendBoundedErr(&scan.Errors, fmt.Sprintf("%s: %v", p, rErr))
					return nil
				}
				if pErr := addManifestBytes(p, raw); pErr != nil {
					scan.FilesFailed++
					appendBoundedErr(&scan.Errors, pErr.Error())
				}
				return nil
			})
			if walkErr != nil {
				return nil, walkErr
			}
		} else {
			f, err := os.Open(fetchSrc)
			if err != nil {
				return nil, fmt.Errorf("open manifest %s: %w", fetchSrc, err)
			}
			raw, rErr := readBoundedManifest(f)
			_ = f.Close()
			if rErr != nil {
				return nil, fmt.Errorf("read manifest %s: %w", fetchSrc, rErr)
			}
			scan.FilesTotal = 1
			if err := addManifestBytes(fetchSrc, raw); err != nil {
				return nil, err
			}
		}
	}

	var sources []BlockSourceInfo
	if bs := strings.TrimSpace(opts.BlockServer); bs != "" {
		sources = append(sources, BlockSourceInfo{
			Name:          "blockserver",
			Kind:          protocol.BlockSourceBlockServer,
			Endpoint:      bs,
			UsePublicMeta: opts.PublicMeta,
			APIKey:        strings.TrimSpace(opts.APIKey),
		})
	}
	cdn := strings.TrimSpace(opts.CDNEndpoint)
	if cdn == "" && len(sources) == 0 {
		if urlInfo != nil {
			cdn = urlInfo.BlockBase
		} else {
			cdn = DefaultCDNEndpoint
		}
	}
	if cdn != "" {
		sources = append(sources, BlockSourceInfo{
			Name:     "cdn",
			Kind:     protocol.BlockSourceCDN,
			Endpoint: cdn,
		})
	}

	bundle := &ConfigBundle{
		Config: &protocol.ClientConfig{
			DirectBlockFetch: true,
			P2PEnabled:       false,
		},
		BlockSources: sources,
	}
	fetcher := NewCachingBlockFetcher(nil, blkCache, "cdn", bundle)
	if opts.HTTPClient != nil {
		fetcher.httpClient = opts.HTTPClient
	}
	defer fetcher.Close()

	return warmBlocks(ctx, warmRunParams{
		Target:       scan.Target,
		Mode:         mode,
		Recursive:    opts.Recursive,
		DirsScanned:  scan.DirsScanned,
		FilesTotal:   scan.FilesTotal,
		FilesFailed:  scan.FilesFailed,
		TotalEntries: scan.TotalEntries,
		Hashes:       uniqueHashes,
		InitialErrs:  scan.Errors,
		Start:        start,
		Concurrency:  opts.Concurrency,
		Fetcher:      fetcher,
		ProgressOut:  opts.Progress,
		OnProgress:   opts.OnProgress,
	})
}

type warmRunParams struct {
	Target       string
	Vault        string
	Mode         string
	Recursive    bool
	DirsScanned  int
	FilesTotal   int
	FilesFailed  int
	TotalEntries int
	Hashes       []string
	InitialErrs  []string
	Start        time.Time
	Concurrency  int
	Fetcher      *CachingBlockFetcher
	ProgressOut  io.Writer
	OnProgress   func(WarmProgress)
}

func ensureWarmCacheEnabled(c *arancache.TieredCache) error {
	if c == nil {
		return fmt.Errorf("local cache is disabled; enable disk/memory cache or use --mode cdn")
	}
	st := c.Stats()
	if st.DiskMaxBytes <= 0 && st.DiskMaxPercent <= 0 && st.MemMaxBytes <= 0 {
		return fmt.Errorf("local cache is disabled (disk/mem cap is 0); configure cache size or use --mode cdn")
	}
	return nil
}

func appendBoundedErr(errs *[]string, msg string) {
	if len(*errs) < maxWarmErrorDetails {
		*errs = append(*errs, msg)
	}
}

func warmBlocks(ctx context.Context, p warmRunParams) (*WarmResult, error) {
	conc := p.Concurrency
	if conc <= 0 {
		conc = defaultWarmConcurrency
	}
	if conc > maxWarmConcurrency {
		conc = maxWarmConcurrency
	}
	totalBlocks := len(p.Hashes)
	if conc > totalBlocks && totalBlocks > 0 {
		conc = totalBlocks
	}

	var doneCnt, cachedCnt, fetchedCnt, headedCnt, failedCnt atomic.Int64
	var cachedBytes, fetchedBytes atomic.Int64
	var errMu sync.Mutex
	errs := append([]string(nil), p.InitialErrs...)
	lastErr := ""
	if len(errs) > 0 {
		lastErr = errs[len(errs)-1]
	}

	recordErr := func(msg string) {
		errMu.Lock()
		appendBoundedErr(&errs, msg)
		lastErr = msg
		errMu.Unlock()
	}

	snapshotProgress := func(phase string) WarmProgress {
		errMu.Lock()
		le := lastErr
		errMu.Unlock()
		return WarmProgress{
			Phase:         phase,
			Target:        p.Target,
			Vault:         p.Vault,
			Mode:          p.Mode,
			DirsScanned:   p.DirsScanned,
			FilesTotal:    p.FilesTotal,
			FilesFailed:   p.FilesFailed,
			BlocksTotal:   totalBlocks,
			BlocksDone:    int(doneCnt.Load()),
			BlocksCached:  int(cachedCnt.Load()),
			BlocksFetched: int(fetchedCnt.Load()),
			BlocksHeaded:  int(headedCnt.Load()),
			BlocksFailed:  int(failedCnt.Load()),
			BytesCached:   cachedBytes.Load(),
			BytesFetched:  fetchedBytes.Load(),
			ElapsedMs:     time.Since(p.Start).Milliseconds(),
			LastError:     le,
		}
	}

	var emitMu sync.Mutex
	var lastEmit time.Time
	emit := func(phase string, force bool) {
		if p.OnProgress == nil && p.ProgressOut == nil {
			return
		}
		emitMu.Lock()
		if !force && time.Since(lastEmit) < 150*time.Millisecond {
			emitMu.Unlock()
			return
		}
		lastEmit = time.Now()
		emitMu.Unlock()

		prog := snapshotProgress(phase)
		if p.OnProgress != nil {
			p.OnProgress(prog)
		}
		if p.ProgressOut != nil && totalBlocks > 0 {
			fmt.Fprintf(p.ProgressOut, "\r预热 [%s] %d/%d 块 (本地命中 %d | 拉取 %d | HEAD %d | 失败 %d)   ",
				prog.Mode, prog.BlocksDone, prog.BlocksTotal,
				prog.BlocksCached, prog.BlocksFetched, prog.BlocksHeaded, prog.BlocksFailed)
			if force && phase != "warming" {
				fmt.Fprintln(p.ProgressOut)
			}
		}
	}

	emit("warming", true)

	if totalBlocks > 0 {
		workCh := make(chan string)
		var wg sync.WaitGroup
		c := p.Fetcher.Cache()

		for i := 0; i < conc; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for h := range workCh {
					if ctx.Err() != nil {
						return
					}
					var blockFailed bool
					if p.Mode == WarmModeLocal || p.Mode == WarmModeBoth {
						if c != nil {
							if data, ok := c.Get(h); ok {
								cachedCnt.Add(1)
								cachedBytes.Add(int64(len(data)))
								goto maybeHead
							}
						}
						data, err := p.Fetcher.FetchBlock(ctx, h)
						if err != nil {
							blockFailed = true
							failedCnt.Add(1)
							recordErr(fmt.Sprintf("block %s: %v", h, err))
						} else {
							fetchedCnt.Add(1)
							fetchedBytes.Add(int64(len(data)))
						}
					}

				maybeHead:
					if p.Mode == WarmModeCDN || p.Mode == WarmModeBoth {
						if err := p.Fetcher.WarmBlockHead(ctx, h); err != nil {
							if !blockFailed {
								blockFailed = true
								failedCnt.Add(1)
							}
							recordErr(fmt.Sprintf("head %s: %v", h, err))
						} else {
							headedCnt.Add(1)
						}
					}
					_ = blockFailed
					doneCnt.Add(1)
					emit("warming", false)
				}
			}()
		}

		for _, h := range p.Hashes {
			select {
			case <-ctx.Done():
				goto stopFeed
			case workCh <- h:
			}
		}
	stopFeed:
		close(workCh)
		wg.Wait()
	}

	phase := "done"
	if ctx.Err() != nil {
		phase = "cancelled"
	} else if failedCnt.Load() > 0 || p.FilesFailed > 0 {
		phase = "failed"
	}
	emit(phase, true)

	dur := time.Since(p.Start)
	res := &WarmResult{
		Target:        p.Target,
		Vault:         p.Vault,
		Mode:          p.Mode,
		Recursive:     p.Recursive,
		DirsScanned:   p.DirsScanned,
		FilesTotal:    p.FilesTotal,
		FilesFailed:   p.FilesFailed,
		TotalEntries:  p.TotalEntries,
		UniqueBlocks:  totalBlocks,
		BlocksCached:  int(cachedCnt.Load()),
		BlocksFetched: int(fetchedCnt.Load()),
		BlocksHeaded:  int(headedCnt.Load()),
		BlocksFailed:  int(failedCnt.Load()),
		BytesCached:   cachedBytes.Load(),
		BytesFetched:  fetchedBytes.Load(),
		Errors:        errs,
		Duration:      dur,
		DurationMs:    dur.Milliseconds(),
	}
	return res, ctx.Err()
}

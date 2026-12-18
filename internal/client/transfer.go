package client

import (
	"context"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aran-fs/aran-core/aran"
	arancache "github.com/aran-fs/aran-core/cache"
	"github.com/aran-fs/aran-core/protocol"
)

const (
	DefaultCDNEndpoint         = "https://cdn.ivjn.cn/meta"
	DefaultCDNFallbackEndpoint = "https://cdn.ivjn.us/meta"
	DefaultDownloadConcurrency = 4
)

var (
	aranSchemeRe      = regexp.MustCompile(`(?i)(?:web\+|web%2b)?aran(?::\/\/|%3a%2f%2f)`)
	aranSchemeStartRe = regexp.MustCompile(`(?i)^(?:web\+|web%2b)?aran(?::\/\/|%3a%2f%2f)`)
	cleanAranStartRe  = regexp.MustCompile(`(?i)^(?:web\+)?aran://`)
	pctEscapeRe       = regexp.MustCompile(`(?i)%[0-9a-f]{2}`)
	blockHex40Re      = regexp.MustCompile(`^[0-9a-fA-F]{40}$`)
)

// AranURLInfo holds the resolved components of an aran:// or web+aran:// link.
type AranURLInfo struct {
	Input       string
	ManifestURL string
	BlockBase   string
	Filename    string
	URLKey      string
	URLPass     string
}

// IsAranURL reports whether s is an aran:// or web+aran:// link (including percent-encoded/doubled forms).
func IsAranURL(raw string) bool {
	s := normalizeAranURLInput(raw)
	return cleanAranStartRe.MatchString(s)
}

func normalizeAranURLInput(raw string) string {
	t := strings.TrimSpace(raw)
	if !aranSchemeStartRe.MatchString(t) {
		return t
	}
	for i := 0; i < 8; i++ {
		before := t
		if locs := aranSchemeRe.FindAllStringIndex(t, -1); len(locs) > 0 {
			last := locs[len(locs)-1]
			if last[0] > 0 && aranSchemeStartRe.MatchString(t) {
				// Only strip doubled/nested aran:// prefixes at the start (e.g. aran://aran://host/...),
				// never arbitrary substrings after a non-aran prefix.
				prefix := t[:last[0]]
				rest := prefix
				allAranPrefixes := true
				for rest != "" {
					m := aranSchemeStartRe.FindStringIndex(rest)
					if m == nil {
						allAranPrefixes = false
						break
					}
					rest = rest[m[1]:]
				}
				if allAranPrefixes {
					t = t[last[0]:]
				}
			}
		}
		if !cleanAranStartRe.MatchString(t) && pctEscapeRe.MatchString(t) {
			if decoded, err := url.PathUnescape(t); err == nil && decoded != t && aranSchemeStartRe.MatchString(strings.TrimSpace(decoded)) {
				t = strings.TrimSpace(decoded)
			}
		}
		if t == before {
			break
		}
	}
	return t
}

// sanitizeDerivedFilename safely derives a single local filename from an untrusted URL path,
// blocking Windows backslash traversal, drive prefixes, NUL/control bytes, and "." / "..".
func sanitizeDerivedFilename(rawPath string) string {
	normalized := strings.ReplaceAll(rawPath, "\\", "/")
	name := strings.TrimSpace(path.Base(normalized))
	if name == "" || name == "/" || name == "." || name == ".." {
		return "download.bin"
	}
	if strings.ContainsAny(name, `/\:`+"\x00") || filepath.VolumeName(name) != "" {
		return "download.bin"
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return "download.bin"
		}
	}
	if strings.Trim(name, ". ") == "" {
		return "download.bin"
	}
	if isWindowsReservedDeviceName(name) {
		return "download.bin"
	}
	return name
}

func isWindowsReservedDeviceName(name string) bool {
	base := strings.TrimRight(name, ". ")
	if dot := strings.IndexByte(base, '.'); dot >= 0 {
		base = base[:dot]
	}
	switch strings.ToUpper(base) {
	case "CON", "PRN", "AUX", "NUL",
		"COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
		"LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9":
		return true
	default:
		return false
	}
}

// ParseAranURL parses an aran:// or web+aran:// link into HTTPS manifest and /meta block endpoints.
func ParseAranURL(raw string) (*AranURLInfo, error) {
	norm := normalizeAranURLInput(raw)
	if !cleanAranStartRe.MatchString(norm) {
		return nil, fmt.Errorf("not an aran:// or web+aran:// link: %s", raw)
	}
	u, err := url.Parse(norm)
	if err != nil {
		return nil, fmt.Errorf("invalid aran URL: %w", err)
	}
	if u.User != nil {
		return nil, fmt.Errorf("aran URL must not contain userinfo")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "aran" && scheme != "web+aran" {
		return nil, fmt.Errorf("unsupported scheme %q (expected aran or web+aran)", u.Scheme)
	}
	if strings.TrimSpace(u.Host) == "" {
		return nil, fmt.Errorf("aran URL is missing host: %s", raw)
	}
	escPath := u.EscapedPath()
	if escPath == "" {
		escPath = u.Path
	}
	if escPath == "" || escPath == "/" {
		return nil, fmt.Errorf("aran URL is missing manifest path: %s", raw)
	}
	manifestURL := "https://" + u.Host + escPath
	blockBase := "https://" + u.Host + "/meta"
	baseName := sanitizeDerivedFilename(u.Path)
	filename := baseName
	if stripped, ok := protocol.StripAranSuffix(baseName); ok {
		filename = sanitizeDerivedFilename(stripped)
	}
	q := u.Query()
	return &AranURLInfo{
		Input:       raw,
		ManifestURL: manifestURL,
		BlockBase:   blockBase,
		Filename:    filename,
		URLKey:      q.Get("key"),
		URLPass:     q.Get("pass"),
	}, nil
}

// buildCDNBlockSources resolves ordered CDN block endpoints for standalone `fetch` and `warm` commands:
//   - Explicit --cdn: tries <cdn>/<HASH> first, and also <cdn>/meta/<HASH> as fallback if <cdn> does not already end in /meta.
//   - Implicit (no --cdn):
//     1) aran:// link -> https://<host>/meta (then https://<host>)
//     2) http(s):// manifest URL -> <scheme>://<host>/meta (then <scheme>://<host>)
//     3) Default CDN mirrors -> https://cdn.ivjn.cn/meta, then https://cdn.ivjn.us/meta
func buildCDNBlockSources(explicitCDN, manifestURL string, urlInfo *AranURLInfo) []BlockSourceInfo {
	var out []BlockSourceInfo
	seen := make(map[string]struct{})
	add := func(name, ep string, priority int) {
		ep = strings.TrimRight(strings.TrimSpace(ep), "/")
		if ep == "" {
			return
		}
		key := strings.ToLower(ep)
		if _, dup := seen[key]; dup {
			return
		}
		seen[key] = struct{}{}
		out = append(out, BlockSourceInfo{
			Name:     name,
			Kind:     protocol.BlockSourceCDN,
			Endpoint: ep,
			Priority: priority,
		})
	}

	if cdn := strings.TrimRight(strings.TrimSpace(explicitCDN), "/"); cdn != "" {
		add("cli-cdn", cdn, 20)
		if !strings.HasSuffix(strings.ToLower(cdn), "/meta") {
			add("cli-cdn-meta", cdn+"/meta", 25)
		}
		return out
	}

	if urlInfo != nil && strings.TrimSpace(urlInfo.BlockBase) != "" {
		add("aran-origin-meta", urlInfo.BlockBase, 20)
		if u, err := url.Parse(urlInfo.BlockBase); err == nil && u.Scheme != "" && u.Host != "" {
			add("aran-origin-root", u.Scheme+"://"+u.Host, 25)
		}
	} else if strings.HasPrefix(manifestURL, "http://") || strings.HasPrefix(manifestURL, "https://") {
		if u, err := url.Parse(manifestURL); err == nil && u.Scheme != "" && u.Host != "" {
			origin := u.Scheme + "://" + u.Host
			add("url-origin-meta", origin+"/meta", 20)
			add("url-origin-root", origin, 25)
		}
	}

	add("default-cdn-cn", DefaultCDNEndpoint, 30)
	add("default-cdn-us", DefaultCDNFallbackEndpoint, 35)
	return out
}

// FetchOptions configures standalone .Aran decryption & download from a local pool, CDN, or BlockServer (no login required).
type FetchOptions struct {
	Source        string // local .Aran file path, http(s):// URL, or aran:// / web+aran:// URL
	OutputPath    string // destination local file path; auto-derived if empty
	PoolDir       string // optional local block pool directory (offline decrypt; auto-detected at <manifest-dir>/meta when no CDN/BlockServer specified)
	CDNEndpoint   string // CDN base URL (default: infer <origin>/meta from URL, else https://cdn.ivjn.cn/meta)
	BlockServer   string // optional BlockServer base URL (<base>/v1/blocks/<HASH> or /meta/<HASH>)
	PublicMeta    bool   // use BlockServer /meta/<HASH> when BlockServer is set
	APIKey        string // optional Bearer token for BlockServer
	Key           string // optional decryption key override
	Password      string // optional key_wrap password
	KEMPrivateKey string // optional ML-KEM decapsulation seed (Base64)
	Raw           bool   // save raw .Aran manifest without decrypting
	Concurrency   int    // parallel block download workers (default 4, 1-32)
	Prefetch      int    // legacy alias / minimum concurrency hint
	CacheDir      string // optional local disk cache dir ("" = user cache dir, "-" = disable disk cache)
	Progress      io.Writer
	HTTPClient    *http.Client // optional HTTP client override (used in tests)
}

type localPoolBlockFetcher struct {
	dir      string
	fallback aran.BlockFetcher
}

func (f *localPoolBlockFetcher) FetchBlock(ctx context.Context, hash string) ([]byte, error) {
	norm := strings.ToUpper(strings.TrimSpace(hash))
	if !blockHex40Re.MatchString(norm) {
		return nil, fmt.Errorf("invalid block hash %q", hash)
	}
	p := filepath.Join(f.dir, norm)
	var data []byte
	var err error
	if fp, openErr := os.Open(p); openErr != nil {
		err = openErr
	} else {
		data, err = readBoundedBody(fp, -1, maxBlockTransferBytes)
		_ = fp.Close()
	}
	if err == nil {
		if aran.BlockHash(data) != norm {
			log.Printf("[aran-client] local pool block %s corrupted (dir=%s); falling back=%v", shortHash(norm), f.dir, f.fallback != nil)
			if f.fallback != nil {
				return f.fallback.FetchBlock(ctx, norm)
			}
			return nil, fmt.Errorf("local pool block %s corrupted: %w", norm, aran.ErrBlockIntegrity)
		}
		return data, nil
	}
	if f.fallback != nil {
		return f.fallback.FetchBlock(ctx, norm)
	}
	return nil, fmt.Errorf("local pool %s missing block %s: %w", f.dir, norm, err)
}

// FetchResult summarizes a completed FetchFromCDN / DownloadFile transfer.
type FetchResult struct {
	OutputPath string
	Bytes      int64
	Blocks     int
	Method     string
	Duration   time.Duration
}

func resolveFetchSecret(keyOverride, passwordOverride, kemPrivOverride, urlKey, urlPass string, manifest *aran.Manifest) ([]byte, error) {
	var keyBytes []byte
	if keyOverride != "" {
		keyBytes = []byte(keyOverride)
	} else if urlKey != "" {
		keyBytes = []byte(urlKey)
	}
	defer clear(keyBytes)

	var passBytes []byte
	if manifest != nil && manifest.KeyWrap != nil && manifest.KeyWrap.KEM != "" {
		// Reusable ML-KEM private seeds must never be sourced from URL ?pass= query strings.
		if kemPrivOverride != "" {
			passBytes = []byte(kemPrivOverride)
		} else if passwordOverride != "" {
			passBytes = []byte(passwordOverride)
		} else if urlPass != "" && len(keyBytes) == 0 && manifest.Key == "" {
			return nil, fmt.Errorf("ML-KEM protected manifest (%s) cannot use URL ?pass=; provide --kem-private-key, --kem-private-key-file, or ARAN_KEM_PRIVATE_KEY out-of-band", manifest.KeyWrap.KEM)
		}
	} else {
		if passwordOverride != "" {
			passBytes = []byte(passwordOverride)
		} else if urlPass != "" {
			passBytes = []byte(urlPass)
		}
	}
	defer clear(passBytes)
	resolved, err := aran.ResolveKey(keyBytes, manifest, passBytes)
	if err != nil {
		return nil, err
	}
	// Return an independent copy so deferred clear(keyBytes) cannot wipe the
	// returned slice and callers clearing the returned key cannot mutate aran.DefaultKey.
	out := make([]byte, len(resolved))
	copy(out, resolved)
	return out, nil
}

// FetchFromCDN downloads and decrypts a .Aran file using a CDN (default https://cdn.ivjn.cn/meta), BlockServer, or aran:// link.
func FetchFromCDN(ctx context.Context, opts FetchOptions) (*FetchResult, error) {
	start := time.Now()
	src := strings.TrimSpace(opts.Source)
	if src == "" {
		return nil, fmt.Errorf("source .Aran URL or local manifest path is required")
	}

	httpClient := opts.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{
			Timeout:   60 * time.Second,
			Transport: newResilientHTTPTransport(),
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

	var rawManifest []byte
	var err error
	var inferredName string
	isLocalManifest := false

	if strings.HasPrefix(fetchSrc, "http://") || strings.HasPrefix(fetchSrc, "https://") {
		rawManifest, err = doHTTPGetWithRetry(ctx, httpClient, fetchSrc, maxManifestBytes, defaultHTTPMaxAttempts, defaultHTTPRetryBaseWait, "download manifest")
		if err != nil {
			return nil, fmt.Errorf("download manifest %s: %w", redactSourceURL(fetchSrc), err)
		}
		if u, uErr := url.Parse(fetchSrc); uErr == nil {
			inferredName = sanitizeDerivedFilename(u.Path)
		}
	} else {
		isLocalManifest = true
		rawManifest, err = readBoundedManifestFile(fetchSrc)
		if err != nil {
			return nil, fmt.Errorf("read local manifest %s: %w", fetchSrc, err)
		}
		inferredName = filepath.Base(fetchSrc)
	}

	outPath := strings.TrimSpace(opts.OutputPath)
	if outPath == "" {
		name := sanitizeDerivedFilename(inferredName)
		if !opts.Raw {
			if stripped, ok := protocol.StripAranSuffix(name); ok {
				name = sanitizeDerivedFilename(stripped)
			}
		} else if !protocol.HasAranSuffix(name) {
			name += ".Aran"
		}
		outPath = name
	}

	if opts.Raw {
		if err := writeFileAtomic(outPath, func(w io.Writer) (int64, error) {
			n, wErr := w.Write(rawManifest)
			return int64(n), wErr
		}); err != nil {
			return nil, err
		}
		return &FetchResult{
			OutputPath: outPath,
			Bytes:      int64(len(rawManifest)),
			Method:     "RAW",
			Duration:   time.Since(start),
		}, nil
	}

	manifest, err := aran.ParseManifest(rawManifest)
	if err != nil {
		return nil, fmt.Errorf("parse .Aran manifest: %w", err)
	}

	var urlKey, urlPass string
	if urlInfo != nil {
		urlKey = urlInfo.URLKey
		urlPass = urlInfo.URLPass
	}
	resolvedKey, err := resolveFetchSecret(opts.Key, opts.Password, opts.KEMPrivateKey, urlKey, urlPass, manifest)
	if err != nil {
		return nil, fmt.Errorf("resolve decryption key: %w", err)
	}

	explicitPool := strings.TrimSpace(opts.PoolDir)
	explicitRemote := strings.TrimSpace(opts.CDNEndpoint) != "" || strings.TrimSpace(opts.BlockServer) != ""
	poolDir := explicitPool
	if poolDir != "" {
		fi, statErr := os.Stat(poolDir)
		if statErr != nil || !fi.IsDir() {
			return nil, fmt.Errorf("本地块池目录不存在或不是目录: %s", poolDir)
		}
	} else if isLocalManifest && !explicitRemote {
		candidate := filepath.Join(filepath.Dir(fetchSrc), "meta")
		if fi, statErr := os.Stat(candidate); statErr == nil && fi.IsDir() {
			poolDir = candidate
		}
	}

	var blockFetcher aran.BlockFetcher
	if explicitPool != "" && !explicitRemote {
		blockFetcher = &localPoolBlockFetcher{dir: poolDir}
	} else {
		var sources []BlockSourceInfo
		if bs := strings.TrimSpace(opts.BlockServer); bs != "" {
			sources = append(sources, BlockSourceInfo{
				Name:          "cli-blockserver",
				Kind:          protocol.BlockSourceBlockServer,
				Endpoint:      strings.TrimRight(bs, "/"),
				APIKey:        strings.TrimSpace(opts.APIKey),
				UsePublicMeta: opts.PublicMeta,
				Priority:      10,
			})
		}
		if len(sources) == 0 || strings.TrimSpace(opts.CDNEndpoint) != "" {
			sources = append(sources, buildCDNBlockSources(opts.CDNEndpoint, fetchSrc, urlInfo)...)
		}

		cacheDir := opts.CacheDir
		var diskMax int64 = 1 << 30 // 1 GiB default for CLI cache
		if cacheDir == "-" {
			cacheDir = ""
			diskMax = 0
		} else if cacheDir == "" {
			cacheDir = DefaultCacheDir()
		}
		blkCache := arancache.NewTieredCache(64<<20, cacheDir, diskMax)

		cfg := protocol.DefaultClientConfig([16]byte{})
		cfg.DirectBlockFetch = true
		bundle := &ConfigBundle{
			Config:       cfg,
			BlockSources: sources,
		}
		fetcher := NewCachingBlockFetcher(nil, blkCache, "cdn", bundle)
		if opts.HTTPClient != nil {
			fetcher.httpClient = opts.HTTPClient
		}
		defer fetcher.Close()

		if poolDir != "" {
			blockFetcher = &localPoolBlockFetcher{dir: poolDir, fallback: fetcher}
		} else {
			blockFetcher = fetcher
		}
	}

	workers := resolveDownloadWorkers(opts.Concurrency, opts.Prefetch)
	Debugf("transfer", "fetch start: source=%s out=%s blocks=%d method=%s workers=%d pool=%s",
		redactSourceURL(src), outPath, len(manifest.BlockList), manifest.Method, workers, poolDir)
	written, err := downloadManifestParallel(ctx, outPath, manifest, resolvedKey, blockFetcher, workers, opts.Progress)
	if err != nil {
		Debugf("transfer", "fetch failed: source=%s err=%v", redactSourceURL(src), err)
		return nil, err
	}
	Debugf("transfer", "fetch done: out=%s bytes=%d dur=%s", outPath, written, time.Since(start).Round(time.Millisecond))
	return &FetchResult{
		OutputPath: outPath,
		Bytes:      written,
		Blocks:     len(manifest.BlockList),
		Method:     manifest.Method,
		Duration:   time.Since(start),
	}, nil
}

// UploadOptions configures uploading a local file to a logged-in MetaServer vault.
type UploadOptions struct {
	Vault        string
	LocalPath    string
	RemotePath   string
	Method       string // AES | AES-GCM | AES-GCM-DET | SM4 | BLOWFISH | NONE (empty = vault default)
	BlockSize    int    // 0 = vault default
	Key          string // optional explicit encryption key
	Password     string // optional key_wrap password
	KEMPublicKey string // optional ML-KEM encapsulation key (Base64)
	KEM          string // optional ML-KEM algorithm (ml-kem-768 | ml-kem-1024)
	Concurrency  int    // concurrent block upload workers (default 4, 1-16)
	Raw          bool   // upload local file directly as a .Aran manifest without re-encrypting
	Progress     io.Writer
}

// UploadResult summarizes an uploaded file.
type UploadResult struct {
	Vault      string        `json:"vault"`
	RemotePath string        `json:"remote_path"`
	SizeBytes  int64         `json:"size_bytes"`
	Blocks     int           `json:"blocks"`
	Method     string        `json:"method"`
	Duration   time.Duration `json:"-"`
	DurationMs int64         `json:"duration_ms"`
}

// DownloadOptions configures downloading a file from a logged-in MetaServer vault.
type DownloadOptions struct {
	Vault         string
	RemotePath    string
	OutputPath    string
	Key           string
	Password      string
	KEMPrivateKey string
	Raw           bool
	Concurrency   int
	Prefetch      int
	Progress      io.Writer
}

func resolveProfileSession(ctx context.Context, prof *Profile, vaultOverride string) (*APIClient, *ConfigBundle, string, *VaultInfo, error) {
	if prof == nil || prof.Token == "" || prof.ServerURL == "" {
		return nil, nil, "", nil, fmt.Errorf("未登录，请先运行: aran-cli login --server https://meta.ivjn.us --email you@example.com")
	}
	api := NewAPIClient(prof.ServerURL, prof.Token)
	bundle := prof.Bundle
	if bundle == nil || bundle.Config == nil {
		b, err := api.PullConfig(ctx, true)
		if err != nil {
			return nil, nil, "", nil, fmt.Errorf("拉取云端配置失败: %w", err)
		}
		bundle = b
		prof.Bundle = b
	}
	vault := strings.TrimSpace(vaultOverride)
	if vault == "" && bundle.Config != nil {
		vault = bundle.Config.DefaultVault
	}
	if vault == "" {
		vault = "default"
	}
	var vi *VaultInfo
	for i := range bundle.Vaults {
		if bundle.Vaults[i].Slug == vault {
			vi = &bundle.Vaults[i]
			break
		}
	}
	return api, bundle, vault, vi, nil
}

func buildProfileFetcher(api *APIClient, prof *Profile, bundle *ConfigBundle, vault string) *CachingBlockFetcher {
	cacheBase := ""
	var memMax int64 = 64 << 20
	var diskMax int64 = 4 << 30
	var diskMaxPct float64
	if bundle != nil && bundle.Config != nil {
		cacheBase = bundle.Config.CacheDir
		if m, err := protocol.ParseByteSize(bundle.Config.CacheMemBytes); err == nil && m >= 0 {
			memMax = m
		}
		if strings.TrimSpace(bundle.Config.CacheDiskBytes) != "" {
			if d, pct, err := protocol.ParseDiskCacheLimit(bundle.Config.CacheDiskBytes); err == nil {
				diskMax = d
				diskMaxPct = pct
			}
		}
	}
	disableDiskCache := strings.TrimSpace(cacheBase) == "-"
	cacheDir := ""
	if disableDiskCache {
		diskMax = 0
		diskMaxPct = 0
		cacheBase = DefaultCacheDir()
	} else {
		cacheDir = ScopedCacheDirForProfile(cacheBase, prof)
	}
	blkCache := arancache.NewTieredCache(memMax, cacheDir, diskMax)
	if diskMaxPct > 0 {
		blkCache.SetDiskLimit(0, diskMaxPct)
	}
	fetcher := NewCachingBlockFetcher(api, blkCache, vault, bundle)
	if prof != nil {
		autoCfg := prof.EffectiveAutonomy()
		// One-shot CLI transfers exit upon completion, so keep cloud uploads synchronous instead of
		// acknowledging async uploads whose background worker would be canceled on Close().
		autoCfg.CollabAsyncUpload = false
		if autoCfg.NeedsDomainMesh() {
			// Bind an ephemeral reachable LAN address (0.0.0.0:0) when advertising via multicast beacon
			// so other LAN clients can fetch in-flight staged blocks during CLI uploads without colliding with a daemon.
			if autoCfg.BeaconPort > 0 {
				autoCfg.ListenAddr = "0.0.0.0:0"
			} else {
				autoCfg.ListenAddr = "127.0.0.1:0"
			}
			if err := fetcher.ReconcileAutonomy(prof, autoCfg, cacheBase); err == nil {
				if node := fetcher.AutonomyNode(); node != nil && ((autoCfg.Enabled && autoCfg.Replicas > 1) || len(autoCfg.StaticPeers) > 0) {
					waitCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
					minPeers := 1
					if autoCfg.Enabled && autoCfg.Replicas > 1 {
						minPeers = autoCfg.Replicas - 1
					}
					node.WaitForPeers(waitCtx, minPeers, 1500*time.Millisecond)
					cancel()
				}
			}
		} else {
			_ = fetcher.ReconcileAutonomy(prof, autoCfg, cacheBase)
		}
	}
	return fetcher
}

// ListVaultPath lists files and directories under remotePath in a logged-in MetaServer vault.
func ListVaultPath(ctx context.Context, prof *Profile, vaultOverride, remotePath string) (string, []TreeNode, error) {
	api, _, vault, _, err := resolveProfileSession(ctx, prof, vaultOverride)
	if err != nil {
		return "", nil, err
	}
	norm, err := protocol.NormalizePath(remotePath)
	if err != nil {
		return "", nil, err
	}
	entries, err := api.ListTree(ctx, vault, norm, false)
	if err != nil {
		return "", nil, err
	}
	return vault, entries, nil
}

// MakeVaultDir creates a directory on MetaServer.
func MakeVaultDir(ctx context.Context, prof *Profile, vaultOverride, remotePath string) (string, string, error) {
	api, _, vault, _, err := resolveProfileSession(ctx, prof, vaultOverride)
	if err != nil {
		return "", "", err
	}
	norm, err := protocol.NormalizePath(remotePath)
	if err != nil || norm == "/" {
		return "", "", fmt.Errorf("无效的远端目录路径 %q", remotePath)
	}
	if err := api.Mkdir(ctx, vault, norm); err != nil {
		return "", "", err
	}
	return vault, norm, nil
}

// MoveVaultNode moves or renames a file or directory on MetaServer.
func MoveVaultNode(ctx context.Context, prof *Profile, vaultOverride, srcPath, dstPath string, overwrite bool) (string, string, string, error) {
	api, _, vault, _, err := resolveProfileSession(ctx, prof, vaultOverride)
	if err != nil {
		return "", "", "", err
	}
	normSrc, err := protocol.NormalizePath(srcPath)
	if err != nil || normSrc == "/" {
		return "", "", "", fmt.Errorf("无效的源路径 %q", srcPath)
	}
	normDst, err := protocol.NormalizePath(dstPath)
	if err != nil || normDst == "/" {
		return "", "", "", fmt.Errorf("无效的目标路径 %q", dstPath)
	}
	if err := api.MoveNode(ctx, vault, normSrc, normDst, overwrite); err != nil {
		return "", "", "", err
	}
	return vault, normSrc, normDst, nil
}

// DeleteVaultNode deletes a file or directory on MetaServer.
func DeleteVaultNode(ctx context.Context, prof *Profile, vaultOverride, targetPath string, recursive bool) (string, string, error) {
	api, _, vault, _, err := resolveProfileSession(ctx, prof, vaultOverride)
	if err != nil {
		return "", "", err
	}
	norm, err := protocol.NormalizePath(targetPath)
	if err != nil || norm == "/" {
		return "", "", fmt.Errorf("拒绝删除根目录或无效路径 %q", targetPath)
	}
	if err := api.DeleteNode(ctx, vault, norm, recursive); err != nil {
		return "", "", err
	}
	return vault, norm, nil
}

// ValidateCipherMethod returns the normalized uppercase .Aran cipher method or an error if unsupported.
func ValidateCipherMethod(method string) (string, error) {
	m := strings.ToUpper(strings.TrimSpace(method))
	switch m {
	case "AES", "AES-GCM", "AES-GCM-DET", "SM4", "BLOWFISH", "RSA", "NONE":
		return m, nil
	default:
		return "", fmt.Errorf("unsupported cipher method %q (expected AES, AES-GCM, AES-GCM-DET, SM4, BLOWFISH, RSA, or NONE)", method)
	}
}

func resolveVaultWriteOptions(vi *VaultInfo, methodOverride string, blockSizeOverride int, keyOverride, passwordOverride, kemPubOverride, kemOverride string, embedKey bool) (aran.EncryptOptions, error) {
	explicitPw := passwordOverride
	explicitKemPub := strings.TrimSpace(kemPubOverride)
	if explicitPw != "" && explicitKemPub != "" {
		return aran.EncryptOptions{}, fmt.Errorf("--password and --kem-public-key are mutually exclusive")
	}
	if embedKey && (explicitPw != "" || explicitKemPub != "") {
		return aran.EncryptOptions{}, fmt.Errorf("embed_key cannot be combined with password or ML-KEM key_wrap")
	}

	method := strings.TrimSpace(methodOverride)
	blockSize := blockSizeOverride
	var keyBytes []byte
	if vi != nil {
		if method == "" && vi.DefaultMethod != "" {
			method = vi.DefaultMethod
		}
		if blockSize <= 0 && vi.DefaultBlockSize > 0 {
			blockSize = vi.DefaultBlockSize
		}
		if vi.DefaultKey != "" && explicitKemPub == "" && explicitPw == "" {
			keyBytes = []byte(vi.DefaultKey)
		}
	}
	if method == "" {
		method = "AES"
	}
	normMethod, err := ValidateCipherMethod(method)
	if err != nil {
		return aran.EncryptOptions{}, err
	}
	if blockSize <= 0 {
		blockSize = aran.DefaultBlockSize
	}
	if keyOverride != "" {
		keyBytes = []byte(keyOverride)
	}

	var wrapPass, wrapKemPub []byte
	wrapKem := strings.TrimSpace(kemOverride)
	if explicitKemPub != "" {
		wrapKemPub = []byte(explicitKemPub)
	} else if explicitPw != "" {
		wrapPass = []byte(explicitPw)
	} else if !embedKey && vi != nil {
		if vk := strings.TrimSpace(vi.DefaultKEMPublicKey); vk != "" {
			wrapKemPub = []byte(vk)
			if wrapKem == "" {
				wrapKem = strings.TrimSpace(vi.DefaultKEM)
			}
		} else if vi.DefaultPassword != "" && strings.TrimSpace(vi.DefaultKEMPrivateKey) == "" {
			wrapPass = []byte(vi.DefaultPassword)
		}
	}

	return aran.EncryptOptions{
		Method:           normMethod,
		BlockSize:        blockSize,
		Key:              keyBytes,
		EmbedPlainKey:    embedKey,
		WrapPassword:     wrapPass,
		WrapKEMPublicKey: wrapKemPub,
		WrapKEM:          wrapKem,
	}, nil
}

// UploadFile encrypts a local file, deduplicates/uploads missing blocks, and saves its .Aran manifest on MetaServer.
func UploadFile(ctx context.Context, prof *Profile, opts UploadOptions) (*UploadResult, error) {
	start := time.Now()
	api, bundle, vault, vi, err := resolveProfileSession(ctx, prof, opts.Vault)
	if err != nil {
		return nil, err
	}

	localPath := strings.TrimSpace(opts.LocalPath)
	if localPath == "" {
		return nil, fmt.Errorf("local file path is required")
	}
	fi, statErr := os.Stat(localPath)
	if statErr != nil {
		return nil, fmt.Errorf("open local file %s: %w", localPath, statErr)
	}
	if fi.IsDir() {
		dstHint := strings.TrimSpace(opts.RemotePath)
		if dstHint == "" {
			dstHint = "/" + filepath.Base(localPath)
		}
		return nil, fmt.Errorf("%q 是目录而非单文件；请使用 'aran-cli upload --pack %s %s' 打包上传目录", localPath, localPath, dstHint)
	}
	f, err := os.Open(localPath)
	if err != nil {
		return nil, fmt.Errorf("open local file %s: %w", localPath, err)
	}
	defer f.Close()

	remote := strings.TrimSpace(opts.RemotePath)
	if remote == "" {
		remote = "/" + filepath.Base(localPath)
	} else if strings.HasSuffix(remote, "/") {
		remote = remote + filepath.Base(localPath)
	}
	normRemote, err := protocol.NormalizePath(remote)
	if err != nil {
		return nil, fmt.Errorf("invalid remote path %q: %w", remote, err)
	}
	if opts.Raw {
		if stripped, ok := protocol.StripAranSuffix(normRemote); ok {
			normRemote = stripped
		}
		rawManifest, rErr := io.ReadAll(f)
		if rErr != nil {
			return nil, rErr
		}
		m, pErr := aran.ParseManifest(rawManifest)
		if pErr != nil {
			return nil, fmt.Errorf("invalid .Aran manifest: %w", pErr)
		}
		if _, err := api.PutManifest(ctx, vault, normRemote, rawManifest); err != nil {
			return nil, err
		}
		dur := time.Since(start)
		return &UploadResult{
			Vault:      vault,
			RemotePath: normRemote,
			SizeBytes:  m.Size,
			Blocks:     len(m.BlockList),
			Method:     m.Method,
			Duration:   dur,
			DurationMs: dur.Milliseconds(),
		}, nil
	}

	encOpts, err := resolveVaultWriteOptions(vi, opts.Method, opts.BlockSize, opts.Key, opts.Password, opts.KEMPublicKey, opts.KEM, false)
	if err != nil {
		return nil, err
	}
	if opts.Concurrency > 0 {
		encOpts.Concurrency = opts.Concurrency
	} else {
		encOpts.Concurrency = DefaultDownloadConcurrency
	}

	fetcher := buildProfileFetcher(api, prof, bundle, vault)
	defer fetcher.Close()

	var reader io.Reader = f
	var stopProg func(ok bool)
	if opts.Progress != nil && fi.Size() > 0 {
		pr, done := newUploadProgressReader(f, fi.Size(), opts.Progress, encOpts.Concurrency)
		reader = pr
		stopProg = done
	}

	Debugf("transfer", "upload start: local=%s remote=%s vault=%s method=%s workers=%d",
		localPath, normRemote, vault, encOpts.Method, encOpts.Concurrency)
	manifest, rawManifest, err := aran.EncryptStream(ctx, reader, encOpts, fetcher)
	if stopProg != nil {
		stopProg(err == nil)
	}
	if err != nil {
		Debugf("transfer", "upload failed: remote=%s err=%v", normRemote, err)
		return nil, fmt.Errorf("encrypt & upload blocks: %w", err)
	}

	if _, err := api.PutManifest(ctx, vault, normRemote, rawManifest); err != nil {
		return nil, fmt.Errorf("save manifest to MetaServer: %w", err)
	}

	dur := time.Since(start)
	return &UploadResult{
		Vault:      vault,
		RemotePath: normRemote,
		SizeBytes:  manifest.Size,
		Blocks:     len(manifest.BlockList),
		Method:     manifest.Method,
		Duration:   dur,
		DurationMs: dur.Milliseconds(),
	}, nil
}

// DownloadFile fetches a .Aran manifest from MetaServer and streams the decrypted file to disk.
func DownloadFile(ctx context.Context, prof *Profile, opts DownloadOptions) (*FetchResult, error) {
	start := time.Now()
	api, bundle, vault, vi, err := resolveProfileSession(ctx, prof, opts.Vault)
	if err != nil {
		return nil, err
	}

	normRemote, err := protocol.NormalizePath(opts.RemotePath)
	if err != nil || normRemote == "/" {
		return nil, fmt.Errorf("invalid remote file path %q", opts.RemotePath)
	}
	if stripped, ok := protocol.StripAranSuffix(normRemote); ok {
		normRemote = stripped
	}

	rawManifest, err := api.GetManifest(ctx, vault, normRemote)
	if err != nil {
		return nil, fmt.Errorf("fetch manifest %s: %w", normRemote, err)
	}

	outPath := strings.TrimSpace(opts.OutputPath)
	if outPath == "" {
		_, base := protocol.SplitPath(normRemote)
		outPath = base
		if opts.Raw && !protocol.HasAranSuffix(outPath) {
			outPath += ".Aran"
		}
	} else if fi, statErr := os.Stat(outPath); statErr == nil && fi.IsDir() {
		_, base := protocol.SplitPath(normRemote)
		if opts.Raw && !protocol.HasAranSuffix(base) {
			base += ".Aran"
		}
		outPath = filepath.Join(outPath, base)
	}

	if opts.Raw {
		if err := writeFileAtomic(outPath, func(w io.Writer) (int64, error) {
			n, wErr := w.Write(rawManifest)
			return int64(n), wErr
		}); err != nil {
			return nil, err
		}
		return &FetchResult{
			OutputPath: outPath,
			Bytes:      int64(len(rawManifest)),
			Method:     "RAW",
			Duration:   time.Since(start),
		}, nil
	}

	manifest, err := aran.ParseManifest(rawManifest)
	if err != nil {
		return nil, fmt.Errorf("parse manifest: %w", err)
	}

	resolvedKey, err := resolveVaultDecryptionKey(manifest, vi, opts.Key, opts.Password, opts.KEMPrivateKey)
	if err != nil {
		return nil, fmt.Errorf("resolve decryption key: %w", err)
	}
	defer clear(resolvedKey)

	fetcher := buildProfileFetcher(api, prof, bundle, vault)
	defer fetcher.Close()

	workers := resolveDownloadWorkers(opts.Concurrency, opts.Prefetch)
	Debugf("transfer", "download start: remote=%s vault=%s out=%s blocks=%d method=%s workers=%d",
		normRemote, vault, outPath, len(manifest.BlockList), manifest.Method, workers)
	written, err := downloadManifestParallel(ctx, outPath, manifest, resolvedKey, fetcher, workers, opts.Progress)
	if err != nil {
		Debugf("transfer", "download failed: remote=%s vault=%s err=%v", normRemote, vault, err)
		return nil, err
	}
	Debugf("transfer", "download done: remote=%s out=%s bytes=%d dur=%s", normRemote, outPath, written, time.Since(start).Round(time.Millisecond))
	return &FetchResult{
		OutputPath: outPath,
		Bytes:      written,
		Blocks:     len(manifest.BlockList),
		Method:     manifest.Method,
		Duration:   time.Since(start),
	}, nil
}

func resolveDownloadWorkers(concurrency, prefetch int) int {
	w := concurrency
	if w <= 0 {
		if prefetch > 0 {
			w = prefetch
		} else {
			w = DefaultDownloadConcurrency
		}
	}
	if w < 1 {
		w = 1
	}
	if w > 32 {
		w = 32
	}
	return w
}

// downloadManifestParallel fetches and decrypts unique manifest blocks concurrently across `workers` goroutines
// and writes each extent directly to its target file offset (zero head-of-line blocking, deduplicated per hash).
func downloadManifestParallel(
	ctx context.Context,
	outPath string,
	manifest *aran.Manifest,
	resolvedKey []byte,
	fetcher aran.BlockFetcher,
	workers int,
	progress io.Writer,
) (int64, error) {
	if len(resolvedKey) == 0 {
		resolvedKey = aran.DefaultKey
	}
	if workers <= 0 {
		workers = DefaultDownloadConcurrency
	}

	dir := filepath.Dir(outPath)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return 0, fmt.Errorf("mkdir %s: %w", dir, err)
		}
	}
	tmp, err := os.CreateTemp(dir, ".aran-dl-*.part")
	if err != nil {
		return 0, fmt.Errorf("create temp file: %w", err)
	}
	tmpName := tmp.Name()
	success := false
	defer func() {
		if !success {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()

	if manifest.Size > 0 {
		if err := tmp.Truncate(manifest.Size); err != nil {
			return 0, fmt.Errorf("pre-allocate output (%d bytes): %w", manifest.Size, err)
		}
	}

	type extentWrite struct {
		blockIdx int
		fileOff  int64
		entryOff int64
		dataSize int64
	}
	type blockJob struct {
		hash    string
		extents []extentWrite
	}

	jobIndex := make(map[string]int, len(manifest.BlockList))
	jobs := make([]blockJob, 0, len(manifest.BlockList))
	var cursor int64
	for i, entry := range manifest.BlockList {
		if cursor >= manifest.Size {
			break
		}
		h := strings.ToUpper(strings.TrimSpace(entry.Hash))
		if err := aran.ValidateHash(h); err != nil {
			return 0, fmt.Errorf("block %d: %w", i, err)
		}
		dLen := int64(entry.DataSize)
		if dLen <= 0 {
			dLen = int64(manifest.BlockSize)
		}
		if cursor+dLen > manifest.Size {
			dLen = manifest.Size - cursor
		}
		ext := extentWrite{
			blockIdx: i,
			fileOff:  cursor,
			entryOff: int64(entry.Offset),
			dataSize: dLen,
		}
		cursor += dLen
		if idx, exists := jobIndex[h]; exists {
			jobs[idx].extents = append(jobs[idx].extents, ext)
		} else {
			jobIndex[h] = len(jobs)
			jobs = append(jobs, blockJob{hash: h, extents: []extentWrite{ext}})
		}
	}

	if len(jobs) == 0 || manifest.Size == 0 {
		if err := tmp.Close(); err != nil {
			return 0, err
		}
		if err := os.Rename(tmpName, outPath); err != nil {
			_ = os.Remove(outPath)
			if err2 := os.Rename(tmpName, outPath); err2 != nil {
				return 0, fmt.Errorf("save output %s: %w", outPath, err2)
			}
		}
		success = true
		return 0, nil
	}

	if workers > len(jobs) {
		workers = len(jobs)
	}

	dlCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	jobCh := make(chan blockJob, workers*2)
	var writtenBytes atomic.Int64
	var firstErr error
	var errOnce sync.Once
	setErr := func(e error) {
		errOnce.Do(func() {
			firstErr = e
			cancel()
		})
	}

	startTime := time.Now()
	var progDone chan struct{}
	if progress != nil {
		progDone = make(chan struct{})
		go func() {
			defer close(progDone)
			ticker := time.NewTicker(350 * time.Millisecond)
			defer ticker.Stop()
			for {
				select {
				case <-dlCtx.Done():
					return
				case <-ticker.C:
					w := writtenBytes.Load()
					elapsed := time.Since(startTime).Seconds()
					speedMB := 0.0
					if elapsed > 0.05 {
						speedMB = float64(w) / (1024 * 1024) / elapsed
					}
					if manifest.Size > 0 {
						pct := float64(w) * 100 / float64(manifest.Size)
						fmt.Fprintf(progress, "\r下载进度: %.1f%% (%.2f / %.2f MB | %.2f MB/s | %d 线程)   ",
							pct, float64(w)/(1024*1024), float64(manifest.Size)/(1024*1024), speedMB, workers)
					} else {
						fmt.Fprintf(progress, "\r已下载: %.2f MB (%.2f MB/s | %d 线程)   ",
							float64(w)/(1024*1024), speedMB, workers)
					}
				}
			}
		}()
	}

	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for job := range jobCh {
				if dlCtx.Err() != nil {
					return
				}
				ciphertext, err := fetcher.FetchBlock(dlCtx, job.hash)
				if err != nil {
					setErr(fmt.Errorf("block %d (%s): %w", job.extents[0].blockIdx, job.hash, err))
					return
				}
				if aran.BlockHash(ciphertext) != job.hash {
					log.Printf("[aran-client] download integrity mismatch on block %d (%s): got %s",
						job.extents[0].blockIdx, shortHash(job.hash), shortHash(aran.BlockHash(ciphertext)))
					setErr(fmt.Errorf("block %d (%s): %w", job.extents[0].blockIdx, job.hash, aran.ErrBlockIntegrity))
					return
				}
				plain, err := aran.DecryptBlockWithBlockSize(ciphertext, manifest.Method, resolvedKey, manifest.BlockSize, 0)
				if err != nil {
					log.Printf("[aran-client] download decrypt failed on block %d (%s): %v",
						job.extents[0].blockIdx, shortHash(job.hash), err)
					setErr(fmt.Errorf("block %d (%s): decrypt: %w", job.extents[0].blockIdx, job.hash, err))
					return
				}
				for _, ext := range job.extents {
					if ext.entryOff < 0 || ext.dataSize < 0 || ext.entryOff+ext.dataSize > int64(len(plain)) {
						setErr(fmt.Errorf("block %d (%s): decrypted frame length %d smaller than extent %d@%d",
							ext.blockIdx, job.hash, len(plain), ext.dataSize, ext.entryOff))
						return
					}
					if ext.dataSize == 0 {
						continue
					}
					slice := plain[ext.entryOff : ext.entryOff+ext.dataSize]
					if _, err := tmp.WriteAt(slice, ext.fileOff); err != nil {
						setErr(fmt.Errorf("write block %d at offset %d: %w", ext.blockIdx, ext.fileOff, err))
						return
					}
					writtenBytes.Add(ext.dataSize)
				}
			}
		}()
	}

FeedLoop:
	for _, job := range jobs {
		select {
		case <-dlCtx.Done():
			break FeedLoop
		case jobCh <- job:
		}
	}
	close(jobCh)
	wg.Wait()
	cancel()
	if progDone != nil {
		<-progDone
	}

	if firstErr != nil {
		return writtenBytes.Load(), firstErr
	}
	if ctx.Err() != nil {
		return writtenBytes.Load(), ctx.Err()
	}

	finalWritten := writtenBytes.Load()
	if finalWritten != manifest.Size {
		return finalWritten, fmt.Errorf("downloaded size mismatch: got %d bytes, expected %d", finalWritten, manifest.Size)
	}
	if err := tmp.Sync(); err != nil {
		return finalWritten, err
	}
	if err := tmp.Close(); err != nil {
		return finalWritten, err
	}
	if err := renameAtomicWithRetry(tmpName, outPath); err != nil {
		return finalWritten, fmt.Errorf("save output %s: %w", outPath, err)
	}
	success = true
	if progress != nil && finalWritten > 0 {
		elapsed := time.Since(startTime).Seconds()
		speedMB := 0.0
		if elapsed > 0.01 {
			speedMB = float64(finalWritten) / (1024 * 1024) / elapsed
		}
		fmt.Fprintf(progress, "\r下载完成: %.2f MB (平均 %.2f MB/s | %d 线程)                    \n",
			float64(finalWritten)/(1024*1024), speedMB, workers)
	}
	return finalWritten, nil
}

func writeFileAtomic(outPath string, writeFn func(w io.Writer) (int64, error)) error {
	dir := filepath.Dir(outPath)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("mkdir %s: %w", dir, err)
		}
	}
	tmp, err := os.CreateTemp(dir, ".aran-dl-*.part")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpName := tmp.Name()
	success := false
	defer func() {
		if !success {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()

	if _, err := writeFn(tmp); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := renameAtomicWithRetry(tmpName, outPath); err != nil {
		return fmt.Errorf("save output %s: %w", outPath, err)
	}
	success = true
	return nil
}

func renameAtomicWithRetry(tmpName, outPath string) error {
	var err error
	for attempt := 0; attempt < 3; attempt++ {
		if err = os.Rename(tmpName, outPath); err == nil {
			return nil
		}
		if os.PathSeparator != '\\' {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	return err
}

type uploadProgressReader struct {
	r    io.Reader
	read atomic.Int64
}

func (u *uploadProgressReader) Read(p []byte) (int, error) {
	n, err := u.r.Read(p)
	if n > 0 {
		u.read.Add(int64(n))
	}
	return n, err
}

func newUploadProgressReader(r io.Reader, total int64, progress io.Writer, workers int) (io.Reader, func(ok bool)) {
	pr := &uploadProgressReader{r: r}
	start := time.Now()
	stopCh := make(chan struct{})
	doneCh := make(chan struct{})
	go func() {
		defer close(doneCh)
		ticker := time.NewTicker(350 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-ticker.C:
				done := pr.read.Load()
				elapsed := time.Since(start).Seconds()
				speedMB := 0.0
				if elapsed > 0.05 {
					speedMB = float64(done) / (1024 * 1024) / elapsed
				}
				if total > 0 {
					pct := float64(done) * 100 / float64(total)
					if pct > 100 {
						pct = 100
					}
					fmt.Fprintf(progress, "\r上传进度: %.1f%% (%.2f / %.2f MB | %.2f MB/s | %d 线程)   ",
						pct, float64(done)/(1024*1024), float64(total)/(1024*1024), speedMB, workers)
				} else {
					fmt.Fprintf(progress, "\r已读取: %.2f MB (%.2f MB/s | %d 线程)   ",
						float64(done)/(1024*1024), speedMB, workers)
				}
			}
		}
	}()
	var once sync.Once
	finish := func(ok bool) {
		once.Do(func() {
			close(stopCh)
			<-doneCh
			done := pr.read.Load()
			if done > 0 {
				if ok {
					elapsed := time.Since(start).Seconds()
					speedMB := 0.0
					if elapsed > 0.01 {
						speedMB = float64(done) / (1024 * 1024) / elapsed
					}
					fmt.Fprintf(progress, "\r上传加密完成: %.2f MB (平均 %.2f MB/s | %d 线程)                    \n",
						float64(done)/(1024*1024), speedMB, workers)
				} else {
					fmt.Fprintf(progress, "\r上传已中断: 已读取 %.2f MB                                        \n",
						float64(done)/(1024*1024))
				}
			}
		})
	}
	return pr, finish
}

// resolveVaultDecryptionKey resolves the effective decryption key for a vault manifest without
// allowing a vault's DefaultKey to silently override an explicit manifest.Key or manifest.KeyWrap.
func resolveVaultDecryptionKey(manifest *aran.Manifest, vi *VaultInfo, explicitKey, explicitPassword, explicitKEMPriv string) ([]byte, error) {
	var keyBytes, passBytes []byte
	if explicitKey != "" {
		keyBytes = []byte(explicitKey)
	} else if manifest != nil && manifest.Key == "" && manifest.KeyWrap == nil && vi != nil && vi.DefaultKey != "" {
		keyBytes = []byte(vi.DefaultKey)
	}
	defer clear(keyBytes)

	if manifest != nil && manifest.KeyWrap != nil && manifest.KeyWrap.KEM != "" {
		switch {
		case strings.TrimSpace(explicitKEMPriv) != "":
			passBytes = []byte(strings.TrimSpace(explicitKEMPriv))
		case vi != nil && strings.TrimSpace(vi.DefaultKEMPrivateKey) != "":
			passBytes = []byte(strings.TrimSpace(vi.DefaultKEMPrivateKey))
		case explicitPassword != "":
			passBytes = []byte(explicitPassword)
		case vi != nil && vi.DefaultPassword != "":
			passBytes = []byte(vi.DefaultPassword)
		}
	} else {
		switch {
		case explicitPassword != "":
			passBytes = []byte(explicitPassword)
		case vi != nil && vi.DefaultPassword != "":
			passBytes = []byte(vi.DefaultPassword)
		}
	}
	defer clear(passBytes)

	resolved, err := aran.ResolveKey(keyBytes, manifest, passBytes)
	if err != nil {
		return nil, err
	}
	// Return an independent copy so deferred clear(keyBytes) cannot wipe the
	// returned slice and callers clearing the returned key cannot mutate aran.DefaultKey.
	out := make([]byte, len(resolved))
	copy(out, resolved)
	return out, nil
}

package client

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"mime"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/webdav"

	"github.com/aran-fs/aran-core/aran"
	arancache "github.com/aran-fs/aran-core/cache"
	"github.com/aran-fs/aran-core/p2p"
	"github.com/aran-fs/aran-core/protocol"
)

// LocalServer runs a local caching WebDAV server backed by MetaServer + local block cache.
// Default root "/" serves the configured vault (decrypted by default), and "/raw/" serves raw .Aran manifests.
type LocalServer struct {
	api            *APIClient
	profilePath    string
	persistProfile bool
	profile        *Profile
	cache       *arancache.TieredCache
	lockSys     webdav.LockSystem

	mu           sync.RWMutex
	bundle       *ConfigBundle
	vaultSlug    string
	mode              string // decrypted | raw | both
	modeOverride      bool
	diskLimitOverride bool
	allowWrite        bool
	prefetch     int
	syncInterval time.Duration
	authUser     string
	authPass     string
	fetcher      *CachingBlockFetcher
	cacheBaseDir string
	usageTracker *UsageTracker
	bestEffort   *BestEffortCacheManager

	protoMu     sync.Mutex
	protoClosed bool
	smbSrv      *SMBServer
	smbSig      string
	smbErr      string
	nfsSrv      *NFSServer
	nfsSig      string
	nfsErr      string

	profileMu sync.Mutex

	handlerOnce sync.Once
	httpHandler http.Handler

	// In-memory directory & ETag-keyed manifest cache for snappy OS Explorer / Finder browsing
	dirCacheMu    sync.RWMutex
	dirCache      map[string]cachedDir
	nodeCache     map[string]cachedNode
	manifestCache map[string][]byte // key: path + "@" + etag -> raw .Aran JSON
	manifestOrder []string          // FIFO eviction order bounded by maxManifestCacheEntries
}

const maxManifestCacheEntries = 512

type cachedDir struct {
	entries []TreeNode
	exp     time.Time
}

type cachedNode struct {
	node TreeNode
	exp  time.Time
}

type LocalServerOptions struct {
	ProfilePath      string
	PersistProfile   bool // when true, empty ProfilePath persists to DefaultProfilePath()
	DisableProtocols bool // when true, skip starting SMB/NFS listeners (used by one-shot CLI tools like `cache fill`)
	Profile          *Profile
	Vault       string // override default_vault
	Mode        string // override webdav_mode (decrypted|raw|both)
	CacheDir    string
	CacheMem    string
	CacheDisk   string
	BasicUser   string
	BasicPass   string
}

func NewLocalServer(opts LocalServerOptions) (*LocalServer, error) {
	if opts.Profile == nil {
		return nil, errors.New("profile is required")
	}
	api := NewAPIClient(opts.Profile.ServerURL, opts.Profile.Token)
	bundle := opts.Profile.Bundle
	if bundle == nil {
		bundle = &ConfigBundle{
			ServerURL:     opts.Profile.ServerURL,
			Config:        protocol.DefaultClientConfig(protocol.DefaultClientConfig([16]byte{}).TenantID),
			ProxyFallback: true,
		}
	}
	cc := bundle.Config
	if cc == nil {
		cc = protocol.DefaultClientConfig([16]byte{})
		cc.PrefetchAhead = DefaultDownloadConcurrency
	}

	vault := strings.TrimSpace(opts.Vault)
	if vault == "" {
		vault = cc.DefaultVault
	}
	if vault == "" {
		vault = "default"
	}

	modeOverride := strings.TrimSpace(opts.Mode) != ""
	mode := strings.ToLower(strings.TrimSpace(opts.Mode))
	if mode == "" {
		mode = cc.WebDAVMode
	}
	if mode == "" {
		mode = "both"
	}

	cacheBaseDir := strings.TrimSpace(opts.CacheDir)
	if cacheBaseDir == "" {
		cacheBaseDir = strings.TrimSpace(cc.CacheDir)
	}
	disableDiskCache := cacheBaseDir == "-"
	if cacheBaseDir == "" {
		cacheBaseDir = DefaultCacheDir()
	}
	// Partition the disk block cache by (server, tenant) so switching accounts never exposes
	// a previous tenant's cached blocks to the new tenant's P2P swarm.
	cacheDir := ""
	if !disableDiskCache {
		cacheDir = ScopedCacheDirForProfile(cacheBaseDir, opts.Profile)
	}

	memStr := opts.CacheMem
	if memStr == "" {
		memStr = cc.CacheMemBytes
	}
	memMax, err := protocol.ParseByteSize(memStr)
	if err != nil || memMax < 0 {
		memMax = 128 << 20
	}

	diskStr := opts.CacheDisk
	diskLimitOverride := strings.TrimSpace(opts.CacheDisk) != ""
	if diskStr == "" {
		diskStr = cc.CacheDiskBytes
	}
	diskMax, diskMaxPct, err := protocol.ParseDiskCacheLimit(diskStr)
	if err != nil || (diskMax < 0 && diskMaxPct <= 0) {
		diskMax = 4 << 30
		diskMaxPct = 0
	}
	if disableDiskCache {
		diskMax = 0
		diskMaxPct = 0
	}

	syncSecs := cc.SyncIntervalSecs
	if syncSecs < 5 {
		syncSecs = 30
	}

	cache := arancache.NewTieredCache(memMax, cacheDir, diskMax)
	if diskMaxPct > 0 {
		cache.SetDiskLimit(0, diskMaxPct)
	}
	fetcher := NewCachingBlockFetcher(api, cache, vault, bundle)

	ls := &LocalServer{
		api:               api,
		profilePath:       opts.ProfilePath,
		persistProfile:    opts.PersistProfile,
		profile:           opts.Profile,
		cache:             cache,
		cacheBaseDir:      cacheBaseDir,
		usageTracker:      NewUsageTracker(cacheDir),
		lockSys:           webdav.NewMemLS(),
		bundle:            bundle,
		vaultSlug:         vault,
		mode:              mode,
		modeOverride:      modeOverride,
		diskLimitOverride: diskLimitOverride,
		allowWrite:        cc.AllowWrite,
		prefetch:          cc.PrefetchAhead,
		syncInterval:      time.Duration(syncSecs) * time.Second,
		authUser:          opts.BasicUser,
		authPass:          opts.BasicPass,
		fetcher:           fetcher,
		dirCache:          make(map[string]cachedDir),
		nodeCache:         make(map[string]cachedNode),
		manifestCache:     make(map[string][]byte),
	}
	if opts.Profile != nil {
		autoCfg := opts.Profile.EffectiveAutonomy()
		// Always reconcile so disabled mesh configs are recorded accurately on the fetcher too.
		if err := fetcher.ReconcileAutonomy(opts.Profile, autoCfg, cacheBaseDir); err != nil {
			log.Printf("[aran-client] autonomy domain start warning: %v", err)
		}
		ls.bestEffort = NewBestEffortCacheManager(ls, opts.Profile.EffectiveBestEffortCache())
	}
	if !opts.DisableProtocols {
		ls.reconcileProtocols(cc)
	}
	return ls, nil
}

func (s *LocalServer) Cache() *arancache.TieredCache { return s.cache }

// ScopedCacheDirForProfile derives a tenant-isolated cache subdirectory under baseDir
// keyed by (server URL, tenant ID, tenant slug) to enforce cross-account seeding boundaries.
func ScopedCacheDirForProfile(baseDir string, prof *Profile) string {
	trimmed := strings.TrimSpace(baseDir)
	if trimmed == "" || trimmed == "-" {
		return ""
	}
	baseDir = trimmed
	if prof == nil {
		return baseDir
	}
	srv := strings.ToLower(strings.TrimRight(strings.TrimSpace(prof.ServerURL), "/"))
	slug := strings.ToLower(strings.TrimSpace(prof.TenantSlug))
	tid := ""
	if prof.Bundle != nil && prof.Bundle.Tenant != nil {
		tid = prof.Bundle.Tenant.ID.String()
		if slug == "" {
			slug = strings.ToLower(strings.TrimSpace(prof.Bundle.Tenant.Slug))
		}
	}
	scopeKey := srv + "|" + tid + "|" + slug
	sum := sha256.Sum256([]byte(scopeKey))
	hashPart := hex.EncodeToString(sum[:8])
	label := protocol.SanitizeSlug(slug)
	if label == "" || label == "default" {
		return filepath.Join(baseDir, "tenant-"+hashPart)
	}
	if len(label) > 24 {
		label = label[:24]
	}
	return filepath.Join(baseDir, label+"-"+hashPart)
}

// P2PStats returns live P2P swarm telemetry.
func (s *LocalServer) P2PStats() p2p.Stats {
	if s.fetcher == nil {
		return p2p.Stats{}
	}
	return s.fetcher.P2PStats()
}

// SMBStatus returns live status of the embedded SMB2/3 (Samba) server.
func (s *LocalServer) SMBStatus() SMBStatus {
	s.protoMu.Lock()
	srv := s.smbSrv
	lastErr := s.smbErr
	sig := s.smbSig
	s.protoMu.Unlock()
	if srv != nil {
		st := srv.Status()
		if lastErr != "" && st.LastError == "" {
			st.LastError = lastErr
		}
		return st
	}
	return SMBStatus{
		Enabled:   sig != "" || lastErr != "",
		Running:   false,
		LastError: lastErr,
	}
}

// NFSStatus returns live status of the embedded NFSv3 server.
func (s *LocalServer) NFSStatus() NFSStatus {
	s.protoMu.Lock()
	srv := s.nfsSrv
	lastErr := s.nfsErr
	sig := s.nfsSig
	s.protoMu.Unlock()
	if srv != nil {
		st := srv.Status()
		if lastErr != "" && st.LastError == "" {
			st.LastError = lastErr
		}
		return st
	}
	return NFSStatus{
		Enabled:   sig != "" || lastErr != "",
		Running:   false,
		LastError: lastErr,
	}
}

func (s *LocalServer) reconcileProtocols(cfg *protocol.ClientConfig) {
	s.protoMu.Lock()
	defer s.protoMu.Unlock()
	if s.protoClosed {
		return
	}

	// Reconcile SMB2/3 server
	if cfg == nil || !cfg.SMBEnabled {
		if s.smbSrv != nil {
			s.smbSrv.Close()
			s.smbSrv = nil
		}
		s.smbSig = ""
		s.smbErr = ""
	} else {
		listen := strings.TrimSpace(cfg.SMBListen)
		if listen == "" {
			listen = "127.0.0.1:14450"
		}
		sig := fmt.Sprintf("1|%s|%s|%s", listen, strings.TrimSpace(cfg.SMBUser), cfg.SMBPass)
		if sig != s.smbSig || s.smbSrv == nil {
			if s.smbSrv != nil {
				s.smbSrv.Close()
				s.smbSrv = nil
			}
			s.smbSig = sig
			s.smbErr = ""
			srv := NewSMBServer(s, listen, cfg.SMBUser, cfg.SMBPass)
			if err := srv.Start(); err != nil {
				s.smbErr = err.Error()
				s.smbSig = ""
				log.Printf("[aran-client] SMB start warning: %v", err)
			} else {
				s.smbSrv = srv
			}
		}
	}

	// Reconcile NFSv3 server
	if cfg == nil || !cfg.NFSEnabled {
		if s.nfsSrv != nil {
			s.nfsSrv.Close()
			s.nfsSrv = nil
		}
		s.nfsSig = ""
		s.nfsErr = ""
	} else {
		listen := strings.TrimSpace(cfg.NFSListen)
		if listen == "" {
			listen = "127.0.0.1:12049"
		}
		sig := "1|" + listen
		if sig != s.nfsSig || s.nfsSrv == nil {
			if s.nfsSrv != nil {
				s.nfsSrv.Close()
				s.nfsSrv = nil
			}
			s.nfsSig = sig
			s.nfsErr = ""
			srv := NewNFSServer(s, listen)
			if err := srv.Start(); err != nil {
				s.nfsErr = err.Error()
				s.nfsSig = ""
				log.Printf("[aran-client] NFS start warning: %v", err)
			} else {
				s.nfsSrv = srv
			}
		}
	}
}

// Close shuts down background P2P UDP networking and embedded SMB/NFS protocol servers.
func (s *LocalServer) Close() {
	s.protoMu.Lock()
	s.protoClosed = true
	smb := s.smbSrv
	nfs := s.nfsSrv
	s.smbSrv = nil
	s.nfsSrv = nil
	s.smbSig = ""
	s.nfsSig = ""
	s.protoMu.Unlock()

	if smb != nil {
		smb.Close()
	}
	if nfs != nil {
		nfs.Close()
	}
	if s.bestEffort != nil {
		s.bestEffort.Close()
	}
	if s.usageTracker != nil {
		s.usageTracker.Close()
	}
	if s.fetcher != nil {
		s.fetcher.Close()
	}
}

func (s *LocalServer) BestEffortStatus() BestEffortCacheStatus {
	if s == nil || s.bestEffort == nil {
		return BestEffortCacheStatus{Config: DefaultBestEffortCacheConfig(), Phase: "idle"}
	}
	return s.bestEffort.Status()
}

func (s *LocalServer) EffectiveAutonomyConfig() AutonomyConfig {
	s.profileMu.Lock()
	defer s.profileMu.Unlock()
	if s.profile != nil {
		return s.profile.EffectiveAutonomy()
	}
	return DefaultAutonomyConfig()
}

func (s *LocalServer) saveProfileLocked() error {
	if s.profile == nil || (!s.persistProfile && s.profilePath == "") {
		return nil
	}
	return SaveProfile(s.profilePath, s.profile)
}

func (s *LocalServer) UpdateBestEffortConfig(cfg BestEffortCacheConfig) error {
	cfg.Normalize()
	s.profileMu.Lock()
	if s.profile != nil {
		cp := cfg
		prev := s.profile.BestEffortCache
		s.profile.BestEffortCache = &cp
		if err := s.saveProfileLocked(); err != nil {
			s.profile.BestEffortCache = prev
			s.profileMu.Unlock()
			return err
		}
	}
	s.profileMu.Unlock()

	s.mu.RLock()
	be := s.bestEffort
	s.mu.RUnlock()
	if be != nil {
		be.Reconcile(cfg)
	}
	return nil
}

func (s *LocalServer) TriggerBestEffortFill(override *BestEffortCacheConfig) (BestEffortCacheStatus, error) {
	if s == nil || s.bestEffort == nil {
		return BestEffortCacheStatus{}, errors.New("best-effort cache manager is not initialized")
	}
	return s.bestEffort.TriggerAsync(override)
}

func (s *LocalServer) RunBestEffortFillSync(ctx context.Context, override *BestEffortCacheConfig) (BestEffortCacheStatus, error) {
	if s == nil || s.bestEffort == nil {
		return BestEffortCacheStatus{}, errors.New("best-effort cache manager is not initialized")
	}
	return s.bestEffort.RunOnce(ctx, override)
}

func (s *LocalServer) CancelBestEffortFill() bool {
	if s == nil || s.bestEffort == nil {
		return false
	}
	return s.bestEffort.Cancel()
}

func (s *LocalServer) AutonomyStatus() AutonomyStatus {
	if s == nil || s.fetcher == nil {
		return AutonomyStatus{}
	}
	return s.fetcher.AutonomyStatus()
}

func (s *LocalServer) UpdateAutonomyConfig(cfg AutonomyConfig) error {
	cfg.Normalize()
	if cfg.Enabled && cfg.IdentityMode == AutonomyIdentityRegionID && strings.TrimSpace(cfg.RegionID) == "" {
		cfg.RegionID = GenerateRandomRegionID()
	}

	s.profileMu.Lock()
	var profSnap *Profile
	if s.profile != nil {
		cp := *s.profile
		profSnap = &cp
	}
	s.profileMu.Unlock()

	if cfg.NeedsDomainMesh() {
		if _, _, err := ResolveAutonomyIdentity(profSnap, cfg); err != nil {
			return err
		}
	}

	// Reconcile the live node FIRST so an invalid or occupied listen address fails cleanly
	// without clobbering the persisted profile or taking an active vault offline.
	s.mu.RLock()
	baseDir := s.cacheBaseDir
	fetcher := s.fetcher
	s.mu.RUnlock()
	if fetcher != nil {
		if err := fetcher.ReconcileAutonomy(profSnap, cfg, baseDir); err != nil {
			return err
		}
	}

	s.profileMu.Lock()
	if s.profile != nil {
		prev := s.profile.Autonomy
		cp := cfg
		s.profile.Autonomy = &cp
		if err := s.saveProfileLocked(); err != nil {
			s.profile.Autonomy = prev
			s.profileMu.Unlock()
			return err
		}
	}
	s.profileMu.Unlock()
	return nil
}

func (s *LocalServer) HealAutonomyNow(ctx context.Context) (int, int, error) {
	if s == nil || s.fetcher == nil {
		return 0, 0, errors.New("autonomy not initialized")
	}
	node := s.fetcher.AutonomyNode()
	if node == nil {
		return 0, 0, errors.New("区域自治未启用")
	}
	return node.HealNow(ctx)
}

// SyncNow pulls the latest remote config from MetaServer and hot-applies changes.
func (s *LocalServer) SyncNow(ctx context.Context) (*ConfigBundle, error) {
	b, err := s.api.PullConfig(ctx, true)
	if err != nil {
		return nil, err
	}
	s.ApplyBundle(b)

	var profSnap *Profile
	var autoCfg AutonomyConfig
	var beCfg BestEffortCacheConfig
	var hasProf bool

	s.profileMu.Lock()
	if s.profile != nil {
		// Merge on-disk local policy changes (e.g. CLI `autonomy set` / `cache policy`) so periodic
		// config sync NEVER overwrites an operator's CLI edits with a stale in-memory copy.
		if s.persistProfile || s.profilePath != "" {
			if diskProf, lErr := LoadProfile(s.profilePath); lErr == nil && diskProf != nil {
				if diskProf.Autonomy != nil {
					cp := *diskProf.Autonomy
					s.profile.Autonomy = &cp
				}
				if diskProf.BestEffortCache != nil {
					cp := *diskProf.BestEffortCache
					s.profile.BestEffortCache = &cp
				}
			}
		}
		s.profile.Bundle = b
		_ = s.saveProfileLocked()
		cp := *s.profile
		profSnap = &cp
		autoCfg = s.profile.EffectiveAutonomy()
		beCfg = s.profile.EffectiveBestEffortCache()
		hasProf = true
	}
	s.profileMu.Unlock()

	// Re-reconcile autonomy & best-effort policies so vault key rotations or CLI policy edits take effect live.
	if hasProf {
		s.mu.RLock()
		fetcher := s.fetcher
		baseDir := s.cacheBaseDir
		be := s.bestEffort
		s.mu.RUnlock()
		if fetcher != nil {
			if err := fetcher.ReconcileAutonomy(profSnap, autoCfg, baseDir); err != nil {
				log.Printf("[aran-client] autonomy reconcile after sync warning: %v", err)
			}
		}
		if be != nil {
			be.Reconcile(beCfg)
		}
	}
	return b, nil
}

func (s *LocalServer) ApplyBundle(b *ConfigBundle) {
	if b == nil {
		return
	}
	s.mu.Lock()
	prevVer := int64(0)
	if s.bundle != nil && s.bundle.Config != nil {
		prevVer = s.bundle.Config.Version
	}
	s.bundle = b
	if b.Config != nil {
		s.allowWrite = b.Config.AllowWrite
		s.prefetch = b.Config.PrefetchAhead
		if !s.modeOverride && b.Config.WebDAVMode != "" {
			s.mode = strings.ToLower(strings.TrimSpace(b.Config.WebDAVMode))
		}
		if b.Config.SyncIntervalSecs >= 5 {
			s.syncInterval = time.Duration(b.Config.SyncIntervalSecs) * time.Second
		}
		if memMax, err1 := protocol.ParseByteSize(b.Config.CacheMemBytes); err1 == nil {
			s.cache.SetLimits(memMax, -1)
		}
		if !s.diskLimitOverride {
			if diskMax, diskMaxPct, err2 := protocol.ParseDiskCacheLimit(b.Config.CacheDiskBytes); err2 == nil {
				s.cache.SetDiskLimit(diskMax, diskMaxPct)
			}
		}
	}
	s.mu.Unlock()
	s.fetcher.UpdateBundle(b)
	s.reconcileProtocols(b.Config)

	if b.Config != nil && b.Config.Version != prevVer {
		s.InvalidateTreeCache()
		log.Printf("[aran-client] synced remote config v%d (vault=%s sources=%d direct=%v p2p=%v smb=%v nfs=%v)",
			b.Config.Version, s.VaultSlug(), len(b.BlockSources), b.Config.DirectBlockFetch, b.Config.P2PEnabled, b.Config.SMBEnabled, b.Config.NFSEnabled)
	}
}

// StartSyncLoop periodically refreshes config & clears stale directory listings.
func (s *LocalServer) StartSyncLoop(ctx context.Context) {
	go func() {
		for {
			s.mu.RLock()
			interval := s.syncInterval
			s.mu.RUnlock()
			if interval < 5*time.Second {
				interval = 30 * time.Second
			}
			t := time.NewTimer(interval)
			select {
			case <-ctx.Done():
				t.Stop()
				return
			case <-t.C:
				syncCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
				if _, err := s.SyncNow(syncCtx); err != nil {
					log.Printf("[aran-client] config sync warning: %v", err)
				}
				cancel()
				if s.cache != nil {
					s.cache.EnforceDiskLimits()
				}
			}
		}
	}()
}

func (s *LocalServer) InvalidateTreeCache() {
	s.dirCacheMu.Lock()
	s.dirCache = make(map[string]cachedDir)
	s.nodeCache = make(map[string]cachedNode)
	s.manifestCache = make(map[string][]byte)
	s.manifestOrder = nil
	s.dirCacheMu.Unlock()
}

func (s *LocalServer) AllowWrite() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.allowWrite
}

func (s *LocalServer) VaultSlug() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.vaultSlug
}

func (s *LocalServer) vaultInfoBySlug(vault string) *VaultInfo {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.bundle == nil {
		return nil
	}
	for i := range s.bundle.Vaults {
		if strings.EqualFold(s.bundle.Vaults[i].Slug, vault) {
			v := s.bundle.Vaults[i]
			return &v
		}
	}
	return nil
}

func (s *LocalServer) currentVaultInfo() *VaultInfo {
	s.mu.RLock()
	slug := s.vaultSlug
	s.mu.RUnlock()
	return s.vaultInfoBySlug(slug)
}

type ctxKeyExpectedLen struct{}

func constantTimeBasicAuth(gotUser, gotPass, wantUser, wantPass string) bool {
	uHashGot := sha256.Sum256([]byte(gotUser))
	uHashWant := sha256.Sum256([]byte(wantUser))
	pHashGot := sha256.Sum256([]byte(gotPass))
	pHashWant := sha256.Sum256([]byte(wantPass))
	uOK := subtle.ConstantTimeCompare(uHashGot[:], uHashWant[:]) == 1
	pOK := subtle.ConstantTimeCompare(pHashGot[:], pHashWant[:]) == 1
	return uOK && pOK
}

func isActiveBrowserContent(filePath, contentType string) bool {
	ct := strings.ToLower(strings.TrimSpace(contentType))
	if idx := strings.IndexByte(ct, ';'); idx >= 0 {
		ct = strings.TrimSpace(ct[:idx])
	}
	switch {
	case strings.Contains(ct, "html"),
		strings.Contains(ct, "svg"),
		strings.Contains(ct, "xml"),
		strings.Contains(ct, "javascript"),
		strings.Contains(ct, "ecmascript"),
		ct == "application/x-shockwave-flash",
		ct == "application/pdf",
		ct == "multipart/related",
		ct == "message/rfc822":
		return true
	}
	switch strings.ToLower(path.Ext(filePath)) {
	case ".html", ".htm", ".xhtml", ".shtml", ".svg", ".svgz", ".xml", ".xsl", ".xslt", ".js", ".mjs", ".cjs", ".swf", ".mht", ".mhtml", ".pdf":
		return true
	}
	return false
}

// safeContentResponseWriter hardens GET/HEAD responses served on the same origin as /_api/*
// against stored XSS and cross-site resource leaks.
type safeContentResponseWriter struct {
	http.ResponseWriter
	reqPath     string
	wroteHeader bool
}

func (w *safeContentResponseWriter) applySafetyHeaders() {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Content-Security-Policy", "default-src 'none'; sandbox")
	if isActiveBrowserContent(w.reqPath, h.Get("Content-Type")) {
		if h.Get("Content-Disposition") == "" {
			name := path.Base(w.reqPath)
			if name == "" || name == "/" || name == "." {
				name = "download"
			}
			h.Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": name}))
		}
	}
}

func (w *safeContentResponseWriter) WriteHeader(code int) {
	if !w.wroteHeader {
		w.wroteHeader = true
		if code >= 200 && code < 300 {
			w.applySafetyHeaders()
		}
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *safeContentResponseWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(p)
}

// Handler returns the cached local HTTP/WebDAV handler:
//   - /_status   -> local cache & sync JSON telemetry
//   - /raw/...   -> raw .Aran manifest WebDAV (when mode is "both" or "raw")
//   - /...       -> decrypted WebDAV (or raw when mode == "raw")
func (s *LocalServer) Handler() http.Handler {
	s.handlerOnce.Do(func() {
		s.httpHandler = s.buildHandler()
	})
	return s.httpHandler
}

func (s *LocalServer) buildHandler() http.Handler {
	davLogger := func(r *http.Request, err error) {
		if err == nil || errors.Is(err, os.ErrNotExist) || errors.Is(err, ErrNotFound) || errors.Is(err, context.Canceled) {
			return
		}
		log.Printf("[aran-client] webdav %s %s failed: %v", r.Method, r.URL.Path, err)
		Debugf("webdav", "%s %s failed: %v", r.Method, r.URL.Path, err)
	}
	rawHandler := &webdav.Handler{
		Prefix:     "/raw",
		FileSystem: &localWebDAVFS{srv: s, rawMode: true},
		LockSystem: s.lockSys,
		Logger:     davLogger,
	}
	rootRawHandler := &webdav.Handler{
		Prefix:     "",
		FileSystem: &localWebDAVFS{srv: s, rawMode: true},
		LockSystem: s.lockSys,
		Logger:     davLogger,
	}
	decHandler := &webdav.Handler{
		Prefix:     "",
		FileSystem: &localWebDAVFS{srv: s, rawMode: false},
		LockSystem: s.lockSys,
		Logger:     davLogger,
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Optional Basic Auth if user explicitly enabled it (e.g. binding to 0.0.0.0)
		if s.authUser != "" || s.authPass != "" {
			u, p, ok := r.BasicAuth()
			if !ok || !constantTimeBasicAuth(u, p, s.authUser, s.authPass) {
				w.Header().Set("WWW-Authenticate", `Basic realm="Aran Local WebDAV"`)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
		}
		if sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); sfs == "cross-site" {
			http.Error(w, "cross-site request blocked", http.StatusForbidden)
			return
		}

		if r.URL.Path == "/_status" && r.Method == http.MethodGet {
			s.mu.RLock()
			ver := int64(0)
			srcCnt := 0
			direct := true
			if s.bundle != nil {
				srcCnt = len(s.bundle.BlockSources)
				if s.bundle.Config != nil {
					ver = s.bundle.Config.Version
					direct = s.bundle.Config.DirectBlockFetch
				}
			}
			resp := map[string]any{
				"status":             "ok",
				"server_url":         s.api.BaseURL,
				"vault":              s.vaultSlug,
				"mode":               s.mode,
				"config_version":     ver,
				"block_sources":      srcCnt,
				"direct_block_fetch": direct,
				"cache":              s.cache.Stats(),
				"best_effort_cache":  s.BestEffortStatus(),
				"autonomy":           s.AutonomyStatus(),
				"p2p":                s.P2PStats(),
				"smb":                s.SMBStatus(),
				"nfs":                s.NFSStatus(),
			}
			s.mu.RUnlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(resp)
			return
		}

		s.mu.RLock()
		mode := s.mode
		s.mu.RUnlock()

		// Pass expected Content-Length on PUT so localWriteFile refuses to commit truncated uploads.
		if r.Method == http.MethodPut && r.ContentLength >= 0 {
			r = r.WithContext(context.WithValue(r.Context(), ctxKeyExpectedLen{}, r.ContentLength))
		}

		// Harden GET/HEAD responses against same-origin active content (HTML/SVG/XML XSS).
		outW := w
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			outW = &safeContentResponseWriter{ResponseWriter: w, reqPath: r.URL.Path}
		}

		if mode == "raw" {
			rootRawHandler.ServeHTTP(outW, r)
			return
		}
		if mode == "both" && (r.URL.Path == "/raw" || strings.HasPrefix(r.URL.Path, "/raw/")) {
			rawHandler.ServeHTTP(outW, r)
			return
		}
		decHandler.ServeHTTP(outW, r)
	})
}

// --- Local WebDAV FileSystem Implementation ---

type localWebDAVFS struct {
	srv     *LocalServer
	rawMode bool
}

func (f *localWebDAVFS) toLogical(name string) (string, bool, error) {
	norm, err := protocol.NormalizePath(name)
	if err != nil {
		return "", false, os.ErrInvalid
	}
	if f.rawMode && norm != "/" {
		if stripped, ok := protocol.StripAranSuffix(norm); ok {
			return stripped, true, nil
		}
	}
	return norm, false, nil
}

func (f *localWebDAVFS) listDirCached(ctx context.Context, dirPath string) ([]TreeNode, error) {
	now := time.Now()
	f.srv.dirCacheMu.RLock()
	if c, ok := f.srv.dirCache[dirPath]; ok && now.Before(c.exp) {
		f.srv.dirCacheMu.RUnlock()
		return c.entries, nil
	}
	f.srv.dirCacheMu.RUnlock()

	// Lightweight listing without manifest bodies (manifests are fetched lazily and cached by ETag)
	entries, err := f.srv.api.ListTree(ctx, f.srv.VaultSlug(), dirPath, false)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, os.ErrNotExist
		}
		return nil, err
	}

	f.srv.mu.RLock()
	ttl := f.srv.syncInterval
	f.srv.mu.RUnlock()
	if ttl < 30*time.Second {
		ttl = 30 * time.Second
	}
	f.srv.dirCacheMu.Lock()
	f.srv.dirCache[dirPath] = cachedDir{entries: entries, exp: now.Add(ttl)}
	for _, e := range entries {
		f.srv.nodeCache[e.Path] = cachedNode{node: e, exp: now.Add(ttl)}
	}
	f.srv.dirCacheMu.Unlock()
	return entries, nil
}

func (f *localWebDAVFS) lookupNode(ctx context.Context, name string) (*TreeNode, error) {
	norm, err := protocol.NormalizePath(name)
	if err != nil {
		return nil, os.ErrInvalid
	}
	if norm == "/" {
		return &TreeNode{Name: "/", Path: "/", IsDir: true, UpdatedAt: time.Now().UTC()}, nil
	}

	logical := norm
	wantFile := false
	if f.rawMode {
		if stripped, ok := protocol.StripAranSuffix(norm); ok {
			logical = stripped
			wantFile = true
		}
	}

	// Check node cache first
	now := time.Now()
	f.srv.dirCacheMu.RLock()
	if cn, ok := f.srv.nodeCache[logical]; ok && now.Before(cn.exp) {
		f.srv.dirCacheMu.RUnlock()
		if f.rawMode && wantFile && cn.node.IsDir {
			return nil, os.ErrNotExist
		}
		if f.rawMode && !wantFile && !cn.node.IsDir {
			return nil, os.ErrNotExist
		}
		cp := cn.node
		return &cp, nil
	}
	f.srv.dirCacheMu.RUnlock()

	// Load parent directory (populates cache for all siblings!)
	parentPath, _ := protocol.SplitPath(logical)
	entries, err := f.listDirCached(ctx, parentPath)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if e.Path == logical {
			if f.rawMode && wantFile && e.IsDir {
				return nil, os.ErrNotExist
			}
			if f.rawMode && !wantFile && !e.IsDir {
				return nil, os.ErrNotExist
			}
			cp := e
			return &cp, nil
		}
	}
	return nil, os.ErrNotExist
}

func (f *localWebDAVFS) Mkdir(ctx context.Context, name string, _ os.FileMode) error {
	if !f.srv.AllowWrite() {
		return os.ErrPermission
	}
	norm, err := protocol.NormalizePath(name)
	if err != nil || norm == "/" {
		return os.ErrInvalid
	}
	if err := f.srv.api.Mkdir(ctx, f.srv.VaultSlug(), norm); err != nil {
		return err
	}
	f.srv.InvalidateTreeCache()
	return nil
}

func (f *localWebDAVFS) RemoveAll(ctx context.Context, name string) error {
	if !f.srv.AllowWrite() {
		return os.ErrPermission
	}
	logical, _, err := f.toLogical(name)
	if err != nil || logical == "/" {
		return os.ErrPermission
	}
	if err := f.srv.api.DeleteNode(ctx, f.srv.VaultSlug(), logical, true); err != nil {
		if errors.Is(err, ErrNotFound) {
			return os.ErrNotExist
		}
		return err
	}
	f.srv.InvalidateTreeCache()
	return nil
}

func (f *localWebDAVFS) Rename(ctx context.Context, oldName, newName string) error {
	if !f.srv.AllowWrite() {
		return os.ErrPermission
	}
	oldL, _, err := f.toLogical(oldName)
	if err != nil || oldL == "/" {
		return os.ErrInvalid
	}
	newL, _, err := f.toLogical(newName)
	if err != nil || newL == "/" {
		return os.ErrInvalid
	}
	if err := f.srv.api.MoveNode(ctx, f.srv.VaultSlug(), oldL, newL, true); err != nil {
		if errors.Is(err, ErrNotFound) {
			return os.ErrNotExist
		}
		return err
	}
	f.srv.InvalidateTreeCache()
	return nil
}

func (f *localWebDAVFS) Stat(ctx context.Context, name string) (os.FileInfo, error) {
	n, err := f.lookupNode(ctx, name)
	if err != nil {
		return nil, err
	}
	return newLocalFileInfo(n, f.rawMode), nil
}

func (f *localWebDAVFS) OpenFile(ctx context.Context, name string, flag int, _ os.FileMode) (webdav.File, error) {
	isWrite := flag&(os.O_WRONLY|os.O_RDWR|os.O_CREATE|os.O_TRUNC) != 0
	if isWrite {
		if !f.srv.AllowWrite() {
			return nil, os.ErrPermission
		}
		logical, _, err := f.toLogical(name)
		if err != nil || logical == "/" {
			return nil, os.ErrInvalid
		}
		tmp, err := os.CreateTemp("", "aran-client-put-*")
		if err != nil {
			return nil, err
		}
		expectedLen := int64(-1)
		if v, ok := ctx.Value(ctxKeyExpectedLen{}).(int64); ok {
			expectedLen = v
		}
		f.srv.mu.RLock()
		capturedVault := f.srv.vaultSlug
		f.srv.mu.RUnlock()
		return &localWriteFile{
			fs:          f,
			ctx:         ctx,
			vault:       capturedVault,
			logical:     logical,
			tmp:         tmp,
			expectedLen: expectedLen,
		}, nil
	}

	node, err := f.lookupNode(ctx, name)
	if err != nil {
		return nil, err
	}
	if node.IsDir {
		entries, err := f.listDirCached(ctx, node.Path)
		if err != nil {
			return nil, err
		}
		infos := make([]fs.FileInfo, 0, len(entries))
		for i := range entries {
			infos = append(infos, newLocalFileInfo(&entries[i], f.rawMode))
		}
		return &localDirFile{
			info:     newLocalFileInfo(node, f.rawMode),
			children: infos,
		}, nil
	}

	if f.rawMode {
		return &localRawReadFile{
			srv:  f.srv,
			ctx:  ctx,
			node: *node,
			info: newLocalFileInfo(node, true),
		}, nil
	}

	return &localDecryptedReadFile{
		srv:  f.srv,
		ctx:  ctx,
		node: *node,
		info: newLocalFileInfo(node, false),
	}, nil
}

func (s *LocalServer) cacheManifestBytes(vault string, node *TreeNode, manifestBytes []byte) {
	if s == nil || node == nil || len(manifestBytes) == 0 {
		return
	}
	mKey := vault + ":" + node.Path + "@" + node.ETag
	s.dirCacheMu.Lock()
	if s.manifestCache == nil {
		s.manifestCache = make(map[string][]byte)
	}
	if _, exists := s.manifestCache[mKey]; !exists {
		s.manifestOrder = append(s.manifestOrder, mKey)
	}
	s.manifestCache[mKey] = manifestBytes
	for len(s.manifestOrder) > maxManifestCacheEntries {
		oldest := s.manifestOrder[0]
		s.manifestOrder = s.manifestOrder[1:]
		delete(s.manifestCache, oldest)
	}
	s.dirCacheMu.Unlock()
}

func (s *LocalServer) WarmTarget(ctx context.Context, opts WarmVaultOptions) (*WarmResult, error) {
	return WarmVaultWithServer(ctx, s, opts)
}

func (s *LocalServer) loadManifestForVault(ctx context.Context, vault string, node *TreeNode) ([]byte, error) {
	if len(node.Manifest) > 0 {
		return []byte(node.Manifest), nil
	}
	mKey := vault + ":" + node.Path + "@" + node.ETag
	s.dirCacheMu.RLock()
	cached, hit := s.manifestCache[mKey]
	s.dirCacheMu.RUnlock()
	if hit {
		return cached, nil
	}
	manifestBytes, err := s.api.GetManifest(ctx, vault, node.Path)
	if err != nil {
		return nil, err
	}
	s.cacheManifestBytes(vault, node, manifestBytes)
	return manifestBytes, nil
}

func (s *LocalServer) loadManifestCached(ctx context.Context, node *TreeNode) ([]byte, error) {
	s.mu.RLock()
	vault := s.vaultSlug
	s.mu.RUnlock()
	return s.loadManifestForVault(ctx, vault, node)
}

func (s *LocalServer) openDecryptedReaderForVault(ctx context.Context, vault string, node *TreeNode) (*aran.Reader, error) {
	if s.usageTracker != nil && node != nil && !node.IsDir {
		s.usageTracker.RecordAccess(vault, node.Path)
	}
	manifestBytes, err := s.loadManifestForVault(ctx, vault, node)
	if err != nil {
		return nil, err
	}
	manifest, err := aran.ParseManifest(manifestBytes)
	if err != nil {
		return nil, err
	}
	effKey, err := resolveVaultDecryptionKey(manifest, s.vaultInfoBySlug(vault), "", "", "")
	if err != nil {
		return nil, err
	}

	s.mu.RLock()
	prefetch := s.prefetch
	s.mu.RUnlock()

	return aran.NewReader(ctx, manifest, effKey, s.fetcher, prefetch), nil
}

func (s *LocalServer) openDecryptedReader(ctx context.Context, node *TreeNode) (*aran.Reader, error) {
	s.mu.RLock()
	vault := s.vaultSlug
	s.mu.RUnlock()
	return s.openDecryptedReaderForVault(ctx, vault, node)
}

// CommitOptions allows overriding per-upload cipher/wrapping settings when committing to a vault.
type CommitOptions struct {
	Method       string
	BlockSize    int
	Key          string
	Password     string
	KEMPublicKey string
	KEM          string
}

// commitFileToVault encrypts (or validates raw manifest) from r and stores it into an explicit vault/path.
func (s *LocalServer) commitFileToVault(ctx context.Context, vault, logical string, rawMode bool, r io.Reader) error {
	return s.commitFileToVaultWithOpts(ctx, vault, logical, rawMode, r, CommitOptions{})
}

func (s *LocalServer) commitFileToVaultWithOpts(ctx context.Context, vault, logical string, rawMode bool, r io.Reader, opts CommitOptions) error {
	if rawMode {
		raw, err := readBoundedManifest(r)
		if err != nil {
			return err
		}
		if _, err := aran.ParseManifest(raw); err != nil {
			return fmt.Errorf("invalid .Aran manifest: %w", err)
		}
		if _, err := s.api.PutManifest(ctx, vault, logical, raw); err != nil {
			return err
		}
		s.InvalidateTreeCache()
		return nil
	}

	encOpts, err := resolveVaultWriteOptions(s.vaultInfoBySlug(vault), opts.Method, opts.BlockSize, opts.Key, opts.Password, opts.KEMPublicKey, opts.KEM, false)
	if err != nil {
		return err
	}
	_, rawManifest, err := aran.EncryptStream(ctx, r, encOpts, s.fetcher)
	if err != nil {
		return err
	}
	if _, err := s.api.PutManifest(ctx, vault, logical, rawManifest); err != nil {
		return err
	}
	s.InvalidateTreeCache()
	return nil
}

// --- FileInfo & File Adapters ---

type localFileInfo struct {
	name        string
	size        int64
	isDir       bool
	modTime     time.Time
	etag        string
	contentType string
}

func newLocalFileInfo(n *TreeNode, rawMode bool) *localFileInfo {
	if n.IsDir {
		name := n.Name
		if n.Path == "/" {
			name = "/"
		}
		return &localFileInfo{name: name, isDir: true, modTime: n.UpdatedAt}
	}
	if rawMode {
		sz := int64(len(n.Manifest))
		if sz == 0 {
			sz = int64(n.ManifestBytes)
		}
		name := n.AranName
		if name == "" {
			name = n.Name + ".Aran"
		}
		return &localFileInfo{
			name:        name,
			size:        sz,
			isDir:       false,
			modTime:     n.UpdatedAt,
			etag:        `"` + n.ETag + `-raw"`,
			contentType: "application/json",
		}
	}
	ct := strings.TrimSpace(n.ContentType)
	if ct == "" {
		if ext := path.Ext(n.Name); ext != "" {
			ct = mime.TypeByExtension(ext)
		}
		if ct == "" {
			ct = "application/octet-stream"
		}
	}
	return &localFileInfo{
		name:        n.Name,
		size:        n.SizeBytes,
		isDir:       false,
		modTime:     n.UpdatedAt,
		etag:        `"` + n.ETag + `"`,
		contentType: ct,
	}
}

func (fi *localFileInfo) Name() string       { return fi.name }
func (fi *localFileInfo) Size() int64        { return fi.size }
func (fi *localFileInfo) IsDir() bool        { return fi.isDir }
func (fi *localFileInfo) ModTime() time.Time { return fi.modTime }
func (fi *localFileInfo) Sys() any           { return nil }
func (fi *localFileInfo) Mode() os.FileMode {
	if fi.isDir {
		return os.ModeDir | 0o755
	}
	return 0o644
}
func (fi *localFileInfo) ContentType(_ context.Context) (string, error) {
	if fi.isDir {
		return "", webdav.ErrNotImplemented
	}
	if fi.contentType == "" {
		return "application/octet-stream", nil
	}
	return fi.contentType, nil
}
func (fi *localFileInfo) ETag(_ context.Context) (string, error) {
	if fi.etag == "" {
		return "", webdav.ErrNotImplemented
	}
	return fi.etag, nil
}

type localDirFile struct {
	info     *localFileInfo
	children []fs.FileInfo
	pos      int
}

func (d *localDirFile) Close() error                   { return nil }
func (d *localDirFile) Read([]byte) (int, error)       { return 0, os.ErrInvalid }
func (d *localDirFile) Seek(int64, int) (int64, error) { return 0, os.ErrInvalid }
func (d *localDirFile) Write([]byte) (int, error)      { return 0, os.ErrPermission }
func (d *localDirFile) Stat() (os.FileInfo, error)     { return d.info, nil }
func (d *localDirFile) Readdir(count int) ([]fs.FileInfo, error) {
	if d.pos >= len(d.children) {
		if count > 0 {
			return nil, io.EOF
		}
		return nil, nil
	}
	if count <= 0 {
		out := d.children[d.pos:]
		d.pos = len(d.children)
		return out, nil
	}
	end := d.pos + count
	if end > len(d.children) {
		end = len(d.children)
	}
	out := d.children[d.pos:end]
	d.pos = end
	return out, nil
}

type localRawReadFile struct {
	srv  *LocalServer
	ctx  context.Context
	node TreeNode
	info *localFileInfo
	r    *bytes.Reader
}

func (f *localRawReadFile) ensureReader() error {
	if f.r != nil {
		return nil
	}
	raw, err := f.srv.loadManifestCached(f.ctx, &f.node)
	if err != nil {
		return err
	}
	f.info.size = int64(len(raw))
	f.r = bytes.NewReader(raw)
	return nil
}

func (f *localRawReadFile) Close() error { return nil }
func (f *localRawReadFile) Read(p []byte) (int, error) {
	if err := f.ensureReader(); err != nil {
		return 0, err
	}
	return f.r.Read(p)
}
func (f *localRawReadFile) Seek(off int64, whence int) (int64, error) {
	if err := f.ensureReader(); err != nil {
		return 0, err
	}
	return f.r.Seek(off, whence)
}
func (f *localRawReadFile) Write([]byte) (int, error)          { return 0, os.ErrPermission }
func (f *localRawReadFile) Readdir(int) ([]fs.FileInfo, error) { return nil, os.ErrInvalid }
func (f *localRawReadFile) Stat() (os.FileInfo, error)         { return f.info, nil }

type localDecryptedReadFile struct {
	srv  *LocalServer
	ctx  context.Context
	node TreeNode
	info *localFileInfo
	r    *aran.Reader
}

func (f *localDecryptedReadFile) ensureReader() error {
	if f.r != nil {
		return nil
	}
	r, err := f.srv.openDecryptedReader(f.ctx, &f.node)
	if err != nil {
		return err
	}
	f.r = r
	return nil
}

func (f *localDecryptedReadFile) Close() error {
	if f.r != nil {
		return f.r.Close()
	}
	return nil
}
func (f *localDecryptedReadFile) Read(p []byte) (int, error) {
	if err := f.ensureReader(); err != nil {
		log.Printf("[aran-client] webdav open reader failed for %s: %v", f.node.Path, err)
		return 0, err
	}
	n, err := f.r.Read(p)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, context.Canceled) {
		log.Printf("[aran-client] webdav read failed for %s: %v", f.node.Path, err)
		Debugf("webdav", "read failed for %s: %v", f.node.Path, err)
	}
	return n, err
}
func (f *localDecryptedReadFile) Seek(off int64, whence int) (int64, error) {
	if err := f.ensureReader(); err != nil {
		return 0, err
	}
	return f.r.Seek(off, whence)
}
func (f *localDecryptedReadFile) Write([]byte) (int, error)          { return 0, os.ErrPermission }
func (f *localDecryptedReadFile) Readdir(int) ([]fs.FileInfo, error) { return nil, os.ErrInvalid }
func (f *localDecryptedReadFile) Stat() (os.FileInfo, error)         { return f.info, nil }

type localWriteFile struct {
	fs          *localWebDAVFS
	ctx         context.Context
	vault       string
	logical     string
	tmp         *os.File
	written     int64
	expectedLen int64
	writeErr    error
	closed      bool
}

func (f *localWriteFile) Read(p []byte) (int, error)              { return f.tmp.Read(p) }
func (f *localWriteFile) Seek(off int64, whence int) (int64, error) { return f.tmp.Seek(off, whence) }
func (f *localWriteFile) Readdir(int) ([]fs.FileInfo, error)      { return nil, os.ErrInvalid }
func (f *localWriteFile) Stat() (os.FileInfo, error) {
	return &localFileInfo{name: path.Base(f.logical), size: f.written, modTime: time.Now().UTC()}, nil
}
func (f *localWriteFile) Write(p []byte) (int, error) {
	n, err := f.tmp.Write(p)
	f.written += int64(n)
	if err != nil && f.writeErr == nil {
		f.writeErr = err
	}
	return n, err
}

func (f *localWriteFile) targetVault() string {
	if f.vault != "" {
		return f.vault
	}
	return f.fs.srv.VaultSlug()
}

func (f *localWriteFile) commit() error {
	if _, err := f.tmp.Seek(0, io.SeekStart); err != nil {
		return err
	}
	return f.fs.srv.commitFileToVault(f.ctx, f.targetVault(), f.logical, f.fs.rawMode, f.tmp)
}

func (f *localWriteFile) Close() error {
	if f.closed {
		return nil
	}
	f.closed = true
	tmpPath := f.tmp.Name()
	defer os.Remove(tmpPath)
	defer f.tmp.Close()
	// Never commit truncated/aborted writes if staging failed or request was cancelled.
	if f.writeErr != nil {
		return f.writeErr
	}
	if err := f.ctx.Err(); err != nil {
		return err
	}
	if f.expectedLen >= 0 && f.written != f.expectedLen {
		return io.ErrUnexpectedEOF
	}
	return f.commit()
}

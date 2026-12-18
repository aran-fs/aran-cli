package client

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/aran-fs/aran-core/protocol"
)

// VaultInfo mirrors the server's ClientVaultBundle.
type VaultInfo struct {
	ID                   uuid.UUID  `json:"id"`
	Slug                 string     `json:"slug"`
	Name                 string     `json:"name"`
	Description          string     `json:"description,omitempty"`
	DefaultBlockSourceID *uuid.UUID `json:"default_block_source_id,omitempty"`
	DefaultMethod        string     `json:"default_method"`
	DefaultBlockSize     int        `json:"default_block_size"`
	DefaultKey              string     `json:"default_key,omitempty"`
	DefaultPassword         string     `json:"default_password,omitempty"`
	DefaultKEMPublicKey     string     `json:"default_kem_public_key,omitempty"`
	DefaultKEM              string     `json:"default_kem,omitempty"`
	DefaultKEMPrivateKey    string     `json:"default_kem_private_key,omitempty"`
	HasDefaultKey           bool       `json:"has_default_key"`
	HasDefaultPassword      bool       `json:"has_default_password"`
	HasDefaultKEMPublicKey  bool       `json:"has_default_kem_public_key,omitempty"`
	HasDefaultKEMPrivateKey bool       `json:"has_default_kem_private_key,omitempty"`
}

// BlockSourceInfo mirrors the server's ClientBlockSourceBundle.
type BlockSourceInfo struct {
	ID            uuid.UUID         `json:"id"`
	Name          string            `json:"name"`
	Kind          string            `json:"kind"`
	Endpoint      string            `json:"endpoint"`
	APIKey        string            `json:"api_key,omitempty"`
	ExtraHeaders  map[string]string `json:"extra_headers,omitempty"`
	UsePublicMeta bool              `json:"use_public_meta"`
	AllowUpload   bool              `json:"allow_upload"`
	IsDefault     bool              `json:"is_default"`
	Priority      int               `json:"priority"`
}

// ConfigBundle mirrors the server's ClientBootstrapBundle from GET /v1/client/config.
type ConfigBundle struct {
	ServerURL     string              `json:"server_url"`
	Tenant        *protocol.Tenant       `json:"tenant"`
	Config        *protocol.ClientConfig `json:"config"`
	Vaults        []VaultInfo         `json:"vaults"`
	BlockSources  []BlockSourceInfo   `json:"block_sources"`
	ProxyFallback bool                `json:"proxy_fallback"`
}

const (
	BestEffortStrategyHead   = "head"   // 首包优先：优先缓存每个文件的首块，再填满其余块
	BestEffortStrategyUsage  = "usage"  // 使用优先：按文件访问频次与最近使用热度优先缓存
	BestEffortStrategyRandom = "random" // 随机：随机选取文件填充缓存至目标比例

	AutonomyIdentityAccount  = "account"   // 按登录账号（server + tenant）自动推导 P2P 自治分组
	AutonomyIdentityRegionID = "region_id" // 按区域自治 ID（随机生成或手动指定）识别 P2P 分组
)

// BestEffortCacheConfig configures proactive best-effort disk caching up to a target % of the disk cache limit.
type BestEffortCacheConfig struct {
	Enabled         bool    `json:"enabled"`
	TargetPercent   float64 `json:"target_percent"`             // default 80 (range 10..95)
	Strategy        string  `json:"strategy"`                   // head | usage | random (default head)
	HeadBlocks      int     `json:"head_blocks,omitempty"`      // blocks per file prioritized in head mode (default 1)
	IntervalMinutes int     `json:"interval_minutes,omitempty"` // background scan interval in minutes (default 10)
	Concurrency     int     `json:"concurrency,omitempty"`      // worker concurrency (default 4, max 16)
}

// DefaultBestEffortCacheConfig returns defaults (80% target, head-first strategy).
func DefaultBestEffortCacheConfig() BestEffortCacheConfig {
	return BestEffortCacheConfig{
		Enabled:         false,
		TargetPercent:   80,
		Strategy:        BestEffortStrategyHead,
		HeadBlocks:      1,
		IntervalMinutes: 10,
		Concurrency:     4,
	}
}

// Normalize clamps and validates BestEffortCacheConfig fields.
func (c *BestEffortCacheConfig) Normalize() {
	if c == nil {
		return
	}
	if c.TargetPercent <= 0 {
		c.TargetPercent = 80
	}
	if c.TargetPercent < 10 {
		c.TargetPercent = 10
	}
	if c.TargetPercent > 95 {
		c.TargetPercent = 95
	}
	switch strings.ToLower(strings.TrimSpace(c.Strategy)) {
	case "", "head", "first", "first_block", "first-block":
		c.Strategy = BestEffortStrategyHead
	case "usage", "hot", "lfu", "lru", "freq":
		c.Strategy = BestEffortStrategyUsage
	case "random", "rand":
		c.Strategy = BestEffortStrategyRandom
	default:
		c.Strategy = BestEffortStrategyHead
	}
	if c.HeadBlocks <= 0 {
		c.HeadBlocks = 1
	}
	if c.HeadBlocks > 16 {
		c.HeadBlocks = 16
	}
	if c.IntervalMinutes <= 0 {
		c.IntervalMinutes = 10
	}
	if c.IntervalMinutes > 1440 {
		c.IntervalMinutes = 1440
	}
	if c.Concurrency <= 0 {
		c.Concurrency = 4
	}
	if c.Concurrency > 16 {
		c.Concurrency = 16
	}
}

// AutonomyConfig configures Regional Block Autonomy, Autonomy Domain Acceleration,
// and Autonomy Domain Collaboration across multiple clients under an account or Region ID.
//   - Enabled (default false): pure regional autonomy — uploaded blocks stay strictly across client peers
//     (never uploaded to BlockServer) and are replicated to Replicas (2=双备份, 3=三备份).
//   - DomainAccel (default true): LAN clients in the same autonomy domain share & reuse each other's
//     local block caches (RAM/disk LRU + persistent blocks) before falling back to WAN BlockServer/CDN.
//   - DomainCollab (default true): blocks being uploaded (or pending/failed upload) are staged locally
//     and immediately usable by other clients in the same autonomy domain before BlockServer upload completes.
type AutonomyConfig struct {
	Enabled             bool     `json:"enabled"`
	DomainAccel         *bool    `json:"domain_accel,omitempty"`          // 自治域加速（默认 true）：优先复用局域网同域客户端缓存
	DomainCollab        *bool    `json:"domain_collab,omitempty"`         // 自治域协同（默认 true）：上传中/未上传块在客户端间立即可用
	CollabAsyncUpload   bool     `json:"collab_async_upload,omitempty"`   // 可选：协同暂存后立即返回，后台异步补传至 BlockServer
	IdentityMode        string   `json:"identity_mode"`                   // account | region_id (default account)
	RegionID            string   `json:"region_id,omitempty"`             // custom or randomly generated regional autonomy ID
	Secret              string   `json:"secret,omitempty"`                // optional dedicated shared cluster secret for mTLS + beacon auth
	Replicas            int      `json:"replicas"`                        // 1, 2 (双备份), 3 (三备份), max 5 (default 2)
	StrictReplicas      bool     `json:"strict_replicas,omitempty"`       // if true, fail writes when < Replicas peers confirm
	ListenAddr          string   `json:"listen_addr,omitempty"`           // peer block exchange TCP address (default 0.0.0.0:19451)
	BeaconPort          int      `json:"beacon_port,omitempty"`           // LAN UDP multicast/broadcast discovery port (default 19450, -1=disable)
	StaticPeers         []string `json:"static_peers,omitempty"`          // optional manual peer endpoints (ip:port) for cross-subnet/WAN
	StoreDir            string   `json:"store_dir,omitempty"`             // optional custom persistent autonomy block dir
	AllowRemoteFallback bool     `json:"allow_remote_fallback,omitempty"` // allow reading legacy blocks from BlockServer/CDN (writes NEVER upload)
	HealIntervalSecs    int      `json:"heal_interval_secs,omitempty"`    // background replica check/repair interval (default 30)
}

func BoolPtr(v bool) *bool { return &v }

// IsDomainAccelEnabled reports whether Autonomy Domain Acceleration (LAN peer cache reuse) is enabled (default true).
func (c AutonomyConfig) IsDomainAccelEnabled() bool {
	if c.DomainAccel == nil {
		return true
	}
	return *c.DomainAccel
}

// IsDomainCollabEnabled reports whether Autonomy Domain Collaboration (un-uploaded block sharing) is enabled (default true).
func (c AutonomyConfig) IsDomainCollabEnabled() bool {
	if c.DomainCollab == nil {
		return true
	}
	return *c.DomainCollab
}

// NeedsDomainMesh reports whether any autonomy-domain capability requires the peer mTLS mesh node.
func (c AutonomyConfig) NeedsDomainMesh() bool {
	return c.Enabled || c.IsDomainAccelEnabled() || c.IsDomainCollabEnabled()
}

// DefaultAutonomyConfig returns defaults:
// DomainAccel=true, DomainCollab=true, pure block autonomy Enabled=false (2x replication / 双备份).
func DefaultAutonomyConfig() AutonomyConfig {
	return AutonomyConfig{
		Enabled:             false,
		DomainAccel:         BoolPtr(true),
		DomainCollab:        BoolPtr(true),
		CollabAsyncUpload:   false,
		IdentityMode:        AutonomyIdentityAccount,
		Replicas:            2,
		StrictReplicas:      false,
		ListenAddr:          "0.0.0.0:19451",
		BeaconPort:          19450,
		AllowRemoteFallback: true,
		HealIntervalSecs:    30,
	}
}

// Normalize clamps and validates AutonomyConfig fields.
func (c *AutonomyConfig) Normalize() {
	if c == nil {
		return
	}
	if c.DomainAccel == nil {
		c.DomainAccel = BoolPtr(true)
	}
	if c.DomainCollab == nil {
		c.DomainCollab = BoolPtr(true)
	}
	switch strings.ToLower(strings.TrimSpace(c.IdentityMode)) {
	case "region_id", "region", "custom", "id":
		c.IdentityMode = AutonomyIdentityRegionID
	default:
		c.IdentityMode = AutonomyIdentityAccount
	}
	c.RegionID = strings.TrimSpace(c.RegionID)
	c.Secret = strings.TrimSpace(c.Secret)
	if c.Replicas <= 0 {
		c.Replicas = 2
	}
	if c.Replicas > 5 {
		c.Replicas = 5
	}
	if strings.TrimSpace(c.ListenAddr) == "" {
		c.ListenAddr = "0.0.0.0:19451"
	}
	if c.BeaconPort == 0 || c.BeaconPort < -1 || c.BeaconPort > 65535 {
		c.BeaconPort = 19450
	}
	if c.HealIntervalSecs <= 0 {
		c.HealIntervalSecs = 30
	}
	if c.HealIntervalSecs < 5 {
		c.HealIntervalSecs = 5
	}
	if c.HealIntervalSecs > 3600 {
		c.HealIntervalSecs = 3600
	}
	cleanPeers := make([]string, 0, len(c.StaticPeers))
	for _, p := range c.StaticPeers {
		if s := strings.TrimSpace(p); s != "" {
			cleanPeers = append(cleanPeers, s)
		}
	}
	c.StaticPeers = cleanPeers
}

// Profile is persisted locally on the user's machine (0600 permissions).
type Profile struct {
	ServerURL       string                 `json:"server_url"`
	Token           string                 `json:"token"`
	Email           string                 `json:"email,omitempty"`
	TenantSlug      string                 `json:"tenant_slug,omitempty"`
	UpdatedAt       time.Time              `json:"updated_at"`
	Bundle          *ConfigBundle          `json:"bundle,omitempty"`
	BestEffortCache *BestEffortCacheConfig `json:"best_effort_cache,omitempty"`
	Autonomy        *AutonomyConfig        `json:"autonomy,omitempty"`
}

func (p *Profile) EffectiveBestEffortCache() BestEffortCacheConfig {
	cfg := DefaultBestEffortCacheConfig()
	if p != nil && p.BestEffortCache != nil {
		cfg = *p.BestEffortCache
	}
	cfg.Normalize()
	return cfg
}

func (p *Profile) EffectiveAutonomy() AutonomyConfig {
	cfg := DefaultAutonomyConfig()
	if p != nil && p.Autonomy != nil {
		src := *p.Autonomy
		if src.DomainAccel != nil {
			src.DomainAccel = BoolPtr(*src.DomainAccel)
		}
		if src.DomainCollab != nil {
			src.DomainCollab = BoolPtr(*src.DomainCollab)
		}
		if len(src.StaticPeers) > 0 {
			src.StaticPeers = append([]string(nil), src.StaticPeers...)
		}
		cfg = src
	}
	cfg.Normalize()
	return cfg
}

func DefaultProfilePath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "aran-client", "profile.json"), nil
}

func DefaultCacheDir() string {
	dir, err := os.UserCacheDir()
	if err != nil {
		if runtime.GOOS != "windows" {
			return filepath.Join(os.TempDir(), fmt.Sprintf("aran-client-cache-%d", os.Getuid()))
		}
		return filepath.Join(os.TempDir(), "aran-client-cache")
	}
	return filepath.Join(dir, "aran-client", "blocks")
}

func LoadProfile(path string) (*Profile, error) {
	if path == "" {
		var err error
		path, err = DefaultProfilePath()
		if err != nil {
			return nil, err
		}
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var p Profile
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, err
	}
	if p.ServerURL == "" || p.Token == "" {
		return nil, errors.New("profile is missing server_url or token; run 'aran-client login' first")
	}
	return &p, nil
}

// WriteFileAtomicPerm safely writes data to path via a temp file in the same directory,
// syncing to disk before atomically renaming without ever unlinking the existing target.
func WriteFileAtomicPerm(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	dirPerm := os.FileMode(0o755)
	if perm&0o077 == 0 {
		dirPerm = 0o700
	}
	if err := os.MkdirAll(dir, dirPerm); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmp)
		}
	}()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Chmod(perm); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	var renameErr error
	for attempt := 0; attempt < 3; attempt++ {
		if renameErr = os.Rename(tmp, path); renameErr == nil {
			cleanup = false
			return nil
		}
		if runtime.GOOS != "windows" {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	return renameErr
}

func SaveProfile(path string, p *Profile) error {
	if path == "" {
		var err error
		path, err = DefaultProfilePath()
		if err != nil {
			return err
		}
	}
	if p == nil {
		return errors.New("profile is nil")
	}
	// Copy to avoid mutating caller-owned struct concurrently.
	cp := *p
	cp.UpdatedAt = time.Now().UTC()
	raw, err := json.MarshalIndent(&cp, "", "  ")
	if err != nil {
		return err
	}
	if err := WriteFileAtomicPerm(path, raw, 0o600); err != nil {
		return err
	}
	p.UpdatedAt = cp.UpdatedAt
	return nil
}

func DeleteProfile(path string) error {
	if path == "" {
		var err error
		path, err = DefaultProfilePath()
		if err != nil {
			return err
		}
	}
	err := os.Remove(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

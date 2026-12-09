package client

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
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

// Profile is persisted locally on the user's machine (0600 permissions).
type Profile struct {
	ServerURL  string        `json:"server_url"`
	Token      string        `json:"token"`
	Email      string        `json:"email,omitempty"`
	TenantSlug string        `json:"tenant_slug,omitempty"`
	UpdatedAt  time.Time     `json:"updated_at"`
	Bundle     *ConfigBundle `json:"bundle,omitempty"`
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

func SaveProfile(path string, p *Profile) error {
	if path == "" {
		var err error
		path, err = DefaultProfilePath()
		if err != nil {
			return err
		}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	p.UpdatedAt = time.Now().UTC()
	raw, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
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

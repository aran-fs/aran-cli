package client

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aran-fs/aran-core/aran"
	arancache "github.com/aran-fs/aran-core/cache"
	"github.com/aran-fs/aran-core/p2p"
)

const (
	autonomyMulticastIP = "239.255.77.88"
	// Allow 64 MiB plaintext plus AEAD/cipher overhead (nonce + tag + framing).
	maxAutonomyBlockBytes  = (64 << 20) + (1 << 20)
	autonomyPeerStaleAfter = 35 * time.Second
	autonomyBeaconInterval = 5 * time.Second
	autonomyHeaderGroup       = "X-Aran-Autonomy-Group"
	autonomyHeaderPeerID      = "X-Aran-Autonomy-Peer"
	autonomyHeaderBlockSource = "X-Aran-Block-Source"
	defaultMaxStagingBytes    = 1 << 30 // 1 GiB cap for un-uploaded collaborative staging store
)

// GenerateRandomRegionID creates a collision-resistant random regional autonomy ID (e.g. "reg-a1b2c3d4e5f67890").
func GenerateRandomRegionID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return "reg-" + hex.EncodeToString(b[:])
}

// ResolveAutonomyIdentity derives:
//   - group: a non-secret public discovery & storage namespace hash (distinct for any two distinct inputs)
//   - authSecret: a shared secret used to derive the deterministic mutual-TLS Group CA and UDP beacon HMAC key.
//
// In region_id mode, group is a one-way hash of region_id so broadcasting group NEVER reveals region_id.
// When cfg.Secret is set, authSecret is derived strictly from that dedicated shared secret.
func ResolveAutonomyIdentity(prof *Profile, cfg AutonomyConfig) (group string, authSecret string, err error) {
	cfg.Normalize()
	explicitSecret := strings.TrimSpace(cfg.Secret)

	if cfg.IdentityMode == AutonomyIdentityRegionID {
		rid := strings.TrimSpace(cfg.RegionID)
		if rid == "" {
			return "", "", errors.New("region_id is required when identity_mode is region_id")
		}
		// Hash full exact rid (case- and punctuation-sensitive) so distinct IDs never collide
		// in either discovery group or default local AutonomyStore directory, and raw rid is not leaked.
		grpHash := sha256.Sum256([]byte("aran-autonomy-v2|group|region|" + rid))
		group = "aran-reg-" + hex.EncodeToString(grpHash[:8])
		if explicitSecret != "" {
			mac := sha256.Sum256([]byte("aran-autonomy-v2|psk|explicit|" + group + "|" + explicitSecret))
			return group, hex.EncodeToString(mac[:]), nil
		}
		mac := sha256.Sum256([]byte("aran-autonomy-v2|psk|region|" + rid))
		return group, hex.EncodeToString(mac[:]), nil
	}

	// Account mode: derive group deterministically from the logged-in account (server_url + tenant).
	if prof == nil {
		return "", "", errors.New("profile is required for account-based regional autonomy")
	}
	srv := strings.ToLower(strings.TrimRight(strings.TrimSpace(prof.ServerURL), "/"))
	tid := ""
	if prof.Bundle != nil && prof.Bundle.Tenant != nil {
		tid = prof.Bundle.Tenant.ID.String()
	}
	if tid == "" {
		tid = strings.ToLower(strings.TrimSpace(prof.TenantSlug))
	}
	if tid == "" {
		tid = strings.ToLower(strings.TrimSpace(prof.Email))
	}
	if srv == "" && tid == "" {
		return "", "", errors.New("account identity missing (login first or set a region_id)")
	}
	acctHash := sha256.Sum256([]byte("aran-autonomy-v2|group|acct|" + srv + "|" + tid))
	group = "aran-acct-" + hex.EncodeToString(acctHash[:8])

	if explicitSecret != "" {
		mac := sha256.Sum256([]byte("aran-autonomy-v2|psk|explicit|" + group + "|" + explicitSecret))
		return group, hex.EncodeToString(mac[:]), nil
	}

	// Prefer provisioned shared vault secret material (synced across all clients of the account)
	// when available so the mTLS/beacon key does not rely solely on public tenant identifiers.
	var credMaterial string
	if prof.Bundle != nil {
		var parts []string
		for _, v := range prof.Bundle.Vaults {
			if k := strings.TrimSpace(v.DefaultKey); k != "" {
				parts = append(parts, v.Slug+":k:"+k)
			} else if pw := strings.TrimSpace(v.DefaultPassword); pw != "" {
				parts = append(parts, v.Slug+":p:"+pw)
			} else if kp := strings.TrimSpace(v.DefaultKEMPrivateKey); kp != "" {
				parts = append(parts, v.Slug+":q:"+kp)
			}
		}
		sort.Strings(parts)
		credMaterial = strings.Join(parts, "|")
	}
	if credMaterial != "" {
		authHash := sha256.Sum256([]byte("aran-autonomy-v2|psk|acct-cred|" + group + "|" + credMaterial))
		return group, hex.EncodeToString(authHash[:]), nil
	}
	return "", "", errors.New("account-mode autonomy peer authentication requires a vault default key/password or explicit cluster secret (set --secret or use --mode region_id)")
}

// buildAutonomyMTLS constructs a deterministic Ed25519 Group CA from authSecret and signs
// an ephemeral Ed25519 peer certificate bound to (peerID, group). Both server and client enforce
// TLS 1.3 mutual certificate authentication so credentials never travel in plaintext HTTP headers
// and MITM / unauthorized peers are rejected during the TLS handshake.
func buildAutonomyMTLS(peerID, group, authSecret string) (serverTLS *tls.Config, clientTLS *tls.Config, err error) {
	caSeed := sha256.Sum256([]byte("aran-autonomy-mtls-ca-v1|" + group + "|" + authSecret))
	caPriv := ed25519.NewKeyFromSeed(caSeed[:])
	caPub := caPriv.Public().(ed25519.PublicKey)

	notBefore := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	notAfter := time.Date(2099, 12, 31, 23, 59, 59, 0, time.UTC)
	caSerial := new(big.Int).SetBytes(caSeed[:16])
	if caSerial.Sign() <= 0 {
		caSerial.SetInt64(1)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          caSerial,
		Subject:               pkix.Name{CommonName: "aran-autonomy-ca", Organization: []string{group}},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caPub, caPriv)
	if err != nil {
		return nil, nil, fmt.Errorf("create autonomy group CA: %w", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return nil, nil, fmt.Errorf("parse autonomy group CA: %w", err)
	}
	caPool := x509.NewCertPool()
	caPool.AddCert(caCert)

	leafPub, leafPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate autonomy leaf key: %w", err)
	}
	var serialBytes [16]byte
	if _, err := rand.Read(serialBytes[:]); err != nil {
		return nil, nil, err
	}
	serialBytes[0] &= 0x7f
	leafSerial := new(big.Int).SetBytes(serialBytes[:])
	if leafSerial.Sign() <= 0 {
		leafSerial.SetInt64(2)
	}
	now := time.Now().UTC()
	leafTmpl := &x509.Certificate{
		SerialNumber: leafSerial,
		Subject:      pkix.Name{CommonName: peerID, Organization: []string{group}},
		NotBefore:    now.Add(-24 * time.Hour),
		NotAfter:     now.Add(10 * 365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, leafPub, caPriv)
	if err != nil {
		return nil, nil, fmt.Errorf("sign autonomy peer cert: %w", err)
	}
	leafCert, err := x509.ParseCertificate(leafDER)
	if err != nil {
		return nil, nil, fmt.Errorf("parse autonomy peer cert: %w", err)
	}
	tlsCert := tls.Certificate{
		Certificate: [][]byte{leafDER, caDER},
		PrivateKey:  leafPriv,
		Leaf:        leafCert,
	}

	verifyPeerCert := func(rawCerts [][]byte, usage x509.ExtKeyUsage) error {
		if len(rawCerts) == 0 {
			return errors.New("missing autonomy peer certificate")
		}
		peerCert, err := x509.ParseCertificate(rawCerts[0])
		if err != nil {
			return fmt.Errorf("parse peer cert: %w", err)
		}
		opts := x509.VerifyOptions{
			Roots:       caPool,
			CurrentTime: time.Now().UTC(),
			KeyUsages:   []x509.ExtKeyUsage{usage},
		}
		if _, err := peerCert.Verify(opts); err != nil {
			return fmt.Errorf("verify peer cert against group CA: %w", err)
		}
		if len(peerCert.Subject.Organization) == 0 || peerCert.Subject.Organization[0] != group {
			return errors.New("peer certificate group mismatch")
		}
		return nil
	}

	serverTLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{tlsCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    caPool,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			return verifyPeerCert(rawCerts, x509.ExtKeyUsageClientAuth)
		},
	}
	clientTLS = &tls.Config{
		MinVersion:         tls.VersionTLS13,
		Certificates:       []tls.Certificate{tlsCert},
		RootCAs:            caPool,
		InsecureSkipVerify: true, // Peer endpoints are dynamic LAN/WAN IPs; verified strictly via Group CA below.
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("missing autonomy server certificate")
			}
			raws := make([][]byte, len(cs.PeerCertificates))
			for i, c := range cs.PeerCertificates {
				raws[i] = c.Raw
			}
			return verifyPeerCert(raws, x509.ExtKeyUsageServerAuth)
		},
	}
	return serverTLS, clientTLS, nil
}

func sanitizeAutonomySlug(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(s)) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == '-' || r == '_':
			b.WriteRune('-')
		}
		if b.Len() >= 32 {
			break
		}
	}
	return strings.Trim(b.String(), "-")
}

// AutonomyStore is a persistent, non-evicting disk store for content-addressed SHA-1 ciphertext blocks.
// Unlike TieredCache, blocks here are authoritative peer storage and are never LRU-evicted.
type AutonomyStore struct {
	dir string

	mu         sync.RWMutex
	index      map[string]int64 // uppercase hash -> byte size
	totalBytes int64
}

func NewAutonomyStore(dir string) (*AutonomyStore, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("autonomy store directory is required")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create autonomy store dir: %w", err)
	}
	s := &AutonomyStore{
		dir:   dir,
		index: make(map[string]int64),
	}
	s.scanExisting()
	return s, nil
}

func (s *AutonomyStore) Dir() string { return s.dir }

func (s *AutonomyStore) blockPath(hash string) string {
	h := strings.ToUpper(hash)
	return filepath.Join(s.dir, h[:2], h)
}

func (s *AutonomyStore) Refresh() {
	if s == nil {
		return
	}
	s.scanExisting()
}

func (s *AutonomyStore) scanExisting() {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return
	}
	var total int64
	idx := make(map[string]int64)
	for _, e := range entries {
		if !e.IsDir() || len(e.Name()) != 2 {
			continue
		}
		subEntries, err := os.ReadDir(filepath.Join(s.dir, e.Name()))
		if err != nil {
			continue
		}
		for _, fe := range subEntries {
			if fe.IsDir() {
				continue
			}
			h := strings.ToUpper(fe.Name())
			if aran.ValidateHash(h) != nil {
				continue
			}
			if info, err := fe.Info(); err == nil {
				idx[h] = info.Size()
				total += info.Size()
			}
		}
	}
	s.mu.Lock()
	s.index = idx
	s.totalBytes = total
	s.mu.Unlock()
}

func (s *AutonomyStore) Has(hash string) bool {
	if s == nil || aran.ValidateHash(hash) != nil {
		return false
	}
	h := strings.ToUpper(hash)
	s.mu.RLock()
	_, ok := s.index[h]
	s.mu.RUnlock()
	if ok {
		return true
	}
	if info, err := os.Stat(s.blockPath(h)); err == nil && !info.IsDir() {
		s.mu.Lock()
		if _, exists := s.index[h]; !exists {
			s.index[h] = info.Size()
			s.totalBytes += info.Size()
		}
		s.mu.Unlock()
		return true
	}
	return false
}

func (s *AutonomyStore) Get(hash string) ([]byte, bool) {
	if s == nil || aran.ValidateHash(hash) != nil {
		return nil, false
	}
	h := strings.ToUpper(hash)
	raw, err := os.ReadFile(s.blockPath(h))
	if err != nil {
		return nil, false
	}
	if aran.BlockHash(raw) != h {
		// Corrupted file on disk: remove it so peer fetch can recover a clean copy.
		_ = os.Remove(s.blockPath(h))
		s.mu.Lock()
		if prev, ok := s.index[h]; ok {
			delete(s.index, h)
			s.totalBytes -= prev
		}
		s.mu.Unlock()
		return nil, false
	}
	return raw, true
}

func (s *AutonomyStore) Put(hash string, data []byte) error {
	if s == nil {
		return errors.New("autonomy store is nil")
	}
	if err := aran.ValidateHash(hash); err != nil {
		return err
	}
	h := strings.ToUpper(hash)
	if aran.BlockHash(data) != h {
		return fmt.Errorf("autonomy block hash mismatch for %s", h)
	}
	dst := s.blockPath(h)
	subDir := filepath.Dir(dst)
	if err := os.MkdirAll(subDir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(subDir, h+".*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		// Another concurrent writer (or process) may have just published the exact immutable block.
		if existing, rErr := os.ReadFile(dst); rErr == nil && aran.BlockHash(existing) == h {
			s.mu.Lock()
			if prev, ok := s.index[h]; ok {
				s.totalBytes -= prev
			}
			s.index[h] = int64(len(existing))
			s.totalBytes += int64(len(existing))
			s.mu.Unlock()
			return nil
		}
		return err
	}
	s.mu.Lock()
	if prev, ok := s.index[h]; ok {
		s.totalBytes -= prev
	}
	s.index[h] = int64(len(data))
	s.totalBytes += int64(len(data))
	s.mu.Unlock()
	return nil
}

func (s *AutonomyStore) ListHashes() []string {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	out := make([]string, 0, len(s.index))
	for h := range s.index {
		out = append(out, h)
	}
	s.mu.RUnlock()
	sort.Strings(out)
	return out
}

func (s *AutonomyStore) Stats() (blocks int64, totalBytes int64) {
	if s == nil {
		return 0, 0
	}
	s.mu.RLock()
	blocks = int64(len(s.index))
	totalBytes = s.totalBytes
	s.mu.RUnlock()
	return blocks, totalBytes
}

// compositeBlockStore serves P2P UDP requests from both persistent AutonomyStore and TieredCache.
// AutonomyStagingStore holds un-uploaded ciphertext blocks (uploading / pending retry / async upload)
// on disk so peer clients in the same autonomy domain can immediately fetch and use them BEFORE
// BlockServer upload finishes. Blocks are removed once confirmed uploaded to BlockServer (remaining
// in TieredCache for Domain Acceleration).
type AutonomyStagingStore struct {
	dir      string
	maxBytes int64

	mu         sync.RWMutex
	entries    map[string]stagedBlockEntry
	totalBytes int64
}

var ErrStagingFull = errors.New("collaborative staging store capacity reached")

// StagedPendingItem describes a pending un-uploaded block and the destination vault it belongs to.
type StagedPendingItem struct {
	Hash  string
	Vault string
}

type stagedBlockEntry struct {
	size     int64
	state    string // "uploading" | "pending"
	vault    string
	stagedAt time.Time
}

func NewAutonomyStagingStore(dir string, maxBytes int64) (*AutonomyStagingStore, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("staging store directory is required")
	}
	if maxBytes <= 0 {
		maxBytes = defaultMaxStagingBytes
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create staging store dir: %w", err)
	}
	s := &AutonomyStagingStore{
		dir:      dir,
		maxBytes: maxBytes,
		entries:  make(map[string]stagedBlockEntry),
	}
	s.scanExisting()
	return s, nil
}

func (s *AutonomyStagingStore) Dir() string {
	if s == nil {
		return ""
	}
	return s.dir
}

func (s *AutonomyStagingStore) blockPath(hash string) string {
	h := strings.ToUpper(hash)
	return filepath.Join(s.dir, h[:2], h)
}

func (s *AutonomyStagingStore) vaultMetaPath(hash string) string {
	return s.blockPath(hash) + ".vault"
}

func (s *AutonomyStagingStore) readVaultMeta(hash string) string {
	raw, err := os.ReadFile(s.vaultMetaPath(hash))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(raw))
}

func (s *AutonomyStagingStore) scanExisting() {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return
	}
	now := time.Now().UTC()
	var total int64
	m := make(map[string]stagedBlockEntry)
	for _, e := range entries {
		if !e.IsDir() || len(e.Name()) != 2 {
			continue
		}
		subs, err := os.ReadDir(filepath.Join(s.dir, e.Name()))
		if err != nil {
			continue
		}
		for _, fe := range subs {
			if fe.IsDir() {
				continue
			}
			h := strings.ToUpper(fe.Name())
			if aran.ValidateHash(h) != nil {
				continue
			}
			if info, err := fe.Info(); err == nil {
				mt := info.ModTime().UTC()
				if mt.IsZero() {
					mt = now
				}
				m[h] = stagedBlockEntry{
					size:     info.Size(),
					state:    "pending",
					vault:    s.readVaultMeta(h),
					stagedAt: mt,
				}
				total += info.Size()
			}
		}
	}
	s.mu.Lock()
	// Preserve in-memory "uploading" state for actively uploading entries.
	for h, prev := range s.entries {
		if cur, ok := m[h]; ok && prev.state == "uploading" {
			cur.state = "uploading"
			if cur.vault == "" {
				cur.vault = prev.vault
			}
			m[h] = cur
		}
	}
	s.entries = m
	s.totalBytes = total
	s.mu.Unlock()
}

// Stage persists an un-uploaded block (with its destination vault) so LAN peers can immediately read and use it.
// Pending un-uploaded blocks are NEVER evicted; if the staging cap is reached, ErrStagingFull is returned so
// callers can fall back to synchronous upload instead of risking data loss.
func (s *AutonomyStagingStore) Stage(hash string, data []byte, state, vault string) error {
	if s == nil {
		return nil
	}
	if err := aran.ValidateHash(hash); err != nil {
		return err
	}
	h := strings.ToUpper(hash)
	if aran.BlockHash(data) != h {
		return fmt.Errorf("staging block hash mismatch for %s", h)
	}
	if state == "" {
		state = "uploading"
	}
	vault = strings.TrimSpace(vault)

	// Enforce hard capacity BEFORE writing; never evict acknowledged pending uploads.
	s.mu.RLock()
	_, alreadyExists := s.entries[h]
	overCap := !alreadyExists && s.maxBytes > 0 && s.totalBytes+int64(len(data)) > s.maxBytes
	s.mu.RUnlock()
	if overCap {
		return ErrStagingFull
	}

	dst := s.blockPath(h)
	subDir := filepath.Dir(dst)
	if err := os.MkdirAll(subDir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(subDir, h+".*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	_ = f.Chmod(0o600)
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		if existing, rErr := os.ReadFile(dst); rErr != nil || aran.BlockHash(existing) != h {
			return err
		}
	}
	if vault != "" {
		if mf, mErr := os.CreateTemp(subDir, h+".*.vtmp"); mErr == nil {
			mTmp := mf.Name()
			_, wErr := mf.WriteString(vault)
			_ = mf.Chmod(0o600)
			cErr := mf.Close()
			if wErr == nil && cErr == nil {
				if os.Rename(mTmp, s.vaultMetaPath(h)) != nil {
					_ = os.Remove(mTmp)
				}
			} else {
				_ = os.Remove(mTmp)
			}
		}
	}

	s.mu.Lock()
	prev, exists := s.entries[h]
	if !exists && s.maxBytes > 0 && s.totalBytes+int64(len(data)) > s.maxBytes {
		s.mu.Unlock()
		_ = os.Remove(dst)
		_ = os.Remove(s.vaultMetaPath(h))
		return ErrStagingFull
	}
	if exists {
		s.totalBytes -= prev.size
		if vault == "" {
			vault = prev.vault
		}
	}
	s.entries[h] = stagedBlockEntry{
		size:     int64(len(data)),
		state:    state,
		vault:    vault,
		stagedAt: time.Now().UTC(),
	}
	s.totalBytes += int64(len(data))
	s.mu.Unlock()
	return nil
}

// MarkUploaded removes a staged block once BlockServer has confirmed durable storage.
func (s *AutonomyStagingStore) MarkUploaded(hash string) {
	if s == nil {
		return
	}
	h := strings.ToUpper(strings.TrimSpace(hash))
	s.mu.Lock()
	if prev, ok := s.entries[h]; ok {
		delete(s.entries, h)
		s.totalBytes -= prev.size
		if s.totalBytes < 0 {
			s.totalBytes = 0
		}
	}
	s.mu.Unlock()
	_ = os.Remove(s.blockPath(h))
	_ = os.Remove(s.vaultMetaPath(h))
}

// MarkPendingRetry keeps a staged block on disk (usable by peers) and marks it pending retry.
func (s *AutonomyStagingStore) MarkPendingRetry(hash string) {
	if s == nil {
		return
	}
	h := strings.ToUpper(strings.TrimSpace(hash))
	s.mu.Lock()
	if e, ok := s.entries[h]; ok {
		e.state = "pending"
		s.entries[h] = e
	}
	s.mu.Unlock()
}

func (s *AutonomyStagingStore) Has(hash string) bool {
	if s == nil || aran.ValidateHash(hash) != nil {
		return false
	}
	h := strings.ToUpper(hash)
	s.mu.RLock()
	_, ok := s.entries[h]
	s.mu.RUnlock()
	if ok {
		return true
	}
	if info, err := os.Stat(s.blockPath(h)); err == nil && !info.IsDir() {
		s.mu.Lock()
		if _, exists := s.entries[h]; !exists {
			s.entries[h] = stagedBlockEntry{size: info.Size(), state: "pending", stagedAt: info.ModTime().UTC()}
			s.totalBytes += info.Size()
		}
		s.mu.Unlock()
		return true
	}
	return false
}

func (s *AutonomyStagingStore) Get(hash string) ([]byte, bool) {
	if s == nil || aran.ValidateHash(hash) != nil {
		return nil, false
	}
	h := strings.ToUpper(hash)
	raw, err := os.ReadFile(s.blockPath(h))
	if err != nil {
		return nil, false
	}
	if aran.BlockHash(raw) != h {
		_ = os.Remove(s.blockPath(h))
		s.mu.Lock()
		if prev, ok := s.entries[h]; ok {
			delete(s.entries, h)
			s.totalBytes -= prev.size
		}
		s.mu.Unlock()
		return nil, false
	}
	return raw, true
}

func (s *AutonomyStagingStore) ListPending() []StagedPendingItem {
	if s == nil {
		return nil
	}
	// Refresh on-disk staging inventory so blocks staged by another process or before restart are discovered.
	s.scanExisting()
	s.mu.RLock()
	out := make([]StagedPendingItem, 0, len(s.entries))
	for h, e := range s.entries {
		if e.state == "pending" {
			out = append(out, StagedPendingItem{Hash: h, Vault: e.vault})
		}
	}
	s.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].Hash < out[j].Hash })
	return out
}

func (s *AutonomyStagingStore) Stats() (count int, totalBytes int64) {
	if s == nil {
		return 0, 0
	}
	s.mu.RLock()
	count = len(s.entries)
	totalBytes = s.totalBytes
	s.mu.RUnlock()
	return count, totalBytes
}

// compositeBlockStore serves P2P UDP requests from persistent AutonomyStore, collaborative StagingStore, and TieredCache.
type compositeBlockStore struct {
	primary   p2p.BlockStore
	staging   p2p.BlockStore
	secondary p2p.BlockStore
}

func (c *compositeBlockStore) Get(hash string) ([]byte, bool) {
	if c.primary != nil {
		if d, ok := c.primary.Get(hash); ok {
			return d, true
		}
	}
	if c.staging != nil {
		if d, ok := c.staging.Get(hash); ok {
			return d, true
		}
	}
	if c.secondary != nil {
		return c.secondary.Get(hash)
	}
	return nil, false
}

// AutonomyPeerInfo describes a discovered peer in the regional autonomy cluster.
type AutonomyPeerInfo struct {
	PeerID     string    `json:"peer_id"`
	Endpoint   string    `json:"endpoint"` // ip:port for peer block exchange
	P2PUDPAddr string    `json:"p2p_udp_addr,omitempty"`
	Blocks     int64     `json:"blocks"`
	Bytes      int64     `json:"bytes"`
	FreeBytes  int64     `json:"free_bytes"`
	Source     string    `json:"source"` // lan | static
	LastSeen   time.Time `json:"last_seen"`
}

// AutonomyStatus reports live regional autonomy cluster telemetry.
type AutonomyStatus struct {
	Config                AutonomyConfig     `json:"config"`
	Enabled               bool               `json:"enabled"`
	DomainAccelEnabled    bool               `json:"domain_accel_enabled"`
	DomainCollabEnabled   bool               `json:"domain_collab_enabled"`
	CollabAsyncUpload     bool               `json:"collab_async_upload"`
	Running               bool               `json:"running"`
	PeerID                string             `json:"peer_id,omitempty"`
	IdentityMode          string             `json:"identity_mode,omitempty"`
	RegionID              string             `json:"region_id,omitempty"`
	HasSecret             bool               `json:"has_secret,omitempty"`
	Group                 string             `json:"group,omitempty"`
	ListenAddr            string             `json:"listen_addr,omitempty"`
	StoreDir              string             `json:"store_dir,omitempty"`
	Replicas              int                `json:"replicas"`
	StrictReplicas        bool               `json:"strict_replicas"`
	AllowRemoteFallback   bool               `json:"allow_remote_fallback"`
	OnlinePeers           int                `json:"online_peers"`
	Peers                 []AutonomyPeerInfo `json:"peers,omitempty"`
	LocalBlocks           int64              `json:"local_blocks"`
	LocalBytes            int64              `json:"local_bytes"`
	UnderReplicatedBlocks int                `json:"under_replicated_blocks"`
	ReplicatedBlocks      int64              `json:"replicated_blocks"`
	ReplicatedBytes       int64              `json:"replicated_bytes"`
	FetchedFromPeers      int64              `json:"fetched_from_peers"`
	ServedToPeers         int64              `json:"served_to_peers"`
	AccelHitsFromPeers    int64              `json:"accel_hits_from_peers"`
	AccelBytesFromPeers   int64              `json:"accel_bytes_from_peers"`
	AccelServedToPeers    int64              `json:"accel_served_to_peers"`
	CollabStagedBlocks    int                `json:"collab_staged_blocks"`
	CollabStagedBytes     int64              `json:"collab_staged_bytes"`
	CollabHitsFromPeers   int64              `json:"collab_hits_from_peers"`
	CollabBytesFromPeers  int64              `json:"collab_bytes_from_peers"`
	CollabServedToPeers   int64              `json:"collab_served_to_peers"`
	LastHealAt            *time.Time         `json:"last_heal_at,omitempty"`
	LastError             string             `json:"last_error,omitempty"`
}

type autonomyBeaconMsg struct {
	PeerID     string `json:"peer_id"`
	Group      string `json:"group"`
	Port       int    `json:"port"`
	P2PUDPAddr string `json:"p2p_udp_addr,omitempty"`
	Blocks     int64  `json:"blocks"`
	Bytes      int64  `json:"bytes"`
	FreeBytes  int64  `json:"free_bytes"`
	Timestamp  int64  `json:"ts"`
	MAC        string `json:"mac"`
}

// AutonomyPeerNode manages local persistent block storage, LAN/static peer discovery,
// authenticated P2P block replication (2x/3x backups), and background replica healing.
type AutonomyPeerNode struct {
	cfg        AutonomyConfig
	group      string
	authSecret string
	peerID     string
	store      *AutonomyStore
	staging    *AutonomyStagingStore
	cache      *arancache.TieredCache
	serverTLS  *tls.Config
	httpClient *http.Client

	ln          net.Listener
	httpSrv     *http.Server
	listenAddr  string
	listenPort  int
	p2pUDPAddr  func() string
	beaconConns []*net.UDPConn
	beaconDst   *net.UDPAddr
	lastReplyAt atomic.Int64
	cancel      context.CancelFunc
	wg          sync.WaitGroup
	closeOnce   sync.Once

	mu              sync.RWMutex
	running         bool
	peers           map[string]AutonomyPeerInfo // key: peer_id
	underReplicated map[string]struct{}
	lastHealAt      *time.Time
	lastErr         string

	replicatedBlocks     atomic.Int64
	replicatedBytes      atomic.Int64
	fetchedFromPeers     atomic.Int64
	servedToPeers        atomic.Int64
	accelHitsFromPeers   atomic.Int64
	accelBytesFromPeers  atomic.Int64
	accelServedToPeers   atomic.Int64
	collabHitsFromPeers  atomic.Int64
	collabBytesFromPeers atomic.Int64
	collabServedToPeers  atomic.Int64
}

func NewAutonomyPeerNode(
	prof *Profile,
	cfg AutonomyConfig,
	cacheBaseDir string,
	cache *arancache.TieredCache,
	p2pUDPAddrFn func() string,
) (*AutonomyPeerNode, error) {
	cfg.Normalize()
	group, authSecret, err := ResolveAutonomyIdentity(prof, cfg)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(cacheBaseDir) == "" || strings.TrimSpace(cacheBaseDir) == "-" {
		cacheBaseDir = DefaultCacheDir()
	}
	var store *AutonomyStore
	if cfg.Enabled {
		storeDir := strings.TrimSpace(cfg.StoreDir)
		if storeDir == "" {
			storeDir = filepath.Join(cacheBaseDir, "autonomy", group)
		}
		store, err = NewAutonomyStore(storeDir)
		if err != nil {
			return nil, err
		}
	}
	var staging *AutonomyStagingStore
	if cfg.IsDomainCollabEnabled() && !cfg.Enabled {
		stagingDir := filepath.Join(cacheBaseDir, "staging", group)
		staging, err = NewAutonomyStagingStore(stagingDir, defaultMaxStagingBytes)
		if err != nil {
			return nil, err
		}
	}

	var idBuf [8]byte
	_, _ = rand.Read(idBuf[:])
	host, _ := os.Hostname()
	hostTag := sanitizeAutonomySlug(host)
	if len(hostTag) > 12 {
		hostTag = hostTag[:12]
	}
	peerID := hex.EncodeToString(idBuf[:])
	if hostTag != "" {
		peerID = hostTag + "-" + peerID[:8]
	}

	serverTLS, clientTLS, err := buildAutonomyMTLS(peerID, group, authSecret)
	if err != nil {
		return nil, err
	}

	return &AutonomyPeerNode{
		cfg:        cfg,
		group:      group,
		authSecret: authSecret,
		peerID:     peerID,
		store:      store,
		staging:    staging,
		cache:      cache,
		serverTLS:  serverTLS,
		p2pUDPAddr: p2pUDPAddrFn,
		httpClient: &http.Client{
			Timeout: 30 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig:     clientTLS,
				MaxIdleConns:        64,
				MaxIdleConnsPerHost: 16,
				IdleConnTimeout:     60 * time.Second,
			},
		},
		peers:           make(map[string]AutonomyPeerInfo),
		underReplicated: make(map[string]struct{}),
	}, nil
}

func (n *AutonomyPeerNode) Group() string      { return n.group }
func (n *AutonomyPeerNode) PeerID() string     { return n.peerID }
func (n *AutonomyPeerNode) ListenAddr() string { return n.listenAddr }
func (n *AutonomyPeerNode) Store() *AutonomyStore {
	return n.store
}
func (n *AutonomyPeerNode) Staging() *AutonomyStagingStore {
	return n.staging
}
func (n *AutonomyPeerNode) HasOnlinePeers() bool {
	if n == nil {
		return false
	}
	n.mu.RLock()
	has := len(n.peers) > 0
	n.mu.RUnlock()
	return has
}
func (n *AutonomyPeerNode) Config() AutonomyConfig {
	n.mu.RLock()
	defer n.mu.RUnlock()
	cp := n.cfg
	if len(n.cfg.StaticPeers) > 0 {
		cp.StaticPeers = append([]string(nil), n.cfg.StaticPeers...)
	}
	return cp
}

// SetStaticPeers safely updates the static peer list at runtime.
func (n *AutonomyPeerNode) SetStaticPeers(peers []string) {
	n.mu.Lock()
	if len(peers) == 0 {
		n.cfg.StaticPeers = nil
	} else {
		n.cfg.StaticPeers = append([]string(nil), peers...)
	}
	n.mu.Unlock()
}

// WaitForPeers waits up to maxWait for at least minPeers to be discovered (via LAN beacon or static peers).
func (n *AutonomyPeerNode) WaitForPeers(ctx context.Context, minPeers int, maxWait time.Duration) int {
	if n == nil || minPeers <= 0 {
		return 0
	}
	if cur := len(n.onlinePeers()); cur >= minPeers {
		return cur
	}
	if maxWait <= 0 {
		return len(n.onlinePeers())
	}
	if n.beaconDst != nil {
		n.broadcastBeacon(n.beaconDst)
	}
	n.probeStaticPeers(ctx)
	if cur := len(n.onlinePeers()); cur >= minPeers {
		return cur
	}
	deadline := time.NewTimer(maxWait)
	defer deadline.Stop()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return len(n.onlinePeers())
		case <-deadline.C:
			return len(n.onlinePeers())
		case <-ticker.C:
			if cur := len(n.onlinePeers()); cur >= minPeers {
				return cur
			}
		}
	}
}

func (n *AutonomyPeerNode) Start() error {
	rawLn, err := net.Listen("tcp", n.cfg.ListenAddr)
	if err != nil && !n.cfg.Enabled {
		// In default Domain Accel / Domain Collab mode (pure regional autonomy off),
		// fall back to an ephemeral port if the default port is already bound by another local client instance.
		if host, port, splitErr := net.SplitHostPort(n.cfg.ListenAddr); splitErr == nil && port == "19451" {
			rawLn, err = net.Listen("tcp", net.JoinHostPort(host, "0"))
		}
	}
	if err != nil {
		return fmt.Errorf("autonomy listen %s: %w", n.cfg.ListenAddr, err)
	}
	tlsLn := tls.NewListener(rawLn, n.serverTLS)
	n.ln = tlsLn
	n.listenAddr = rawLn.Addr().String()
	if tcpAddr, ok := rawLn.Addr().(*net.TCPAddr); ok {
		n.listenPort = tcpAddr.Port
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/autonomy/v1/ping", n.handlePing)
	mux.HandleFunc("/autonomy/v1/blocks/check", n.handleCheckBlocks)
	mux.HandleFunc("/autonomy/v1/blocks/", n.handleBlock)

	n.httpSrv = &http.Server{
		Handler:           mux,
		TLSConfig:         n.serverTLS,
		ReadHeaderTimeout: 10 * time.Second,
	}

	ctx, cancel := context.WithCancel(context.Background())
	n.cancel = cancel

	n.mu.Lock()
	n.running = true
	n.lastErr = ""
	n.mu.Unlock()

	n.wg.Add(1)
	go func() {
		defer n.wg.Done()
		if err := n.httpSrv.Serve(tlsLn); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			n.mu.Lock()
			n.running = false
			n.lastErr = err.Error()
			n.mu.Unlock()
		}
	}()

	// Start LAN multicast discovery beacon (unless disabled with BeaconPort < 0).
	if n.cfg.BeaconPort > 0 {
		n.startBeacon(ctx)
	}

	// Start static peer probe & peer expiry loop.
	n.wg.Add(1)
	go n.peerMaintenanceLoop(ctx)

	// Start background anti-entropy replica healing loop only in pure regional autonomy mode with Replicas > 1.
	if n.cfg.Enabled && n.cfg.Replicas > 1 {
		n.wg.Add(1)
		go n.healLoop(ctx)
	}

	log.Printf("[aran-autonomy] started peer=%s group=%s mode=%s autonomy=%v accel=%v collab=%v replicas=%d listen=%s",
		n.peerID, n.group, n.cfg.IdentityMode, n.cfg.Enabled, n.cfg.IsDomainAccelEnabled(), n.cfg.IsDomainCollabEnabled(), n.cfg.Replicas, n.listenAddr)
	return nil
}

func (n *AutonomyPeerNode) Close() {
	if n == nil {
		return
	}
	n.closeOnce.Do(func() {
		if n.cancel != nil {
			n.cancel()
		}
		if n.httpSrv != nil {
			shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			_ = n.httpSrv.Shutdown(shutCtx)
			cancel()
		}
		if n.ln != nil {
			_ = n.ln.Close()
		}
		for _, c := range n.beaconConns {
			_ = c.Close()
		}
		n.mu.Lock()
		n.running = false
		n.mu.Unlock()
		n.wg.Wait()
	})
}

func (n *AutonomyPeerNode) Status() AutonomyStatus {
	if n == nil {
		return AutonomyStatus{}
	}
	blocks, totalBytes := n.store.Stats()
	stagedCount, stagedBytes := n.staging.Stats()
	storeDir := ""
	if n.store != nil {
		storeDir = n.store.Dir()
	}
	n.mu.RLock()
	cfgCopy := n.cfg
	if len(n.cfg.StaticPeers) > 0 {
		cfgCopy.StaticPeers = append([]string(nil), n.cfg.StaticPeers...)
	}
	hasSecret := strings.TrimSpace(n.cfg.Secret) != ""
	cfgCopy.Secret = "" // never leak secret in status responses
	running := n.running
	lastErr := n.lastErr
	lastHeal := n.lastHealAt
	underCount := len(n.underReplicated)
	peers := make([]AutonomyPeerInfo, 0, len(n.peers))
	for _, p := range n.peers {
		peers = append(peers, p)
	}
	n.mu.RUnlock()

	sort.Slice(peers, func(i, j int) bool { return peers[i].PeerID < peers[j].PeerID })

	return AutonomyStatus{
		Config:                cfgCopy,
		Enabled:               cfgCopy.Enabled,
		DomainAccelEnabled:    cfgCopy.IsDomainAccelEnabled(),
		DomainCollabEnabled:   cfgCopy.IsDomainCollabEnabled(),
		CollabAsyncUpload:     cfgCopy.CollabAsyncUpload,
		Running:               running,
		PeerID:                n.peerID,
		IdentityMode:          cfgCopy.IdentityMode,
		RegionID:              cfgCopy.RegionID,
		HasSecret:             hasSecret,
		Group:                 n.group,
		ListenAddr:            n.listenAddr,
		StoreDir:              storeDir,
		Replicas:              cfgCopy.Replicas,
		StrictReplicas:        cfgCopy.StrictReplicas,
		AllowRemoteFallback:   cfgCopy.AllowRemoteFallback,
		OnlinePeers:           len(peers),
		Peers:                 peers,
		LocalBlocks:           blocks,
		LocalBytes:            totalBytes,
		UnderReplicatedBlocks: underCount,
		ReplicatedBlocks:      n.replicatedBlocks.Load(),
		ReplicatedBytes:       n.replicatedBytes.Load(),
		FetchedFromPeers:      n.fetchedFromPeers.Load(),
		ServedToPeers:         n.servedToPeers.Load(),
		AccelHitsFromPeers:    n.accelHitsFromPeers.Load(),
		AccelBytesFromPeers:   n.accelBytesFromPeers.Load(),
		AccelServedToPeers:    n.accelServedToPeers.Load(),
		CollabStagedBlocks:    stagedCount,
		CollabStagedBytes:     stagedBytes,
		CollabHitsFromPeers:   n.collabHitsFromPeers.Load(),
		CollabBytesFromPeers:  n.collabBytesFromPeers.Load(),
		CollabServedToPeers:   n.collabServedToPeers.Load(),
		LastHealAt:            lastHeal,
		LastError:             lastErr,
	}
}

// --- Authenticated mTLS Peer Exchange Handlers ---

func (n *AutonomyPeerNode) authorizeRequest(r *http.Request) bool {
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 {
		return false
	}
	cert := r.TLS.PeerCertificates[0]
	if len(cert.Subject.Organization) == 0 || cert.Subject.Organization[0] != n.group {
		return false
	}
	if r.Header.Get(autonomyHeaderGroup) != n.group {
		return false
	}
	if hdrPeer := r.Header.Get(autonomyHeaderPeerID); hdrPeer != "" && hdrPeer != cert.Subject.CommonName {
		return false
	}
	return true
}

func (n *AutonomyPeerNode) setAuthHeaders(req *http.Request) {
	req.Header.Set(autonomyHeaderGroup, n.group)
	req.Header.Set(autonomyHeaderPeerID, n.peerID)
}

func (n *AutonomyPeerNode) localFreeBytes() int64 {
	dir := ""
	if n.store != nil {
		dir = n.store.Dir()
	} else if n.staging != nil {
		dir = n.staging.Dir()
	} else if n.cache != nil {
		dir = n.cache.Stats().DiskDir
	}
	if dir != "" {
		if u, err := arancache.DiskVolumeUsage(dir); err == nil {
			return u.AvailBytes
		}
	}
	return 0
}

func (n *AutonomyPeerNode) currentP2PUDPAddr() string {
	if n.p2pUDPAddr != nil {
		return n.p2pUDPAddr()
	}
	return ""
}

func (n *AutonomyPeerNode) handlePing(w http.ResponseWriter, r *http.Request) {
	if !n.authorizeRequest(r) {
		http.Error(w, "unauthorized autonomy peer", http.StatusUnauthorized)
		return
	}
	blocks, totalBytes := n.store.Stats()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"peer_id":      n.peerID,
		"group":        n.group,
		"listen_addr":  n.listenAddr,
		"p2p_udp_addr": n.currentP2PUDPAddr(),
		"blocks":       blocks,
		"bytes":        totalBytes,
		"free_bytes":   n.localFreeBytes(),
	})
}

func (n *AutonomyPeerNode) handleCheckBlocks(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !n.authorizeRequest(r) {
		http.Error(w, "unauthorized autonomy peer", http.StatusUnauthorized)
		return
	}
	var req struct {
		Hashes []string `json:"hashes"`
		Scope  string   `json:"scope,omitempty"` // autonomy (default) | staging | all
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&req); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	scope := strings.ToLower(strings.TrimSpace(req.Scope))
	if scope == "" {
		scope = "autonomy"
	}
	owned := make([]string, 0, len(req.Hashes))
	for _, h := range req.Hashes {
		hu := strings.ToUpper(strings.TrimSpace(h))
		if aran.ValidateHash(hu) != nil {
			continue
		}
		var has bool
		switch scope {
		case "staging":
			has = n.cfg.IsDomainCollabEnabled() && n.staging.Has(hu)
		case "all":
			has = n.store.Has(hu) ||
				(n.cfg.IsDomainCollabEnabled() && n.staging.Has(hu)) ||
				((n.cfg.IsDomainAccelEnabled() || n.cfg.Enabled) && n.cache != nil && func() bool { _, ok := n.cache.Get(hu); return ok }())
		default:
			has = n.store.Has(hu)
		}
		if has {
			owned = append(owned, hu)
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"owned": owned})
}

func (n *AutonomyPeerNode) handleBlock(w http.ResponseWriter, r *http.Request) {
	if !n.authorizeRequest(r) {
		http.Error(w, "unauthorized autonomy peer", http.StatusUnauthorized)
		return
	}
	hash := strings.ToUpper(strings.TrimSpace(strings.TrimPrefix(r.URL.Path, "/autonomy/v1/blocks/")))
	if err := aran.ValidateHash(hash); err != nil {
		http.Error(w, "invalid block hash", http.StatusBadRequest)
		return
	}

	switch r.Method {
	case http.MethodGet, http.MethodHead:
		var data []byte
		var ok bool
		var src string
		if n.store != nil {
			if data, ok = n.store.Get(hash); ok {
				src = "autonomy"
			}
		}
		if !ok && n.cfg.IsDomainCollabEnabled() && n.staging != nil {
			if data, ok = n.staging.Get(hash); ok {
				src = "staging"
			}
		}
		if !ok && (n.cfg.IsDomainAccelEnabled() || n.cfg.Enabled) && n.cache != nil {
			if data, ok = n.cache.Get(hash); ok {
				src = "cache"
			}
		}
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		w.Header().Set(autonomyHeaderBlockSource, src)
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		n.servedToPeers.Add(1)
		switch src {
		case "staging":
			n.collabServedToPeers.Add(1)
		case "cache":
			n.accelServedToPeers.Add(1)
		}
		_, _ = w.Write(data)

	case http.MethodPut:
		if !n.cfg.Enabled || n.store == nil {
			http.Error(w, "peer is not accepting autonomy replicas", http.StatusForbidden)
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, maxAutonomyBlockBytes+1))
		if err != nil {
			http.Error(w, "read failed", http.StatusBadRequest)
			return
		}
		if len(body) > maxAutonomyBlockBytes {
			http.Error(w, "block too large", http.StatusRequestEntityTooLarge)
			return
		}
		if aran.BlockHash(body) != hash {
			http.Error(w, "hash mismatch", http.StatusBadRequest)
			return
		}
		if err := n.store.Put(hash, body); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if n.cache != nil {
			n.cache.Put(hash, body)
		}
		w.WriteHeader(http.StatusCreated)

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// --- LAN Multicast Discovery Beacon ---

func (n *AutonomyPeerNode) beaconMAC(msg autonomyBeaconMsg) string {
	mac := hmac.New(sha256.New, []byte(n.authSecret))
	fmt.Fprintf(mac, "%s|%s|%d|%d", msg.PeerID, msg.Group, msg.Port, msg.Timestamp)
	return hex.EncodeToString(mac.Sum(nil)[:16])
}

func (n *AutonomyPeerNode) startBeacon(ctx context.Context) {
	mcastAddr := &net.UDPAddr{IP: net.ParseIP(autonomyMulticastIP), Port: n.cfg.BeaconPort}
	_, ifaces := collectLANIPv4s("")
	var conns []*net.UDPConn
	for _, ifc := range ifaces {
		c, err := net.ListenMulticastUDP("udp4", &ifc, mcastAddr)
		if err != nil {
			continue
		}
		conns = append(conns, c)
	}
	if len(conns) == 0 {
		if c, err := net.ListenMulticastUDP("udp4", nil, mcastAddr); err == nil {
			conns = append(conns, c)
		}
	}
	if len(conns) == 0 {
		return
	}
	n.beaconConns = conns
	n.beaconDst = mcastAddr

	for _, c := range conns {
		n.wg.Add(1)
		go n.readBeaconLoop(ctx, c)
	}

	n.wg.Add(1)
	go func() {
		defer n.wg.Done()
		n.broadcastBeacon(mcastAddr)
		ticker := time.NewTicker(autonomyBeaconInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				n.broadcastBeacon(mcastAddr)
			}
		}
	}()
}

func (n *AutonomyPeerNode) broadcastBeacon(dst *net.UDPAddr) {
	if n.listenPort <= 0 {
		return
	}
	blocks, totalBytes := n.store.Stats()
	msg := autonomyBeaconMsg{
		PeerID:     n.peerID,
		Group:      n.group,
		Port:       n.listenPort,
		P2PUDPAddr: n.currentP2PUDPAddr(),
		Blocks:     blocks,
		Bytes:      totalBytes,
		FreeBytes:  n.localFreeBytes(),
		Timestamp:  time.Now().Unix(),
	}
	msg.MAC = n.beaconMAC(msg)
	raw, err := json.Marshal(msg)
	if err != nil {
		return
	}
	for _, c := range n.beaconConns {
		_, _ = c.WriteToUDP(raw, dst)
	}
}

func (n *AutonomyPeerNode) readBeaconLoop(ctx context.Context, c *net.UDPConn) {
	defer n.wg.Done()
	buf := make([]byte, 2048)
	for {
		if ctx.Err() != nil {
			return
		}
		_ = c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		nr, src, err := c.ReadFromUDP(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			return
		}
		var msg autonomyBeaconMsg
		if json.Unmarshal(buf[:nr], &msg) != nil {
			continue
		}
		if msg.PeerID == "" || msg.PeerID == n.peerID || msg.Group != n.group || msg.Port <= 0 || msg.Port > 65535 {
			continue
		}
		now := time.Now().Unix()
		if msg.Timestamp < now-60 || msg.Timestamp > now+60 {
			continue
		}
		wantMAC := n.beaconMAC(msg)
		if subtle.ConstantTimeCompare([]byte(msg.MAC), []byte(wantMAC)) != 1 {
			continue
		}
		if src == nil || src.IP == nil {
			continue
		}
		endpoint := net.JoinHostPort(src.IP.String(), strconv.Itoa(msg.Port))
		isNew := n.upsertPeer(AutonomyPeerInfo{
			PeerID:     msg.PeerID,
			Endpoint:   endpoint,
			P2PUDPAddr: msg.P2PUDPAddr,
			Blocks:     msg.Blocks,
			Bytes:      msg.Bytes,
			FreeBytes:  msg.FreeBytes,
			Source:     "lan",
			LastSeen:   time.Now().UTC(),
		})
		// Reply promptly when a newly joined peer announces itself so one-shot clients discover us quickly.
		if isNew && n.beaconDst != nil {
			nowMs := time.Now().UnixMilli()
			prev := n.lastReplyAt.Load()
			if nowMs-prev >= 500 && n.lastReplyAt.CompareAndSwap(prev, nowMs) {
				go n.broadcastBeacon(n.beaconDst)
			}
		}
	}
}

func normalizePeerEndpoint(ep string) string {
	ep = strings.TrimSpace(ep)
	if host, port, err := net.SplitHostPort(ep); err == nil {
		return net.JoinHostPort(strings.ToLower(strings.TrimSpace(host)), port)
	}
	return strings.ToLower(ep)
}

// upsertPeer inserts or refreshes a peer and evicts any stale peer ID sharing the same endpoint
// (for example after a peer restarts on the same address) so a single node is never double-counted.
func (n *AutonomyPeerNode) upsertPeer(info AutonomyPeerInfo) (isNew bool) {
	if info.PeerID == "" || info.PeerID == n.peerID || info.Endpoint == "" {
		return false
	}
	normEp := normalizePeerEndpoint(info.Endpoint)
	n.mu.Lock()
	_, existed := n.peers[info.PeerID]
	for id, existing := range n.peers {
		if id != info.PeerID && normalizePeerEndpoint(existing.Endpoint) == normEp {
			delete(n.peers, id)
		}
	}
	n.peers[info.PeerID] = info
	n.mu.Unlock()
	return !existed
}

func (n *AutonomyPeerNode) peerMaintenanceLoop(ctx context.Context) {
	defer n.wg.Done()
	n.probeStaticPeers(ctx)
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			n.probeStaticPeers(ctx)
			n.pruneStalePeers()
		}
	}
}

func (n *AutonomyPeerNode) pruneStalePeers() {
	cutoff := time.Now().UTC().Add(-autonomyPeerStaleAfter)
	n.mu.Lock()
	for id, p := range n.peers {
		if p.LastSeen.Before(cutoff) {
			delete(n.peers, id)
		}
	}
	n.mu.Unlock()
}

func (n *AutonomyPeerNode) probeStaticPeers(ctx context.Context) {
	n.mu.RLock()
	staticPeers := append([]string(nil), n.cfg.StaticPeers...)
	n.mu.RUnlock()

	for _, ep := range staticPeers {
		endpoint := strings.TrimSpace(ep)
		if endpoint == "" {
			continue
		}
		if !strings.Contains(endpoint, ":") {
			endpoint = net.JoinHostPort(endpoint, "19451")
		}
		pCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		info, err := n.pingPeer(pCtx, endpoint)
		cancel()
		if err != nil {
			continue
		}
		if info.PeerID == n.peerID {
			continue
		}
		info.Endpoint = endpoint
		info.Source = "static"
		info.LastSeen = time.Now().UTC()
		n.upsertPeer(info)
	}
}

func (n *AutonomyPeerNode) pingPeer(ctx context.Context, endpoint string) (AutonomyPeerInfo, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+endpoint+"/autonomy/v1/ping", nil)
	if err != nil {
		return AutonomyPeerInfo{}, err
	}
	n.setAuthHeaders(req)
	resp, err := n.httpClient.Do(req)
	if err != nil {
		return AutonomyPeerInfo{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return AutonomyPeerInfo{}, fmt.Errorf("peer ping HTTP %d", resp.StatusCode)
	}
	var out struct {
		PeerID     string `json:"peer_id"`
		Group      string `json:"group"`
		P2PUDPAddr string `json:"p2p_udp_addr"`
		Blocks     int64  `json:"blocks"`
		Bytes      int64  `json:"bytes"`
		FreeBytes  int64  `json:"free_bytes"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return AutonomyPeerInfo{}, err
	}
	if out.Group != n.group {
		return AutonomyPeerInfo{}, fmt.Errorf("peer group mismatch: %s", out.Group)
	}
	return AutonomyPeerInfo{
		PeerID:     out.PeerID,
		Endpoint:   endpoint,
		P2PUDPAddr: out.P2PUDPAddr,
		Blocks:     out.Blocks,
		Bytes:      out.Bytes,
		FreeBytes:  out.FreeBytes,
	}, nil
}

func (n *AutonomyPeerNode) onlinePeers() []AutonomyPeerInfo {
	n.mu.RLock()
	byEp := make(map[string]AutonomyPeerInfo, len(n.peers))
	for _, p := range n.peers {
		key := normalizePeerEndpoint(p.Endpoint)
		if prev, ok := byEp[key]; !ok || p.LastSeen.After(prev.LastSeen) {
			byEp[key] = p
		}
	}
	n.mu.RUnlock()
	out := make([]AutonomyPeerInfo, 0, len(byEp))
	for _, p := range byEp {
		out = append(out, p)
	}
	return out
}

// --- Peer-to-Peer Block Operations (Check, Store+Replicate, Fetch, Heal) ---

// CheckBlocks reports which hashes already satisfy the configured target replica count across local + online peers.
func (n *AutonomyPeerNode) CheckBlocks(ctx context.Context, hashes []string) map[string]bool {
	res := make(map[string]bool, len(hashes))
	if len(hashes) == 0 {
		return res
	}
	counts := make(map[string]int, len(hashes))
	clean := make([]string, 0, len(hashes))
	for _, h := range hashes {
		hu := strings.ToUpper(strings.TrimSpace(h))
		if aran.ValidateHash(hu) != nil {
			continue
		}
		clean = append(clean, hu)
		if n.store.Has(hu) {
			counts[hu]++
		}
	}

	if n.cfg.Replicas > 1 && len(clean) > 0 {
		peers := n.onlinePeers()
		var mu sync.Mutex
		var wg sync.WaitGroup
		for _, peer := range peers {
			wg.Add(1)
			go func(p AutonomyPeerInfo) {
				defer wg.Done()
				owned, err := n.checkPeerBlocks(ctx, p.Endpoint, clean)
				if err != nil {
					return
				}
				mu.Lock()
				for _, h := range owned {
					counts[strings.ToUpper(h)]++
				}
				mu.Unlock()
			}(peer)
		}
		wg.Wait()
	}

	for _, h := range clean {
		if counts[h] >= n.cfg.Replicas {
			res[h] = true
		}
	}
	return res
}

// StoreAndReplicate stores ciphertext locally in the persistent AutonomyStore and replicates it
// across peers to satisfy Replicas (e.g. 2 = 双备份, 3 = 三备份). Never touches BlockServer.
func (n *AutonomyPeerNode) hasStaticPeers() bool {
	n.mu.RLock()
	has := len(n.cfg.StaticPeers) > 0
	n.mu.RUnlock()
	return has
}

const defaultAutonomyWorkers = 4

// replicateToPeersParallel pushes a ciphertext block concurrently to ranked peers until `need`
// peers confirm receipt or all candidates are exhausted (exact replica count, no over-replication).
func (n *AutonomyPeerNode) replicateToPeersParallel(ctx context.Context, peers []AutonomyPeerInfo, need int, hash string, ciphertext []byte) (pushed int, err error) {
	offset := 0
	for need > 0 && offset < len(peers) {
		if ctx.Err() != nil {
			return pushed, ctx.Err()
		}
		waveSize := need
		if waveSize > defaultAutonomyWorkers {
			waveSize = defaultAutonomyWorkers
		}
		if offset+waveSize > len(peers) {
			waveSize = len(peers) - offset
		}
		wave := peers[offset : offset+waveSize]
		offset += waveSize

		var waveOK atomic.Int32
		var wg sync.WaitGroup
		for _, p := range wave {
			wg.Add(1)
			go func(peer AutonomyPeerInfo) {
				defer wg.Done()
				if pErr := n.pushBlockToPeer(ctx, peer.Endpoint, hash, ciphertext); pErr == nil {
					waveOK.Add(1)
					n.replicatedBlocks.Add(1)
					n.replicatedBytes.Add(int64(len(ciphertext)))
				}
			}(p)
		}
		wg.Wait()
		okCount := int(waveOK.Load())
		pushed += okCount
		need -= okCount
	}
	return pushed, nil
}

func (n *AutonomyPeerNode) StoreAndReplicate(ctx context.Context, ciphertext []byte) (string, int, error) {
	if len(ciphertext) > maxAutonomyBlockBytes {
		return "", 0, fmt.Errorf("autonomy block size %d exceeds maximum peer transfer size %d", len(ciphertext), maxAutonomyBlockBytes)
	}
	hash := aran.BlockHash(ciphertext)
	if err := n.store.Put(hash, ciphertext); err != nil {
		return "", 0, err
	}
	if n.cache != nil {
		n.cache.Put(hash, ciphertext)
	}
	copies := 1

	if n.cfg.Replicas > 1 {
		peers := n.rankPeersForHash(hash, n.onlinePeers())
		if len(peers) == 0 && n.hasStaticPeers() {
			n.probeStaticPeers(ctx)
			peers = n.rankPeersForHash(hash, n.onlinePeers())
		}

		need := n.cfg.Replicas - copies
		pushed, repErr := n.replicateToPeersParallel(ctx, peers, need, hash, ciphertext)
		copies += pushed
		if repErr != nil {
			return "", copies, repErr
		}
	}

	if copies < n.cfg.Replicas {
		n.mu.Lock()
		n.underReplicated[hash] = struct{}{}
		n.mu.Unlock()
		if n.cfg.StrictReplicas {
			return "", copies, fmt.Errorf("区域自治副本不足: 块 %s 仅存储 %d/%d 份（当前在线节点 %d）",
				hash[:12], copies, n.cfg.Replicas, len(n.onlinePeers()))
		}
	} else {
		n.mu.Lock()
		delete(n.underReplicated, hash)
		n.mu.Unlock()
	}

	return hash, copies, nil
}

// FetchBlock fetches a ciphertext block from local AutonomyStore/StagingStore or concurrently from online peers.
func (n *AutonomyPeerNode) FetchBlock(ctx context.Context, hash string) ([]byte, error) {
	data, _, err := n.FetchBlockWithSource(ctx, hash)
	return data, err
}

// FetchBlockWithSource fetches a block and returns its source ("local_autonomy", "local_staging", "autonomy", "staging", or "cache").
func (n *AutonomyPeerNode) FetchBlockWithSource(ctx context.Context, hash string) ([]byte, string, error) {
	if err := aran.ValidateHash(hash); err != nil {
		return nil, "", err
	}
	h := strings.ToUpper(hash)
	if n.store != nil {
		if data, ok := n.store.Get(h); ok {
			return data, "local_autonomy", nil
		}
	}
	if n.staging != nil {
		if data, ok := n.staging.Get(h); ok {
			return data, "local_staging", nil
		}
	}

	peers := n.rankPeersForHash(h, n.onlinePeers())
	if len(peers) == 0 && n.hasStaticPeers() {
		n.probeStaticPeers(ctx)
		peers = n.rankPeersForHash(h, n.onlinePeers())
	}
	if len(peers) == 0 {
		return nil, "", fmt.Errorf("autonomy: no online peers for block %s", h[:12])
	}

	fetchCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	type peerResp struct {
		data   []byte
		source string
		err    error
	}
	ch := make(chan peerResp, len(peers))
	for _, peer := range peers {
		go func(p AutonomyPeerInfo) {
			d, src, err := n.getBlockFromPeer(fetchCtx, p.Endpoint, h)
			ch <- peerResp{data: d, source: src, err: err}
		}(peer)
	}

	var lastErr error
	for range peers {
		r := <-ch
		if r.err == nil && len(r.data) > 0 {
			// Respect caller's DomainAccel / DomainCollab toggles when not in pure regional autonomy mode.
			if !n.cfg.Enabled {
				if r.source == "cache" && !n.cfg.IsDomainAccelEnabled() {
					continue
				}
				if r.source == "staging" && !n.cfg.IsDomainCollabEnabled() {
					continue
				}
			}
			cancel()
			n.fetchedFromPeers.Add(1)
			switch r.source {
			case "staging":
				n.collabHitsFromPeers.Add(1)
				n.collabBytesFromPeers.Add(int64(len(r.data)))
			case "cache":
				n.accelHitsFromPeers.Add(1)
				n.accelBytesFromPeers.Add(int64(len(r.data)))
			}
			return r.data, r.source, nil
		}
		if r.err != nil {
			lastErr = r.err
		}
	}
	if lastErr != nil {
		return nil, "", fmt.Errorf("autonomy fetch %s failed: %w", h[:12], lastErr)
	}
	return nil, "", fmt.Errorf("autonomy block %s not found on peers", h[:12])
}

// HealNow checks local blocks against online peers and pushes missing replicas to restore target redundancy.
func (n *AutonomyPeerNode) HealNow(ctx context.Context) (repaired int, remaining int, err error) {
	if n.cfg.Replicas <= 1 {
		n.mu.Lock()
		n.underReplicated = make(map[string]struct{})
		now := time.Now().UTC()
		n.lastHealAt = &now
		n.mu.Unlock()
		return 0, 0, nil
	}
	n.mu.RLock()
	hasStatic := len(n.cfg.StaticPeers) > 0
	n.mu.RUnlock()
	if hasStatic {
		n.probeStaticPeers(ctx)
	}
	// Refresh on-disk inventory so blocks written by other processes (e.g. one-shot CLI uploads) are healed too.
	n.store.Refresh()
	peers := n.onlinePeers()
	hashes := n.store.ListHashes()
	if len(hashes) == 0 || len(peers) == 0 {
		n.mu.Lock()
		if len(hashes) > 0 && len(peers) == 0 {
			for _, h := range hashes {
				n.underReplicated[h] = struct{}{}
			}
		}
		remaining = len(n.underReplicated)
		now := time.Now().UTC()
		n.lastHealAt = &now
		n.mu.Unlock()
		return 0, remaining, nil
	}

	// Query peer ownership in batches of 200 hashes.
	const batchSize = 200
	stillUnder := make(map[string]struct{})

	for start := 0; start < len(hashes); start += batchSize {
		if ctx.Err() != nil {
			return repaired, len(stillUnder), ctx.Err()
		}
		end := start + batchSize
		if end > len(hashes) {
			end = len(hashes)
		}
		batch := hashes[start:end]

		peerOwned := make(map[string]map[string]bool, len(peers))
		var mu sync.Mutex
		var wg sync.WaitGroup
		for _, peer := range peers {
			wg.Add(1)
			go func(p AutonomyPeerInfo) {
				defer wg.Done()
				owned, err := n.checkPeerBlocks(ctx, p.Endpoint, batch)
				if err != nil {
					return
				}
				m := make(map[string]bool, len(owned))
				for _, h := range owned {
					m[strings.ToUpper(h)] = true
				}
				mu.Lock()
				peerOwned[p.PeerID] = m
				mu.Unlock()
			}(peer)
		}
		wg.Wait()

		type healJob struct {
			hash         string
			need         int
			missingPeers []AutonomyPeerInfo
		}
		var jobs []healJob
		for _, h := range batch {
			copies := 1 // local copy
			var missingPeers []AutonomyPeerInfo
			for _, p := range n.rankPeersForHash(h, peers) {
				if ownedMap, ok := peerOwned[p.PeerID]; ok && ownedMap[h] {
					copies++
				} else {
					missingPeers = append(missingPeers, p)
				}
			}
			if copies >= n.cfg.Replicas {
				continue
			}
			jobs = append(jobs, healJob{
				hash:         h,
				need:         n.cfg.Replicas - copies,
				missingPeers: missingPeers,
			})
		}

		if len(jobs) > 0 {
			workers := defaultAutonomyWorkers
			if workers > len(jobs) {
				workers = len(jobs)
			}
			jobCh := make(chan healJob, workers*2)
			var repAtomic atomic.Int64
			var underMu sync.Mutex
			var healWg sync.WaitGroup
			for w := 0; w < workers; w++ {
				healWg.Add(1)
				go func() {
					defer healWg.Done()
					for job := range jobCh {
						if ctx.Err() != nil {
							return
						}
						data, ok := n.store.Get(job.hash)
						if !ok {
							continue
						}
						pushed, _ := n.replicateToPeersParallel(ctx, job.missingPeers, job.need, job.hash, data)
						repAtomic.Add(int64(pushed))
						if pushed < job.need {
							underMu.Lock()
							stillUnder[job.hash] = struct{}{}
							underMu.Unlock()
						}
					}
				}()
			}
		HealFeed:
			for _, job := range jobs {
				select {
				case <-ctx.Done():
					break HealFeed
				case jobCh <- job:
				}
			}
			close(jobCh)
			healWg.Wait()
			repaired += int(repAtomic.Load())
			if ctx.Err() != nil {
				n.mu.RLock()
				curUnder := len(n.underReplicated)
				n.mu.RUnlock()
				return repaired, curUnder, ctx.Err()
			}
		}
	}

	now := time.Now().UTC()
	n.mu.Lock()
	n.underReplicated = stillUnder
	n.lastHealAt = &now
	n.mu.Unlock()
	return repaired, len(stillUnder), nil
}

func (n *AutonomyPeerNode) healLoop(ctx context.Context) {
	defer n.wg.Done()
	interval := time.Duration(n.cfg.HealIntervalSecs) * time.Second
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			_, _, _ = n.HealNow(ctx)
		}
	}
}

func (n *AutonomyPeerNode) rankPeersForHash(hash string, peers []AutonomyPeerInfo) []AutonomyPeerInfo {
	if len(peers) <= 1 {
		return peers
	}
	type scored struct {
		peer  AutonomyPeerInfo
		score [32]byte
	}
	list := make([]scored, len(peers))
	for i, p := range peers {
		list[i] = scored{
			peer:  p,
			score: sha256.Sum256([]byte(hash + "|" + p.PeerID)),
		}
	}
	sort.Slice(list, func(i, j int) bool {
		return bytes.Compare(list[i].score[:], list[j].score[:]) < 0
	})
	out := make([]AutonomyPeerInfo, len(list))
	for i := range list {
		out[i] = list[i].peer
	}
	return out
}

func (n *AutonomyPeerNode) checkPeerBlocks(ctx context.Context, endpoint string, hashes []string) ([]string, error) {
	payload, _ := json.Marshal(map[string]any{"hashes": hashes})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+endpoint+"/autonomy/v1/blocks/check", bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	n.setAuthHeaders(req)
	resp, err := n.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("peer check HTTP %d", resp.StatusCode)
	}
	var out struct {
		Owned []string `json:"owned"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	return out.Owned, nil
}

func (n *AutonomyPeerNode) pushBlockToPeer(ctx context.Context, endpoint, hash string, ciphertext []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, "https://"+endpoint+"/autonomy/v1/blocks/"+hash, bytes.NewReader(ciphertext))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	n.setAuthHeaders(req)
	resp, err := n.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return fmt.Errorf("peer put HTTP %d", resp.StatusCode)
	}
	return nil
}

func (n *AutonomyPeerNode) getBlockFromPeer(ctx context.Context, endpoint, hash string) ([]byte, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+endpoint+"/autonomy/v1/blocks/"+hash, nil)
	if err != nil {
		return nil, "", err
	}
	n.setAuthHeaders(req)
	resp, err := n.httpClient.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, "", fmt.Errorf("peer get HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxAutonomyBlockBytes+1))
	if err != nil {
		return nil, "", err
	}
	if len(data) > maxAutonomyBlockBytes {
		return nil, "", fmt.Errorf("peer block %s exceeds maximum transfer size", hash[:12])
	}
	if aran.BlockHash(data) != hash {
		return nil, "", fmt.Errorf("peer returned corrupted block for %s", hash[:12])
	}
	src := strings.ToLower(strings.TrimSpace(resp.Header.Get(autonomyHeaderBlockSource)))
	if src == "" {
		src = "autonomy"
	}
	return data, src, nil
}

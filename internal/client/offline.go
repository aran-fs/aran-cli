package client

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/aran-fs/aran-core/aran"
)

const maxManifestBytes = aran.MaxManifestBytes

func redactSourceURL(raw string) string {
	if IsAranURL(raw) {
		if info, err := ParseAranURL(raw); err == nil {
			return info.ManifestURL
		}
	}
	if strings.HasPrefix(raw, "http://") || strings.HasPrefix(raw, "https://") {
		if u, err := url.Parse(raw); err == nil {
			u.User = nil
			q := u.Query()
			changed := false
			for k := range q {
				switch strings.ToLower(k) {
				case "key", "pass", "password", "token", "api_key", "kem_private_key":
					q.Del(k)
					changed = true
				}
			}
			if changed {
				u.RawQuery = q.Encode()
			}
			return u.String()
		}
	}
	return raw
}

func readBoundedManifest(r io.Reader) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(r, int64(maxManifestBytes)+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxManifestBytes {
		return nil, fmt.Errorf("manifest exceeds maximum size of %d bytes", maxManifestBytes)
	}
	return raw, nil
}

// LocalEncryptOptions configures offline .Aran encryption into a local block pool + manifest.
type LocalEncryptOptions struct {
	InputPath    string
	OutputPath   string // defaults to InputPath + ".Aran"
	PoolDir      string // defaults to <dir of OutputPath>/meta
	Method       string // defaults to "AES-GCM-DET"
	BlockSize    int    // defaults to aran.DefaultBlockSize (4 MiB)
	Key          string
	EmbedKey     bool
	Password     string
	KEMPublicKey string
	KEM          string // "ml-kem-768" (default) | "ml-kem-1024"
}

// LocalEncryptResult summarizes an offline EncryptLocalFile run.
type LocalEncryptResult struct {
	OutputPath   string `json:"output_path"`
	PoolDir      string `json:"pool_dir"`
	SizeBytes    int64  `json:"size_bytes"`
	Blocks       int    `json:"blocks"`
	UniqueBlocks int    `json:"unique_blocks"`
	Method       string `json:"method"`
	Duration     time.Duration
}

// ManifestInspection describes a parsed .Aran manifest for inspection output.
type ManifestInspection struct {
	Source        string  `json:"source"`
	Method        string  `json:"method"`
	Size          int64   `json:"size"`
	BlockSize     int     `json:"block_size"`
	BlockCount    int     `json:"block_count"`
	UniqueBlocks  int     `json:"unique_blocks"`
	DedupRatio    float64 `json:"dedup_ratio"` // fraction of redundant block entries saved by dedup (0..1)
	KeyMode       string  `json:"key_mode"`    // "default" | "embedded" | "password" | "ml-kem-768" | "ml-kem-1024"
	KEM           string  `json:"kem,omitempty"`
	PBKDF2Iter    int     `json:"pbkdf2_iter,omitempty"`
	Packed        bool    `json:"packed,omitempty"`
	PackedEntries int     `json:"packed_entries,omitempty"`
	TailDataBytes int     `json:"tail_data_bytes,omitempty"`
	TailOffset    int     `json:"tail_offset,omitempty"`
}

// VerifyResult reports the integrity check over all blocks referenced by a local manifest.
type VerifyResult struct {
	ManifestPath   string   `json:"manifest_path"`
	PoolDir        string   `json:"pool_dir"`
	TotalBlocks    int      `json:"total_blocks"`
	UniqueBlocks   int      `json:"unique_blocks"`
	VerifiedBlocks int      `json:"verified_blocks"`
	MissingBlocks  []string `json:"missing_blocks,omitempty"`
	CorruptBlocks  []string `json:"corrupt_blocks,omitempty"`
	OK             bool     `json:"ok"`
}

type localPoolUploader struct {
	dir string
}

func (u *localPoolUploader) hasValidBlock(normHash string) bool {
	if !blockHex40Re.MatchString(normHash) {
		return false
	}
	p := filepath.Join(u.dir, normHash)
	fi, err := os.Stat(p)
	if err != nil || fi.IsDir() {
		return false
	}
	f, err := os.Open(p)
	if err != nil {
		return false
	}
	defer f.Close()
	h := sha1.New()
	if _, err := io.Copy(h, f); err != nil {
		return false
	}
	return strings.EqualFold(hex.EncodeToString(h.Sum(nil)), normHash)
}

func (u *localPoolUploader) CheckBlocks(_ context.Context, hashes []string) (map[string]bool, error) {
	owned := make(map[string]bool, len(hashes))
	for _, h := range hashes {
		norm := strings.ToUpper(strings.TrimSpace(h))
		if u.hasValidBlock(norm) {
			owned[norm] = true
			owned[h] = true
		}
	}
	return owned, nil
}

func (u *localPoolUploader) UploadBlock(_ context.Context, ciphertext []byte) (string, error) {
	h := aran.BlockHash(ciphertext)
	dst := filepath.Join(u.dir, h)
	if u.hasValidBlock(h) {
		return h, nil
	}
	if err := os.MkdirAll(u.dir, 0o755); err != nil {
		return "", err
	}
	if err := writeFileAtomic(dst, func(w io.Writer) (int64, error) {
		n, err := w.Write(ciphertext)
		return int64(n), err
	}); err != nil {
		return "", err
	}
	return h, nil
}

// EncryptLocalFile encrypts a local file into an offline .Aran manifest + content-addressed block pool.
func EncryptLocalFile(ctx context.Context, opts LocalEncryptOptions) (*LocalEncryptResult, error) {
	start := time.Now()
	inPath := strings.TrimSpace(opts.InputPath)
	if inPath == "" {
		return nil, fmt.Errorf("input file path is required")
	}

	modes := 0
	if opts.EmbedKey {
		modes++
	}
	if opts.Password != "" {
		modes++
	}
	if strings.TrimSpace(opts.KEMPublicKey) != "" {
		modes++
	}
	if modes > 1 {
		return nil, fmt.Errorf("--embed-key, --password, and --kem-public-key are mutually exclusive")
	}

	method := strings.TrimSpace(opts.Method)
	if method == "" {
		method = "AES-GCM-DET"
	}
	normMethod, err := ValidateCipherMethod(method)
	if err != nil {
		return nil, err
	}
	blockSize := opts.BlockSize
	if blockSize <= 0 {
		blockSize = aran.DefaultBlockSize
	}

	outPath := strings.TrimSpace(opts.OutputPath)
	if outPath == "" {
		outPath = inPath + ".Aran"
	}
	poolDir := strings.TrimSpace(opts.PoolDir)
	if poolDir == "" {
		poolDir = filepath.Join(filepath.Dir(outPath), "meta")
	}

	f, err := os.Open(inPath)
	if err != nil {
		return nil, fmt.Errorf("open input file %s: %w", inPath, err)
	}
	defer f.Close()

	if err := os.MkdirAll(poolDir, 0o755); err != nil {
		return nil, fmt.Errorf("create pool directory %s: %w", poolDir, err)
	}

	var keyBytes, passBytes, kemPub []byte
	if opts.Key != "" {
		keyBytes = []byte(opts.Key)
	}
	if opts.Password != "" {
		passBytes = []byte(opts.Password)
	}
	if strings.TrimSpace(opts.KEMPublicKey) != "" {
		kemPub = []byte(strings.TrimSpace(opts.KEMPublicKey))
	}

	manifest, rawManifest, err := aran.EncryptStream(ctx, f, aran.EncryptOptions{
		Method:           normMethod,
		BlockSize:        blockSize,
		Key:              keyBytes,
		EmbedPlainKey:    opts.EmbedKey,
		WrapPassword:     passBytes,
		WrapKEMPublicKey: kemPub,
		WrapKEM:          strings.TrimSpace(opts.KEM),
	}, &localPoolUploader{dir: poolDir})
	if err != nil {
		return nil, fmt.Errorf("encrypt local file: %w", err)
	}

	if err := writeFileAtomic(outPath, func(w io.Writer) (int64, error) {
		n, wErr := w.Write(rawManifest)
		return int64(n), wErr
	}); err != nil {
		return nil, fmt.Errorf("write manifest %s: %w", outPath, err)
	}

	return &LocalEncryptResult{
		OutputPath:   outPath,
		PoolDir:      poolDir,
		SizeBytes:    manifest.Size,
		Blocks:       len(manifest.BlockList),
		UniqueBlocks: len(manifest.UniqueHashes()),
		Method:       manifest.Method,
		Duration:     time.Since(start),
	}, nil
}

// InspectManifest reads and summarizes a local .Aran file, http(s):// manifest URL, or aran:// link.
func InspectManifest(ctx context.Context, source string) (*ManifestInspection, error) {
	return inspectManifestWithClient(ctx, source, nil)
}

func inspectManifestWithClient(ctx context.Context, source string, httpClient *http.Client) (*ManifestInspection, error) {
	src := strings.TrimSpace(source)
	if src == "" {
		return nil, fmt.Errorf("manifest source path or URL is required")
	}
	fetchTarget := src
	if IsAranURL(src) {
		info, err := ParseAranURL(src)
		if err != nil {
			return nil, err
		}
		fetchTarget = info.ManifestURL
	}

	var raw []byte
	var err error
	if strings.HasPrefix(fetchTarget, "http://") || strings.HasPrefix(fetchTarget, "https://") {
		if httpClient == nil {
			httpClient = &http.Client{Timeout: 30 * time.Second}
		}
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, fetchTarget, nil)
		if reqErr != nil {
			return nil, fmt.Errorf("build request: %w", reqErr)
		}
		resp, doErr := httpClient.Do(req)
		if doErr != nil {
			return nil, fmt.Errorf("fetch manifest %s: %w", fetchTarget, doErr)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("fetch manifest %s: HTTP %d", fetchTarget, resp.StatusCode)
		}
		raw, err = readBoundedManifest(resp.Body)
		if err != nil {
			return nil, err
		}
	} else {
		raw, err = os.ReadFile(fetchTarget)
		if err != nil {
			return nil, fmt.Errorf("read manifest %s: %w", fetchTarget, err)
		}
	}

	m, err := aran.ParseManifest(raw)
	if err != nil {
		return nil, fmt.Errorf("parse .Aran manifest: %w", err)
	}

	unique := len(m.UniqueHashes())
	total := len(m.BlockList)
	var ratio float64
	if total > 0 && unique <= total {
		ratio = float64(total-unique) / float64(total)
	}

	packedEntries := 0
	for i, b := range m.BlockList {
		if b.Offset > 0 || (i < total-1 && b.DataSize != m.BlockSize) {
			packedEntries++
		}
	}
	var tailBytes, tailOff int
	if total > 0 {
		last := m.BlockList[total-1]
		tailBytes = last.DataSize
		tailOff = last.Offset
	}

	res := &ManifestInspection{
		Source:        redactSourceURL(src),
		Method:        m.Method,
		Size:          m.Size,
		BlockSize:     m.BlockSize,
		BlockCount:    total,
		UniqueBlocks:  unique,
		DedupRatio:    ratio,
		KeyMode:       "default",
		Packed:        m.HasPackedEntries(),
		PackedEntries: packedEntries,
		TailDataBytes: tailBytes,
		TailOffset:    tailOff,
	}
	if m.KeyWrap != nil {
		if m.KeyWrap.KEM != "" {
			res.KeyMode = m.KeyWrap.KEM
			res.KEM = m.KeyWrap.KEM
		} else {
			res.KeyMode = "password"
			res.PBKDF2Iter = m.KeyWrap.Iter
		}
	} else if m.Key != "" {
		res.KeyMode = "embedded"
	}
	return res, nil
}

// VerifyLocalManifest verifies that every unique block referenced by manifestPath exists in poolDir and matches its SHA-1 hash.
func VerifyLocalManifest(manifestPath, poolDir string) (*VerifyResult, error) {
	mp := strings.TrimSpace(manifestPath)
	if mp == "" {
		return nil, fmt.Errorf("manifest path is required")
	}
	raw, err := os.ReadFile(mp)
	if err != nil {
		return nil, fmt.Errorf("read manifest %s: %w", mp, err)
	}
	m, err := aran.ParseManifest(raw)
	if err != nil {
		return nil, fmt.Errorf("parse manifest %s: %w", mp, err)
	}

	pool := strings.TrimSpace(poolDir)
	if pool == "" {
		pool = filepath.Join(filepath.Dir(mp), "meta")
	}

	unique := m.UniqueHashes()
	res := &VerifyResult{
		ManifestPath: mp,
		PoolDir:      pool,
		TotalBlocks:  len(m.BlockList),
		UniqueBlocks: len(unique),
	}

	if len(unique) > 0 {
		workers := DefaultDownloadConcurrency
		if workers > len(unique) {
			workers = len(unique)
		}
		hashCh := make(chan string, workers*2)
		var mu sync.Mutex
		var wg sync.WaitGroup
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for h := range hashCh {
					norm := strings.ToUpper(strings.TrimSpace(h))
					blkPath := filepath.Join(pool, norm)
					data, rErr := os.ReadFile(blkPath)
					if errors.Is(rErr, os.ErrNotExist) {
						mu.Lock()
						res.MissingBlocks = append(res.MissingBlocks, norm)
						mu.Unlock()
						continue
					}
					if rErr != nil || !strings.EqualFold(aran.BlockHash(data), norm) {
						mu.Lock()
						res.CorruptBlocks = append(res.CorruptBlocks, norm)
						mu.Unlock()
						continue
					}
					mu.Lock()
					res.VerifiedBlocks++
					mu.Unlock()
				}
			}()
		}
		for _, h := range unique {
			hashCh <- h
		}
		close(hashCh)
		wg.Wait()
	}
	sort.Strings(res.MissingBlocks)
	sort.Strings(res.CorruptBlocks)
	res.OK = len(res.MissingBlocks) == 0 && len(res.CorruptBlocks) == 0
	return res, nil
}

package client

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/aran-fs/aran-core/aran"
	arancache "github.com/aran-fs/aran-core/cache"
	"github.com/aran-fs/aran-core/protocol"
)

const DefaultCDNEndpoint = "https://cdn.ivjn.us"

// FetchOptions configures standalone .Aran decryption & download from a CDN or BlockServer (no login required).
type FetchOptions struct {
	Source      string // local .Aran file path OR http(s):// URL to a .Aran manifest
	OutputPath  string // destination local file path; auto-derived if empty
	CDNEndpoint string // CDN base URL (default https://cdn.ivjn.us -> <base>/<HASH>)
	BlockServer string // optional BlockServer base URL (<base>/v1/blocks/<HASH> or /meta/<HASH>)
	PublicMeta  bool   // use BlockServer /meta/<HASH> when BlockServer is set
	APIKey      string // optional Bearer token for BlockServer
	Key         string // optional decryption key override
	Password    string // optional key_wrap password
	Raw         bool   // save raw .Aran manifest without decrypting
	Prefetch    int    // sequential block prefetch count (default 4)
	CacheDir    string // optional local disk cache dir ("" = user cache dir, "-" = disable disk cache)
	Progress    io.Writer
}

// FetchResult summarizes a completed FetchFromCDN / DownloadFile transfer.
type FetchResult struct {
	OutputPath string
	Bytes      int64
	Blocks     int
	Method     string
	Duration   time.Duration
}

// FetchFromCDN downloads and decrypts a .Aran file using a CDN (e.g. https://cdn.ivjn.us) or BlockServer.
func FetchFromCDN(ctx context.Context, opts FetchOptions) (*FetchResult, error) {
	start := time.Now()
	src := strings.TrimSpace(opts.Source)
	if src == "" {
		return nil, fmt.Errorf("source .Aran URL or local manifest path is required")
	}

	httpClient := &http.Client{Timeout: 60 * time.Second}
	var rawManifest []byte
	var err error
	var inferredName string

	if strings.HasPrefix(src, "http://") || strings.HasPrefix(src, "https://") {
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, src, nil)
		if reqErr != nil {
			return nil, fmt.Errorf("build manifest request: %w", reqErr)
		}
		resp, doErr := httpClient.Do(req)
		if doErr != nil {
			return nil, fmt.Errorf("download manifest %s: %w", src, doErr)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
			return nil, fmt.Errorf("download manifest %s: HTTP %d: %s", src, resp.StatusCode, strings.TrimSpace(string(body)))
		}
		rawManifest, err = io.ReadAll(resp.Body)
		if err != nil {
			return nil, fmt.Errorf("read manifest body: %w", err)
		}
		if u, uErr := url.Parse(src); uErr == nil {
			inferredName = path.Base(u.Path)
		}
	} else {
		rawManifest, err = os.ReadFile(src)
		if err != nil {
			return nil, fmt.Errorf("read local manifest %s: %w", src, err)
		}
		inferredName = filepath.Base(src)
	}

	outPath := strings.TrimSpace(opts.OutputPath)
	if outPath == "" {
		name := inferredName
		if name == "" || name == "/" || name == "." {
			name = "download.bin"
		}
		if !opts.Raw {
			if stripped, ok := protocol.StripAranSuffix(name); ok {
				name = stripped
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

	var keyBytes, passBytes []byte
	if opts.Key != "" {
		keyBytes = []byte(opts.Key)
	}
	if opts.Password != "" {
		passBytes = []byte(opts.Password)
	}
	resolvedKey, err := aran.ResolveKey(keyBytes, manifest, passBytes)
	if err != nil {
		return nil, fmt.Errorf("resolve decryption key: %w", err)
	}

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
	cdn := strings.TrimSpace(opts.CDNEndpoint)
	if cdn == "" && len(sources) == 0 {
		cdn = DefaultCDNEndpoint
	}
	if cdn != "" {
		sources = append(sources, BlockSourceInfo{
			Name:     "cli-cdn",
			Kind:     protocol.BlockSourceCDN,
			Endpoint: strings.TrimRight(cdn, "/"),
			Priority: 20,
		})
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
	defer fetcher.Close()

	prefetch := opts.Prefetch
	if prefetch <= 0 {
		prefetch = 4
	}
	reader := aran.NewReader(ctx, manifest, resolvedKey, fetcher, prefetch)
	defer reader.Close()

	written, err := writeStreamWithProgress(outPath, reader, manifest.Size, opts.Progress)
	if err != nil {
		return nil, err
	}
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
	Vault      string
	LocalPath  string
	RemotePath string
	Method       string // AES | AES-GCM | AES-GCM-DET | SM4 | BLOWFISH | NONE (empty = vault default)
	BlockSize    int    // 0 = vault default
	Key          string // optional explicit encryption key
	Password     string // optional key_wrap password
	KEMPublicKey string // optional ML-KEM encapsulation key (Base64)
	KEM          string // optional ML-KEM algorithm (ml-kem-768 | ml-kem-1024)
	Raw          bool   // upload local file directly as a .Aran manifest without re-encrypting
}

// UploadResult summarizes an uploaded file.
type UploadResult struct {
	Vault      string
	RemotePath string
	SizeBytes  int64
	Blocks     int
	Method     string
	Duration   time.Duration
}

// DownloadOptions configures downloading a file from a logged-in MetaServer vault.
type DownloadOptions struct {
	Vault      string
	RemotePath string
	OutputPath string
	Key        string
	Password   string
	Raw        bool
	Prefetch   int
	Progress   io.Writer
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
	if bundle != nil && bundle.Config != nil {
		cacheBase = bundle.Config.CacheDir
		if m, err := protocol.ParseByteSize(bundle.Config.CacheMemBytes); err == nil && m > 0 {
			memMax = m
		}
		if d, err := protocol.ParseByteSize(bundle.Config.CacheDiskBytes); err == nil && d > 0 {
			diskMax = d
		}
	}
	cacheDir := ScopedCacheDirForProfile(cacheBase, prof)
	blkCache := arancache.NewTieredCache(memMax, cacheDir, diskMax)
	return NewCachingBlockFetcher(api, blkCache, vault, bundle)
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
		return &UploadResult{
			Vault:      vault,
			RemotePath: normRemote,
			SizeBytes:  m.Size,
			Blocks:     len(m.BlockList),
			Method:     m.Method,
			Duration:   time.Since(start),
		}, nil
	}

	method := strings.TrimSpace(opts.Method)
	blockSize := opts.BlockSize
	var keyBytes, passBytes []byte
	if vi != nil {
		if method == "" && vi.DefaultMethod != "" {
			method = vi.DefaultMethod
		}
		if blockSize <= 0 && vi.DefaultBlockSize > 0 {
			blockSize = vi.DefaultBlockSize
		}
		if vi.DefaultKey != "" {
			keyBytes = []byte(vi.DefaultKey)
		}
		if vi.DefaultPassword != "" {
			passBytes = []byte(vi.DefaultPassword)
		}
	}
	if method == "" {
		method = "AES"
	}
	if blockSize <= 0 {
		blockSize = aran.DefaultBlockSize
	}
	if opts.Key != "" {
		keyBytes = []byte(opts.Key)
	}
	if opts.Password != "" {
		passBytes = []byte(opts.Password)
	}

	fetcher := buildProfileFetcher(api, prof, bundle, vault)
	defer fetcher.Close()

	var kemPub []byte
	if strings.TrimSpace(opts.KEMPublicKey) != "" {
		kemPub = []byte(strings.TrimSpace(opts.KEMPublicKey))
	}

	manifest, rawManifest, err := aran.EncryptStream(ctx, f, aran.EncryptOptions{
		Method:           method,
		BlockSize:        blockSize,
		Key:              keyBytes,
		WrapPassword:     passBytes,
		WrapKEMPublicKey: kemPub,
		WrapKEM:          strings.TrimSpace(opts.KEM),
	}, fetcher)
	if err != nil {
		return nil, fmt.Errorf("encrypt & upload blocks: %w", err)
	}

	if _, err := api.PutManifest(ctx, vault, normRemote, rawManifest); err != nil {
		return nil, fmt.Errorf("save manifest to MetaServer: %w", err)
	}

	return &UploadResult{
		Vault:      vault,
		RemotePath: normRemote,
		SizeBytes:  manifest.Size,
		Blocks:     len(manifest.BlockList),
		Method:     manifest.Method,
		Duration:   time.Since(start),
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

	var keyBytes, passBytes []byte
	if vi != nil {
		if vi.DefaultKey != "" {
			keyBytes = []byte(vi.DefaultKey)
		}
		if vi.DefaultPassword != "" {
			passBytes = []byte(vi.DefaultPassword)
		}
	}
	if opts.Key != "" {
		keyBytes = []byte(opts.Key)
	}
	if opts.Password != "" {
		passBytes = []byte(opts.Password)
	}
	resolvedKey, err := aran.ResolveKey(keyBytes, manifest, passBytes)
	if err != nil {
		return nil, fmt.Errorf("resolve decryption key: %w", err)
	}

	fetcher := buildProfileFetcher(api, prof, bundle, vault)
	defer fetcher.Close()

	prefetch := opts.Prefetch
	if prefetch <= 0 {
		prefetch = 4
	}
	reader := aran.NewReader(ctx, manifest, resolvedKey, fetcher, prefetch)
	defer reader.Close()

	written, err := writeStreamWithProgress(outPath, reader, manifest.Size, opts.Progress)
	if err != nil {
		return nil, err
	}
	return &FetchResult{
		OutputPath: outPath,
		Bytes:      written,
		Blocks:     len(manifest.BlockList),
		Method:     manifest.Method,
		Duration:   time.Since(start),
	}, nil
}

func writeStreamWithProgress(outPath string, src io.Reader, total int64, progress io.Writer) (int64, error) {
	var written int64
	err := writeFileAtomic(outPath, func(w io.Writer) (int64, error) {
		buf := make([]byte, 256*1024)
		lastPrint := time.Now()
		for {
			n, rErr := src.Read(buf)
			if n > 0 {
				wn, wErr := w.Write(buf[:n])
				written += int64(wn)
				if wErr != nil {
					return written, wErr
				}
				if progress != nil && time.Since(lastPrint) >= 400*time.Millisecond {
					if total > 0 {
						pct := float64(written) * 100 / float64(total)
						fmt.Fprintf(progress, "\r下载进度: %.1f%% (%.2f / %.2f MB)", pct, float64(written)/(1024*1024), float64(total)/(1024*1024))
					} else {
						fmt.Fprintf(progress, "\r已下载: %.2f MB", float64(written)/(1024*1024))
					}
					lastPrint = time.Now()
				}
			}
			if rErr == io.EOF {
				break
			}
			if rErr != nil {
				return written, rErr
			}
		}
		if progress != nil && written > 0 {
			fmt.Fprintf(progress, "\r下载完成: %.2f MB                    \n", float64(written)/(1024*1024))
		}
		return written, nil
	})
	return written, err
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
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, outPath); err != nil {
		// On Windows os.Rename fails if outPath already exists; remove then rename.
		_ = os.Remove(outPath)
		if err2 := os.Rename(tmpName, outPath); err2 != nil {
			return fmt.Errorf("save output %s: %w", outPath, err2)
		}
	}
	success = true
	return nil
}

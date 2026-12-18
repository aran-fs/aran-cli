package client

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/aran-fs/aran-core/aran"
	"github.com/aran-fs/aran-core/protocol"
)

const (
	defaultPackMaxFiles     = 50_000
	defaultCompactThreshold = 0.75
)

// PackOptions configures offline batch encryption + fragment packing into a local block pool.
type PackOptions struct {
	InputDir     string
	OutputDir    string // destination directory for .Aran manifests (default <InputDir>/.aran-packed or beside file)
	PoolDir      string // block pool directory (default <OutputDir>/meta)
	Recursive    bool
	Method       string // default "AES-GCM-DET"
	BlockSize    int    // default aran.DefaultBlockSize (4 MiB)
	Strategy     string // "hybrid" (default) | "ffd" | "stream"
	Concurrency  int
	Key          string
	EmbedKey     bool
	Password     string
	KEMPublicKey string
	KEM          string // "ml-kem-768" | "ml-kem-1024"
	Progress     io.Writer
}

// PackVaultOptions configures batch uploading + fragment packing of a local file/directory into a MetaServer vault.
type PackVaultOptions struct {
	Vault        string
	LocalDir     string
	RemoteDir    string // destination remote directory (default "/")
	Recursive    bool
	Method       string
	BlockSize    int
	Strategy     string
	Concurrency  int
	Key          string
	Password     string
	KEMPublicKey string
	KEM          string
	Progress     io.Writer
}

// PackResult summarizes a batch pack encryption or packed directory upload.
type PackResult struct {
	InputDir          string        `json:"input_dir"`
	OutputDir         string        `json:"output_dir"`
	PoolDir           string        `json:"pool_dir,omitempty"`
	Vault             string        `json:"vault,omitempty"`
	Strategy          string        `json:"strategy"`
	Method            string        `json:"method"`
	BlockSize         int           `json:"block_size"`
	FilesTotal        int           `json:"files_total"`
	EmptyFiles        int           `json:"empty_files"`
	FullBlocks        int           `json:"full_blocks"`
	PackFragments     int           `json:"pack_fragments"`
	PackBlocks        int           `json:"pack_blocks"`
	UnpackedBlocksEst int           `json:"unpacked_blocks_est"`
	ActualUnique      int           `json:"actual_unique_blocks"`
	BlocksSaved       int           `json:"blocks_saved"`
	TotalPlainBytes   int64         `json:"total_plain_bytes"`
	PackedPlainBytes  int64         `json:"packed_plain_bytes"`
	BytesSavedEst     int64         `json:"bytes_saved_est"`
	Duration          time.Duration `json:"-"`
	DurationMs        int64         `json:"duration_ms"`
}

// CompactOptions configures tail / small-file defragmentation on an offline directory or a MetaServer vault.
type CompactOptions struct {
	Target            string // local manifest directory OR remote vault directory path
	PoolDir           string // offline only (default <Target>/meta)
	Vault             string // vault mode only
	Recursive         bool
	Strategy          string  // "hybrid" (default) | "ffd" | "stream"
	Threshold         float64 // block utilization threshold (0, 1], default 0.75
	DryRun            bool
	PruneUnreferenced bool // offline only: delete replaced unreferenced blocks when no files skipped/failed
	Concurrency       int
	Key               string
	Password          string
	KEMPrivateKey     string
	Progress          io.Writer
	OnProgress        func(CompactProgress)
}

// CompactProgress reports live scanning / fragment-packing progress for Web UI or CLI.
type CompactProgress struct {
	Phase           string `json:"phase"` // "scanning" | "compacting" | "done" | "cancelled" | "failed"
	Target          string `json:"target"`
	Vault           string `json:"vault,omitempty"`
	Strategy        string `json:"strategy"`
	DryRun          bool   `json:"dry_run"`
	FilesScanned    int    `json:"files_scanned"`
	FilesEligible   int    `json:"files_eligible"`
	FilesCompacted  int    `json:"files_compacted"`
	FilesSkipped    int    `json:"files_skipped"`
	FilesFailed     int    `json:"files_failed"`
	OldBlocks       int    `json:"old_blocks"`
	NewBlocks       int    `json:"new_blocks"`
	BlocksSaved     int    `json:"blocks_saved"`
	BytesSavedEst   int64  `json:"bytes_saved_est"`
	ElapsedMs       int64  `json:"elapsed_ms"`
	LastError       string `json:"last_error,omitempty"`
}

// CompactResult summarizes a finished compaction or dry-run.
type CompactResult struct {
	Target            string        `json:"target"`
	PoolDir           string        `json:"pool_dir,omitempty"`
	Vault             string        `json:"vault,omitempty"`
	Strategy          string        `json:"strategy"`
	Threshold         float64       `json:"threshold"`
	DryRun            bool          `json:"dry_run"`
	FilesScanned      int           `json:"files_scanned"`
	FilesEligible     int           `json:"files_eligible"`
	FilesCompacted    int           `json:"files_compacted"`
	FilesSkipped      int           `json:"files_skipped"`
	FilesFailed       int           `json:"files_failed"`
	OldBlocksReplaced int           `json:"old_blocks_replaced"`
	NewPackBlocks     int           `json:"new_pack_blocks"`
	BlocksSaved       int           `json:"blocks_saved"`
	BytesSavedEst     int64         `json:"bytes_saved_est"`
	PrunedBlocks      int           `json:"pruned_blocks,omitempty"`
	PrunedBytes       int64         `json:"pruned_bytes,omitempty"`
	Errors            []string      `json:"errors,omitempty"`
	Duration          time.Duration `json:"-"`
	DurationMs        int64         `json:"duration_ms"`
}

// CompactJobStatus describes a background compaction job managed by the local Web UI/API server.
type CompactJobStatus struct {
	ID         string          `json:"id,omitempty"`
	Running    bool            `json:"running"`
	Vault      string          `json:"vault,omitempty"`
	Target     string          `json:"target,omitempty"`
	Strategy   string          `json:"strategy,omitempty"`
	DryRun     bool            `json:"dry_run"`
	Recursive  bool            `json:"recursive"`
	StartedAt  time.Time       `json:"started_at,omitempty"`
	FinishedAt *time.Time      `json:"finished_at,omitempty"`
	Progress   CompactProgress `json:"progress"`
	Result     *CompactResult  `json:"result,omitempty"`
	Error      string          `json:"error,omitempty"`
}

// UnpackOptions configures rewriting one packed or shared file into standalone unshared blocks.
type UnpackOptions struct {
	Source           string // local .Aran path OR remote vault path (when Vault mode used)
	OutputPath       string // local destination .Aran path (offline) or remote path override (vault)
	PoolDir          string // source/dest local block pool (default <manifest dir>/meta)
	OutPoolDir       string // optional separate destination pool for offline unpack
	Vault            string // if set or remote-mode, operates against logged-in MetaServer vault
	Key              string // source decryption key
	Password         string // source password
	KEMPrivateKey    string // source ML-KEM decapsulation seed
	NewMethod        string // optional override method
	NewBlockSize     int    // optional override block_size
	NewKey           string // optional new block encryption key
	NewEmbedKey      bool
	NewPassword      string
	NewKEMPublicKey  string
	NewKEM           string
}

// UnpackResult summarizes an unpack/re-encrypt operation.
type UnpackResult struct {
	Source       string        `json:"source"`
	OutputPath   string        `json:"output_path"`
	PoolDir      string        `json:"pool_dir,omitempty"`
	Vault        string        `json:"vault,omitempty"`
	Method       string        `json:"method"`
	BlockSize    int           `json:"block_size"`
	SizeBytes    int64         `json:"size_bytes"`
	Blocks       int           `json:"blocks"`
	UniqueBlocks int           `json:"unique_blocks"`
	Duration     time.Duration `json:"-"`
	DurationMs   int64         `json:"duration_ms"`
}

type localInputFile struct {
	absPath string
	relPath string
}

func collectLocalInputFiles(rootPath string, recursive bool) ([]localInputFile, bool, error) {
	cleanRoot := filepath.Clean(strings.TrimSpace(rootPath))
	if cleanRoot == "" {
		return nil, false, fmt.Errorf("input path is required")
	}
	fi, err := os.Stat(cleanRoot)
	if err != nil {
		return nil, false, fmt.Errorf("stat %s: %w", cleanRoot, err)
	}
	if !fi.IsDir() {
		return []localInputFile{{absPath: cleanRoot, relPath: filepath.Base(cleanRoot)}}, false, nil
	}

	var files []localInputFile
	err = filepath.WalkDir(cleanRoot, func(p string, d fs.DirEntry, wErr error) error {
		if wErr != nil {
			return wErr
		}
		if d.IsDir() {
			if p != cleanRoot && !recursive {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		rel, rErr := filepath.Rel(cleanRoot, p)
		if rErr != nil {
			return rErr
		}
		files = append(files, localInputFile{
			absPath: p,
			relPath: filepath.ToSlash(rel),
		})
		if len(files) > defaultPackMaxFiles {
			return fmt.Errorf("directory %s exceeds max file limit (%d)", cleanRoot, defaultPackMaxFiles)
		}
		return nil
	})
	if err != nil {
		return nil, true, err
	}
	sort.Slice(files, func(i, j int) bool { return files[i].relPath < files[j].relPath })
	return files, true, nil
}

// PackLocalDir encrypts all regular files in a local file or directory, writing full blocks directly
// and consolidating small files and non-full tails into shared block_size blocks.
func PackLocalDir(ctx context.Context, opts PackOptions) (*PackResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	start := time.Now()
	strat, err := aran.NormalizePackStrategy(opts.Strategy)
	if err != nil {
		return nil, err
	}
	files, isDir, err := collectLocalInputFiles(opts.InputDir, opts.Recursive)
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("no regular files found in %s", opts.InputDir)
	}

	embedModes := 0
	if opts.EmbedKey {
		embedModes++
	}
	if opts.Password != "" {
		embedModes++
	}
	if strings.TrimSpace(opts.KEMPublicKey) != "" {
		embedModes++
	}
	if embedModes > 1 {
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

	cleanIn := filepath.Clean(opts.InputDir)
	outDir := strings.TrimSpace(opts.OutputDir)
	if outDir == "" {
		if isDir {
			outDir = filepath.Join(filepath.Dir(cleanIn), filepath.Base(cleanIn)+"-aran")
		} else {
			outDir = filepath.Dir(cleanIn)
		}
	}
	poolDir := strings.TrimSpace(opts.PoolDir)
	if poolDir == "" {
		poolDir = filepath.Join(outDir, "meta")
	}

	encOpts := aran.EncryptOptions{
		Method:           normMethod,
		BlockSize:        blockSize,
		EmbedPlainKey:    opts.EmbedKey,
		Concurrency:      opts.Concurrency,
		WrapKEM:          strings.TrimSpace(opts.KEM),
	}
	if opts.Key != "" {
		encOpts.Key = []byte(opts.Key)
	}
	if opts.Password != "" {
		encOpts.WrapPassword = []byte(opts.Password)
	}
	if strings.TrimSpace(opts.KEMPublicKey) != "" {
		encOpts.WrapKEMPublicKey = []byte(strings.TrimSpace(opts.KEMPublicKey))
	}

	batchKey, _, err := aran.ResolveBatchKey(encOpts)
	if err != nil {
		return nil, err
	}
	embedKey, kw, err := aran.BuildBatchKeyWrap(batchKey, encOpts)
	if err != nil {
		return nil, err
	}
	encOpts.Key = batchKey

	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return nil, fmt.Errorf("create output directory %s: %w", outDir, err)
	}
	if err := os.MkdirAll(poolDir, 0o755); err != nil {
		return nil, fmt.Errorf("create pool directory %s: %w", poolDir, err)
	}
	uploader := &localPoolUploader{dir: poolDir}

	res, err := executePackBatch(ctx, files, outDir, encOpts, embedKey, kw, strat, uploader, func(relPath string, rawManifest []byte) error {
		dstManifest := filepath.Join(outDir, filepath.FromSlash(relPath)+".Aran")
		return writeFileAtomic(dstManifest, func(w io.Writer) (int64, error) {
			n, wErr := w.Write(rawManifest)
			return int64(n), wErr
		})
	})
	if err != nil {
		return nil, err
	}
	res.InputDir = cleanIn
	res.OutputDir = outDir
	res.PoolDir = poolDir
	res.Duration = time.Since(start)
	res.DurationMs = res.Duration.Milliseconds()
	return res, nil
}

// UploadPackedDir encrypts and uploads a local file/directory to a MetaServer vault while packing small files and non-full tails.
func UploadPackedDir(ctx context.Context, prof *Profile, opts PackVaultOptions) (*PackResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	start := time.Now()
	strat, err := aran.NormalizePackStrategy(opts.Strategy)
	if err != nil {
		return nil, err
	}
	api, bundle, vault, vi, err := resolveProfileSession(ctx, prof, opts.Vault)
	if err != nil {
		return nil, err
	}

	files, isDir, err := collectLocalInputFiles(opts.LocalDir, opts.Recursive)
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("no regular files found in %s", opts.LocalDir)
	}

	remoteBase := strings.TrimSpace(opts.RemoteDir)
	if remoteBase == "" {
		if isDir {
			remoteBase = "/" + filepath.Base(filepath.Clean(opts.LocalDir))
		} else {
			remoteBase = "/"
		}
	}
	normBase, err := protocol.NormalizePath(remoteBase)
	if err != nil {
		return nil, fmt.Errorf("invalid remote directory %q: %w", remoteBase, err)
	}

	encOpts, err := resolveVaultWriteOptions(vi, opts.Method, opts.BlockSize, opts.Key, opts.Password, opts.KEMPublicKey, opts.KEM, false)
	if err != nil {
		return nil, err
	}
	encOpts.Concurrency = opts.Concurrency
	batchKey, _, err := aran.ResolveBatchKey(encOpts)
	if err != nil {
		return nil, err
	}
	embedKey, kw, err := aran.BuildBatchKeyWrap(batchKey, encOpts)
	if err != nil {
		return nil, err
	}
	encOpts.Key = batchKey

	fetcher := buildProfileFetcher(api, prof, bundle, vault)
	defer fetcher.Close()

	res, err := executePackBatch(ctx, files, normBase, encOpts, embedKey, kw, strat, fetcher, func(relPath string, rawManifest []byte) error {
		dstRemote := path.Join(normBase, relPath)
		if stripped, ok := protocol.StripAranSuffix(dstRemote); ok {
			dstRemote = stripped
		}
		_, putErr := api.PutManifest(ctx, vault, dstRemote, rawManifest)
		return putErr
	})
	if err != nil {
		return nil, err
	}
	res.InputDir = filepath.Clean(opts.LocalDir)
	res.OutputDir = normBase
	res.Vault = vault
	res.Duration = time.Since(start)
	res.DurationMs = res.Duration.Milliseconds()
	return res, nil
}

type stagedPackFile struct {
	relPath     string
	fullEntries []aran.BlockEntry
	tail        []byte
	totalSize   int64
}

func executePackBatch(
	ctx context.Context,
	files []localInputFile,
	outLabel string,
	encOpts aran.EncryptOptions,
	embedKey string,
	kw *aran.KeyWrap,
	strategy string,
	uploader aran.BlockUploader,
	saveManifest func(relPath string, raw []byte) error,
) (*PackResult, error) {
	staged := make([]stagedPackFile, len(files))
	var frags []aran.PackFragment
	var zeroFiles []int

	allUsedHashes := make(map[string]struct{})
	var fullBlocksTotal, emptyFiles, unpackedEst int
	var totalPlainBytes, packedPlainBytes int64

	for i, lf := range files {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		f, err := os.Open(lf.absPath)
		if err != nil {
			return nil, fmt.Errorf("open %s: %w", lf.absPath, err)
		}
		fullEntries, tail, sz, encErr := aran.EncryptFullBlocks(ctx, f, encOpts, uploader)
		_ = f.Close()
		if encErr != nil {
			return nil, fmt.Errorf("encrypt full blocks of %s: %w", lf.relPath, encErr)
		}
		staged[i] = stagedPackFile{
			relPath:     lf.relPath,
			fullEntries: fullEntries,
			tail:        tail,
			totalSize:   sz,
		}
		totalPlainBytes += sz
		fullBlocksTotal += len(fullEntries)
		for _, fe := range fullEntries {
			allUsedHashes[fe.Hash] = struct{}{}
		}
		if sz == 0 {
			emptyFiles++
			unpackedEst++
			zeroFiles = append(zeroFiles, i)
		} else if len(tail) > 0 {
			unpackedEst += len(fullEntries) + 1
			packedPlainBytes += int64(len(tail))
			frags = append(frags, aran.PackFragment{
				ID:   lf.relPath,
				Data: tail,
			})
		} else {
			unpackedEst += len(fullEntries)
		}
	}

	var packRes *aran.PackBlocksResult
	var packBlocks int
	var packHashes []string
	if len(frags) > 0 {
		var err error
		packRes, err = aran.PackFragments(ctx, frags, encOpts, strategy, uploader)
		if err != nil {
			return nil, fmt.Errorf("pack fragments: %w", err)
		}
		packBlocks = packRes.PackBlocks
		packHashes = packRes.PackBlockHashes
		for _, h := range packHashes {
			allUsedHashes[h] = struct{}{}
		}
	}

	reusableZeroHash := ""
	if len(packHashes) > 0 {
		reusableZeroHash = packHashes[0]
	} else if len(zeroFiles) > 0 {
		// Entire batch is empty files: emit/share one single sentinel block across all of them.
		firstZero, err := aran.EncryptZeroSentinel(ctx, encOpts, "", uploader)
		if err != nil {
			return nil, err
		}
		reusableZeroHash = firstZero.Hash
		allUsedHashes[reusableZeroHash] = struct{}{}
	}

	for _, sf := range staged {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		var entries []aran.BlockEntry
		if sf.totalSize == 0 {
			ze, err := aran.EncryptZeroSentinel(ctx, encOpts, reusableZeroHash, uploader)
			if err != nil {
				return nil, err
			}
			entries = []aran.BlockEntry{ze}
		} else {
			entries = append(entries, sf.fullEntries...)
			if len(sf.tail) > 0 && packRes != nil {
				entries = append(entries, packRes.Placements[sf.relPath]...)
			}
		}
		_, rawManifest, err := aran.BuildManifest(entries, encOpts.BlockSize, encOpts.Method, sf.totalSize, embedKey, kw)
		if err != nil {
			return nil, fmt.Errorf("build manifest for %s: %w", sf.relPath, err)
		}
		if err := saveManifest(sf.relPath, rawManifest); err != nil {
			return nil, fmt.Errorf("save manifest for %s: %w", sf.relPath, err)
		}
	}

	actualUnique := len(allUsedHashes)
	savedBlocks := unpackedEst - actualUnique
	if savedBlocks < 0 {
		savedBlocks = 0
	}
	return &PackResult{
		OutputDir:         outLabel,
		Strategy:          strategy,
		Method:            encOpts.Method,
		BlockSize:         encOpts.BlockSize,
		FilesTotal:        len(files),
		EmptyFiles:        emptyFiles,
		FullBlocks:        fullBlocksTotal,
		PackFragments:     len(frags),
		PackBlocks:        packBlocks,
		UnpackedBlocksEst: unpackedEst,
		ActualUnique:      actualUnique,
		BlocksSaved:       savedBlocks,
		TotalPlainBytes:   totalPlainBytes,
		PackedPlainBytes:  packedPlainBytes,
		BytesSavedEst:     int64(savedBlocks) * int64(encOpts.BlockSize),
	}, nil
}

// --- Compaction (offline pool & MetaServer vault) ---

type scannedManifestItem struct {
	id          string // filesystem path OR vault normalized path
	node        *TreeNode
	manifest    *aran.Manifest
	origSize    int64
	origModTime time.Time
	effKey      []byte
	domainKey   string
	prefixLen   int
	tailStart   int64
	tailLen     int
	eligible    bool
	oldTailSet  []string // unique hashes in tail (or sentinel hash for 0-byte)
}

type byteInterval struct {
	start int
	end   int
}

func computeBlockUsage(items []*scannedManifestItem) map[string]int64 {
	intervalsByHash := make(map[string][]byteInterval)
	for _, it := range items {
		if it.manifest == nil {
			continue
		}
		for _, b := range it.manifest.BlockList {
			if b.DataSize <= 0 {
				continue
			}
			h := strings.ToUpper(b.Hash)
			intervalsByHash[h] = append(intervalsByHash[h], byteInterval{
				start: b.Offset,
				end:   b.Offset + b.DataSize,
			})
		}
	}
	usage := make(map[string]int64, len(intervalsByHash))
	for h, ivs := range intervalsByHash {
		sort.Slice(ivs, func(i, j int) bool {
			if ivs[i].start != ivs[j].start {
				return ivs[i].start < ivs[j].start
			}
			return ivs[i].end < ivs[j].end
		})
		var total int64
		curStart, curEnd := ivs[0].start, ivs[0].end
		for _, iv := range ivs[1:] {
			if iv.start <= curEnd {
				if iv.end > curEnd {
					curEnd = iv.end
				}
			} else {
				total += int64(curEnd - curStart)
				curStart, curEnd = iv.start, iv.end
			}
		}
		total += int64(curEnd - curStart)
		usage[h] = total
	}
	return usage
}

func encryptionDomainID(method string, blockSize int, key []byte) string {
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "%s|%d|", strings.ToUpper(method), blockSize)
	h.Write(key)
	return hex.EncodeToString(h.Sum(nil))
}

func evaluateCompactionEligibility(items []*scannedManifestItem, threshold float64) map[string][]*scannedManifestItem {
	blockUsage := computeBlockUsage(items)
	groups := make(map[string][]*scannedManifestItem)

	for _, it := range items {
		m := it.manifest
		if m == nil || it.effKey == nil {
			continue
		}
		prefixLen := 0
		for prefixLen < len(m.BlockList) {
			b := m.BlockList[prefixLen]
			if b.Offset == 0 && b.DataSize == m.BlockSize {
				prefixLen++
			} else {
				break
			}
		}
		it.prefixLen = prefixLen

		if m.Size == 0 {
			// Only compact dedicated empty sentinels whose block carries 0 real bytes anywhere in scan.
			if len(m.BlockList) == 1 && blockUsage[strings.ToUpper(m.BlockList[0].Hash)] == 0 {
				it.eligible = true
				it.oldTailSet = []string{strings.ToUpper(m.BlockList[0].Hash)}
				it.domainKey = encryptionDomainID(m.Method, m.BlockSize, it.effKey)
				groups[it.domainKey] = append(groups[it.domainKey], it)
			}
			continue
		}

		if prefixLen >= len(m.BlockList) {
			// Exact multiple of block_size: all blocks 100% dense.
			continue
		}

		tailStart := int64(prefixLen) * int64(m.BlockSize)
		tailLen64 := m.Size - tailStart
		if tailLen64 <= 0 || tailLen64 >= int64(m.BlockSize) {
			continue
		}
		tailLen := int(tailLen64)

		cutoff := int64(float64(m.BlockSize) * threshold)
		tailSeen := make(map[string]struct{})
		underUtilized := false
		for _, b := range m.BlockList[prefixLen:] {
			uh := strings.ToUpper(b.Hash)
			if _, ok := tailSeen[uh]; !ok {
				tailSeen[uh] = struct{}{}
				it.oldTailSet = append(it.oldTailSet, uh)
			}
			if blockUsage[uh] < cutoff {
				underUtilized = true
			}
		}
		if !underUtilized {
			continue
		}

		it.tailStart = tailStart
		it.tailLen = tailLen
		it.eligible = true
		it.domainKey = encryptionDomainID(m.Method, m.BlockSize, it.effKey)
		groups[it.domainKey] = append(groups[it.domainKey], it)
	}
	return groups
}

// CompactLocalDir defragments small .Aran files and under-utilized large-file tails in a local directory.
func CompactLocalDir(ctx context.Context, opts CompactOptions) (*CompactResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	start := time.Now()
	strat, err := aran.NormalizePackStrategy(opts.Strategy)
	if err != nil {
		return nil, err
	}
	threshold := opts.Threshold
	if threshold <= 0 || threshold > 1 {
		threshold = defaultCompactThreshold
	}

	target := filepath.Clean(strings.TrimSpace(opts.Target))
	if target == "" {
		return nil, fmt.Errorf("target manifest directory is required")
	}
	fi, err := os.Stat(target)
	if err != nil {
		return nil, fmt.Errorf("stat %s: %w", target, err)
	}
	if !fi.IsDir() {
		return nil, fmt.Errorf("%s is not a directory", target)
	}
	poolDir := strings.TrimSpace(opts.PoolDir)
	if poolDir == "" {
		poolDir = filepath.Join(target, "meta")
	}
	if opts.PruneUnreferenced && !opts.DryRun {
		if !isPoolStrictlyInsideDir(target, poolDir) {
			return nil, fmt.Errorf("refusing --prune-unreferenced: pool directory %q is outside target %q and may be shared by other manifests", poolDir, target)
		}
	}

	var manifestPaths []string
	walkErr := filepath.WalkDir(target, func(p string, d fs.DirEntry, wErr error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if wErr != nil {
			return wErr
		}
		if d.IsDir() {
			if p == filepath.Clean(poolDir) {
				return filepath.SkipDir
			}
			if p != target && !opts.Recursive {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() || !protocol.HasAranSuffix(d.Name()) {
			return nil
		}
		manifestPaths = append(manifestPaths, p)
		return nil
	})
	if walkErr != nil {
		return nil, walkErr
	}
	sort.Strings(manifestPaths)

	items := make([]*scannedManifestItem, 0, len(manifestPaths))
	var errs []string
	var filesFailed, filesSkipped int

	for _, mp := range manifestPaths {
		raw, rErr := readBoundedManifestFile(mp)
		if rErr != nil {
			filesFailed++
			appendBoundedErr(&errs, fmt.Sprintf("%s: %v", mp, rErr))
			continue
		}
		m, pErr := aran.ParseManifest(raw)
		if pErr != nil {
			filesFailed++
			appendBoundedErr(&errs, fmt.Sprintf("%s: %v", mp, pErr))
			continue
		}
		origFI, _ := os.Stat(mp)
		it := &scannedManifestItem{id: mp, manifest: m}
		if origFI != nil {
			it.origSize = origFI.Size()
			it.origModTime = origFI.ModTime()
		}
		var passSecret string
		if m.KeyWrap != nil && m.KeyWrap.KEM != "" {
			if strings.TrimSpace(opts.KEMPrivateKey) != "" {
				passSecret = strings.TrimSpace(opts.KEMPrivateKey)
			} else {
				passSecret = opts.Password
			}
		} else {
			passSecret = opts.Password
		}
		effKey, kErr := aran.ResolveKey([]byte(opts.Key), m, []byte(passSecret))
		if kErr != nil {
			filesSkipped++
		} else {
			it.effKey = append([]byte(nil), effKey...)
		}
		items = append(items, it)
	}

	localPool := &localPoolUploader{dir: poolDir}
	fetcher := &localDirBlockFetcher{poolDir: poolDir}

	res, replacedHashes, cErr := runCompactionPipeline(ctx, compactionParams{
		Target:        target,
		PoolDir:       poolDir,
		Strategy:      strat,
		Threshold:     threshold,
		DryRun:        opts.DryRun,
		Concurrency:   opts.Concurrency,
		Start:         start,
		Items:         items,
		FilesScanned:  len(manifestPaths),
		FilesFailed:   filesFailed,
		FilesSkipped:  filesSkipped,
		InitialErrors: errs,
		Fetcher:       fetcher,
		Uploader:      localPool,
		SaveManifest: func(it *scannedManifestItem, rawNew []byte) error {
			// Guard against concurrent modification of local manifest during compaction (Lost Update).
			if !it.origModTime.IsZero() {
				if curFI, sErr := os.Stat(it.id); sErr == nil {
					if curFI.Size() != it.origSize || !curFI.ModTime().Equal(it.origModTime) {
						return fmt.Errorf("manifest %s was modified concurrently; skipping overwrite", it.id)
					}
				}
			}
			return writeFileAtomic(it.id, func(w io.Writer) (int64, error) {
				n, wErr := w.Write(rawNew)
				return int64(n), wErr
			})
		},
		OnProgress: opts.OnProgress,
	})
	if cErr != nil {
		return nil, cErr
	}

	// Optional pruning only when zero files failed/skipped across the scanned target and scoped strictly
	// to hashes actually replaced during this compaction run that are no longer referenced anywhere under target.
	// Safety: refuse to prune an external/shared pool outside target, and hold an exclusive lock file during prune.
	if opts.PruneUnreferenced && !opts.DryRun && res.FilesFailed == 0 && res.FilesSkipped == 0 && len(replacedHashes) > 0 {
		if !isPoolStrictlyInsideDir(target, poolDir) {
			return res, fmt.Errorf("refusing --prune-unreferenced on external/shared pool %s outside target %s", poolDir, target)
		}
		unlockPool, lockErr := acquireDirLock(poolDir, ".compact.lock")
		if lockErr != nil {
			return res, fmt.Errorf("acquire pool lock for prune: %w", lockErr)
		}
		defer unlockPool()

		stillReferenced := make(map[string]struct{})
		cleanPool := filepath.Clean(poolDir)
		pruneWalkErr := filepath.WalkDir(target, func(p string, d fs.DirEntry, wErr error) error {
			if wErr != nil {
				return wErr
			}
			if d.IsDir() {
				if filepath.Clean(p) == cleanPool {
					return filepath.SkipDir
				}
				return nil
			}
			if !d.Type().IsRegular() || !protocol.HasAranSuffix(d.Name()) {
				return nil
			}
			raw, rErr := readBoundedManifestFile(p)
			if rErr != nil {
				return fmt.Errorf("prune scan read %s: %w", p, rErr)
			}
			m, pErr := aran.ParseManifest(raw)
			if pErr != nil {
				return fmt.Errorf("prune scan parse %s: %w", p, pErr)
			}
			for _, h := range m.UniqueHashes() {
				stillReferenced[strings.ToUpper(h)] = struct{}{}
			}
			return nil
		})
		if pruneWalkErr != nil {
			return res, pruneWalkErr
		}
		entries, err := os.ReadDir(poolDir)
		if err == nil {
			for _, e := range entries {
				if e.IsDir() {
					continue
				}
				name := strings.ToUpper(e.Name())
				if !blockHex40Re.MatchString(name) {
					continue
				}
				if _, wasReplaced := replacedHashes[name]; !wasReplaced {
					continue
				}
				if _, keep := stillReferenced[name]; keep {
					continue
				}
				if info, iErr := e.Info(); iErr == nil {
					blkPath := filepath.Join(poolDir, e.Name())
					if rmErr := os.Remove(blkPath); rmErr == nil {
						res.PrunedBlocks++
						res.PrunedBytes += info.Size()
					}
				}
			}
		}
	}

	return res, nil
}

// CompactVault defragments small files and tails in a remote MetaServer vault directory using prof.
func CompactVault(ctx context.Context, prof *Profile, opts CompactOptions) (*CompactResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	api, bundle, vault, vi, err := resolveProfileSession(ctx, prof, opts.Vault)
	if err != nil {
		return nil, err
	}
	fetcher := buildProfileFetcher(api, prof, bundle, vault)
	defer fetcher.Close()

	opts.Vault = vault
	return compactVaultCore(ctx, api, bundle, vi, fetcher, nil, vault, opts)
}

// CompactVaultWithServer defragments small files and tails reusing an active LocalServer's cache and manifest cache.
func CompactVaultWithServer(ctx context.Context, ls *LocalServer, opts CompactOptions) (*CompactResult, error) {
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

	vi := ls.vaultInfoBySlug(vault)
	var fetcher *CachingBlockFetcher
	if lsFetcher != nil && strings.EqualFold(vault, defaultVault) {
		fetcher = lsFetcher
	} else {
		fetcher = NewCachingBlockFetcher(ls.api, lsCache, vault, bundle)
		fetcher.InheritAutonomyFrom(lsFetcher)
		defer fetcher.Close()
	}

	return compactVaultCore(ctx, ls.api, bundle, vi, fetcher, ls, vault, opts)
}

func compactVaultCore(
	ctx context.Context,
	api *APIClient,
	bundle *ConfigBundle,
	vi *VaultInfo,
	fetcher *CachingBlockFetcher,
	ls *LocalServer,
	vault string,
	opts CompactOptions,
) (*CompactResult, error) {
	start := time.Now()
	strat, err := aran.NormalizePackStrategy(opts.Strategy)
	if err != nil {
		return nil, err
	}
	threshold := opts.Threshold
	if threshold <= 0 || threshold > 1 {
		threshold = defaultCompactThreshold
	}
	targetPath, err := protocol.NormalizePath(opts.Target)
	if err != nil {
		return nil, fmt.Errorf("invalid vault path %q: %w", opts.Target, err)
	}

	dirQueue := []string{targetPath}
	visited := make(map[string]bool)
	var items []*scannedManifestItem
	var errs []string
	var filesScanned, filesFailed, filesSkipped int

	if targetPath != "/" {
		parent, _ := protocol.SplitPath(targetPath)
		entries, listErr := api.ListTree(ctx, vault, parent, true)
		if listErr == nil {
			for i := range entries {
				if entries[i].Path == targetPath && !entries[i].IsDir {
					return nil, fmt.Errorf("compact target %s is a file; specify a directory", targetPath)
				}
			}
		}
	}

	emitScan := func() {
		if opts.OnProgress == nil {
			return
		}
		opts.OnProgress(CompactProgress{
			Phase:        "scanning",
			Target:       targetPath,
			Vault:        vault,
			Strategy:     strat,
			DryRun:       opts.DryRun,
			FilesScanned: filesScanned,
			FilesSkipped: filesSkipped,
			FilesFailed:  filesFailed,
			ElapsedMs:    time.Since(start).Milliseconds(),
		})
	}

	for len(dirQueue) > 0 {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		dir := dirQueue[0]
		dirQueue = dirQueue[1:]
		if visited[dir] {
			continue
		}
		visited[dir] = true

		entries, lErr := api.ListTree(ctx, vault, dir, true)
		if lErr != nil {
			if len(visited) == 1 && filesScanned == 0 {
				return nil, fmt.Errorf("list %s: %w", dir, lErr)
			}
			filesFailed++
			appendBoundedErr(&errs, fmt.Sprintf("list %s: %v", dir, lErr))
			continue
		}
		emitScan()

		for i := range entries {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			e := &entries[i]
			if e.IsDir {
				if opts.Recursive && !visited[e.Path] {
					dirQueue = append(dirQueue, e.Path)
				}
				continue
			}
			filesScanned++
			if filesScanned > defaultPackMaxFiles {
				return nil, fmt.Errorf("directory %s exceeds maximum file limit (%d)", targetPath, defaultPackMaxFiles)
			}
			var raw []byte
			var mErr error
			if len(e.Manifest) > 0 {
				raw = []byte(e.Manifest)
				if ls != nil {
					ls.cacheManifestBytes(vault, e, raw)
				}
			} else if ls != nil {
				raw, mErr = ls.loadManifestForVault(ctx, vault, e)
			} else {
				raw, mErr = api.GetManifest(ctx, vault, e.Path)
			}
			if mErr != nil {
				filesFailed++
				appendBoundedErr(&errs, fmt.Sprintf("%s: %v", e.Path, mErr))
				continue
			}
			m, pErr := aran.ParseManifest(raw)
			if pErr != nil {
				filesFailed++
				appendBoundedErr(&errs, fmt.Sprintf("%s: %v", e.Path, pErr))
				continue
			}

			it := &scannedManifestItem{id: e.Path, node: e, manifest: m}
			effKey, kErr := resolveVaultDecryptionKey(m, vi, opts.Key, opts.Password, opts.KEMPrivateKey)
			if kErr != nil {
				filesSkipped++
			} else {
				it.effKey = effKey
			}
			items = append(items, it)
		}
	}

	sort.Slice(items, func(i, j int) bool { return items[i].id < items[j].id })
	_ = bundle

	res, _, err := runCompactionPipeline(ctx, compactionParams{
		Target:        targetPath,
		Vault:         vault,
		Strategy:      strat,
		Threshold:     threshold,
		DryRun:        opts.DryRun,
		Concurrency:   opts.Concurrency,
		Start:         start,
		Items:         items,
		FilesScanned:  filesScanned,
		FilesFailed:   filesFailed,
		FilesSkipped:  filesSkipped,
		InitialErrors: errs,
		Fetcher:       fetcher,
		Uploader:      fetcher,
		SaveManifest: func(it *scannedManifestItem, rawNew []byte) error {
			etag := ""
			if it.node != nil {
				etag = it.node.ETag
			}
			_, putErr := api.PutManifestIfMatch(ctx, vault, it.id, rawNew, etag)
			if putErr != nil {
				return putErr
			}
			if ls != nil {
				ls.InvalidateTreeCache()
			}
			return nil
		},
		OnProgress: opts.OnProgress,
	})
	return res, err
}

type compactionParams struct {
	Target        string
	PoolDir       string
	Vault         string
	Strategy      string
	Threshold     float64
	DryRun        bool
	Concurrency   int
	Start         time.Time
	Items         []*scannedManifestItem
	FilesScanned  int
	FilesFailed   int
	FilesSkipped  int
	InitialErrors []string
	Fetcher       aran.BlockFetcher
	Uploader      aran.BlockUploader
	SaveManifest  func(*scannedManifestItem, []byte) error
	OnProgress    func(CompactProgress)
}

func runCompactionPipeline(ctx context.Context, p compactionParams) (*CompactResult, map[string]struct{}, error) {
	groups := evaluateCompactionEligibility(p.Items, p.Threshold)

	domainKeys := make([]string, 0, len(groups))
	var filesEligible int
	for dk, grp := range groups {
		domainKeys = append(domainKeys, dk)
		sort.Slice(grp, func(i, j int) bool { return grp[i].id < grp[j].id })
		filesEligible += len(grp)
	}
	sort.Strings(domainKeys)

	errs := append([]string(nil), p.InitialErrors...)
	replacedHashes := make(map[string]struct{})
	var filesCompacted, oldBlocksTotal, newBlocksTotal int
	var bytesSavedEst int64
	filesFailed := p.FilesFailed

	emit := func(phase string) {
		if p.OnProgress == nil {
			return
		}
		lastErr := ""
		if len(errs) > 0 {
			lastErr = errs[len(errs)-1]
		}
		saved := oldBlocksTotal - newBlocksTotal
		if saved < 0 {
			saved = 0
		}
		p.OnProgress(CompactProgress{
			Phase:          phase,
			Target:         p.Target,
			Vault:          p.Vault,
			Strategy:       p.Strategy,
			DryRun:         p.DryRun,
			FilesScanned:   p.FilesScanned,
			FilesEligible:  filesEligible,
			FilesCompacted: filesCompacted,
			FilesSkipped:   p.FilesSkipped,
			FilesFailed:    filesFailed,
			OldBlocks:      oldBlocksTotal,
			NewBlocks:      newBlocksTotal,
			BlocksSaved:    saved,
			BytesSavedEst:  bytesSavedEst,
			ElapsedMs:      time.Since(p.Start).Milliseconds(),
			LastError:      lastErr,
		})
	}
	emit("compacting")

	for _, dk := range domainKeys {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		grp := groups[dk]
		sample := grp[0].manifest

		oldSet := make(map[string]struct{})
		var sizes []aran.PackFragmentSize
		var zeroItems []*scannedManifestItem
		var nonZeroItems []*scannedManifestItem

		for _, it := range grp {
			for _, h := range it.oldTailSet {
				oldSet[h] = struct{}{}
			}
			if it.tailLen > 0 {
				sizes = append(sizes, aran.PackFragmentSize{ID: it.id, Size: it.tailLen})
				nonZeroItems = append(nonZeroItems, it)
			} else {
				zeroItems = append(zeroItems, it)
			}
		}
		oldUnique := len(oldSet)

		var plannedNewBlocks int
		if len(sizes) > 0 {
			plan, err := aran.PlanFragmentPacking(sizes, sample.BlockSize, p.Strategy)
			if err != nil {
				filesFailed += len(grp)
				appendBoundedErr(&errs, err.Error())
				continue
			}
			plannedNewBlocks = len(plan.Bins)
		} else if len(zeroItems) > 0 {
			plannedNewBlocks = 1
		}

		// Idempotency & anti-churn: only compact when strict block count reduction is achieved.
		if plannedNewBlocks >= oldUnique {
			continue
		}

		if p.DryRun {
			filesCompacted += len(grp)
			oldBlocksTotal += oldUnique
			newBlocksTotal += plannedNewBlocks
			bytesSavedEst += int64(oldUnique-plannedNewBlocks) * int64(sample.BlockSize)
			emit("compacting")
			continue
		}

		// Live mode: fetch ONLY the tail bytes [tailStart : m.Size] for non-zero items concurrently (default 4 workers).
		readWorkers := p.Concurrency
		if readWorkers <= 0 {
			readWorkers = DefaultDownloadConcurrency
		}
		if readWorkers > 16 {
			readWorkers = 16
		}
		if readWorkers > len(nonZeroItems) && len(nonZeroItems) > 0 {
			readWorkers = len(nonZeroItems)
		}

		type tailReadRes struct {
			data []byte
			err  error
		}
		tailResults := make([]tailReadRes, len(nonZeroItems))
		if len(nonZeroItems) > 0 {
			idxCh := make(chan int, readWorkers*2)
			var rWg sync.WaitGroup
			for w := 0; w < readWorkers; w++ {
				rWg.Add(1)
				go func() {
					defer rWg.Done()
					for idx := range idxCh {
						if ctx.Err() != nil {
							return
						}
						it := nonZeroItems[idx]
						// prefetchAhead=0: we only read a single <BlockSize tail, so do not spawn detached prefetch goroutines.
						r := aran.NewReader(ctx, it.manifest, it.effKey, p.Fetcher, 0)
						tailBuf := make([]byte, it.tailLen)
						_, rErr := io.ReadFull(io.NewSectionReader(r, it.tailStart, int64(it.tailLen)), tailBuf)
						_ = r.Close()
						if rErr != nil {
							tailResults[idx] = tailReadRes{err: rErr}
						} else {
							tailResults[idx] = tailReadRes{data: tailBuf}
						}
					}
				}()
			}
		TailFeed:
			for i := range nonZeroItems {
				select {
				case <-ctx.Done():
					break TailFeed
				case idxCh <- i:
				}
			}
			close(idxCh)
			rWg.Wait()
			if err := ctx.Err(); err != nil {
				return nil, nil, err
			}
		}

		var frags []aran.PackFragment
		var readableNonZero []*scannedManifestItem
		for i, it := range nonZeroItems {
			if tailResults[i].err != nil {
				filesFailed++
				appendBoundedErr(&errs, fmt.Sprintf("read tail %s: %v", it.id, tailResults[i].err))
				continue
			}
			frags = append(frags, aran.PackFragment{ID: it.id, Data: tailResults[i].data})
			readableNonZero = append(readableNonZero, it)
		}

		conc := p.Concurrency
		if conc <= 0 {
			conc = DefaultDownloadConcurrency
		}
		encOpts := aran.EncryptOptions{
			Method:      sample.Method,
			BlockSize:   sample.BlockSize,
			Key:         grp[0].effKey,
			Concurrency: conc,
		}

		// Re-check whether the readable subset still achieves real block savings.
		readableOldSet := make(map[string]struct{})
		for _, it := range readableNonZero {
			for _, h := range it.oldTailSet {
				readableOldSet[h] = struct{}{}
			}
		}
		for _, it := range zeroItems {
			for _, h := range it.oldTailSet {
				readableOldSet[h] = struct{}{}
			}
		}
		if len(readableNonZero) == 0 && len(zeroItems) < 2 {
			for _, it := range grp {
				clear(it.effKey)
			}
			emit("compacting")
			continue
		}
		if len(frags) > 0 {
			readableSizes := make([]aran.PackFragmentSize, len(frags))
			for i, fg := range frags {
				readableSizes[i] = aran.PackFragmentSize{ID: fg.ID, Size: len(fg.Data)}
			}
			if plan, pErr := aran.PlanFragmentPacking(readableSizes, sample.BlockSize, p.Strategy); pErr == nil && len(plan.Bins) >= len(readableOldSet) {
				for _, it := range grp {
					clear(it.effKey)
				}
				emit("compacting")
				continue
			}
		}

		var packRes *aran.PackBlocksResult
		var reusableZeroHash string
		actualNew := 0
		if len(frags) > 0 {
			var pkErr error
			packRes, pkErr = aran.PackFragments(ctx, frags, encOpts, p.Strategy, p.Uploader)
			if pkErr != nil {
				filesFailed += len(readableNonZero)
				appendBoundedErr(&errs, fmt.Sprintf("pack group: %v", pkErr))
				for _, it := range grp {
					clear(it.effKey)
				}
				continue
			}
			actualNew = packRes.PackBlocks
			if len(packRes.PackBlockHashes) > 0 {
				reusableZeroHash = packRes.PackBlockHashes[0]
			}
		} else if len(zeroItems) >= 2 {
			firstZero, zErr := aran.EncryptZeroSentinel(ctx, encOpts, "", p.Uploader)
			if zErr != nil {
				filesFailed += len(zeroItems)
				appendBoundedErr(&errs, fmt.Sprintf("zero sentinel: %v", zErr))
				for _, it := range grp {
					clear(it.effKey)
				}
				continue
			}
			reusableZeroHash = firstZero.Hash
			actualNew = 1
		}

		groupReplaced := make(map[string]struct{})
		for _, it := range readableNonZero {
			var entries []aran.BlockEntry
			if it.prefixLen > 0 {
				entries = append(entries, it.manifest.BlockList[:it.prefixLen]...)
			}
			entries = append(entries, packRes.Placements[it.id]...)
			_, rawNew, bErr := aran.BuildManifest(entries, it.manifest.BlockSize, it.manifest.Method, it.manifest.Size, it.manifest.Key, it.manifest.KeyWrap)
			if bErr != nil {
				filesFailed++
				appendBoundedErr(&errs, fmt.Sprintf("build manifest %s: %v", it.id, bErr))
				continue
			}
			if sErr := p.SaveManifest(it, rawNew); sErr != nil {
				filesFailed++
				appendBoundedErr(&errs, fmt.Sprintf("save manifest %s: %v", it.id, sErr))
				continue
			}
			filesCompacted++
			for _, h := range it.oldTailSet {
				uh := strings.ToUpper(h)
				replacedHashes[uh] = struct{}{}
				groupReplaced[uh] = struct{}{}
			}
		}
		if reusableZeroHash != "" {
			for _, it := range zeroItems {
				ze, zErr := aran.EncryptZeroSentinel(ctx, encOpts, reusableZeroHash, p.Uploader)
				if zErr != nil {
					filesFailed++
					appendBoundedErr(&errs, fmt.Sprintf("zero sentinel %s: %v", it.id, zErr))
					continue
				}
				_, rawNew, bErr := aran.BuildManifest([]aran.BlockEntry{ze}, it.manifest.BlockSize, it.manifest.Method, 0, it.manifest.Key, it.manifest.KeyWrap)
				if bErr != nil {
					filesFailed++
					appendBoundedErr(&errs, fmt.Sprintf("build empty manifest %s: %v", it.id, bErr))
					continue
				}
				if sErr := p.SaveManifest(it, rawNew); sErr != nil {
					filesFailed++
					appendBoundedErr(&errs, fmt.Sprintf("save empty manifest %s: %v", it.id, sErr))
					continue
				}
				filesCompacted++
				for _, h := range it.oldTailSet {
					uh := strings.ToUpper(h)
					replacedHashes[uh] = struct{}{}
					groupReplaced[uh] = struct{}{}
				}
			}
		}

		for _, it := range grp {
			clear(it.effKey)
		}
		actualOld := len(groupReplaced)
		if actualOld > 0 {
			oldBlocksTotal += actualOld
			newBlocksTotal += actualNew
			if actualOld > actualNew {
				bytesSavedEst += int64(actualOld-actualNew) * int64(sample.BlockSize)
			}
		}
		emit("compacting")
	}

	phase := "done"
	if ctx.Err() != nil {
		phase = "cancelled"
	} else if filesFailed > 0 {
		phase = "failed"
	}
	emit(phase)

	dur := time.Since(p.Start)
	saved := oldBlocksTotal - newBlocksTotal
	if saved < 0 {
		saved = 0
	}
	return &CompactResult{
		Target:            p.Target,
		PoolDir:           p.PoolDir,
		Vault:             p.Vault,
		Strategy:          p.Strategy,
		Threshold:         p.Threshold,
		DryRun:            p.DryRun,
		FilesScanned:      p.FilesScanned,
		FilesEligible:     filesEligible,
		FilesCompacted:    filesCompacted,
		FilesSkipped:      p.FilesSkipped,
		FilesFailed:       filesFailed,
		OldBlocksReplaced: oldBlocksTotal,
		NewPackBlocks:     newBlocksTotal,
		BlocksSaved:       saved,
		BytesSavedEst:     bytesSavedEst,
		Errors:            errs,
		Duration:          dur,
		DurationMs:        dur.Milliseconds(),
	}, replacedHashes, ctx.Err()
}

type localDirBlockFetcher struct {
	poolDir string
}

func (f *localDirBlockFetcher) FetchBlock(_ context.Context, hash string) ([]byte, error) {
	norm := strings.ToUpper(strings.TrimSpace(hash))
	if err := aran.ValidateHash(norm); err != nil {
		return nil, err
	}
	fp, err := os.Open(filepath.Join(f.poolDir, norm))
	if err != nil {
		return nil, err
	}
	defer fp.Close()
	return readBoundedBody(fp, -1, maxBlockTransferBytes)
}

// UnpackManifest detaches a packed or shared .Aran file into dedicated unshared blocks
// (offline local file OR remote MetaServer vault file when prof != nil and Source looks like vault path).
func UnpackManifest(ctx context.Context, prof *Profile, opts UnpackOptions) (*UnpackResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	start := time.Now()
	src := strings.TrimSpace(opts.Source)
	if src == "" {
		return nil, fmt.Errorf("source manifest path is required")
	}

	embedModes := 0
	if opts.NewEmbedKey {
		embedModes++
	}
	if opts.NewPassword != "" {
		embedModes++
	}
	if strings.TrimSpace(opts.NewKEMPublicKey) != "" {
		embedModes++
	}
	if embedModes > 1 {
		return nil, fmt.Errorf("--new-embed-key, --new-password, and --new-kem-public-key are mutually exclusive")
	}

	useVault := strings.TrimSpace(opts.Vault) != ""
	if !useVault && prof != nil {
		if _, err := os.Stat(src); errors.Is(err, os.ErrNotExist) && strings.HasPrefix(src, "/") {
			useVault = true
		}
	}

	var srcManifest *aran.Manifest
	var readerFetcher aran.BlockFetcher
	var uploader aran.BlockUploader
	var cleanup func()
	var effSrcKey []byte
	var saveFn func([]byte) error
	var outLabel string
	var outPool string
	var vaultName string
	var vi *VaultInfo

	if useVault {
		api, bundle, vault, vaultInfo, err := resolveProfileSession(ctx, prof, opts.Vault)
		if err != nil {
			return nil, err
		}
		vaultName = vault
		vi = vaultInfo
		normSrc, err := protocol.NormalizePath(src)
		if err != nil || normSrc == "/" {
			return nil, fmt.Errorf("invalid vault file path %q", src)
		}
		if stripped, ok := protocol.StripAranSuffix(normSrc); ok {
			normSrc = stripped
		}
		rawM, err := api.GetManifest(ctx, vault, normSrc)
		if err != nil {
			return nil, fmt.Errorf("fetch manifest %s: %w", normSrc, err)
		}
		srcManifest, err = aran.ParseManifest(rawM)
		if err != nil {
			return nil, err
		}
		effSrcKey, err = resolveVaultDecryptionKey(srcManifest, vi, opts.Key, opts.Password, opts.KEMPrivateKey)
		if err != nil {
			return nil, fmt.Errorf("resolve decryption key: %w", err)
		}
		defer clear(effSrcKey)
		fetcher := buildProfileFetcher(api, prof, bundle, vault)
		cleanup = fetcher.Close
		readerFetcher = fetcher
		uploader = fetcher

		outLabel = strings.TrimSpace(opts.OutputPath)
		if outLabel == "" {
			outLabel = normSrc
		}
		normOut, err := protocol.NormalizePath(outLabel)
		if err != nil {
			cleanup()
			return nil, err
		}
		outLabel = normOut
		saveFn = func(rawNew []byte) error {
			_, pErr := api.PutManifest(ctx, vault, outLabel, rawNew)
			return pErr
		}
	} else {
		rawM, err := readBoundedManifestFile(src)
		if err != nil {
			return nil, fmt.Errorf("read manifest %s: %w", src, err)
		}
		srcManifest, err = aran.ParseManifest(rawM)
		if err != nil {
			return nil, err
		}
		passSec := opts.Password
		if srcManifest.KeyWrap != nil && srcManifest.KeyWrap.KEM != "" && opts.KEMPrivateKey != "" {
			passSec = opts.KEMPrivateKey
		}
		effSrcKey, err = aran.ResolveKey([]byte(opts.Key), srcManifest, []byte(passSec))
		if err != nil {
			return nil, fmt.Errorf("resolve decryption key: %w", err)
		}
		srcPool := strings.TrimSpace(opts.PoolDir)
		if srcPool == "" {
			srcPool = filepath.Join(filepath.Dir(src), "meta")
		}
		outLabel = strings.TrimSpace(opts.OutputPath)
		if outLabel == "" {
			outLabel = src
		}
		outPool = strings.TrimSpace(opts.OutPoolDir)
		if outPool == "" {
			if opts.PoolDir != "" && strings.TrimSpace(opts.OutputPath) == "" {
				outPool = srcPool
			} else {
				outPool = filepath.Join(filepath.Dir(outLabel), "meta")
			}
		}
		if err := os.MkdirAll(outPool, 0o755); err != nil {
			return nil, fmt.Errorf("create output pool %s: %w", outPool, err)
		}
		readerFetcher = &localDirBlockFetcher{poolDir: srcPool}
		uploader = &localPoolUploader{dir: outPool}
		saveFn = func(rawNew []byte) error {
			return writeFileAtomic(outLabel, func(w io.Writer) (int64, error) {
				n, wErr := w.Write(rawNew)
				return int64(n), wErr
			})
		}
	}
	if cleanup != nil {
		defer cleanup()
	}

	newMethod := strings.TrimSpace(opts.NewMethod)
	if newMethod == "" {
		newMethod = srcManifest.Method
	}
	newMethod, err := ValidateCipherMethod(newMethod)
	if err != nil {
		return nil, err
	}
	newBS := opts.NewBlockSize
	if newBS <= 0 {
		newBS = srcManifest.BlockSize
	}

	encOpts := aran.EncryptOptions{
		Method:    newMethod,
		BlockSize: newBS,
		WrapKEM:   strings.TrimSpace(opts.NewKEM),
	}
	if opts.NewKey != "" {
		encOpts.Key = []byte(opts.NewKey)
	} else if opts.NewEmbedKey && opts.NewPassword == "" && strings.TrimSpace(opts.NewKEMPublicKey) == "" {
		// Never fall back to the public hardcoded aran.DefaultKey when embedding a key.
		var rawKey [32]byte
		if _, rErr := rand.Read(rawKey[:]); rErr != nil {
			return nil, fmt.Errorf("generate embedded key: %w", rErr)
		}
		encOpts.Key = []byte(hex.EncodeToString(rawKey[:]))
		clear(rawKey[:])
	} else if !opts.NewEmbedKey && opts.NewPassword == "" && strings.TrimSpace(opts.NewKEMPublicKey) == "" {
		encOpts.Key = effSrcKey
		if srcManifest.KeyWrap != nil && opts.NewMethod == "" && opts.NewBlockSize == 0 {
			encOpts.WrapKEMPublicKey = nil
		}
	}
	if opts.NewPassword != "" {
		encOpts.WrapPassword = []byte(opts.NewPassword)
	} else if strings.TrimSpace(opts.NewKEMPublicKey) != "" {
		encOpts.WrapKEMPublicKey = []byte(strings.TrimSpace(opts.NewKEMPublicKey))
	} else if opts.NewEmbedKey {
		encOpts.EmbedPlainKey = true
	}

	encOpts.Concurrency = DefaultDownloadConcurrency
	readCtx, cancelRead := context.WithCancel(ctx)
	r := aran.NewReader(readCtx, srcManifest, effSrcKey, readerFetcher, DefaultDownloadConcurrency)
	defer func() {
		cancelRead()
		_ = r.Close()
	}()

	// Preserve existing Key/KeyWrap only if caller did not ask to change key/protection
	// AND did not override decryption with an external --key that differs from manifest's Key/KeyWrap.
	var newM *aran.Manifest
	var rawNew []byte
	preserveOldWrap := opts.Key == "" && opts.NewKey == "" && opts.NewPassword == "" && strings.TrimSpace(opts.NewKEMPublicKey) == "" && !opts.NewEmbedKey
	if preserveOldWrap && (srcManifest.Key != "" || srcManifest.KeyWrap != nil) {
		noWrapOpts := encOpts
		noWrapOpts.EmbedPlainKey = false
		noWrapOpts.WrapPassword = nil
		noWrapOpts.WrapKEMPublicKey = nil
		// Stream into fresh blocks (preserving original size semantics cleanly)
		full, tail, totalSz, fErr := aran.EncryptFullBlocks(readCtx, r, noWrapOpts, uploader)
		if fErr != nil {
			return nil, fErr
		}
		var entries []aran.BlockEntry
		entries = append(entries, full...)
		if totalSz == 0 {
			ze, zErr := aran.EncryptZeroSentinel(readCtx, noWrapOpts, "", uploader)
			if zErr != nil {
				return nil, zErr
			}
			entries = append(entries, ze)
		} else if len(tail) > 0 {
			// Pack single tail into its own dedicated block (zero sharing!)
			pk, pkErr := aran.PackFragments(readCtx, []aran.PackFragment{{ID: "tail", Data: tail}}, noWrapOpts, aran.PackStrategyFFD, uploader)
			if pkErr != nil {
				return nil, pkErr
			}
			entries = append(entries, pk.Placements["tail"]...)
		}
		newM, rawNew, err = aran.BuildManifest(entries, newBS, newMethod, totalSz, srcManifest.Key, srcManifest.KeyWrap)
	} else {
		newM, rawNew, err = aran.EncryptStream(readCtx, r, encOpts, uploader)
	}
	if err != nil {
		return nil, fmt.Errorf("re-encrypt standalone manifest: %w", err)
	}

	if err := saveFn(rawNew); err != nil {
		return nil, fmt.Errorf("save unpacked manifest: %w", err)
	}
	_ = vi

	return &UnpackResult{
		Source:       src,
		OutputPath:   outLabel,
		PoolDir:      outPool,
		Vault:        vaultName,
		Method:       newM.Method,
		BlockSize:    newM.BlockSize,
		SizeBytes:    newM.Size,
		Blocks:       len(newM.BlockList),
		UniqueBlocks: len(newM.UniqueHashes()),
		Duration:     time.Since(start),
		DurationMs:   time.Since(start).Milliseconds(),
	}, nil
}

// Silence unused import warning if bytes is needed for future helpers
var _ = bytes.Compare

// isPoolStrictlyInsideDir verifies that poolDir resides inside targetDir (after resolving symlinks),
// preventing --prune-unreferenced from deleting blocks in an external/shared pool.
func isPoolStrictlyInsideDir(targetDir, poolDir string) bool {
	absTarget, err := filepath.Abs(targetDir)
	if err != nil {
		return false
	}
	absPool, err := filepath.Abs(poolDir)
	if err != nil {
		return false
	}
	if evalTarget, eErr := filepath.EvalSymlinks(absTarget); eErr == nil {
		absTarget = evalTarget
	}
	if evalPool, eErr := filepath.EvalSymlinks(absPool); eErr == nil {
		absPool = evalPool
	} else {
		// Pool directory may not exist yet (e.g. macOS /var -> /private/var):
		// resolve symlinks on the nearest existing ancestor and re-join suffix.
		cur := absPool
		var tail []string
		for {
			parent := filepath.Dir(cur)
			if parent == cur {
				break
			}
			tail = append([]string{filepath.Base(cur)}, tail...)
			cur = parent
			if evalAnc, aErr := filepath.EvalSymlinks(cur); aErr == nil {
				absPool = filepath.Join(append([]string{evalAnc}, tail...)...)
				break
			}
		}
	}
	rel, err := filepath.Rel(absTarget, absPool)
	if err != nil {
		return false
	}
	if rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return false
	}
	return true
}

// acquireDirLock creates an exclusive lockfile inside dir to serialize destructive pool operations.
func acquireDirLock(dir, name string) (func(), error) {
	lockPath := filepath.Join(dir, name)
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("pool is busy (lock %s exists): %w", lockPath, err)
	}
	_, _ = fmt.Fprintf(f, "pid=%d time=%s\n", os.Getpid(), time.Now().UTC().Format(time.RFC3339))
	_ = f.Close()
	return func() { _ = os.Remove(lockPath) }, nil
}

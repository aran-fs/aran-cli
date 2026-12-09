package client

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aran-fs/aran-core/aran"
	"github.com/aran-fs/aran-core/protocol"
	"github.com/google/uuid"
)

func deterministicTestBytes(size int, seed byte) []byte {
	out := make([]byte, size)
	for i := range out {
		out[i] = byte((i*31 + int(seed)*17 + i/97) & 0xff)
	}
	return out
}

func TestPackLocalDirStrategiesDecryptVerifyInspectWarm(t *testing.T) {
	const blockSize = 4096

	tmp := t.TempDir()
	inDir := filepath.Join(tmp, "input")
	subDir := filepath.Join(inDir, "nested", "deep")
	if err := os.MkdirAll(subDir, 0o700); err != nil {
		t.Fatal(err)
	}

	samples := map[string][]byte{
		"empty-a.bin":                {},
		"empty-b.bin":                {},
		"tiny-1.txt":                 []byte("hello-tiny-pack-1\n"),
		"tiny-2.bin":                 deterministicTestBytes(311, 2),
		"nested/tiny-3.bin":          deterministicTestBytes(650, 3),
		"nested/deep/medium-4.bin":   deterministicTestBytes(1450, 4),
		"nested/medium-5.bin":        deterministicTestBytes(1900, 5),
		"exact-two-blocks.bin":       deterministicTestBytes(2*blockSize, 6),
		"large-with-small-tail.bin":  deterministicTestBytes(2*blockSize+275, 7),
		"large-with-medium-tail.bin": deterministicTestBytes(blockSize+920, 8),
	}
	for rel, data := range samples {
		p := filepath.Join(inDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	for _, strat := range []string{"hybrid", "ffd", "stream"} {
		t.Run("strategy_"+strat, func(t *testing.T) {
			outDir := filepath.Join(tmp, "out-"+strat)
			poolDir := filepath.Join(outDir, "meta")

			packRes, err := PackLocalDir(context.Background(), PackOptions{
				InputDir:  inDir,
				OutputDir: outDir,
				PoolDir:   poolDir,
				Recursive: true,
				Method:    "AES-GCM-DET",
				BlockSize: blockSize,
				Strategy:  strat,
				Password:  "pack-pw-" + strat,
			})
			if err != nil {
				t.Fatalf("PackLocalDir(%s): %v", strat, err)
			}
			if packRes.FilesTotal != len(samples) {
				t.Fatalf("FilesTotal = %d, want %d", packRes.FilesTotal, len(samples))
			}
			if packRes.EmptyFiles != 2 {
				t.Fatalf("EmptyFiles = %d, want 2", packRes.EmptyFiles)
			}
			if packRes.BlocksSaved <= 0 || packRes.PackBlocks >= packRes.PackFragments {
				t.Fatalf("expected packing savings for %s, got %+v", strat, packRes)
			}

			var cdnGets atomic.Int64
			cdnSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				h := strings.ToUpper(strings.TrimPrefix(r.URL.Path, "/"))
				blk, rErr := os.ReadFile(filepath.Join(poolDir, h))
				if rErr != nil {
					http.NotFound(w, r)
					return
				}
				if r.Method == http.MethodHead {
					w.Header().Set("Content-Length", itoa(len(blk)))
					w.WriteHeader(http.StatusOK)
					return
				}
				cdnGets.Add(1)
				_, _ = w.Write(blk)
			}))
			defer cdnSrv.Close()

			foundPackedInspect := false
			for rel, want := range samples {
				manifestPath := filepath.Join(outDir, filepath.FromSlash(rel)+".Aran")
				vRes, err := VerifyLocalManifest(manifestPath, poolDir)
				if err != nil {
					t.Fatalf("VerifyLocalManifest(%s): %v", rel, err)
				}
				if !vRes.OK {
					t.Fatalf("VerifyLocalManifest(%s) not OK: %+v", rel, vRes)
				}

				info, err := InspectManifest(context.Background(), manifestPath)
				if err != nil {
					t.Fatalf("InspectManifest(%s): %v", rel, err)
				}
				if info.Size != int64(len(want)) || info.BlockSize != blockSize {
					t.Fatalf("InspectManifest(%s) mismatch: got %+v", rel, info)
				}
				if info.Packed && info.PackedEntries > 0 {
					foundPackedInspect = true
				}

				decOut := filepath.Join(tmp, "dec-"+strat, filepath.FromSlash(rel))
				if err := os.MkdirAll(filepath.Dir(decOut), 0o700); err != nil {
					t.Fatal(err)
				}
				if _, err := FetchFromCDN(context.Background(), FetchOptions{
					Source:      manifestPath,
					CDNEndpoint: cdnSrv.URL,
					OutputPath:  decOut,
					Password:    "pack-pw-" + strat,
					CacheDir:    "-",
				}); err != nil {
					t.Fatalf("FetchFromCDN(%s): %v", rel, err)
				}
				got, err := os.ReadFile(decOut)
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(got, want) {
					t.Fatalf("decrypted mismatch for %s (%s): got %d want %d bytes", rel, strat, len(got), len(want))
				}
			}
			if !foundPackedInspect {
				t.Fatalf("expected at least one manifest to report InspectManifest.Packed=true (%s)", strat)
			}

			// WarmSource across packed directory must deduplicate shared packed blocks.
			cdnGets.Store(0)
			warmCache := filepath.Join(tmp, "warm-cache-"+strat)
			warmRes, err := WarmSource(context.Background(), WarmSourceOptions{
				Source:      outDir,
				Recursive:   true,
				Mode:        WarmModeLocal,
				CDNEndpoint: cdnSrv.URL,
				CacheDir:    warmCache,
			})
			if err != nil {
				t.Fatalf("WarmSource(%s): %v", strat, err)
			}
			if warmRes.FilesTotal != len(samples) || warmRes.BlocksFailed != 0 {
				t.Fatalf("unexpected WarmSource stats (%s): %+v", strat, warmRes)
			}
			if warmRes.TotalEntries <= warmRes.UniqueBlocks {
				t.Fatalf("expected WarmSource shared-block dedup (TotalEntries=%d > UniqueBlocks=%d)", warmRes.TotalEntries, warmRes.UniqueBlocks)
			}
			if cdnGets.Load() != int64(warmRes.UniqueBlocks) {
				t.Fatalf("expected CDN GET count %d == UniqueBlocks %d, got %d", warmRes.UniqueBlocks, warmRes.UniqueBlocks, cdnGets.Load())
			}
		})
	}
}

func TestCompactLocalDirDryRunLiveIdempotentPruneAndDomainIsolation(t *testing.T) {
	const blockSize = 4096

	tmp := t.TempDir()
	workDir := filepath.Join(tmp, "manifests")
	srcDir := filepath.Join(tmp, "raw")
	poolDir := filepath.Join(workDir, "meta")
	if err := os.MkdirAll(workDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(srcDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(poolDir, 0o700); err != nil {
		t.Fatal(err)
	}

	writeEncrypted := func(name string, data []byte, key string) string {
		rawPath := filepath.Join(srcDir, name)
		if err := os.WriteFile(rawPath, data, 0o600); err != nil {
			t.Fatal(err)
		}
		mPath := filepath.Join(workDir, name+".Aran")
		if _, err := EncryptLocalFile(context.Background(), LocalEncryptOptions{
			InputPath:  rawPath,
			OutputPath: mPath,
			PoolDir:    poolDir,
			Method:     "AES-GCM-DET",
			BlockSize:  blockSize,
			Key:        key,
			EmbedKey:   true,
		}); err != nil {
			t.Fatalf("EncryptLocalFile(%s): %v", name, err)
		}
		return mPath
	}

	const keyA = "domain-key-A-32-bytes-0123456789"
	const keyB = "domain-key-B-32-bytes-9876543210"

	fileMap := map[string]struct {
		data []byte
		key  string
	}{
		"a-small-1": {data: deterministicTestBytes(400, 11), key: keyA},
		"a-small-2": {data: deterministicTestBytes(700, 12), key: keyA},
		"a-small-3": {data: deterministicTestBytes(900, 13), key: keyA},
		"a-large":   {data: deterministicTestBytes(2*blockSize+500, 14), key: keyA},
		"a-exact":   {data: deterministicTestBytes(2*blockSize, 15), key: keyA},
		"b-iso-1":   {data: deterministicTestBytes(350, 21), key: keyB},
		"b-iso-2":   {data: deterministicTestBytes(450, 22), key: keyB},
	}

	origManifestBytes := make(map[string][]byte, len(fileMap))
	for name, spec := range fileMap {
		mp := writeEncrypted(name, spec.data, spec.key)
		raw, err := os.ReadFile(mp)
		if err != nil {
			t.Fatal(err)
		}
		origManifestBytes[name] = raw
	}

	largeManifestBefore, err := aran.ParseManifest(origManifestBytes["a-large"])
	if err != nil {
		t.Fatal(err)
	}
	interiorHash0 := largeManifestBefore.BlockList[0].Hash
	interiorHash1 := largeManifestBefore.BlockList[1].Hash

	// Unrelated sentinel 40-hex block placed in poolDir must never be deleted by compaction pruning.
	unrelatedHash := strings.Repeat("AB", 20)
	unrelatedPath := filepath.Join(poolDir, unrelatedHash)
	if err := os.WriteFile(unrelatedPath, []byte("unrelated-pool-block"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Build a custom compact invocation using NO embed key? Note EmbedKey was true so ResolveKey resolves
	// each manifest's embedded key, EXCEPT wait: with EmbedKey=true BOTH keyA and keyB embed their keys!
	// Even better: keyA files resolve to keyA and keyB files resolve to keyB -> BOTH domains are evaluated,
	// proving two files with different keys NEVER merge into the same packed block!
	dryRes, err := CompactLocalDir(context.Background(), CompactOptions{
		Target:    workDir,
		PoolDir:   poolDir,
		Recursive: true,
		Strategy:  "hybrid",
		Threshold: 0.75,
		DryRun:    true,
	})
	if err != nil {
		t.Fatalf("CompactLocalDir dry-run: %v", err)
	}
	if dryRes.FilesCompacted != 6 || dryRes.BlocksSaved < 4 {
		t.Fatalf("unexpected dry-run result: %+v", dryRes)
	}
	for name, wantRaw := range origManifestBytes {
		gotRaw, err := os.ReadFile(filepath.Join(workDir, name+".Aran"))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(gotRaw, wantRaw) {
			t.Fatalf("dry-run modified manifest %s", name)
		}
	}

	// Real compact with PruneUnreferenced=true
	liveRes, err := CompactLocalDir(context.Background(), CompactOptions{
		Target:            workDir,
		PoolDir:           poolDir,
		Recursive:         true,
		Strategy:          "hybrid",
		Threshold:         0.75,
		PruneUnreferenced: true,
	})
	if err != nil {
		t.Fatalf("CompactLocalDir live: %v", err)
	}
	if liveRes.FilesCompacted != 6 || liveRes.BlocksSaved < 4 || liveRes.PrunedBlocks < 4 {
		t.Fatalf("unexpected live compaction result: %+v", liveRes)
	}

	// Confirm unrelated 40-hex block in poolDir is untouched.
	if gotUnrel, err := os.ReadFile(unrelatedPath); err != nil || string(gotUnrel) != "unrelated-pool-block" {
		t.Fatalf("unrelated block in poolDir was modified or deleted: got=%q err=%v", string(gotUnrel), err)
	}

	// Confirm a-exact untouched, a-large interior full-block hashes untouched, and keyA vs keyB block hashes disjoint.
	rawExactAfter, _ := os.ReadFile(filepath.Join(workDir, "a-exact.Aran"))
	if !bytes.Equal(rawExactAfter, origManifestBytes["a-exact"]) {
		t.Fatalf("exact multiple file should not be rewritten during compaction")
	}

	rawLargeAfter, _ := os.ReadFile(filepath.Join(workDir, "a-large.Aran"))
	largeAfter, err := aran.ParseManifest(rawLargeAfter)
	if err != nil {
		t.Fatal(err)
	}
	if largeAfter.BlockList[0].Hash != interiorHash0 || largeAfter.BlockList[1].Hash != interiorHash1 {
		t.Fatalf("expected a-large interior full block hashes unchanged")
	}

	hashesA := make(map[string]struct{})
	for _, n := range []string{"a-small-1", "a-small-2", "a-small-3", "a-large"} {
		raw, _ := os.ReadFile(filepath.Join(workDir, n+".Aran"))
		m, err := aran.ParseManifest(raw)
		if err != nil {
			t.Fatal(err)
		}
		for _, h := range m.UniqueHashes() {
			hashesA[h] = struct{}{}
		}
	}
	for _, n := range []string{"b-iso-1", "b-iso-2"} {
		raw, _ := os.ReadFile(filepath.Join(workDir, n+".Aran"))
		m, err := aran.ParseManifest(raw)
		if err != nil {
			t.Fatal(err)
		}
		for _, h := range m.UniqueHashes() {
			if _, cross := hashesA[h]; cross {
				t.Fatalf("encryption domain isolation violated: keyB file %s shares block %s with keyA", n, h)
			}
		}
	}

	// Serve poolDir & verify every file still passes VerifyLocalManifest + FetchFromCDN byte-for-byte.
	cdnSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := strings.ToUpper(strings.TrimPrefix(r.URL.Path, "/"))
		blk, rErr := os.ReadFile(filepath.Join(poolDir, h))
		if rErr != nil {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(blk)
	}))
	defer cdnSrv.Close()

	for name, spec := range fileMap {
		mp := filepath.Join(workDir, name+".Aran")
		vr, err := VerifyLocalManifest(mp, poolDir)
		if err != nil || !vr.OK {
			t.Fatalf("post-compact VerifyLocalManifest(%s): err=%v res=%+v", name, err, vr)
		}
		decPath := filepath.Join(tmp, "post-"+name)
		if _, err := FetchFromCDN(context.Background(), FetchOptions{
			Source:      mp,
			CDNEndpoint: cdnSrv.URL,
			OutputPath:  decPath,
			CacheDir:    "-",
		}); err != nil {
			t.Fatalf("post-compact FetchFromCDN(%s): %v", name, err)
		}
		got, err := os.ReadFile(decPath)
		if err != nil || !bytes.Equal(got, spec.data) {
			t.Fatalf("post-compact plaintext mismatch for %s", name)
		}
	}

	// Idempotency: immediate 2nd compact must change zero files.
	secondRes, err := CompactLocalDir(context.Background(), CompactOptions{
		Target:            workDir,
		PoolDir:           poolDir,
		Recursive:         true,
		Strategy:          "hybrid",
		Threshold:         0.75,
		PruneUnreferenced: true,
	})
	if err != nil {
		t.Fatalf("second CompactLocalDir: %v", err)
	}
	if secondRes.FilesCompacted != 0 || secondRes.BlocksSaved != 0 || secondRes.PrunedBlocks != 0 {
		t.Fatalf("expected idempotent 2nd compaction, got %+v", secondRes)
	}

	// Safety test: when any manifest lacks key (FilesSkipped > 0), pruning must NOT delete pool blocks.
	lockedDir := filepath.Join(tmp, "locked-test")
	lockedPool := filepath.Join(lockedDir, "meta")
	if err := os.MkdirAll(lockedPool, 0o700); err != nil {
		t.Fatal(err)
	}
	writePwFile := func(name, key, pw string, sz int) {
		inF := filepath.Join(tmp, "in-"+name)
		_ = os.WriteFile(inF, deterministicTestBytes(sz, 31), 0o600)
		_, err := EncryptLocalFile(context.Background(), LocalEncryptOptions{
			InputPath:  inF,
			OutputPath: filepath.Join(lockedDir, name+".Aran"),
			PoolDir:    lockedPool,
			Method:     "AES-GCM-DET",
			BlockSize:  blockSize,
			Key:        key,
			Password:   pw,
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	writePwFile("p1", "pw-one-shared-key", "pw-one", 300)
	writePwFile("p2", "pw-one-shared-key", "pw-one", 400)
	writePwFile("other", "pw-two-other-key", "pw-two", 500)

	skipRes, err := CompactLocalDir(context.Background(), CompactOptions{
		Target:            lockedDir,
		PoolDir:           lockedPool,
		Password:          "pw-one",
		PruneUnreferenced: true,
	})
	if err != nil {
		t.Fatalf("CompactLocalDir with skipped file: %v", err)
	}
	if skipRes.FilesSkipped != 1 || skipRes.FilesCompacted != 2 || skipRes.PrunedBlocks != 0 {
		t.Fatalf("expected FilesSkipped=1, FilesCompacted=2, PrunedBlocks=0 (prune blocked on skip), got %+v", skipRes)
	}
}

func TestUnpackManifestStandaloneAndRekey(t *testing.T) {
	const blockSize = 4096

	tmp := t.TempDir()
	inDir := filepath.Join(tmp, "src")
	if err := os.MkdirAll(inDir, 0o700); err != nil {
		t.Fatal(err)
	}
	wantA := deterministicTestBytes(450, 1)
	wantB := deterministicTestBytes(750, 2)
	wantC := deterministicTestBytes(950, 3)
	_ = os.WriteFile(filepath.Join(inDir, "f1.bin"), wantA, 0o600)
	_ = os.WriteFile(filepath.Join(inDir, "f2.bin"), wantB, 0o600)
	_ = os.WriteFile(filepath.Join(inDir, "f3.bin"), wantC, 0o600)

	packedDir := filepath.Join(tmp, "packed")
	packedPool := filepath.Join(packedDir, "meta")
	if _, err := PackLocalDir(context.Background(), PackOptions{
		InputDir:  inDir,
		OutputDir: packedDir,
		PoolDir:   packedPool,
		Method:    "AES-GCM-DET",
		BlockSize: blockSize,
		Strategy:  "hybrid",
		Password:  "pack-pw",
	}); err != nil {
		t.Fatalf("PackLocalDir: %v", err)
	}

	// Pick a packed manifest that actually uses offset > 0.
	dataByName := map[string][]byte{"f1.bin": wantA, "f2.bin": wantB, "f3.bin": wantC}
	var packedName string
	var packedManifestPath string
	for name := range dataByName {
		mp := filepath.Join(packedDir, name+".Aran")
		raw, err := os.ReadFile(mp)
		if err != nil {
			t.Fatal(err)
		}
		m, err := aran.ParseManifest(raw)
		if err != nil {
			t.Fatal(err)
		}
		if m.HasPackedEntries() {
			packedName = name
			packedManifestPath = mp
			break
		}
	}
	if packedManifestPath == "" {
		t.Fatal("expected at least one manifest with HasPackedEntries() == true")
	}

	origRaw, _ := os.ReadFile(packedManifestPath)
	origM, _ := aran.ParseManifest(origRaw)
	origHashes := make(map[string]struct{})
	for _, h := range origM.UniqueHashes() {
		origHashes[h] = struct{}{}
	}

	// 1. Unpack preserving password protection into a fresh separate pool directory.
	outManifest1 := filepath.Join(tmp, "unpacked1", packedName+".Aran")
	outPool1 := filepath.Join(tmp, "unpacked1", "meta")
	upRes1, err := UnpackManifest(context.Background(), nil, UnpackOptions{
		Source:     packedManifestPath,
		OutputPath: outManifest1,
		PoolDir:    packedPool,
		OutPoolDir: outPool1,
		Password:   "pack-pw",
	})
	if err != nil {
		t.Fatalf("UnpackManifest preserve: %v", err)
	}
	raw1, err := os.ReadFile(outManifest1)
	if err != nil {
		t.Fatal(err)
	}
	m1, err := aran.ParseManifest(raw1)
	if err != nil {
		t.Fatal(err)
	}
	if m1.HasPackedEntries() {
		t.Fatalf("unpacked manifest still has packed entries: %+v", m1.BlockList)
	}
	for _, h := range m1.UniqueHashes() {
		if _, same := origHashes[h]; same {
			t.Fatalf("expected standalone block hash different from shared packed block %s", h)
		}
	}
	if vr, err := VerifyLocalManifest(outManifest1, outPool1); err != nil || !vr.OK {
		t.Fatalf("VerifyLocalManifest(unpacked1): err=%v res=%+v", err, vr)
	}
	if upRes1.SizeBytes != int64(len(dataByName[packedName])) {
		t.Fatalf("SizeBytes mismatch: got %d want %d", upRes1.SizeBytes, len(dataByName[packedName]))
	}

	cdn1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := strings.ToUpper(strings.TrimPrefix(r.URL.Path, "/"))
		blk, err := os.ReadFile(filepath.Join(outPool1, h))
		if err != nil {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(blk)
	}))
	defer cdn1.Close()

	dec1 := filepath.Join(tmp, "dec1.bin")
	if _, err := FetchFromCDN(context.Background(), FetchOptions{
		Source:      outManifest1,
		CDNEndpoint: cdn1.URL,
		OutputPath:  dec1,
		Password:    "pack-pw",
		CacheDir:    "-",
	}); err != nil {
		t.Fatalf("FetchFromCDN(unpacked1): %v", err)
	}
	got1, _ := os.ReadFile(dec1)
	if !bytes.Equal(got1, dataByName[packedName]) {
		t.Fatalf("unpacked1 plaintext mismatch")
	}

	// 2. Unpack + re-key with NewPassword -> old password fails, new password decrypts identically.
	outManifest2 := filepath.Join(tmp, "unpacked2", packedName+".Aran")
	outPool2 := filepath.Join(tmp, "unpacked2", "meta")
	if _, err := UnpackManifest(context.Background(), nil, UnpackOptions{
		Source:      packedManifestPath,
		OutputPath:  outManifest2,
		PoolDir:     packedPool,
		OutPoolDir:  outPool2,
		Password:    "pack-pw",
		NewPassword: "brand-new-unpack-pw",
	}); err != nil {
		t.Fatalf("UnpackManifest rekey: %v", err)
	}
	raw2, _ := os.ReadFile(outManifest2)
	m2, err := aran.ParseManifest(raw2)
	if err != nil {
		t.Fatal(err)
	}
	if m2.HasPackedEntries() {
		t.Fatalf("re-keyed unpacked manifest has packed entries")
	}
	if _, err := aran.ResolveKey(nil, m2, []byte("pack-pw")); err == nil {
		t.Fatalf("expected old password to fail on re-keyed unpacked manifest")
	}

	cdn2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := strings.ToUpper(strings.TrimPrefix(r.URL.Path, "/"))
		blk, err := os.ReadFile(filepath.Join(outPool2, h))
		if err != nil {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(blk)
	}))
	defer cdn2.Close()

	dec2 := filepath.Join(tmp, "dec2.bin")
	if _, err := FetchFromCDN(context.Background(), FetchOptions{
		Source:      outManifest2,
		CDNEndpoint: cdn2.URL,
		OutputPath:  dec2,
		Password:    "brand-new-unpack-pw",
		CacheDir:    "-",
	}); err != nil {
		t.Fatalf("FetchFromCDN(unpacked2): %v", err)
	}
	got2, _ := os.ReadFile(dec2)
	if !bytes.Equal(got2, dataByName[packedName]) {
		t.Fatalf("unpacked2 plaintext mismatch")
	}
}

func TestVaultUploadPackedCompactAndManagerAPI(t *testing.T) {
	const blockSize = 4096

	var mu sync.Mutex
	blocks := make(map[string][]byte)
	manifests := make(map[string][]byte)
	etags := make(map[string]string)

	var manifestPuts atomic.Int64
	var blockGateActive atomic.Bool
	var blockStartedOnce sync.Once
	blockStarted := make(chan struct{})
	blockRelease := make(chan struct{})
	defer close(blockRelease)

	metaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/client/blocks/check":
			var req struct {
				Hashes []string `json:"hashes"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			var owned []string
			mu.Lock()
			for _, h := range req.Hashes {
				if _, ok := blocks[strings.ToUpper(h)]; ok {
					owned = append(owned, strings.ToUpper(h))
				}
			}
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"owned": owned})

		case r.Method == http.MethodPut && r.URL.Path == "/v1/client/blocks":
			ct, _ := io.ReadAll(r.Body)
			h := aran.BlockHash(ct)
			mu.Lock()
			blocks[h] = ct
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"hash": h})

		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/client/blocks/"):
			if blockGateActive.Load() {
				blockStartedOnce.Do(func() { close(blockStarted) })
				select {
				case <-blockRelease:
				case <-r.Context().Done():
					return
				}
			}
			h := strings.ToUpper(strings.TrimPrefix(r.URL.Path, "/v1/client/blocks/"))
			mu.Lock()
			ct, ok := blocks[h]
			mu.Unlock()
			if !ok {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write(ct)

		case r.Method == http.MethodPut && r.URL.Path == "/v1/vaults/default/manifests":
			manifestPuts.Add(1)
			p := r.URL.Query().Get("path")
			raw, _ := io.ReadAll(r.Body)
			mu.Lock()
			manifests[p] = raw
			var buf [4]byte
			_, _ = rand.Read(buf[:])
			etag := "etag-" + p + "-" + string([]byte{'a' + buf[0]%26, 'a' + buf[1]%26, 'a' + buf[2]%26})
			etags[p] = etag
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(TreeNode{Path: p, Name: path.Base(p), ETag: etag, UpdatedAt: time.Now().UTC()})

		case r.Method == http.MethodGet && r.URL.Path == "/v1/vaults/default/manifests":
			p := r.URL.Query().Get("path")
			mu.Lock()
			raw, ok := manifests[p]
			mu.Unlock()
			if !ok {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write(raw)

		case r.Method == http.MethodGet && r.URL.Path == "/v1/vaults/default/tree":
			dir := r.URL.Query().Get("path")
			if dir == "" {
				dir = "/"
			}
			dir = path.Clean(dir)
			prefix := dir
			if !strings.HasSuffix(prefix, "/") {
				prefix += "/"
			}
			mu.Lock()
			seenDirs := make(map[string]bool)
			var entries []TreeNode
			for p, raw := range manifests {
				if !strings.HasPrefix(p, prefix) {
					continue
				}
				rest := strings.TrimPrefix(p, prefix)
				if rest == "" {
					continue
				}
				if idx := strings.IndexByte(rest, '/'); idx >= 0 {
					subName := rest[:idx]
					subPath := prefix + subName
					if !seenDirs[subPath] {
						seenDirs[subPath] = true
						entries = append(entries, TreeNode{Name: subName, Path: subPath, IsDir: true})
					}
					continue
				}
				entries = append(entries, TreeNode{
					Name:      rest,
					Path:      p,
					ETag:      etags[p],
					Manifest:  json.RawMessage(raw),
					UpdatedAt: time.Now().UTC(),
				})
			}
			mu.Unlock()
			sort.Slice(entries, func(i, j int) bool { return entries[i].Path < entries[j].Path })
			_ = json.NewEncoder(w).Encode(map[string]any{"entries": entries})

		default:
			http.NotFound(w, r)
		}
	}))
	defer metaSrv.Close()

	makeProfile := func(allowWrite bool) *Profile {
		cfg := protocol.DefaultClientConfig(uuid.Nil)
		cfg.DirectBlockFetch = false
		cfg.P2PEnabled = false
		cfg.AllowWrite = allowWrite
		cfg.CacheDir = t.TempDir()
		return &Profile{
			ServerURL:  metaSrv.URL,
			Token:      "ms_live_compact_api",
			TenantSlug: "compact-test",
			Bundle: &ConfigBundle{
				Config:        cfg,
				ProxyFallback: true,
				Vaults: []VaultInfo{
					{
						Slug:             "default",
						DefaultMethod:    "AES-GCM-DET",
						DefaultBlockSize: blockSize,
					},
				},
			},
		}
	}

	tmp := t.TempDir()

	// 1. UploadPackedDir with mixed 0-byte, tiny, and multi-block+tail files -> LocalServer HTTP GET verifies bytes.
	packSrc := filepath.Join(tmp, "packsrc")
	if err := os.MkdirAll(filepath.Join(packSrc, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	packSamples := map[string][]byte{
		"empty.bin":       {},
		"s1.bin":          deterministicTestBytes(420, 41),
		"s2.bin":          deterministicTestBytes(820, 42),
		"sub/s3.bin":      deterministicTestBytes(620, 43),
		"sub/big-tail.bin": deterministicTestBytes(blockSize+510, 44),
	}
	for rel, data := range packSamples {
		p := filepath.Join(packSrc, filepath.FromSlash(rel))
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	uploadProf := makeProfile(true)
	upPackRes, err := UploadPackedDir(context.Background(), uploadProf, PackVaultOptions{
		Vault:     "default",
		LocalDir:  packSrc,
		RemoteDir: "/packed",
		Recursive: true,
		Method:    "AES-GCM-DET",
		BlockSize: blockSize,
		Strategy:  "hybrid",
	})
	if err != nil {
		t.Fatalf("UploadPackedDir: %v", err)
	}
	if upPackRes.BlocksSaved <= 0 || upPackRes.FilesTotal != len(packSamples) {
		t.Fatalf("unexpected UploadPackedDir result: %+v", upPackRes)
	}

	// 2. Upload 4 small fragmented files individually under /frag/
	fragSamples := map[string][]byte{
		"/frag/f1.bin": deterministicTestBytes(500, 51),
		"/frag/f2.bin": deterministicTestBytes(650, 52),
		"/frag/f3.bin": deterministicTestBytes(750, 53),
		"/frag/f4.bin": deterministicTestBytes(850, 54),
	}
	for remotePath, data := range fragSamples {
		localPath := filepath.Join(tmp, filepath.Base(remotePath))
		if err := os.WriteFile(localPath, data, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := UploadFile(context.Background(), uploadProf, UploadOptions{
			Vault:      "default",
			LocalPath:  localPath,
			RemotePath: remotePath,
			Method:     "AES",
			BlockSize:  blockSize,
		}); err != nil {
			t.Fatalf("UploadFile(%s): %v", remotePath, err)
		}
	}

	// 3. Read-only Manager policy: dry_run=false -> 403 Forbidden; dry_run=true -> 202 Accepted + 0 manifest PUTs.
	roMgr := NewManager(LocalServerOptions{Profile: makeProfile(false)}, "127.0.0.1:18080")
	roHandler := roMgr.Handler()

	// Verify /packed/* decrypts cleanly via LocalServer / WebDAV GET.
	for rel, want := range packSamples {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:18080/packed/"+rel, nil)
		rec := httptest.NewRecorder()
		roHandler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), want) {
			t.Fatalf("WebDAV GET /packed/%s code=%d got=%d want=%d", rel, rec.Code, rec.Body.Len(), len(want))
		}
	}

	// Non-dry-run compact with allow_write=false must return 403 Forbidden.
	forbidReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:18080/_api/compact", strings.NewReader(`{"path":"/frag","dry_run":false}`))
	forbidReq.Header.Set("Content-Type", "application/json")
	forbidRec := httptest.NewRecorder()
	roHandler.ServeHTTP(forbidRec, forbidReq)
	if forbidRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden when allow_write=false, got %d: %s", forbidRec.Code, forbidRec.Body.String())
	}

	// Dry-run compact IS allowed when allow_write=false, performs zero manifest PUTs.
	manifestPutsBeforeDry := manifestPuts.Load()
	dryReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:18080/_api/compact", strings.NewReader(`{"path":"/frag","dry_run":true,"recursive":true}`))
	dryReq.Header.Set("Content-Type", "application/json")
	dryRec := httptest.NewRecorder()
	roHandler.ServeHTTP(dryRec, dryReq)
	if dryRec.Code != http.StatusAccepted {
		t.Fatalf("POST /_api/compact dry_run = %d: %s", dryRec.Code, dryRec.Body.String())
	}

	pollCompact := func(h http.Handler) *CompactJobStatus {
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:18080/_api/compact", nil)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("GET /_api/compact = %d", rec.Code)
			}
			var st CompactJobStatus
			if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
				t.Fatal(err)
			}
			if !st.Running && st.ID != "" {
				return &st
			}
			time.Sleep(15 * time.Millisecond)
		}
		t.Fatal("timed out polling GET /_api/compact")
		return nil
	}

	dryJob := pollCompact(roHandler)
	if dryJob.Progress.Phase != "done" || dryJob.Result == nil || dryJob.Result.BlocksSaved <= 0 || manifestPuts.Load() != manifestPutsBeforeDry {
		t.Fatalf("unexpected read-only dry-run compact job: %+v putsDelta=%d", dryJob, manifestPuts.Load()-manifestPutsBeforeDry)
	}
	roMgr.Shutdown()

	// 4. Writable Manager: real compact of /frag + /_api/status summary + LocalServer decryption of compacted files.
	mgr := NewManager(LocalServerOptions{Profile: makeProfile(true)}, "127.0.0.1:18080")
	defer mgr.Shutdown()
	h := mgr.Handler()

	compReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:18080/_api/compact", strings.NewReader(`{"path":"/frag","recursive":true,"strategy":"hybrid"}`))
	compReq.Header.Set("Content-Type", "application/json")
	compRec := httptest.NewRecorder()
	h.ServeHTTP(compRec, compReq)
	if compRec.Code != http.StatusAccepted {
		t.Fatalf("POST /_api/compact live = %d: %s", compRec.Code, compRec.Body.String())
	}
	liveJob := pollCompact(h)
	if liveJob.Progress.Phase != "done" || liveJob.Result == nil || liveJob.Result.FilesCompacted != 4 || liveJob.Result.BlocksSaved < 3 {
		t.Fatalf("unexpected live compact job result: %+v", liveJob)
	}

	// Verify /_api/status exposes "compact" job summary
	stReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:18080/_api/status", nil)
	stRec := httptest.NewRecorder()
	h.ServeHTTP(stRec, stReq)
	if stRec.Code != http.StatusOK {
		t.Fatalf("GET /_api/status = %d", stRec.Code)
	}
	var stPayload struct {
		Compact *CompactJobStatus `json:"compact"`
	}
	if err := json.Unmarshal(stRec.Body.Bytes(), &stPayload); err != nil {
		t.Fatal(err)
	}
	if stPayload.Compact == nil || stPayload.Compact.Result == nil || stPayload.Compact.Result.FilesCompacted != 4 {
		t.Fatalf("expected compact summary in /_api/status, got %+v", stPayload.Compact)
	}

	// Verify compacted /frag/* files decrypt cleanly through LocalServer WebDAV handler
	for remotePath, want := range fragSamples {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:18080"+remotePath, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), want) {
			t.Fatalf("compacted WebDAV GET %s code=%d len=%d want=%d", remotePath, rec.Code, rec.Body.Len(), len(want))
		}
	}

	// 5. Upload 2 fragmented files into /canceldir/, purge cache, gate block GETs -> verify 409 Conflict & /_api/compact/cancel.
	for _, name := range []string{"c1.bin", "c2.bin"} {
		localPath := filepath.Join(tmp, name)
		_ = os.WriteFile(localPath, deterministicTestBytes(400, name[1]), 0o600)
		if _, err := UploadFile(context.Background(), uploadProf, UploadOptions{
			Vault:      "default",
			LocalPath:  localPath,
			RemotePath: "/canceldir/" + name,
			Method:     "AES",
			BlockSize:  blockSize,
		}); err != nil {
			t.Fatalf("UploadFile /canceldir/%s: %v", name, err)
		}
	}

	purgeReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:18080/_api/cache/purge", strings.NewReader(`{"target":"all"}`))
	purgeReq.Header.Set("Content-Type", "application/json")
	purgeRec := httptest.NewRecorder()
	h.ServeHTTP(purgeRec, purgeReq)
	if purgeRec.Code != http.StatusOK {
		t.Fatalf("POST /_api/cache/purge = %d", purgeRec.Code)
	}

	blockGateActive.Store(true)
	startCancelReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:18080/_api/compact", strings.NewReader(`{"path":"/canceldir","recursive":true}`))
	startCancelReq.Header.Set("Content-Type", "application/json")
	startCancelRec := httptest.NewRecorder()
	h.ServeHTTP(startCancelRec, startCancelReq)
	if startCancelRec.Code != http.StatusAccepted {
		t.Fatalf("POST /_api/compact /canceldir = %d: %s", startCancelRec.Code, startCancelRec.Body.String())
	}

	select {
	case <-blockStarted:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for gated block fetch during compact")
	}

	conflictReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:18080/_api/compact", strings.NewReader(`{"path":"/canceldir"}`))
	conflictReq.Header.Set("Content-Type", "application/json")
	conflictRec := httptest.NewRecorder()
	h.ServeHTTP(conflictRec, conflictReq)
	if conflictRec.Code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict when compact active, got %d: %s", conflictRec.Code, conflictRec.Body.String())
	}

	cancelReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:18080/_api/compact/cancel", strings.NewReader(`{}`))
	cancelReq.Header.Set("Content-Type", "application/json")
	cancelRec := httptest.NewRecorder()
	h.ServeHTTP(cancelRec, cancelReq)
	if cancelRec.Code != http.StatusOK {
		t.Fatalf("POST /_api/compact/cancel = %d: %s", cancelRec.Code, cancelRec.Body.String())
	}

	cancelledJob := pollCompact(h)
	if cancelledJob.Progress.Phase != "cancelled" {
		t.Fatalf("expected phase=cancelled after cancel, got %+v", cancelledJob)
	}
}

// Keep unused fs import referenced only if needed by future table tests.
var _ fs.FileMode

package client

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/aran-fs/aran-core/aran"
	"github.com/aran-fs/aran-core/protocol"
)

func TestWarmVaultSingleFileFolderDedupAndModes(t *testing.T) {
	var cdnGets, cdnHeads atomic.Int64
	var metaManifestGets atomic.Int64
	var mu sync.Mutex
	blocks := make(map[string][]byte)
	manifests := make(map[string][]byte)
	etags := make(map[string]string)
	includeCorrupt := false

	cdnSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := strings.ToUpper(strings.TrimPrefix(strings.TrimPrefix(r.URL.Path, "/meta/"), "/"))
		mu.Lock()
		blk, ok := blocks[h]
		mu.Unlock()
		if !ok {
			http.NotFound(w, r)
			return
		}
		if r.Method == http.MethodHead {
			cdnHeads.Add(1)
			w.Header().Set("Content-Length", itoa(len(blk)))
			w.WriteHeader(http.StatusOK)
			return
		}
		if r.Method == http.MethodGet {
			cdnGets.Add(1)
			_, _ = w.Write(blk)
			return
		}
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}))
	defer cdnSrv.Close()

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
		case r.Method == http.MethodPut && r.URL.Path == "/v1/vaults/default/manifests":
			p := r.URL.Query().Get("path")
			raw, _ := io.ReadAll(r.Body)
			mu.Lock()
			manifests[p] = raw
			etags[p] = "etag-" + filepath.Base(p)
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(TreeNode{Path: p, Name: filepath.Base(p), ETag: etags[p], UpdatedAt: time.Now().UTC()})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/vaults/default/manifests":
			metaManifestGets.Add(1)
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
			incManifest := r.URL.Query().Get("include_manifest") == "true" || r.URL.Query().Get("include_manifest") == "1"
			mu.Lock()
			var entries []TreeNode
			switch dir {
			case "/":
				entries = append(entries, TreeNode{Name: "folder", Path: "/folder", IsDir: true})
			case "/folder":
				if raw, ok := manifests["/folder/a.bin"]; ok {
					node := TreeNode{Name: "a.bin", Path: "/folder/a.bin", ETag: etags["/folder/a.bin"], ManifestBytes: len(raw)}
					if incManifest {
						node.Manifest = json.RawMessage(raw)
					}
					entries = append(entries, node)
				}
				entries = append(entries, TreeNode{Name: "sub", Path: "/folder/sub", IsDir: true})
				if includeCorrupt {
					entries = append(entries, TreeNode{
						Name:          "corrupt.Aran",
						Path:          "/folder/corrupt.Aran",
						ETag:          "etag-corrupt",
						Manifest:      json.RawMessage(`{"block_list":"not-an-array"}`),
						ManifestBytes: 29,
					})
				}
			case "/folder/sub":
				if raw, ok := manifests["/folder/sub/b.bin"]; ok {
					node := TreeNode{Name: "b.bin", Path: "/folder/sub/b.bin", ETag: etags["/folder/sub/b.bin"], ManifestBytes: len(raw)}
					if incManifest {
						node.Manifest = json.RawMessage(raw)
					}
					entries = append(entries, node)
				}
			}
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"entries": entries})
		default:
			http.NotFound(w, r)
		}
	}))
	defer metaSrv.Close()

	cfg := protocol.DefaultClientConfig(uuid.Nil)
	cfg.DirectBlockFetch = true
	cfg.P2PEnabled = false
	cfg.CacheDir = t.TempDir()
	prof := &Profile{
		ServerURL:  metaSrv.URL,
		Token:      "ms_live_warm",
		TenantSlug: "demo",
		Bundle: &ConfigBundle{
			Config: cfg,
			BlockSources: []BlockSourceInfo{
				{Name: "cdn", Kind: protocol.BlockSourceCDN, Endpoint: cdnSrv.URL},
			},
			ProxyFallback: false,
		},
	}

	tmp := t.TempDir()
	// Upload two identical-content files into /folder/a.bin and /folder/sub/b.bin
	// so recursive folder warm tests cross-file block deduplication.
	sharedPayload := bytes.Repeat([]byte("aran-warm-dedup-block-"), 120) // > 2KB across multiple 512B blocks
	localA := filepath.Join(tmp, "a.bin")
	localB := filepath.Join(tmp, "b.bin")
	if err := os.WriteFile(localA, sharedPayload, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(localB, sharedPayload, 0o600); err != nil {
		t.Fatal(err)
	}
	uploadCfg := *cfg
	uploadCfg.CacheDir = t.TempDir()
	uploadProf := *prof
	uploadProf.Bundle = &ConfigBundle{
		Config:        &uploadCfg,
		BlockSources:  prof.Bundle.BlockSources,
		ProxyFallback: false,
	}
	for _, tc := range []struct {
		src, dst string
	}{
		{localA, "/folder/a.bin"},
		{localB, "/folder/sub/b.bin"},
	} {
		if _, err := UploadFile(context.Background(), &uploadProf, UploadOptions{
			LocalPath:  tc.src,
			RemotePath: tc.dst,
			Method:     "AES-GCM-DET",
			BlockSize:  512,
		}); err != nil {
			t.Fatalf("UploadFile %s: %v", tc.dst, err)
		}
	}

	// 1. Single-file warm (local) then repeat warm (expects cache hit).
	res1, err := WarmVault(context.Background(), prof, WarmVaultOptions{
		Path: "/folder/a.bin",
		Mode: WarmModeLocal,
	})
	if err != nil {
		t.Fatalf("WarmVault single file: %v", err)
	}
	if res1.FilesTotal != 1 || res1.UniqueBlocks == 0 || res1.BlocksFetched != res1.UniqueBlocks || res1.BlocksCached != 0 || res1.BlocksFailed != 0 {
		t.Fatalf("unexpected first single-file result: %+v", res1)
	}
	resRepeat, err := WarmVault(context.Background(), prof, WarmVaultOptions{
		Path: "/folder/a.bin",
		Mode: WarmModeLocal,
	})
	if err != nil {
		t.Fatalf("WarmVault repeat single file: %v", err)
	}
	if resRepeat.BlocksCached != res1.UniqueBlocks || resRepeat.BlocksFetched != 0 {
		t.Fatalf("expected all blocks cached on repeat warm, got %+v", resRepeat)
	}

	// 2. Folder non-recursive with corrupt entry via LocalServer (checks inline manifest cache + resilience).
	profFresh := *prof
	cfgNonRec := *cfg
	cfgNonRec.CacheDir = t.TempDir()
	profFresh.Bundle = &ConfigBundle{
		Config:        &cfgNonRec,
		BlockSources:  prof.Bundle.BlockSources,
		ProxyFallback: false,
	}
	ls, err := NewLocalServer(LocalServerOptions{Profile: &profFresh})
	if err != nil {
		t.Fatalf("NewLocalServer: %v", err)
	}
	defer ls.Close()

	mu.Lock()
	includeCorrupt = true
	mu.Unlock()
	metaManifestGets.Store(0)
	cdnGets.Store(0)

	resNonRec, err := WarmVaultWithServer(context.Background(), ls, WarmVaultOptions{
		Path:      "/folder",
		Recursive: false,
		Mode:      WarmModeLocal,
	})
	if err != nil {
		t.Fatalf("WarmVaultWithServer non-recursive: %v", err)
	}
	if resNonRec.DirsScanned != 1 || resNonRec.FilesTotal != 2 || resNonRec.FilesFailed != 1 || resNonRec.BlocksFailed != 0 {
		t.Fatalf("unexpected non-recursive folder result with corrupt manifest: %+v", resNonRec)
	}
	// Verify inline manifest cache was populated during tree scan (loadManifestForVault hits cache with 0 GETs).
	if _, err := ls.loadManifestForVault(context.Background(), "default", &TreeNode{
		Path: "/folder/a.bin",
		ETag: etags["/folder/a.bin"],
	}); err != nil {
		t.Fatalf("loadManifestForVault cached hit: %v", err)
	}
	if metaManifestGets.Load() != 0 {
		t.Fatalf("expected 0 /manifests GETs when inline tree manifest cached, got %d", metaManifestGets.Load())
	}

	// 3. Recursive folder warm across a.bin + sub/b.bin checks cross-file block deduplication.
	mu.Lock()
	includeCorrupt = false
	mu.Unlock()
	resRec, err := WarmVaultWithServer(context.Background(), ls, WarmVaultOptions{
		Path:      "/folder",
		Recursive: true,
		Mode:      WarmModeLocal,
	})
	if err != nil {
		t.Fatalf("WarmVaultWithServer recursive: %v", err)
	}
	if resRec.DirsScanned != 2 || resRec.FilesTotal != 2 || resRec.FilesFailed != 0 {
		t.Fatalf("unexpected recursive folder scan counts: %+v", resRec)
	}
	if resRec.TotalEntries <= resRec.UniqueBlocks {
		t.Fatalf("expected cross-file block dedup (TotalEntries=%d > UniqueBlocks=%d)", resRec.TotalEntries, resRec.UniqueBlocks)
	}

	// 4. CDN-only mode issues HEADs and zero block GETs.
	profCDN := *prof
	cfgCDN := *cfg
	cfgCDN.CacheDir = "-"
	profCDN.Bundle = &ConfigBundle{
		Config:        &cfgCDN,
		BlockSources:  prof.Bundle.BlockSources,
		ProxyFallback: false,
	}
	cdnGets.Store(0)
	cdnHeads.Store(0)
	resCDN, err := WarmVault(context.Background(), &profCDN, WarmVaultOptions{
		Path:      "/folder",
		Recursive: true,
		Mode:      WarmModeCDN,
	})
	if err != nil {
		t.Fatalf("WarmVault CDN mode: %v", err)
	}
	if resCDN.BlocksHeaded != resRec.UniqueBlocks || resCDN.BlocksFetched != 0 || resCDN.BlocksCached != 0 {
		t.Fatalf("unexpected CDN mode stats: %+v", resCDN)
	}
	if cdnGets.Load() != 0 || cdnHeads.Load() != int64(resRec.UniqueBlocks) {
		t.Fatalf("expected 0 GETs and %d HEADs in CDN mode, got gets=%d heads=%d", resRec.UniqueBlocks, cdnGets.Load(), cdnHeads.Load())
	}

	// 5. Both mode fetches locally AND issues HEAD requests.
	profBoth := *prof
	cfgBoth := *cfg
	cfgBoth.CacheDir = t.TempDir()
	profBoth.Bundle = &ConfigBundle{
		Config:        &cfgBoth,
		BlockSources:  prof.Bundle.BlockSources,
		ProxyFallback: false,
	}
	cdnGets.Store(0)
	cdnHeads.Store(0)
	resBoth, err := WarmVault(context.Background(), &profBoth, WarmVaultOptions{
		Path:      "/folder",
		Recursive: true,
		Mode:      WarmModeBoth,
	})
	if err != nil {
		t.Fatalf("WarmVault Both mode: %v", err)
	}
	if resBoth.BlocksFetched != resRec.UniqueBlocks || resBoth.BlocksHeaded != resRec.UniqueBlocks {
		t.Fatalf("unexpected Both mode stats: %+v", resBoth)
	}
	if cdnGets.Load() == 0 || cdnHeads.Load() != int64(resRec.UniqueBlocks) {
		t.Fatalf("expected GETs>0 and %d HEADs in Both mode, got gets=%d heads=%d", resRec.UniqueBlocks, cdnGets.Load(), cdnHeads.Load())
	}
}

func TestWarmSourceLocalFileFolderAndAranURL(t *testing.T) {
	tmp := t.TempDir()
	srcPayload := bytes.Repeat([]byte("standalone-warm-source-"), 90)
	inFile := filepath.Join(tmp, "item.bin")
	if err := os.WriteFile(inFile, srcPayload, 0o600); err != nil {
		t.Fatal(err)
	}

	dirRoot := filepath.Join(tmp, "manifests")
	nestedDir := filepath.Join(dirRoot, "sub")
	poolDir := filepath.Join(tmp, "meta")
	if err := os.MkdirAll(nestedDir, 0o700); err != nil {
		t.Fatal(err)
	}
	oneAran := filepath.Join(dirRoot, "one.bin.Aran")
	twoAran := filepath.Join(nestedDir, "two.bin.Aran")
	if _, err := EncryptLocalFile(context.Background(), LocalEncryptOptions{
		InputPath:  inFile,
		OutputPath: oneAran,
		PoolDir:    poolDir,
		Method:     "AES-GCM-DET",
		BlockSize:  512,
		Password:   "warm-pass",
	}); err != nil {
		t.Fatalf("EncryptLocalFile one: %v", err)
	}
	// Duplicate manifest in subdirectory to test folder scan & dedup
	rawOne, err := os.ReadFile(oneAran)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(twoAran, rawOne, 0o600); err != nil {
		t.Fatal(err)
	}

	var tlsGets atomic.Int64
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/share/one.bin.Aran" {
			_, _ = w.Write(rawOne)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/meta/") {
			h := strings.ToUpper(strings.TrimPrefix(r.URL.Path, "/meta/"))
			blk, rErr := os.ReadFile(filepath.Join(poolDir, h))
			if rErr != nil {
				http.NotFound(w, r)
				return
			}
			tlsGets.Add(1)
			_, _ = w.Write(blk)
			return
		}
		http.NotFound(w, r)
	}))
	defer tlsSrv.Close()

	// 1. Local .Aran file
	resFile, err := WarmSource(context.Background(), WarmSourceOptions{
		Source:      oneAran,
		Mode:        WarmModeLocal,
		CDNEndpoint: tlsSrv.URL + "/meta",
		CacheDir:    filepath.Join(tmp, "cache-file"),
		HTTPClient:  tlsSrv.Client(),
	})
	if err != nil {
		t.Fatalf("WarmSource file: %v", err)
	}
	if resFile.FilesTotal != 1 || resFile.UniqueBlocks == 0 || resFile.BlocksFetched != resFile.UniqueBlocks || resFile.BlocksFailed != 0 {
		t.Fatalf("unexpected WarmSource single file result: %+v", resFile)
	}

	// 2. Local folder: non-recursive vs recursive
	resNonRec, err := WarmSource(context.Background(), WarmSourceOptions{
		Source:      dirRoot,
		Recursive:   false,
		Mode:        WarmModeLocal,
		CDNEndpoint: tlsSrv.URL + "/meta",
		CacheDir:    filepath.Join(tmp, "cache-dir-nonrec"),
		HTTPClient:  tlsSrv.Client(),
	})
	if err != nil {
		t.Fatalf("WarmSource dir non-recursive: %v", err)
	}
	if resNonRec.DirsScanned != 1 || resNonRec.FilesTotal != 1 || resNonRec.BlocksFetched != resFile.UniqueBlocks {
		t.Fatalf("unexpected non-recursive folder WarmSource: %+v", resNonRec)
	}

	resRec, err := WarmSource(context.Background(), WarmSourceOptions{
		Source:      dirRoot,
		Recursive:   true,
		Mode:        WarmModeLocal,
		CDNEndpoint: tlsSrv.URL + "/meta",
		CacheDir:    filepath.Join(tmp, "cache-dir-rec"),
		HTTPClient:  tlsSrv.Client(),
	})
	if err != nil {
		t.Fatalf("WarmSource dir recursive: %v", err)
	}
	if resRec.DirsScanned != 2 || resRec.FilesTotal != 2 || resRec.TotalEntries <= resRec.UniqueBlocks || resRec.UniqueBlocks != resFile.UniqueBlocks {
		t.Fatalf("unexpected recursive folder WarmSource: %+v", resRec)
	}

	// 3. aran:// link with sensitive query secrets must be redacted in Result.Target
	host := strings.TrimPrefix(tlsSrv.URL, "https://")
	tlsGets.Store(0)
	resAran, err := WarmSource(context.Background(), WarmSourceOptions{
		Source:     "aran://" + host + "/share/one.bin.Aran?key=supersecret&pass=pw123",
		Mode:       WarmModeLocal,
		CacheDir:   filepath.Join(tmp, "cache-aran"),
		HTTPClient: tlsSrv.Client(),
	})
	if err != nil {
		t.Fatalf("WarmSource aran://: %v", err)
	}
	if strings.Contains(resAran.Target, "supersecret") || strings.Contains(resAran.Target, "pw123") {
		t.Fatalf("expected WarmSource Target to redact query secrets, got %q", resAran.Target)
	}
	if resAran.FilesTotal != 1 || resAran.BlocksFetched != resFile.UniqueBlocks || tlsGets.Load() == 0 {
		t.Fatalf("unexpected WarmSource aran:// result: %+v gets=%d", resAran, tlsGets.Load())
	}
}

func TestManagerWarmAPIStatusConflictAndCancel(t *testing.T) {
	var mu sync.Mutex
	blocks := make(map[string][]byte)
	manifests := make(map[string][]byte)
	var gateActive atomic.Bool
	var startedOnce sync.Once
	blockStarted := make(chan struct{})
	blockRelease := make(chan struct{})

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
			if gateActive.Load() {
				startedOnce.Do(func() { close(blockStarted) })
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
			p := r.URL.Query().Get("path")
			raw, _ := io.ReadAll(r.Body)
			mu.Lock()
			manifests[p] = raw
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(TreeNode{Path: p, Name: filepath.Base(p), UpdatedAt: time.Now().UTC()})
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
			mu.Lock()
			var entries []TreeNode
			switch dir {
			case "/":
				entries = append(entries, TreeNode{Name: "warmdir", Path: "/warmdir", IsDir: true})
			case "/warmdir":
				if raw, ok := manifests["/warmdir/clip.bin"]; ok {
					entries = append(entries, TreeNode{Name: "clip.bin", Path: "/warmdir/clip.bin", Manifest: json.RawMessage(raw)})
				}
			}
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"entries": entries})
		default:
			http.NotFound(w, r)
		}
	}))
	defer metaSrv.Close()
	defer close(blockRelease)

	cfg := protocol.DefaultClientConfig(uuid.Nil)
	cfg.DirectBlockFetch = false
	cfg.P2PEnabled = false
	cfg.CacheDir = t.TempDir()
	prof := &Profile{
		ServerURL:  metaSrv.URL,
		Token:      "ms_live_mgr",
		TenantSlug: "demo",
		Bundle: &ConfigBundle{
			Config:        cfg,
			ProxyFallback: true,
		},
	}

	tmp := t.TempDir()
	srcFile := filepath.Join(tmp, "clip.bin")
	if err := os.WriteFile(srcFile, bytes.Repeat([]byte("mgr-warm-data-"), 80), 0o600); err != nil {
		t.Fatal(err)
	}
	uploadCfg := *cfg
	uploadCfg.CacheDir = t.TempDir()
	uploadProf := *prof
	uploadProf.Bundle = &ConfigBundle{
		Config:        &uploadCfg,
		ProxyFallback: true,
	}
	if _, err := UploadFile(context.Background(), &uploadProf, UploadOptions{
		LocalPath:  srcFile,
		RemotePath: "/warmdir/clip.bin",
		Method:     "AES",
		BlockSize:  512,
	}); err != nil {
		t.Fatalf("UploadFile: %v", err)
	}

	mgr := NewManager(LocalServerOptions{Profile: prof}, "127.0.0.1:18080")
	defer mgr.Shutdown()
	h := mgr.Handler()

	// 1. Start background warm job -> 202 Accepted, wait until finished and check /_api/status
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:18080/_api/warm", strings.NewReader(`{"path":"/warmdir","mode":"local","recursive":true}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("POST /_api/warm = %d: %s", rec.Code, rec.Body.String())
	}

	deadline := time.Now().Add(5 * time.Second)
	var finalWarm *WarmJobStatus
	for time.Now().Before(deadline) {
		rGet := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:18080/_api/warm", nil)
		wGet := httptest.NewRecorder()
		h.ServeHTTP(wGet, rGet)
		if wGet.Code != http.StatusOK {
			t.Fatalf("GET /_api/warm = %d", wGet.Code)
		}
		var st WarmJobStatus
		if err := json.Unmarshal(wGet.Body.Bytes(), &st); err != nil {
			t.Fatal(err)
		}
		if !st.Running {
			finalWarm = &st
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if finalWarm == nil || finalWarm.Result == nil || finalWarm.Result.BlocksFetched == 0 || finalWarm.Progress.Phase != "done" {
		t.Fatalf("unexpected completed warm job status: %+v", finalWarm)
	}

	// Verify /_api/status includes "warm"
	rStatus := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:18080/_api/status", nil)
	wStatus := httptest.NewRecorder()
	h.ServeHTTP(wStatus, rStatus)
	if wStatus.Code != http.StatusOK {
		t.Fatalf("GET /_api/status = %d", wStatus.Code)
	}
	var stPayload struct {
		Warm *WarmJobStatus `json:"warm"`
	}
	if err := json.Unmarshal(wStatus.Body.Bytes(), &stPayload); err != nil {
		t.Fatal(err)
	}
	if stPayload.Warm == nil || stPayload.Warm.Result == nil || stPayload.Warm.Result.FilesTotal != 1 {
		t.Fatalf("expected warm summary in /_api/status, got %+v", stPayload.Warm)
	}

	// 2. Purge cache & stall block download to test 409 Conflict and POST /_api/warm/cancel
	reqPurge := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:18080/_api/cache/purge", strings.NewReader(`{"target":"all"}`))
	reqPurge.Header.Set("Content-Type", "application/json")
	recPurge := httptest.NewRecorder()
	h.ServeHTTP(recPurge, reqPurge)
	if recPurge.Code != http.StatusOK {
		t.Fatalf("POST /_api/cache/purge = %d: %s", recPurge.Code, recPurge.Body.String())
	}
	gateActive.Store(true)

	req2 := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:18080/_api/warm", strings.NewReader(`{"path":"/warmdir","mode":"local","recursive":true}`))
	req2.Header.Set("Content-Type", "application/json")
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusAccepted {
		t.Fatalf("second POST /_api/warm = %d: %s", rec2.Code, rec2.Body.String())
	}

	select {
	case <-blockStarted:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for warm job to hit block download gate")
	}

	// Concurrent POST /_api/warm while running must return 409 Conflict
	reqConflict := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:18080/_api/warm", strings.NewReader(`{"path":"/warmdir","mode":"local"}`))
	reqConflict.Header.Set("Content-Type", "application/json")
	recConflict := httptest.NewRecorder()
	h.ServeHTTP(recConflict, reqConflict)
	if recConflict.Code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict when warm already active, got %d: %s", recConflict.Code, recConflict.Body.String())
	}

	// Cancel running warm job via POST /_api/warm/cancel
	reqCancel := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:18080/_api/warm/cancel", strings.NewReader(`{}`))
	reqCancel.Header.Set("Content-Type", "application/json")
	recCancel := httptest.NewRecorder()
	h.ServeHTTP(recCancel, reqCancel)
	if recCancel.Code != http.StatusOK {
		t.Fatalf("POST /_api/warm/cancel = %d: %s", recCancel.Code, recCancel.Body.String())
	}

	deadline = time.Now().Add(5 * time.Second)
	var cancelledSt *WarmJobStatus
	for time.Now().Before(deadline) {
		rGet := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:18080/_api/warm", nil)
		wGet := httptest.NewRecorder()
		h.ServeHTTP(wGet, rGet)
		var st WarmJobStatus
		if err := json.Unmarshal(wGet.Body.Bytes(), &st); err == nil && !st.Running {
			cancelledSt = &st
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if cancelledSt == nil || cancelledSt.Progress.Phase != "cancelled" {
		t.Fatalf("expected cancelled warm job phase, got %+v", cancelledSt)
	}
}

func itoa(n int) string {
	return string(bytes.TrimSpace(func() []byte {
		b, _ := json.Marshal(n)
		return b
	}()))
}

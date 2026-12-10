package client

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/aran-fs/aran-core/aran"
	arancache "github.com/aran-fs/aran-core/cache"
	"github.com/aran-fs/aran-core/protocol"
)

func TestComputeBestEffortTargetBytes(t *testing.T) {
	// Fixed byte cap: 80% of 100 MiB = 80 MiB.
	budget, target := ComputeBestEffortTargetBytes(arancache.CacheStats{
		DiskMaxBytes: 100 << 20,
		DiskBytes:    10 << 20,
	}, 80)
	if budget != 100<<20 || target != 80<<20 {
		t.Fatalf("fixed cap got budget=%d target=%d, want %d / %d", budget, target, 100<<20, 80<<20)
	}

	// Dynamic percentage cap: volume=100GB, used=60GB, DiskMaxPercent=80% -> headroom=20GB, diskBytes=5GB => budget=25GB, 80% target=20GB.
	const gb = int64(1 << 30)
	budget, target = ComputeBestEffortTargetBytes(arancache.CacheStats{
		DiskMaxPercent:       80,
		DiskVolumeTotalBytes: 100 * gb,
		DiskVolumeUsedBytes:  60 * gb,
		DiskBytes:            5 * gb,
	}, 80)
	if budget != 25*gb || target != 20*gb {
		t.Fatalf("dynamic cap got budget=%d target=%d, want %d / %d", budget, target, 25*gb, 20*gb)
	}

	// Target percent clamped at 95%.
	budget, target = ComputeBestEffortTargetBytes(arancache.CacheStats{
		DiskMaxBytes: 1000,
	}, 120)
	if budget != 1000 || target != 950 {
		t.Fatalf("clamped cap got budget=%d target=%d, want 1000 / 950", budget, target)
	}
}

type bestEffortTestEnv struct {
	metaSrv     *httptest.Server
	blockSrv    *httptest.Server
	profile     *Profile
	fileHashes  map[string][]string // path -> [block0, block1, block2]
	fetchOrder  []string
	fetchOrderM sync.Mutex
}

func newBestEffortTestEnv(t *testing.T, blockSize int) *bestEffortTestEnv {
	t.Helper()
	env := &bestEffortTestEnv{
		fileHashes: make(map[string][]string),
	}
	blocks := make(map[string][]byte)
	manifests := make(map[string][]byte)
	var tree []TreeNode

	fileNames := []string{"/alpha.bin", "/beta.bin", "/gamma.bin"}
	for fi, fp := range fileNames {
		var hashes []string
		var entries []aran.BlockEntry
		for bi := 0; bi < 3; bi++ {
			payload := bytes.Repeat([]byte{byte('A' + fi*3 + bi)}, blockSize)
			h := aran.BlockHash(payload)
			blocks[h] = payload
			hashes = append(hashes, h)
			entries = append(entries, aran.BlockEntry{Hash: h, DataSize: len(payload)})
		}
		_, raw, err := aran.BuildManifest(entries, blockSize, "NONE", int64(blockSize*3), "", nil)
		if err != nil {
			t.Fatalf("BuildManifest: %v", err)
		}
		manifests[fp] = raw
		env.fileHashes[fp] = hashes
		tree = append(tree, TreeNode{
			Path:      fp,
			Name:      path.Base(fp),
			IsDir:     false,
			SizeBytes: int64(blockSize * 3),
			ETag:      fmt.Sprintf("etag-%d", fi),
			Manifest:  json.RawMessage(raw),
			UpdatedAt: time.Now().UTC(),
		})
	}

	env.blockSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := strings.ToUpper(strings.TrimPrefix(strings.TrimPrefix(r.URL.Path, "/meta/"), "/v1/blocks/"))
		data, ok := blocks[h]
		if !ok {
			http.NotFound(w, r)
			return
		}
		env.fetchOrderM.Lock()
		env.fetchOrder = append(env.fetchOrder, h)
		env.fetchOrderM.Unlock()
		_, _ = w.Write(data)
	}))
	t.Cleanup(env.blockSrv.Close)

	env.metaSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/vaults/default/tree":
			if r.URL.Query().Get("path") == "/" {
				_ = json.NewEncoder(w).Encode(map[string]any{"entries": tree})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"entries": []TreeNode{}})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/vaults/default/manifests":
			raw, ok := manifests[r.URL.Query().Get("path")]
			if !ok {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write(raw)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(env.metaSrv.Close)

	tid := uuid.New()
	env.profile = &Profile{
		ServerURL:  env.metaSrv.URL,
		Email:      "cache@example.com",
		TenantSlug: "cache-tenant",
		Token:      "tok-test",
		Bundle: &ConfigBundle{
			Tenant: &protocol.Tenant{ID: tid, Slug: "cache-tenant", Name: "Cache"},
			Config: &protocol.ClientConfig{
				Version:          1,
				DefaultVault:     "default",
				WebDAVMode:       "both",
				CacheMemBytes:    "1MB",
				CacheDiskBytes:   fmt.Sprintf("%dB", blockSize*5), // 5 blocks capacity => 80% target = 4 blocks
				DirectBlockFetch: true,
				AllowWrite:       true,
			},
			Vaults: []VaultInfo{{Slug: "default", Name: "Default"}},
			BlockSources: []BlockSourceInfo{{
				Name:          "mock-block",
				Kind:          protocol.BlockSourceBlockServer,
				Endpoint:      env.blockSrv.URL,
				UsePublicMeta: true,
				Priority:      1,
			}},
		},
	}
	return env
}

func (e *bestEffortTestEnv) resetOrder() {
	e.fetchOrderM.Lock()
	e.fetchOrder = nil
	e.fetchOrderM.Unlock()
}

func (e *bestEffortTestEnv) orderSnapshot() []string {
	e.fetchOrderM.Lock()
	defer e.fetchOrderM.Unlock()
	cp := make([]string, len(e.fetchOrder))
	copy(cp, e.fetchOrder)
	return cp
}

func TestBestEffortCacheStrategies(t *testing.T) {
	const blockSize = 4096
	env := newBestEffortTestEnv(t, blockSize)

	// 1. Head-first strategy: with 5-block cap and 80% target (=4 blocks),
	//    the first 3 fetches MUST be Block 0 of alpha, beta, gamma before any Block 1!
	t.Run("head_first", func(t *testing.T) {
		env.resetOrder()
		cacheDir := t.TempDir()
		ls, err := NewLocalServer(LocalServerOptions{
			Profile:   env.profile,
			CacheDir:  cacheDir,
			CacheDisk: fmt.Sprintf("%dB", blockSize*5),
		})
		if err != nil {
			t.Fatalf("NewLocalServer: %v", err)
		}
		defer ls.Close()

		cfg := BestEffortCacheConfig{
			Enabled:       false,
			TargetPercent: 80,
			Strategy:      BestEffortStrategyHead,
			HeadBlocks:    1,
			Concurrency:   1, // deterministic ordering
		}
		st, err := ls.RunBestEffortFillSync(context.Background(), &cfg)
		if err != nil {
			t.Fatalf("RunBestEffortFillSync(head): %v", err)
		}
		if st.Phase != "done" {
			t.Fatalf("phase=%s, want done", st.Phase)
		}
		if st.BlocksFetched != 4 {
			t.Fatalf("expected 4 blocks fetched (80%% of 5), got %d (current=%d target=%d)", st.BlocksFetched, st.CurrentBytes, st.TargetBytes)
		}
		order := env.orderSnapshot()
		if len(order) < 4 {
			t.Fatalf("expected >=4 fetches, got %d", len(order))
		}
		headSet := map[string]bool{
			env.fileHashes["/alpha.bin"][0]: true,
			env.fileHashes["/beta.bin"][0]:  true,
			env.fileHashes["/gamma.bin"][0]: true,
		}
		for i := 0; i < 3; i++ {
			if !headSet[order[i]] {
				t.Fatalf("fetch #%d (%s) was not a head block (block 0); order=%v", i, order[i], order)
			}
		}
	})

	// 2. Usage-first strategy: gamma accessed 10x, beta accessed 2x, alpha 0x.
	//    With 4-block target, gamma's 3 blocks MUST be cached first, followed by beta[0].
	t.Run("usage_first", func(t *testing.T) {
		env.resetOrder()
		cacheDir := t.TempDir()
		ls, err := NewLocalServer(LocalServerOptions{
			Profile:   env.profile,
			CacheDir:  cacheDir,
			CacheDisk: fmt.Sprintf("%dB", blockSize*5),
		})
		if err != nil {
			t.Fatalf("NewLocalServer: %v", err)
		}
		defer ls.Close()

		for i := 0; i < 10; i++ {
			ls.usageTracker.RecordAccess("default", "/gamma.bin")
		}
		for i := 0; i < 2; i++ {
			ls.usageTracker.RecordAccess("default", "/beta.bin")
		}

		cfg := BestEffortCacheConfig{
			TargetPercent: 80,
			Strategy:      BestEffortStrategyUsage,
			Concurrency:   1,
		}
		st, err := ls.RunBestEffortFillSync(context.Background(), &cfg)
		if err != nil {
			t.Fatalf("RunBestEffortFillSync(usage): %v", err)
		}
		if st.BlocksFetched != 4 {
			t.Fatalf("expected 4 blocks fetched, got %d", st.BlocksFetched)
		}
		order := env.orderSnapshot()
		want := []string{
			env.fileHashes["/gamma.bin"][0],
			env.fileHashes["/gamma.bin"][1],
			env.fileHashes["/gamma.bin"][2],
			env.fileHashes["/beta.bin"][0],
		}
		for i := range want {
			if order[i] != want[i] {
				t.Fatalf("usage fetch #%d = %s, want %s (full=%v)", i, order[i], want[i], order)
			}
		}
	})

	// 3. Random strategy: fills to target (60% of 5 blocks = 3 blocks) and stops cleanly.
	t.Run("random_target", func(t *testing.T) {
		env.resetOrder()
		cacheDir := t.TempDir()
		ls, err := NewLocalServer(LocalServerOptions{
			Profile:   env.profile,
			CacheDir:  cacheDir,
			CacheDisk: fmt.Sprintf("%dB", blockSize*5),
		})
		if err != nil {
			t.Fatalf("NewLocalServer: %v", err)
		}
		defer ls.Close()

		cfg := BestEffortCacheConfig{
			TargetPercent: 60,
			Strategy:      BestEffortStrategyRandom,
			Concurrency:   2,
		}
		st, err := ls.RunBestEffortFillSync(context.Background(), &cfg)
		if err != nil {
			t.Fatalf("RunBestEffortFillSync(random): %v", err)
		}
		if st.CurrentBytes < st.TargetBytes {
			t.Fatalf("expected current_bytes (%d) >= target_bytes (%d)", st.CurrentBytes, st.TargetBytes)
		}
		if st.CurrentBytes > st.BudgetBytes {
			t.Fatalf("current_bytes (%d) exceeded budget (%d)", st.CurrentBytes, st.BudgetBytes)
		}
	})

	// 4. RAM-only hit after disk purge must be restored to disk instead of falsely skipped.
	t.Run("ram_hit_persisted_to_disk", func(t *testing.T) {
		env.resetOrder()
		cacheDir := t.TempDir()
		ls, err := NewLocalServer(LocalServerOptions{
			Profile:   env.profile,
			CacheDir:  cacheDir,
			CacheDisk: fmt.Sprintf("%dB", blockSize*5),
		})
		if err != nil {
			t.Fatalf("NewLocalServer: %v", err)
		}
		defer ls.Close()

		// Prime RAM + disk with alpha[0], then purge disk only so alpha[0] exists only in RAM.
		if _, err := ls.fetcher.FetchBlock(context.Background(), env.fileHashes["/alpha.bin"][0]); err != nil {
			t.Fatalf("prime FetchBlock: %v", err)
		}
		ls.cache.Purge("disk")
		if ls.cache.Stats().DiskBytes != 0 {
			t.Fatalf("expected disk cache empty after disk purge")
		}

		cfg := BestEffortCacheConfig{
			TargetPercent: 80,
			Strategy:      BestEffortStrategyHead,
			HeadBlocks:    1,
			Concurrency:   1,
		}
		st, err := ls.RunBestEffortFillSync(context.Background(), &cfg)
		if err != nil {
			t.Fatalf("RunBestEffortFillSync: %v", err)
		}
		if st.CurrentBytes < st.TargetBytes {
			t.Fatalf("expected disk restored to >= target (%d), got %d", st.TargetBytes, st.CurrentBytes)
		}
	})
}

func TestManagerBestEffortAndAutonomyAPI(t *testing.T) {
	const blockSize = 4096
	env := newBestEffortTestEnv(t, blockSize)
	profilePath := t.TempDir() + "/profile.json"
	if err := SaveProfile(profilePath, env.profile); err != nil {
		t.Fatalf("SaveProfile: %v", err)
	}

	mgr := NewManager(LocalServerOptions{
		Profile:     env.profile,
		ProfilePath: profilePath,
		CacheDir:    t.TempDir(),
		CacheDisk:   fmt.Sprintf("%dB", blockSize*5),
	}, "127.0.0.1:0")
	defer mgr.Shutdown()

	srv := httptest.NewServer(mgr.Handler())
	defer srv.Close()

	// Update best-effort config via PUT /_api/cache/best-effort
	req, _ := http.NewRequest(http.MethodPut, srv.URL+"/_api/cache/best-effort",
		strings.NewReader(`{"enabled":false,"target_percent":75,"strategy":"usage","head_blocks":2,"interval_minutes":15,"concurrency":2}`))
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("PUT best-effort: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT best-effort status=%d", resp.StatusCode)
	}
	var beSt BestEffortCacheStatus
	if err := json.NewDecoder(resp.Body).Decode(&beSt); err != nil {
		t.Fatalf("decode best-effort: %v", err)
	}
	if beSt.Config.TargetPercent != 75 || beSt.Config.Strategy != BestEffortStrategyUsage || beSt.Config.HeadBlocks != 2 {
		t.Fatalf("unexpected best-effort config: %+v", beSt.Config)
	}

	// Enable regional autonomy with custom store_dir + heal_interval_secs, then update an unrelated field
	// without specifying store_dir/heal_interval_secs and verify both are preserved!
	customStore := t.TempDir()
	req2, _ := http.NewRequest(http.MethodPut, srv.URL+"/_api/autonomy",
		strings.NewReader(fmt.Sprintf(`{"enabled":true,"generate_region_id":true,"replicas":2,"listen_addr":"127.0.0.1:0","beacon_port":-1,"store_dir":%q,"heal_interval_secs":123}`, customStore)))
	req2.Header.Set("Content-Type", "application/json")
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatalf("PUT autonomy: %v", err)
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("PUT autonomy status=%d", resp2.StatusCode)
	}
	var autoSt AutonomyStatus
	if err := json.NewDecoder(resp2.Body).Decode(&autoSt); err != nil {
		t.Fatalf("decode autonomy: %v", err)
	}
	if !autoSt.Enabled || !autoSt.Running || !strings.HasPrefix(autoSt.RegionID, "reg-") || autoSt.Replicas != 2 || autoSt.StoreDir != customStore {
		t.Fatalf("unexpected autonomy status: %+v", autoSt)
	}

	// Partial update omitting store_dir and heal_interval_secs must preserve them!
	req2b, _ := http.NewRequest(http.MethodPut, srv.URL+"/_api/autonomy",
		strings.NewReader(`{"replicas":3}`))
	req2b.Header.Set("Content-Type", "application/json")
	resp2b, err := http.DefaultClient.Do(req2b)
	if err != nil {
		t.Fatalf("PUT autonomy partial: %v", err)
	}
	defer resp2b.Body.Close()
	if resp2b.StatusCode != http.StatusOK {
		t.Fatalf("PUT autonomy partial status=%d", resp2b.StatusCode)
	}
	var autoSt2 AutonomyStatus
	if err := json.NewDecoder(resp2b.Body).Decode(&autoSt2); err != nil {
		t.Fatalf("decode autonomy partial: %v", err)
	}
	if autoSt2.Replicas != 3 || autoSt2.StoreDir != customStore || autoSt2.Config.HealIntervalSecs != 123 {
		t.Fatalf("partial PUT clobbered custom settings: got replicas=%d store_dir=%q heal=%d",
			autoSt2.Replicas, autoSt2.StoreDir, autoSt2.Config.HealIntervalSecs)
	}

	// Verify /_api/status exposes both best_effort_cache and autonomy
	resp3, err := http.Get(srv.URL + "/_api/status")
	if err != nil {
		t.Fatalf("GET status: %v", err)
	}
	defer resp3.Body.Close()
	var full map[string]any
	if err := json.NewDecoder(resp3.Body).Decode(&full); err != nil {
		t.Fatalf("decode status: %v", err)
	}
	if _, ok := full["best_effort_cache"]; !ok {
		t.Fatalf("missing best_effort_cache in /_api/status")
	}
	if _, ok := full["autonomy"]; !ok {
		t.Fatalf("missing autonomy in /_api/status")
	}
}

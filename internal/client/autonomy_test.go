package client

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/aran-fs/aran-core/aran"
	arancache "github.com/aran-fs/aran-core/cache"
	"github.com/aran-fs/aran-core/protocol"
)

func TestResolveAutonomyIdentity(t *testing.T) {
	tidA := uuid.New()
	tidB := uuid.New()
	profA1 := &Profile{
		ServerURL: "https://meta.example.com/",
		Bundle: &ConfigBundle{
			Tenant: &protocol.Tenant{ID: tidA, Slug: "alice"},
			Vaults: []VaultInfo{{Slug: "default", DefaultKey: "alice-vault-secret-key"}},
		},
	}
	profA2 := &Profile{
		ServerURL: "https://META.EXAMPLE.COM",
		Bundle: &ConfigBundle{
			Tenant: &protocol.Tenant{ID: tidA, Slug: "alice"},
			Vaults: []VaultInfo{{Slug: "default", DefaultKey: "alice-vault-secret-key"}},
		},
	}
	profB := &Profile{
		ServerURL: "https://meta.example.com",
		Bundle: &ConfigBundle{
			Tenant: &protocol.Tenant{ID: tidB, Slug: "bob"},
			Vaults: []VaultInfo{{Slug: "default", DefaultKey: "bob-vault-secret-key"}},
		},
	}
	profNoSecret := &Profile{
		ServerURL: "https://meta.example.com",
		Bundle:    &ConfigBundle{Tenant: &protocol.Tenant{ID: tidA, Slug: "alice"}},
	}
	// Account mode without any vault key or explicit cluster secret MUST fail closed.
	if _, _, err := ResolveAutonomyIdentity(profNoSecret, AutonomyConfig{IdentityMode: AutonomyIdentityAccount}); err == nil {
		t.Fatalf("expected account mode without vault key or cluster secret to fail closed")
	}

	// Account mode: same account on different clients produces identical group & auth secret.
	g1, s1, err := ResolveAutonomyIdentity(profA1, AutonomyConfig{IdentityMode: AutonomyIdentityAccount})
	if err != nil {
		t.Fatalf("ResolveAutonomyIdentity(A1): %v", err)
	}
	g2, s2, err := ResolveAutonomyIdentity(profA2, AutonomyConfig{IdentityMode: AutonomyIdentityAccount})
	if err != nil {
		t.Fatalf("ResolveAutonomyIdentity(A2): %v", err)
	}
	if g1 != g2 || s1 != s2 || !strings.HasPrefix(g1, "aran-acct-") {
		t.Fatalf("same account identity mismatch: (%s,%s) vs (%s,%s)", g1, s1, g2, s2)
	}

	// Different account produces distinct group & secret.
	gB, sB, err := ResolveAutonomyIdentity(profB, AutonomyConfig{IdentityMode: AutonomyIdentityAccount})
	if err != nil {
		t.Fatalf("ResolveAutonomyIdentity(B): %v", err)
	}
	if g1 == gB || s1 == sB {
		t.Fatalf("different accounts collided: %s == %s", g1, gB)
	}

	// Region ID mode (custom & generated):
	rid := GenerateRandomRegionID()
	if !strings.HasPrefix(rid, "reg-") || len(rid) < 12 {
		t.Fatalf("unexpected generated region ID: %q", rid)
	}
	gr1, sr1, err := ResolveAutonomyIdentity(nil, AutonomyConfig{IdentityMode: AutonomyIdentityRegionID, RegionID: rid})
	if err != nil {
		t.Fatalf("ResolveAutonomyIdentity(region): %v", err)
	}
	gr2, sr2, err := ResolveAutonomyIdentity(profB, AutonomyConfig{IdentityMode: AutonomyIdentityRegionID, RegionID: rid})
	if err != nil {
		t.Fatalf("ResolveAutonomyIdentity(region2): %v", err)
	}
	if gr1 != gr2 || sr1 != sr2 || !strings.HasPrefix(gr1, "aran-reg-") {
		t.Fatalf("same region_id should match across profiles: (%s,%s) vs (%s,%s)", gr1, sr1, gr2, sr2)
	}
}

func startAutonomyCluster(
	t *testing.T,
	prof *Profile,
	baseCfg AutonomyConfig,
	count int,
	blockServerURL string,
) []*CachingBlockFetcher {
	t.Helper()

	// Phase 1: Start all nodes on ephemeral localhost ports with no static peers yet.
	fetchers := make([]*CachingBlockFetcher, count)
	storeDirs := make([]string, count)
	addrs := make([]string, count)

	api := NewAPIClient(blockServerURL, "tok-test")
	bundle := &ConfigBundle{
		Tenant: prof.Bundle.Tenant,
		Config: &protocol.ClientConfig{
			Version:          1,
			DefaultVault:     "default",
			DirectBlockFetch: true,
			AllowWrite:       true,
			P2PEnabled:       false,
		},
		BlockSources: []BlockSourceInfo{{
			Name:        "forbidden-blockserver",
			Kind:        protocol.BlockSourceBlockServer,
			Endpoint:    blockServerURL,
			AllowUpload: true,
			Priority:    1,
		}},
	}

	for i := 0; i < count; i++ {
		cacheDir := t.TempDir()
		storeDirs[i] = t.TempDir()
		c := arancache.NewTieredCache(2<<20, cacheDir, 16<<20)
		f := NewCachingBlockFetcher(api, c, "", bundle)
		cfg := baseCfg
		cfg.Enabled = true
		cfg.ListenAddr = "127.0.0.1:0"
		cfg.BeaconPort = -1 // deterministic test (no LAN multicast cross-talk)
		cfg.StoreDir = storeDirs[i]
		cfg.StaticPeers = nil
		if err := f.ReconcileAutonomy(prof, cfg, cacheDir); err != nil {
			t.Fatalf("node %d ReconcileAutonomy: %v", i, err)
		}
		addrs[i] = f.AutonomyStatus().ListenAddr
		fetchers[i] = f
		t.Cleanup(f.Close)
	}

	// Phase 2: Wire full mesh static peers on each running node directly and trigger immediate probe.
	for i := 0; i < count; i++ {
		var peers []string
		for j := 0; j < count; j++ {
			if i != j {
				peers = append(peers, addrs[j])
			}
		}
		node := fetchers[i].AutonomyNode()
		node.SetStaticPeers(peers)
		node.probeStaticPeers(context.Background())
	}

	// Verify all nodes see count-1 peers.
	for i := 0; i < count; i++ {
		st := fetchers[i].AutonomyStatus()
		if st.OnlinePeers != count-1 {
			t.Fatalf("node %d expected %d online peers, got %d", i, count-1, st.OnlinePeers)
		}
	}
	return fetchers
}

func TestAutonomyThreeNodeReplicasAndNoBlockServerUpload(t *testing.T) {
	var blockServerHits atomic.Int64
	forbiddenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		blockServerHits.Add(1)
		http.Error(w, "BlockServer must NOT be contacted during regional autonomy", http.StatusForbidden)
	}))
	defer forbiddenSrv.Close()

	prof := &Profile{
		ServerURL: "https://meta.autonomy.test",
		Bundle: &ConfigBundle{
			Tenant: &protocol.Tenant{ID: uuid.New(), Slug: "team-alpha"},
			Vaults: []VaultInfo{{Slug: "default", DefaultKey: "team-alpha-vault-key"}},
		},
	}

	// Case 1: Account identity + 双备份 (Replicas = 2) across 3 clients
	t.Run("account_mode_2_replicas", func(t *testing.T) {
		blockServerHits.Store(0)
		nodes := startAutonomyCluster(t, prof, AutonomyConfig{
			IdentityMode:        AutonomyIdentityAccount,
			Replicas:            2,
			StrictReplicas:      true,
			AllowRemoteFallback: false,
			HealIntervalSecs:    600,
		}, 3, forbiddenSrv.URL)

		ctx := context.Background()
		var hashes []string
		for i := 0; i < 6; i++ {
			data := bytes.Repeat([]byte(fmt.Sprintf("block-2x-%d-", i)), 512)
			h, err := nodes[0].UploadBlock(ctx, data)
			if err != nil {
				t.Fatalf("UploadBlock #%d failed: %v", i, err)
			}
			hashes = append(hashes, h)

			// Verify exact replica count across the 3 nodes' persistent AutonomyStores == 2.
			copies := 0
			for _, n := range nodes {
				if n.AutonomyNode().Store().Has(h) {
					copies++
				}
			}
			if copies != 2 {
				t.Fatalf("block %s expected 2 replicas across 3 nodes, got %d", h, copies)
			}
		}

		// Verify CheckBlocks reports all 6 blocks owned (meeting 2x replica policy).
		owned, err := nodes[0].CheckBlocks(ctx, hashes)
		if err != nil {
			t.Fatalf("CheckBlocks: %v", err)
		}
		for _, h := range hashes {
			if !owned[h] {
				t.Fatalf("expected CheckBlocks owned[%s]=true", h)
			}
		}

		// Find a node that does NOT hold hashes[0] locally, and verify P2P FetchBlock retrieves it cleanly!
		var reader *CachingBlockFetcher
		for _, n := range nodes {
			if !n.AutonomyNode().Store().Has(hashes[0]) {
				reader = n
				break
			}
		}
		if reader == nil {
			t.Fatalf("expected at least 1 node without %s in 2-of-3 mode", hashes[0])
		}
		got, err := reader.FetchBlock(ctx, hashes[0])
		if err != nil {
			t.Fatalf("peer FetchBlock failed: %v", err)
		}
		if aran.BlockHash(got) != hashes[0] {
			t.Fatalf("fetched block hash mismatch: got %s want %s", aran.BlockHash(got), hashes[0])
		}
		if reader.AutonomyStatus().FetchedFromPeers < 1 {
			t.Fatalf("expected FetchedFromPeers >= 1, got %d", reader.AutonomyStatus().FetchedFromPeers)
		}
		if blockServerHits.Load() != 0 {
			t.Fatalf("BlockServer was contacted %d times; expected 0 in regional autonomy mode!", blockServerHits.Load())
		}
	})

	// Case 2: Region ID identity (random ID) + 三备份 (Replicas = 3) across 3 clients
	t.Run("region_id_3_replicas", func(t *testing.T) {
		blockServerHits.Store(0)
		rid := GenerateRandomRegionID()
		nodes := startAutonomyCluster(t, prof, AutonomyConfig{
			IdentityMode:        AutonomyIdentityRegionID,
			RegionID:            rid,
			Replicas:            3,
			StrictReplicas:      true,
			AllowRemoteFallback: false,
			HealIntervalSecs:    600,
		}, 3, forbiddenSrv.URL)

		ctx := context.Background()
		for i := 0; i < 4; i++ {
			data := bytes.Repeat([]byte(fmt.Sprintf("block-3x-%d-", i)), 512)
			h, err := nodes[1].UploadBlock(ctx, data)
			if err != nil {
				t.Fatalf("UploadBlock 3x #%d failed: %v", i, err)
			}
			for ni, n := range nodes {
				if !n.AutonomyNode().Store().Has(h) {
					t.Fatalf("node %d missing block %s in 3-replica mode", ni, h)
				}
			}
		}
		if blockServerHits.Load() != 0 {
			t.Fatalf("BlockServer was contacted %d times; expected 0!", blockServerHits.Load())
		}
	})
}

func TestAutonomyStrictReplicasAndAutoHeal(t *testing.T) {
	rid := GenerateRandomRegionID()
	prof := &Profile{
		ServerURL: "https://meta.autonomy.test",
		Bundle:    &ConfigBundle{Tenant: &protocol.Tenant{ID: uuid.New(), Slug: "heal-test"}},
	}

	// 1. StrictReplicas=true with 0 online peers must reject writes when Replicas=2.
	nodeStrict, err := NewAutonomyPeerNode(prof, AutonomyConfig{
		Enabled:          true,
		IdentityMode:     AutonomyIdentityRegionID,
		RegionID:         rid,
		Replicas:         2,
		StrictReplicas:   true,
		ListenAddr:       "127.0.0.1:0",
		BeaconPort:       -1,
		StoreDir:         t.TempDir(),
		HealIntervalSecs: 600,
	}, t.TempDir(), nil, nil)
	if err != nil {
		t.Fatalf("NewAutonomyPeerNode strict: %v", err)
	}
	if err := nodeStrict.Start(); err != nil {
		t.Fatalf("Start strict: %v", err)
	}
	defer nodeStrict.Close()

	if _, _, err := nodeStrict.StoreAndReplicate(context.Background(), []byte("must-fail-without-peer")); err == nil {
		t.Fatalf("expected StrictReplicas=true upload to fail when no peers are online")
	}

	// 2. StrictReplicas=false writes locally, marks under-replicated, then heals automatically when peer B joins!
	nodeA, err := NewAutonomyPeerNode(prof, AutonomyConfig{
		Enabled:          true,
		IdentityMode:     AutonomyIdentityRegionID,
		RegionID:         rid,
		Replicas:         2,
		StrictReplicas:   false,
		ListenAddr:       "127.0.0.1:0",
		BeaconPort:       -1,
		StoreDir:         t.TempDir(),
		HealIntervalSecs: 600,
	}, t.TempDir(), nil, nil)
	if err != nil {
		t.Fatalf("NewAutonomyPeerNode A: %v", err)
	}
	if err := nodeA.Start(); err != nil {
		t.Fatalf("Start A: %v", err)
	}
	defer nodeA.Close()

	payload := []byte("heal-me-across-peers-payload")
	hash, copies, err := nodeA.StoreAndReplicate(context.Background(), payload)
	if err != nil {
		t.Fatalf("StoreAndReplicate A: %v", err)
	}
	if copies != 1 {
		t.Fatalf("expected 1 copy initially, got %d", copies)
	}
	if st := nodeA.Status(); st.UnderReplicatedBlocks != 1 {
		t.Fatalf("expected UnderReplicatedBlocks=1, got %d", st.UnderReplicatedBlocks)
	}

	// Bring Peer B online in the same Region ID.
	nodeB, err := NewAutonomyPeerNode(prof, AutonomyConfig{
		Enabled:          true,
		IdentityMode:     AutonomyIdentityRegionID,
		RegionID:         rid,
		Replicas:         2,
		StrictReplicas:   false,
		ListenAddr:       "127.0.0.1:0",
		BeaconPort:       -1,
		StoreDir:         t.TempDir(),
		HealIntervalSecs: 600,
	}, t.TempDir(), nil, nil)
	if err != nil {
		t.Fatalf("NewAutonomyPeerNode B: %v", err)
	}
	if err := nodeB.Start(); err != nil {
		t.Fatalf("Start B: %v", err)
	}
	defer nodeB.Close()

	// Connect A -> B via thread-safe SetStaticPeers and run HealNow.
	nodeA.SetStaticPeers([]string{nodeB.ListenAddr()})
	nodeA.probeStaticPeers(context.Background())

	repaired, remaining, err := nodeA.HealNow(context.Background())
	if err != nil {
		t.Fatalf("HealNow: %v", err)
	}
	if repaired != 1 || remaining != 0 {
		t.Fatalf("expected repaired=1 remaining=0, got repaired=%d remaining=%d", repaired, remaining)
	}
	if !nodeB.Store().Has(hash) {
		t.Fatalf("expected Node B to hold healed block %s", hash)
	}
	got, ok := nodeB.Store().Get(hash)
	if !ok || !bytes.Equal(got, payload) {
		t.Fatalf("healed block content mismatch on Node B")
	}
}

func TestAutonomyUnauthorizedPeerRejected(t *testing.T) {
	nodeA, err := NewAutonomyPeerNode(nil, AutonomyConfig{
		Enabled:          true,
		IdentityMode:     AutonomyIdentityRegionID,
		RegionID:         "reg-secret-alpha",
		Replicas:         2,
		ListenAddr:       "127.0.0.1:0",
		BeaconPort:       -1,
		StoreDir:         t.TempDir(),
		HealIntervalSecs: 600,
	}, t.TempDir(), nil, nil)
	if err != nil {
		t.Fatalf("NewAutonomyPeerNode A: %v", err)
	}
	if err := nodeA.Start(); err != nil {
		t.Fatalf("Start A: %v", err)
	}
	defer nodeA.Close()

	// 1. Plain HTTP client cannot authenticate to mTLS peer server.
	hc := &http.Client{Timeout: 3 * time.Second}
	req, _ := http.NewRequest(http.MethodGet, "http://"+nodeA.ListenAddr()+"/autonomy/v1/ping", nil)
	if resp, err := hc.Do(req); err == nil {
		resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			t.Fatalf("plain HTTP request unexpectedly succeeded against mTLS peer server")
		}
	}

	// 2. Peer with a different region_id (different Group CA) is rejected during TLS handshake.
	nodeWrong, err := NewAutonomyPeerNode(nil, AutonomyConfig{
		Enabled:          true,
		IdentityMode:     AutonomyIdentityRegionID,
		RegionID:         "reg-secret-beta",
		Replicas:         2,
		ListenAddr:       "127.0.0.1:0",
		BeaconPort:       -1,
		StoreDir:         t.TempDir(),
		HealIntervalSecs: 600,
	}, t.TempDir(), nil, nil)
	if err != nil {
		t.Fatalf("NewAutonomyPeerNode wrong: %v", err)
	}
	if err := nodeWrong.Start(); err != nil {
		t.Fatalf("Start wrong: %v", err)
	}
	defer nodeWrong.Close()

	if _, err := nodeWrong.pingPeer(context.Background(), nodeA.ListenAddr()); err == nil {
		t.Fatalf("expected mTLS rejection for peer with mismatched region_id")
	}
}

func TestAutonomyDistinctRegionIDsAndFailClosed(t *testing.T) {
	// Distinct custom region IDs (even differing only in case or _ vs -) must get distinct groups & stores,
	// and the raw region_id must never appear verbatim inside the advertised group name.
	g1, s1, err := ResolveAutonomyIdentity(nil, AutonomyConfig{IdentityMode: AutonomyIdentityRegionID, RegionID: "Team_Alpha"})
	if err != nil {
		t.Fatal(err)
	}
	g2, s2, err := ResolveAutonomyIdentity(nil, AutonomyConfig{IdentityMode: AutonomyIdentityRegionID, RegionID: "team-alpha"})
	if err != nil {
		t.Fatal(err)
	}
	if g1 == g2 || s1 == s2 {
		t.Fatalf("distinct region IDs collided: g1=%s g2=%s", g1, g2)
	}
	if strings.Contains(strings.ToLower(g1), "alpha") {
		t.Fatalf("advertised group %q leaked raw region_id", g1)
	}

	// Fail closed: if autonomy is enabled but fails to start (e.g. bad listen addr),
	// UploadBlock and CheckBlocks MUST return an error and NEVER contact BlockServer.
	var bsHits atomic.Int64
	bsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bsHits.Add(1)
		http.Error(w, "forbidden", http.StatusForbidden)
	}))
	defer bsSrv.Close()

	api := NewAPIClient(bsSrv.URL, "tok")
	bundle := &ConfigBundle{
		Tenant: &protocol.Tenant{ID: uuid.New(), Slug: "fc"},
		Config: &protocol.ClientConfig{Version: 1, DefaultVault: "default", DirectBlockFetch: true, AllowWrite: true},
		BlockSources: []BlockSourceInfo{{
			Name: "bs", Kind: protocol.BlockSourceBlockServer, Endpoint: bsSrv.URL, AllowUpload: true, Priority: 1,
		}},
	}
	f := NewCachingBlockFetcher(api, arancache.NewTieredCache(1<<20, t.TempDir(), 4<<20), "default", bundle)
	defer f.Close()

	// Invalid listen address causes ReconcileAutonomy to leave autonomyNode=nil while autonomyCfg.Enabled=true.
	if err := f.ReconcileAutonomy(nil, AutonomyConfig{
		Enabled:      true,
		IdentityMode: AutonomyIdentityRegionID,
		RegionID:     "reg-failclosed",
		ListenAddr:   "256.256.256.256:99999",
		BeaconPort:   -1,
	}, t.TempDir()); err == nil {
		t.Fatalf("expected invalid listen address to fail ReconcileAutonomy")
	}

	if _, err := f.UploadBlock(context.Background(), []byte("must-not-hit-blockserver")); err == nil {
		t.Fatalf("expected UploadBlock to fail closed when autonomy is enabled but unavailable")
	}
	if _, err := f.CheckBlocks(context.Background(), []string{aran.BlockHash([]byte("x"))}); err == nil {
		t.Fatalf("expected CheckBlocks to fail closed when autonomy is enabled but unavailable")
	}
	if bsHits.Load() != 0 {
		t.Fatalf("BlockServer was contacted %d times when autonomy was enabled but unavailable!", bsHits.Load())
	}
}

func TestAutonomyRestartedPeerDedupAndCrossProcessHeal(t *testing.T) {
	rid := GenerateRandomRegionID()
	sharedDir := t.TempDir()

	nodeA, err := NewAutonomyPeerNode(nil, AutonomyConfig{
		Enabled:          true,
		IdentityMode:     AutonomyIdentityRegionID,
		RegionID:         rid,
		Replicas:         2,
		ListenAddr:       "127.0.0.1:0",
		BeaconPort:       -1,
		StoreDir:         sharedDir,
		HealIntervalSecs: 600,
	}, t.TempDir(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := nodeA.Start(); err != nil {
		t.Fatal(err)
	}
	defer nodeA.Close()

	// Restarted peer on same endpoint must replace the stale PeerID rather than being counted twice.
	nodeA.upsertPeer(AutonomyPeerInfo{PeerID: "peer-old", Endpoint: "127.0.0.1:45678", LastSeen: time.Now().UTC()})
	nodeA.upsertPeer(AutonomyPeerInfo{PeerID: "peer-new", Endpoint: "127.0.0.1:45678", LastSeen: time.Now().UTC()})
	if got := len(nodeA.onlinePeers()); got != 1 {
		t.Fatalf("expected restarted peer on same endpoint to count as 1 peer, got %d", got)
	}
	nodeA.mu.Lock()
	delete(nodeA.peers, "peer-new")
	nodeA.mu.Unlock()

	// Simulate another process (e.g. one-shot CLI upload) writing a block directly to sharedDir
	// after nodeA already started and built its in-memory index.
	externalStore, err := NewAutonomyStore(sharedDir)
	if err != nil {
		t.Fatal(err)
	}
	extData := []byte("written-by-another-cli-process")
	extHash := aran.BlockHash(extData)
	if err := externalStore.Put(extHash, extData); err != nil {
		t.Fatal(err)
	}

	// Start peer B in same region and trigger nodeA.HealNow -> must discover extHash from disk and replicate to B!
	nodeB, err := NewAutonomyPeerNode(nil, AutonomyConfig{
		Enabled:          true,
		IdentityMode:     AutonomyIdentityRegionID,
		RegionID:         rid,
		Replicas:         2,
		ListenAddr:       "127.0.0.1:0",
		BeaconPort:       -1,
		StoreDir:         t.TempDir(),
		HealIntervalSecs: 600,
	}, t.TempDir(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := nodeB.Start(); err != nil {
		t.Fatal(err)
	}
	defer nodeB.Close()

	nodeA.SetStaticPeers([]string{nodeB.ListenAddr()})
	nodeA.probeStaticPeers(context.Background())

	repaired, remaining, err := nodeA.HealNow(context.Background())
	if err != nil {
		t.Fatalf("HealNow: %v", err)
	}
	if repaired != 1 || remaining != 0 {
		t.Fatalf("expected repaired=1 remaining=0 for cross-process block, got repaired=%d remaining=%d", repaired, remaining)
	}
	if !nodeB.Store().Has(extHash) {
		t.Fatalf("peer B did not receive cross-process healed block %s", extHash)
	}
}

func TestAutonomyDefaultsAccelAndCollabEnabled(t *testing.T) {
	def := DefaultAutonomyConfig()
	if def.Enabled {
		t.Fatalf("expected pure regional autonomy Enabled=false by default")
	}
	if !def.IsDomainAccelEnabled() || !def.IsDomainCollabEnabled() {
		t.Fatalf("expected DomainAccel=true and DomainCollab=true by default")
	}
	if !def.NeedsDomainMesh() {
		t.Fatalf("expected NeedsDomainMesh=true by default")
	}

	// Legacy profile with nil Autonomy should inherit defaults (both accel & collab enabled).
	eff := (&Profile{}).EffectiveAutonomy()
	if !eff.IsDomainAccelEnabled() || !eff.IsDomainCollabEnabled() || eff.Enabled {
		t.Fatalf("unexpected effective autonomy defaults: %+v", eff)
	}
}

func TestAutonomyDomainAccelerationCacheReuse(t *testing.T) {
	payload := bytes.Repeat([]byte("lan-cache-accel-block-"), 256)
	hash := aran.BlockHash(payload)

	var blockServerGets atomic.Int64
	bsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/"+hash) {
			blockServerGets.Add(1)
			_, _ = w.Write(payload)
			return
		}
		http.NotFound(w, r)
	}))
	defer bsSrv.Close()

	prof := &Profile{
		ServerURL: "https://meta.accel.test",
		Bundle: &ConfigBundle{
			Tenant: &protocol.Tenant{ID: uuid.New(), Slug: "accel-team"},
			Vaults: []VaultInfo{{Slug: "default", DefaultKey: "accel-vault-key"}},
		},
	}
	bundle := &ConfigBundle{
		Tenant: prof.Bundle.Tenant,
		Config: &protocol.ClientConfig{Version: 1, DefaultVault: "default", DirectBlockFetch: true, AllowWrite: true},
		BlockSources: []BlockSourceInfo{{
			Name: "bs", Kind: protocol.BlockSourceBlockServer, Endpoint: bsSrv.URL, UsePublicMeta: true, AllowUpload: true, Priority: 1,
		}},
	}

	makeNode := func(accel bool) *CachingBlockFetcher {
		dir := t.TempDir()
		f := NewCachingBlockFetcher(NewAPIClient(bsSrv.URL, "tok"), arancache.NewTieredCache(2<<20, dir, 16<<20), "default", bundle)
		cfg := DefaultAutonomyConfig()
		cfg.Enabled = false // normal cloud mode (NOT pure regional autonomy)
		cfg.DomainAccel = BoolPtr(accel)
		cfg.DomainCollab = BoolPtr(true)
		cfg.ListenAddr = "127.0.0.1:0"
		cfg.BeaconPort = -1
		if err := f.ReconcileAutonomy(prof, cfg, dir); err != nil {
			t.Fatalf("ReconcileAutonomy: %v", err)
		}
		t.Cleanup(f.Close)
		return f
	}

	clientA := makeNode(true)
	clientB := makeNode(true)
	clientA.AutonomyNode().SetStaticPeers([]string{clientB.AutonomyNode().ListenAddr()})
	clientB.AutonomyNode().SetStaticPeers([]string{clientA.AutonomyNode().ListenAddr()})
	clientA.AutonomyNode().probeStaticPeers(context.Background())
	clientB.AutonomyNode().probeStaticPeers(context.Background())

	// 1. Client A fetches block from BlockServer -> populates Client A's TieredCache (BlockServer GETs = 1).
	gotA, err := clientA.FetchBlock(context.Background(), hash)
	if err != nil || !bytes.Equal(gotA, payload) {
		t.Fatalf("clientA FetchBlock failed: %v", err)
	}
	if blockServerGets.Load() != 1 {
		t.Fatalf("expected 1 BlockServer GET after clientA, got %d", blockServerGets.Load())
	}

	// 2. Client B fetches the same block -> MUST reuse Client A's cache over LAN mTLS (BlockServer GETs stays 1!).
	gotB, err := clientB.FetchBlock(context.Background(), hash)
	if err != nil || !bytes.Equal(gotB, payload) {
		t.Fatalf("clientB FetchBlock failed: %v", err)
	}
	if blockServerGets.Load() != 1 {
		t.Fatalf("expected BlockServer GETs to remain 1 (served from clientA cache), got %d", blockServerGets.Load())
	}
	if stB := clientB.AutonomyStatus(); stB.AccelHitsFromPeers != 1 {
		t.Fatalf("expected clientB AccelHitsFromPeers=1, got %d", stB.AccelHitsFromPeers)
	}
	if stA := clientA.AutonomyStatus(); stA.AccelServedToPeers != 1 {
		t.Fatalf("expected clientA AccelServedToPeers=1, got %d", stA.AccelServedToPeers)
	}

	// 3. Client C with DomainAccel=false must NOT pull cached block from A and instead goes to BlockServer.
	clientC := makeNode(false)
	clientC.AutonomyNode().SetStaticPeers([]string{clientA.AutonomyNode().ListenAddr()})
	clientC.AutonomyNode().probeStaticPeers(context.Background())
	gotC, err := clientC.FetchBlock(context.Background(), hash)
	if err != nil || !bytes.Equal(gotC, payload) {
		t.Fatalf("clientC FetchBlock failed: %v", err)
	}
	if blockServerGets.Load() != 2 {
		t.Fatalf("expected clientC with DomainAccel=false to hit BlockServer (GETs=2), got %d", blockServerGets.Load())
	}
}

func TestAutonomyDomainCollaborationUnuploadedBlocks(t *testing.T) {
	prof := &Profile{
		ServerURL: "https://meta.collab.test",
		Bundle: &ConfigBundle{
			Tenant: &protocol.Tenant{ID: uuid.New(), Slug: "collab-team"},
			Vaults: []VaultInfo{{Slug: "default", DefaultKey: "collab-vault-key"}},
		},
	}

	t.Run("inflight_unuploaded_block_usable_by_peer", func(t *testing.T) {
		payload := bytes.Repeat([]byte("inflight-collab-block-"), 256)
		hash := aran.BlockHash(payload)

		uploadStarted := make(chan struct{})
		releaseUpload := make(chan struct{})
		var mu sync.Mutex
		cloudBlocks := make(map[string][]byte)

		bsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPut && r.URL.Path == "/v1/blocks" {
				raw, _ := io.ReadAll(r.Body)
				close(uploadStarted)
				<-releaseUpload
				mu.Lock()
				cloudBlocks[aran.BlockHash(raw)] = raw
				mu.Unlock()
				w.WriteHeader(http.StatusCreated)
				return
			}
			if r.Method == http.MethodGet {
				h := strings.ToUpper(strings.TrimPrefix(strings.TrimPrefix(r.URL.Path, "/meta/"), "/v1/blocks/"))
				mu.Lock()
				d, ok := cloudBlocks[h]
				mu.Unlock()
				if !ok {
					http.NotFound(w, r)
					return
				}
				_, _ = w.Write(d)
				return
			}
			http.NotFound(w, r)
		}))
		defer bsSrv.Close()

		bundle := &ConfigBundle{
			Tenant: prof.Bundle.Tenant,
			Config: &protocol.ClientConfig{Version: 1, DefaultVault: "default", DirectBlockFetch: true, AllowWrite: true},
			BlockSources: []BlockSourceInfo{{
				Name: "bs", Kind: protocol.BlockSourceBlockServer, Endpoint: bsSrv.URL, UsePublicMeta: true, AllowUpload: true, Priority: 1,
			}},
		}

		makeClient := func() *CachingBlockFetcher {
			dir := t.TempDir()
			f := NewCachingBlockFetcher(NewAPIClient(bsSrv.URL, "tok"), arancache.NewTieredCache(2<<20, dir, 16<<20), "default", bundle)
			cfg := DefaultAutonomyConfig()
			cfg.Enabled = false
			cfg.ListenAddr = "127.0.0.1:0"
			cfg.BeaconPort = -1
			if err := f.ReconcileAutonomy(prof, cfg, dir); err != nil {
				t.Fatalf("ReconcileAutonomy: %v", err)
			}
			t.Cleanup(f.Close)
			return f
		}

		clientA := makeClient()
		clientB := makeClient()
		clientA.AutonomyNode().SetStaticPeers([]string{clientB.AutonomyNode().ListenAddr()})
		clientB.AutonomyNode().SetStaticPeers([]string{clientA.AutonomyNode().ListenAddr()})
		clientA.AutonomyNode().probeStaticPeers(context.Background())
		clientB.AutonomyNode().probeStaticPeers(context.Background())

		// Client A begins uploading block to BlockServer (held in-flight -> NOT on BlockServer yet!).
		uploadDone := make(chan error, 1)
		go func() {
			_, err := clientA.UploadBlock(context.Background(), payload)
			uploadDone <- err
		}()
		<-uploadStarted

		// While the block is STILL NOT uploaded to BlockServer, Client B fetches and uses it directly from Client A!
		gotB, err := clientB.FetchBlock(context.Background(), hash)
		if err != nil {
			close(releaseUpload)
			t.Fatalf("clientB failed to read un-uploaded staged block from clientA: %v", err)
		}
		if !bytes.Equal(gotB, payload) {
			close(releaseUpload)
			t.Fatalf("clientB received mismatched block content")
		}
		if stB := clientB.AutonomyStatus(); stB.CollabHitsFromPeers != 1 {
			close(releaseUpload)
			t.Fatalf("expected clientB CollabHitsFromPeers=1, got %d", stB.CollabHitsFromPeers)
		}
		if stA := clientA.AutonomyStatus(); stA.CollabServedToPeers != 1 || stA.CollabStagedBlocks != 1 {
			close(releaseUpload)
			t.Fatalf("expected clientA CollabServedToPeers=1 CollabStagedBlocks=1, got served=%d staged=%d",
				stA.CollabServedToPeers, stA.CollabStagedBlocks)
		}

		// Now let BlockServer finish accepting Client A's upload -> staged entry should be cleaned up.
		close(releaseUpload)
		if err := <-uploadDone; err != nil {
			t.Fatalf("clientA UploadBlock error: %v", err)
		}
		if stA := clientA.AutonomyStatus(); stA.CollabStagedBlocks != 0 {
			t.Fatalf("expected clientA CollabStagedBlocks=0 after cloud confirmation, got %d", stA.CollabStagedBlocks)
		}
	})

	t.Run("async_collab_upload_and_background_flush", func(t *testing.T) {
		payload := bytes.Repeat([]byte("async-collab-block-"), 256)
		hash := aran.BlockHash(payload)

		var allowCloud atomic.Bool
		var cloudUploaded atomic.Bool
		bsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPut && r.URL.Path == "/v1/blocks" {
				if !allowCloud.Load() {
					http.Error(w, "wan unavailable", http.StatusServiceUnavailable)
					return
				}
				raw, _ := io.ReadAll(r.Body)
				if aran.BlockHash(raw) == hash {
					cloudUploaded.Store(true)
				}
				w.WriteHeader(http.StatusCreated)
				return
			}
			http.NotFound(w, r)
		}))
		defer bsSrv.Close()

		bundle := &ConfigBundle{
			Tenant: prof.Bundle.Tenant,
			Config: &protocol.ClientConfig{Version: 1, DefaultVault: "default", DirectBlockFetch: true, AllowWrite: true},
			BlockSources: []BlockSourceInfo{{
				Name: "bs", Kind: protocol.BlockSourceBlockServer, Endpoint: bsSrv.URL, UsePublicMeta: true, AllowUpload: true, Priority: 1,
			}},
		}

		makeClient := func(async bool) *CachingBlockFetcher {
			dir := t.TempDir()
			f := NewCachingBlockFetcher(NewAPIClient(bsSrv.URL, "tok"), arancache.NewTieredCache(2<<20, dir, 16<<20), "default", bundle)
			cfg := DefaultAutonomyConfig()
			cfg.Enabled = false
			cfg.CollabAsyncUpload = async
			cfg.ListenAddr = "127.0.0.1:0"
			cfg.BeaconPort = -1
			if err := f.ReconcileAutonomy(prof, cfg, dir); err != nil {
				t.Fatalf("ReconcileAutonomy: %v", err)
			}
			t.Cleanup(f.Close)
			return f
		}

		clientA := makeClient(true)
		clientB := makeClient(false)
		clientA.AutonomyNode().SetStaticPeers([]string{clientB.AutonomyNode().ListenAddr()})
		clientB.AutonomyNode().SetStaticPeers([]string{clientA.AutonomyNode().ListenAddr()})
		clientA.AutonomyNode().probeStaticPeers(context.Background())
		clientB.AutonomyNode().probeStaticPeers(context.Background())

		// WAN is down (503), yet Client A returns immediately via async collaborative staging!
		gotHash, err := clientA.UploadBlock(context.Background(), payload)
		if err != nil || gotHash != hash {
			t.Fatalf("async UploadBlock failed: hash=%s err=%v", gotHash, err)
		}

		// Client B immediately uses the un-uploaded block from Client A's staging store.
		gotB, err := clientB.FetchBlock(context.Background(), hash)
		if err != nil || !bytes.Equal(gotB, payload) {
			t.Fatalf("clientB FetchBlock from async staging failed: %v", err)
		}
		if clientB.AutonomyStatus().CollabHitsFromPeers != 1 {
			t.Fatalf("expected CollabHitsFromPeers=1, got %d", clientB.AutonomyStatus().CollabHitsFromPeers)
		}

		// WAN recovers -> trigger background flush -> block uploads to BlockServer and leaves staging!
		allowCloud.Store(true)
		clientA.triggerCollabFlush()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if cloudUploaded.Load() && clientA.AutonomyStatus().CollabStagedBlocks == 0 {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		if !cloudUploaded.Load() || clientA.AutonomyStatus().CollabStagedBlocks != 0 {
			t.Fatalf("expected background flush to upload block and clear staging (uploaded=%v staged=%d)",
				cloudUploaded.Load(), clientA.AutonomyStatus().CollabStagedBlocks)
		}
	})
}

func TestAutonomyStagingNoEvictionAndVaultPreservation(t *testing.T) {
	dir := t.TempDir()
	b1 := bytes.Repeat([]byte("1"), 1024)
	b2 := bytes.Repeat([]byte("2"), 1024)
	h1 := aran.BlockHash(b1)
	h2 := aran.BlockHash(b2)

	st, err := NewAutonomyStagingStore(dir, 1500) // fits 1 block, NOT 2
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Stage(h1, b1, "pending", "vault-media"); err != nil {
		t.Fatalf("Stage b1: %v", err)
	}
	// Staging b2 must return ErrStagingFull rather than evicting acknowledged pending block b1!
	if err := st.Stage(h2, b2, "pending", "vault-docs"); err != ErrStagingFull {
		t.Fatalf("expected ErrStagingFull, got %v", err)
	}
	if !st.Has(h1) {
		t.Fatalf("pending block b1 was evicted when staging cap reached!")
	}

	// Reload from disk in a new store instance -> vault metadata must be preserved!
	st2, err := NewAutonomyStagingStore(dir, 4096)
	if err != nil {
		t.Fatal(err)
	}
	pending := st2.ListPending()
	if len(pending) != 1 || pending[0].Hash != h1 || pending[0].Vault != "vault-media" {
		t.Fatalf("unexpected pending items after disk reload: %+v", pending)
	}
}

func TestAutonomyInheritPolicyForSecondaryVaultAndNoEmptyCacheOnCancel(t *testing.T) {
	var bsHits atomic.Int64
	bsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bsHits.Add(1)
		http.Error(w, "forbidden", http.StatusForbidden)
	}))
	defer bsSrv.Close()

	bundle := &ConfigBundle{
		Tenant: &protocol.Tenant{ID: uuid.New(), Slug: "sec-vault"},
		Config: &protocol.ClientConfig{Version: 1, DefaultVault: "default", DirectBlockFetch: true, AllowWrite: true},
		BlockSources: []BlockSourceInfo{{
			Name: "bs", Kind: protocol.BlockSourceBlockServer, Endpoint: bsSrv.URL, AllowUpload: true, Priority: 1,
		}},
	}
	parent := NewCachingBlockFetcher(NewAPIClient(bsSrv.URL, "tok"), arancache.NewTieredCache(1<<20, t.TempDir(), 4<<20), "default", bundle)
	defer parent.Close()

	if err := parent.ReconcileAutonomy(nil, AutonomyConfig{
		Enabled:      true,
		IdentityMode: AutonomyIdentityRegionID,
		RegionID:     GenerateRandomRegionID(),
		Replicas:     1,
		ListenAddr:   "127.0.0.1:0",
		BeaconPort:   -1,
		StoreDir:     t.TempDir(),
	}, t.TempDir()); err != nil {
		t.Fatalf("ReconcileAutonomy: %v", err)
	}

	// Secondary vault fetcher inherits pure autonomy and must NOT hit BlockServer OR close parent's node on Close().
	child := NewCachingBlockFetcher(NewAPIClient(bsSrv.URL, "tok"), parent.Cache(), "vault-two", bundle)
	child.InheritAutonomyFrom(parent)
	h, err := child.UploadBlock(context.Background(), []byte("secondary-vault-autonomy-block"))
	if err != nil {
		t.Fatalf("child UploadBlock: %v", err)
	}
	child.Close()
	if !parent.AutonomyStatus().Running || !parent.AutonomyNode().Store().Has(h) {
		t.Fatalf("parent autonomy node should remain running and hold block %s after child.Close()", h)
	}
	if bsHits.Load() != 0 {
		t.Fatalf("BlockServer was contacted %d times during secondary-vault autonomy upload!", bsHits.Load())
	}

	// Cancelled FetchBlock must return context.Canceled and NOT cache an empty slice under the hash.
	c2 := arancache.NewTieredCache(1<<20, t.TempDir(), 4<<20)
	f2 := NewCachingBlockFetcher(NewAPIClient(bsSrv.URL, "tok"), c2, "default", bundle)
	defer f2.Close()
	cancelCtx, cancel := context.WithCancel(context.Background())
	cancel()
	targetHash := aran.BlockHash([]byte("never-cached-empty"))
	if _, err := f2.FetchBlock(cancelCtx, targetHash); err == nil {
		t.Fatalf("expected canceled FetchBlock to fail")
	}
	if d, ok := c2.Get(targetHash); ok {
		t.Fatalf("canceled FetchBlock cached invalid entry len=%d", len(d))
	}
}

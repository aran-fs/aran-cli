package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"

	"github.com/aran-fs/aran-core/aran"
	arancache "github.com/aran-fs/aran-core/cache"
	"github.com/aran-fs/aran-core/p2p"
	"github.com/aran-fs/aran-core/protocol"
)

// CachingBlockFetcher implements aran.BlockFetcher and aran.BlockUploader for the local client.
// Read order: Local Memory LRU -> Local Disk LRU -> P2P UDP Swarm (racing or before HTTP) -> Direct BlockServer/CDN -> MetaServer Proxy.
type CachingBlockFetcher struct {
	api         *APIClient
	cache       *arancache.TieredCache
	httpClient  *http.Client
	sf          singleflight.Group
	reconcileMu sync.Mutex

	mu          sync.RWMutex
	closed      bool
	vaultSlug   string
	directFetch bool
	proxyOK     bool
	sources     []BlockSourceInfo

	p2pNode     *p2p.Node
	p2pEnabled  bool
	p2pRaceHTTP bool
	p2pSig      string
	p2pLastErr  string
	lastBundle  *ConfigBundle

	autonomyNode   *AutonomyPeerNode
	autonomyShared bool // true when sharing a parent fetcher's AutonomyPeerNode (do not close on Close)
	autonomyCfg    AutonomyConfig
	autonomySig    string
	autonomyErr    string
	collabCancel   context.CancelFunc
	collabFlushCh  chan struct{}
	collabWg       sync.WaitGroup

	maxFetchAttempts  int
	maxUploadAttempts int
	retryBaseDelay    time.Duration
}

func NewCachingBlockFetcher(api *APIClient, cache *arancache.TieredCache, vaultSlug string, bundle *ConfigBundle) *CachingBlockFetcher {
	f := &CachingBlockFetcher{
		api:       api,
		cache:     cache,
		vaultSlug: vaultSlug,
		httpClient: &http.Client{
			Timeout:   60 * time.Second,
			Transport: newResilientHTTPTransport(),
		},
		maxFetchAttempts:  defaultHTTPMaxAttempts,
		maxUploadAttempts: defaultHTTPMaxAttempts,
		retryBaseDelay:    defaultHTTPRetryBaseWait,
	}
	f.UpdateBundle(bundle)
	return f
}

func (f *CachingBlockFetcher) fetchAttempts() int {
	if f.maxFetchAttempts > 0 {
		return f.maxFetchAttempts
	}
	return defaultHTTPMaxAttempts
}

func (f *CachingBlockFetcher) uploadAttempts() int {
	if f.maxUploadAttempts > 0 {
		return f.maxUploadAttempts
	}
	return defaultHTTPMaxAttempts
}

func (f *CachingBlockFetcher) retryDelay() time.Duration {
	if f.retryBaseDelay > 0 {
		return f.retryBaseDelay
	}
	return defaultHTTPRetryBaseWait
}

func (f *CachingBlockFetcher) UpdateBundle(b *ConfigBundle) {
	if b == nil {
		return
	}
	f.reconcileMu.Lock()
	defer f.reconcileMu.Unlock()

	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		return
	}
	if b.Config != nil {
		f.directFetch = b.Config.DirectBlockFetch
	} else {
		f.directFetch = true
	}
	f.proxyOK = b.ProxyFallback
	f.sources = append([]BlockSourceInfo(nil), b.BlockSources...)
	f.lastBundle = b

	cfg := b.Config
	// Legacy UDP P2P is strictly opt-in via cfg.P2PEnabled and never serves unauthenticated autonomy/staging stores.
	if cfg == nil || !cfg.P2PEnabled {
		old := f.p2pNode
		f.p2pNode = nil
		f.p2pEnabled = false
		f.p2pRaceHTTP = true
		f.p2pSig = ""
		f.p2pLastErr = ""
		f.mu.Unlock()
		if old != nil {
			old.Close()
		}
		return
	}

	f.p2pEnabled = true
	if cfg != nil {
		f.p2pRaceHTTP = cfg.P2PRaceHTTP
	} else {
		f.p2pRaceHTTP = false
	}

	var discURL, p2pToken string
	var p2pPort, timeoutSecs int
	var serveRate int64
	serveEnabled := true
	var peers []string
	group := "default"
	if cfg != nil {
		discURL = strings.TrimRight(strings.TrimSpace(cfg.P2PDiscovery), "/")
		p2pToken = cfg.P2PToken
		p2pPort = cfg.P2PPort
		timeoutSecs = cfg.P2PTimeoutSecs
		serveRate = cfg.P2PServeRateBPS
		serveEnabled = cfg.P2PServeEnabled
		if g := strings.TrimSpace(cfg.P2PGroup); g != "" {
			group = g
		}
		for _, p := range cfg.P2PPeers {
			if s := strings.TrimSpace(p); s != "" {
				peers = append(peers, s)
			}
		}
	}
	if discURL == "" {
		for _, src := range b.BlockSources {
			if src.Kind == protocol.BlockSourceBlockServer && strings.TrimSpace(src.Endpoint) != "" {
				discURL = strings.TrimRight(strings.TrimSpace(src.Endpoint), "/") + "/p2p"
				break
			}
		}
	}
	if timeoutSecs <= 0 {
		timeoutSecs = 15
	}
	if serveRate <= 0 {
		serveRate = 4 * 1024 * 1024
	}

	sig := fmt.Sprintf("1|%s|%s|%s|%d|%s|%v|%d|%d",
		group, discURL, p2pToken, p2pPort, strings.Join(peers, ","),
		serveEnabled, serveRate, timeoutSecs)

	if sig == f.p2pSig && f.p2pNode != nil {
		f.mu.Unlock()
		return
	}

	old := f.p2pNode
	f.p2pNode = nil
	f.p2pSig = ""
	f.p2pLastErr = ""
	f.mu.Unlock()

	// Release any previous UDP listener BEFORE binding the replacement so fixed p2p_port updates succeed.
	if old != nil {
		old.Close()
	}

	var store p2p.BlockStore
	if f.cache != nil {
		store = f.cache
	}

	node := p2p.NewNode(p2p.Options{
		Group:        group,
		DiscoveryURL: discURL,
		Token:        p2pToken,
		Port:         p2pPort,
		StaticPeers:  peers,
		ServeEnabled: serveEnabled,
		ServeRateBPS: serveRate,
		Timeout:      time.Duration(timeoutSecs) * time.Second,
		LocalStore:   store,
	})
	startErr := node.Start()

	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		if startErr == nil {
			node.Close()
		}
		return
	}
	if startErr != nil {
		f.p2pLastErr = startErr.Error()
		f.p2pSig = ""
		f.mu.Unlock()
		log.Printf("[aran-client] p2p start warning: %v", startErr)
		return
	}
	f.p2pNode = node
	f.p2pSig = sig
	f.p2pLastErr = ""
	f.mu.Unlock()
}

// ReconcileAutonomy starts, updates, or stops the Regional Autonomy peer cluster node
// and aligns the P2P UDP node's group & block store with it.
func (f *CachingBlockFetcher) ReconcileAutonomy(prof *Profile, cfg AutonomyConfig, cacheBaseDir string) error {
	cfg.Normalize()
	f.reconcileMu.Lock()

	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		f.reconcileMu.Unlock()
		return nil
	}
	if !cfg.NeedsDomainMesh() {
		old := f.autonomyNode
		oldCollabCancel := f.collabCancel
		f.autonomyNode = nil
		f.collabCancel = nil
		f.autonomyCfg = cfg
		f.autonomySig = ""
		f.autonomyErr = ""
		b := f.lastBundle
		f.mu.Unlock()
		if oldCollabCancel != nil {
			oldCollabCancel()
			f.collabWg.Wait()
		}
		if old != nil {
			old.Close()
		}
		f.reconcileMu.Unlock()
		if b != nil {
			f.UpdateBundle(b)
		}
		return nil
	}

	group, authSecret, idErr := ResolveAutonomyIdentity(prof, cfg)
	if idErr != nil {
		// If no node is currently running, record the desired config & error so fail-closed checks
		// enforce cfg.Enabled; if an active node is already running, preserve it undisturbed.
		if f.autonomyNode == nil {
			f.autonomyCfg = cfg
		}
		f.autonomyErr = idErr.Error()
		f.mu.Unlock()
		f.reconcileMu.Unlock()
		return idErr
	}

	sig := fmt.Sprintf("3|%v|%v|%v|%v|%s|%s|%s|%d|%v|%s|%d|%s|%s|%v|%d",
		cfg.Enabled, cfg.IsDomainAccelEnabled(), cfg.IsDomainCollabEnabled(), cfg.CollabAsyncUpload,
		group, authSecret, cfg.IdentityMode, cfg.Replicas, cfg.StrictReplicas, cfg.ListenAddr, cfg.BeaconPort,
		strings.Join(cfg.StaticPeers, ","), cfg.StoreDir, cfg.AllowRemoteFallback, cfg.HealIntervalSecs)

	if sig == f.autonomySig && f.autonomyNode != nil {
		f.mu.Unlock()
		f.reconcileMu.Unlock()
		return nil
	}

	prevNode := f.autonomyNode
	prevCfg := f.autonomyCfg
	prevSig := f.autonomySig
	prevCollabCancel := f.collabCancel
	sameListenAddr := prevNode != nil && strings.EqualFold(strings.TrimSpace(prevCfg.ListenAddr), strings.TrimSpace(cfg.ListenAddr))
	f.mu.Unlock()

	p2pAddrFn := func() string {
		f.mu.RLock()
		p := f.p2pNode
		f.mu.RUnlock()
		if p != nil {
			return p.ListenAddr()
		}
		return ""
	}

	// If the listen address changed (or no previous node exists), build and start the replacement FIRST
	// so a bind/store failure leaves the existing active node completely undisturbed.
	var node *AutonomyPeerNode
	var err error
	if !sameListenAddr {
		node, err = NewAutonomyPeerNode(prof, cfg, cacheBaseDir, f.cache, p2pAddrFn)
		if err == nil {
			err = node.Start()
		}
		if err != nil {
			f.mu.Lock()
			if f.autonomyNode == nil {
				f.autonomyCfg = cfg
			}
			f.autonomyErr = err.Error()
			f.mu.Unlock()
			f.reconcileMu.Unlock()
			return err
		}
		// New node is up: stop previous background uploader and previous node.
		if prevCollabCancel != nil {
			prevCollabCancel()
			f.collabWg.Wait()
		}
		if prevNode != nil {
			prevNode.Close()
		}
	} else {
		// Same listen address: release the port first, start replacement, and restore previous node if start fails.
		if prevCollabCancel != nil {
			prevCollabCancel()
			f.collabWg.Wait()
		}
		if prevNode != nil {
			prevNode.Close()
		}
		node, err = NewAutonomyPeerNode(prof, cfg, cacheBaseDir, f.cache, p2pAddrFn)
		if err == nil {
			err = node.Start()
		}
		if err != nil {
			// Best-effort restore of previous node so an erroring edit does not take an active vault offline.
			var restored *AutonomyPeerNode
			if rNode, rErr := NewAutonomyPeerNode(prof, prevCfg, cacheBaseDir, f.cache, p2pAddrFn); rErr == nil {
				if rNode.Start() == nil {
					restored = rNode
				}
			}
			f.mu.Lock()
			if restored != nil {
				f.autonomyNode = restored
				f.autonomyCfg = prevCfg
				f.autonomySig = prevSig
				if !prevCfg.Enabled && prevCfg.IsDomainCollabEnabled() && restored.Staging() != nil {
					cCtx, cCancel := context.WithCancel(context.Background())
					f.collabCancel = cCancel
					if f.collabFlushCh == nil {
						f.collabFlushCh = make(chan struct{}, 1)
					}
					flushCh := f.collabFlushCh
					f.collabWg.Add(1)
					go f.collabFlushLoop(cCtx, restored, flushCh)
				}
			} else {
				f.autonomyNode = nil
				f.autonomySig = ""
			}
			f.autonomyErr = err.Error()
			f.mu.Unlock()
			f.reconcileMu.Unlock()
			return err
		}
	}

	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		if node != nil {
			node.Close()
		}
		f.reconcileMu.Unlock()
		return nil
	}
	f.autonomyNode = node
	f.autonomyCfg = cfg
	f.autonomySig = sig
	f.autonomyErr = ""
	if !cfg.Enabled && cfg.IsDomainCollabEnabled() && node.Staging() != nil {
		cCtx, cCancel := context.WithCancel(context.Background())
		f.collabCancel = cCancel
		if f.collabFlushCh == nil {
			f.collabFlushCh = make(chan struct{}, 1)
		}
		flushCh := f.collabFlushCh
		f.collabWg.Add(1)
		go f.collabFlushLoop(cCtx, node, flushCh)
	}
	f.mu.Unlock()
	f.reconcileMu.Unlock()
	return nil
}

// AutonomyStatus returns live Regional Autonomy telemetry.
func (f *CachingBlockFetcher) AutonomyStatus() AutonomyStatus {
	f.mu.RLock()
	node := f.autonomyNode
	cfg := f.autonomyCfg
	lastErr := f.autonomyErr
	f.mu.RUnlock()
	if node != nil {
		st := node.Status()
		if lastErr != "" && st.LastError == "" {
			st.LastError = lastErr
		}
		return st
	}
	cfg.Normalize()
	hasSecret := strings.TrimSpace(cfg.Secret) != ""
	cfg.Secret = ""
	return AutonomyStatus{
		Config:              cfg,
		Enabled:             cfg.Enabled,
		DomainAccelEnabled:  cfg.IsDomainAccelEnabled(),
		DomainCollabEnabled: cfg.IsDomainCollabEnabled(),
		CollabAsyncUpload:   cfg.CollabAsyncUpload,
		Running:             false,
		IdentityMode:        cfg.IdentityMode,
		RegionID:            cfg.RegionID,
		HasSecret:           hasSecret,
		ListenAddr:          cfg.ListenAddr,
		StoreDir:            cfg.StoreDir,
		Replicas:            cfg.Replicas,
		StrictReplicas:      cfg.StrictReplicas,
		AllowRemoteFallback: cfg.AllowRemoteFallback,
		LastError:           lastErr,
	}
}

func (f *CachingBlockFetcher) AutonomyNode() *AutonomyPeerNode {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.autonomyNode
}

// InheritAutonomyFrom attaches a parent fetcher's active autonomy policy & shared peer node
// (used for non-default vault compaction/warm fetchers so they never bypass pure autonomy
// and never close the parent's peer listener).
func (f *CachingBlockFetcher) InheritAutonomyFrom(parent *CachingBlockFetcher) {
	if f == nil || parent == nil {
		return
	}
	parent.mu.RLock()
	node := parent.autonomyNode
	cfg := parent.autonomyCfg
	errStr := parent.autonomyErr
	parent.mu.RUnlock()

	f.mu.Lock()
	f.autonomyNode = node
	f.autonomyShared = true
	// Child fetchers do not own a collabFlushLoop; force sync uploads so manifests are never committed
	// referencing blocks stranded in staging without a background flusher.
	cfg.CollabAsyncUpload = false
	f.autonomyCfg = cfg
	f.autonomyErr = errStr
	f.mu.Unlock()
}

// Close permanently shuts down the P2P UDP node and Regional Autonomy node (if owned) and prevents in-flight
// config updates from restarting P2P after logout or account replacement.
func (f *CachingBlockFetcher) Close() {
	f.reconcileMu.Lock()
	defer f.reconcileMu.Unlock()

	f.mu.Lock()
	f.closed = true
	oldP2P := f.p2pNode
	f.p2pNode = nil
	f.p2pSig = ""
	oldAuto := f.autonomyNode
	sharedAuto := f.autonomyShared
	oldCollabCancel := f.collabCancel
	f.autonomyNode = nil
	f.collabCancel = nil
	f.autonomySig = ""
	f.mu.Unlock()
	if oldCollabCancel != nil {
		oldCollabCancel()
		f.collabWg.Wait()
	}
	if oldAuto != nil && !sharedAuto {
		oldAuto.Close()
	}
	if oldP2P != nil {
		oldP2P.Close()
	}
	if f.httpClient != nil {
		f.httpClient.CloseIdleConnections()
	}
}

// P2PStats returns live P2P swarm telemetry.
func (f *CachingBlockFetcher) P2PStats() p2p.Stats {
	f.mu.RLock()
	node := f.p2pNode
	enabled := f.p2pEnabled
	race := f.p2pRaceHTTP
	lastErr := f.p2pLastErr
	f.mu.RUnlock()
	if node == nil {
		return p2p.Stats{
			Enabled:   enabled,
			Running:   false,
			Healthy:   false,
			RaceHTTP:  race,
			LastError: lastErr,
		}
	}
	st := node.Stats()
	st.RaceHTTP = race
	if lastErr != "" {
		st.LastError = lastErr
		st.Healthy = false
	}
	return st
}

func (f *CachingBlockFetcher) Cache() *arancache.TieredCache { return f.cache }

func (f *CachingBlockFetcher) FetchBlock(ctx context.Context, hash string) ([]byte, error) {
	if err := aran.ValidateHash(hash); err != nil {
		return nil, err
	}
	hash = strings.ToUpper(hash)

	// 1. Local Memory + Disk LRU cache
	if f.cache != nil {
		if data, ok := f.cache.Get(hash); ok {
			return data, nil
		}
	}

	// 1b. Local persistent Regional Autonomy store or collaborative StagingStore (un-uploaded blocks)
	f.mu.RLock()
	autoFast := f.autonomyNode
	f.mu.RUnlock()
	if autoFast != nil {
		if data, ok := autoFast.Store().Get(hash); ok {
			if f.cache != nil {
				f.cache.Put(hash, data)
			}
			return data, nil
		}
		if data, ok := autoFast.Staging().Get(hash); ok {
			if f.cache != nil {
				f.cache.Put(hash, data)
			}
			return data, nil
		}
	}

	const maxForeignCancelRetries = 3
	for sfTry := 0; sfTry < maxForeignCancelRetries; sfTry++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		ch := f.sf.DoChan(hash, func() (any, error) {
			if f.cache != nil {
				if data, ok := f.cache.Get(hash); ok {
					return data, nil
				}
			}

			f.mu.RLock()
			direct := f.directFetch
			proxyOK := f.proxyOK
			sources := append([]BlockSourceInfo(nil), f.sources...)
			vault := f.vaultSlug
			p2pNode := f.p2pNode
			raceHTTP := f.p2pRaceHTTP
			autoNode := f.autonomyNode
			autoCfg := f.autonomyCfg
			autoErr := f.autonomyErr
			f.mu.RUnlock()

			var data []byte
			var err error
			loggedHTTP := false

			if autoCfg.Enabled {
				// Regional Autonomy read path: local store -> peer cluster (+ P2P UDP) -> optional legacy HTTP fallback.
				if autoNode != nil {
					if localData, ok := autoNode.Store().Get(hash); ok {
						data = localData
					} else {
						data, err = f.fetchFromAutonomySwarm(ctx, autoNode, p2pNode, hash)
					}
				} else {
					err = autonomyUnavailableError(autoErr)
				}
				if err != nil && ctx.Err() == nil && autoCfg.AllowRemoteFallback {
					loggedHTTP = true
					httpData, httpErr := f.fetchHTTP(ctx, hash, direct, proxyOK, sources, vault)
					if httpErr == nil {
						data, err = httpData, nil
					}
				}
			} else {
				// Domain Acceleration (peer cache reuse) & Domain Collaboration (un-uploaded staged block sharing):
				// Check online LAN peers in the same autonomy domain BEFORE hitting remote BlockServer/CDN.
				if autoNode != nil && (autoCfg.IsDomainAccelEnabled() || autoCfg.IsDomainCollabEnabled()) && autoNode.HasOnlinePeers() {
					lanCtx, lanCancel := context.WithTimeout(ctx, 2*time.Second)
					lanData, _, lanErr := autoNode.FetchBlockWithSource(lanCtx, hash)
					lanCancel()
					if lanErr == nil && len(lanData) > 0 {
						if verifyBlockIntegrity(hash, lanData) == nil {
							data, err = lanData, nil
						} else {
							log.Printf("[aran-client] block %s LAN peer returned corrupt data; falling back to remote", shortHash(hash))
						}
					}
				}
				if data == nil {
					if ctx.Err() != nil {
						return nil, ctx.Err()
					}
					switch {
					case p2pNode != nil && raceHTTP:
						loggedHTTP = true
						data, err = f.fetchRaceP2PAndHTTP(ctx, p2pNode, hash, direct, proxyOK, sources, vault)
					case p2pNode != nil:
						data, err = p2pNode.FetchBlock(ctx, hash)
						if err == nil && verifyBlockIntegrity(hash, data) == nil {
							p2pNode.RecordWin(true)
						} else if ctx.Err() != nil {
							return nil, ctx.Err()
						} else {
							p2pErr := err
							if p2pErr == nil {
								p2pErr = verifyBlockIntegrity(hash, data)
								log.Printf("[aran-client] block %s P2P integrity mismatch (%v); falling back to HTTP", shortHash(hash), p2pErr)
							}
							loggedHTTP = true
							data, err = f.fetchHTTP(ctx, hash, direct, proxyOK, sources, vault)
							if err == nil {
								p2pNode.RecordWin(false)
							} else if p2pErr != nil {
								err = fmt.Errorf("p2p (%v) and http (%w)", p2pErr, err)
							}
						}
					default:
						loggedHTTP = true
						data, err = f.fetchHTTP(ctx, hash, direct, proxyOK, sources, vault)
					}
				}
			}

			if err != nil {
				if !loggedHTTP && ctx.Err() == nil {
					log.Printf("[aran-client] block %s fetch failed: %v", shortHash(hash), err)
					Debugf("block", "block %s fetch failed: %v", hash, err)
				}
				return nil, err
			}
			if data == nil {
				if ctx.Err() != nil {
					return nil, ctx.Err()
				}
				return nil, fmt.Errorf("block %s fetch returned empty result", hash)
			}
			if intErr := verifyBlockIntegrity(hash, data); intErr != nil {
				log.Printf("[aran-client] block %s final integrity verification failed: %v", shortHash(hash), intErr)
				return nil, fmt.Errorf("block %s: %w", hash, intErr)
			}
			if f.cache != nil {
				f.cache.Put(hash, data)
			}
			return data, nil
		})

		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case res := <-ch:
			if res.Err != nil {
				// If a concurrent caller's cancellation poisoned the shared singleflight execution
				// while our own ctx is still active, forget the key and retry with our own ctx.
				if res.Shared && ctx.Err() == nil && (errors.Is(res.Err, context.Canceled) || errors.Is(res.Err, context.DeadlineExceeded)) {
					f.sf.Forget(hash)
					continue
				}
				return nil, res.Err
			}
			return res.Val.([]byte), nil
		}
	}
	return nil, fmt.Errorf("fetch block %s failed: shared call interrupted by concurrent cancellation", hash)
}

func (f *CachingBlockFetcher) fetchFromAutonomySwarm(ctx context.Context, autoNode *AutonomyPeerNode, _ *p2p.Node, hash string) ([]byte, error) {
	// Keep autonomy blocks strictly on the mTLS-authenticated peer transport.
	return autoNode.FetchBlock(ctx, hash)
}

func (f *CachingBlockFetcher) fetchRaceP2PAndHTTP(
	ctx context.Context,
	p2pNode *p2p.Node,
	hash string,
	direct, proxyOK bool,
	sources []BlockSourceInfo,
	vault string,
) ([]byte, error) {
	raceCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	type raceResult struct {
		data  []byte
		err   error
		isP2P bool
	}
	ch := make(chan raceResult, 2)

	go func() {
		d, err := p2pNode.FetchBlock(raceCtx, hash)
		if err == nil && aran.BlockHash(d) != hash {
			err = fmt.Errorf("p2p hash mismatch: %w", aran.ErrBlockIntegrity)
		}
		ch <- raceResult{data: d, err: err, isP2P: true}
	}()

	go func() {
		d, err := f.fetchHTTP(raceCtx, hash, direct, proxyOK, sources, vault)
		ch <- raceResult{data: d, err: err, isP2P: false}
	}()

	var errs []error
	for i := 0; i < 2; i++ {
		res := <-ch
		if res.err == nil && len(res.data) > 0 {
			cancel()
			p2pNode.RecordWin(res.isP2P)
			return res.data, nil
		}
		if res.err != nil {
			errs = append(errs, res.err)
		}
	}
	if len(errs) > 0 {
		return nil, fmt.Errorf("fetch block %s failed: %w", hash, errors.Join(errs...))
	}
	return nil, fmt.Errorf("block %s not found", hash)
}

func (f *CachingBlockFetcher) fetchHTTP(
	ctx context.Context,
	hash string,
	direct, proxyOK bool,
	sources []BlockSourceInfo,
	vault string,
) ([]byte, error) {
	type fetchCandidate struct {
		name  string
		fetch func(context.Context) ([]byte, error)
	}

	candidates := make([]fetchCandidate, 0, len(sources)+1)
	if direct {
		for _, s := range sources {
			src := s
			label := src.Name
			if strings.TrimSpace(label) == "" {
				label = string(src.Kind)
			}
			candidates = append(candidates, fetchCandidate{
				name: "direct " + label,
				fetch: func(c context.Context) ([]byte, error) {
					return f.directGet(c, src, hash)
				},
			})
		}
	}
	if proxyOK && f.api != nil {
		candidates = append(candidates, fetchCandidate{
			name: "proxy",
			fetch: func(c context.Context) ([]byte, error) {
				return f.api.FetchBlockProxy(c, vault, hash)
			},
		})
	}
	if len(candidates) == 0 {
		return nil, fmt.Errorf("block %s not found: no block sources available", hash)
	}

	maxAttempts := f.fetchAttempts()
	baseDelay := f.retryDelay()
	dead := make([]bool, len(candidates))
	var lastErr error
	hadRetryableFailure := false
	attemptsRun := 0

	for attempt := 1; attempt <= maxAttempts; attempt++ {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if attempt > 1 {
			wait := retryBackoff(attempt-1, baseDelay, lastErr)
			if err := sleepWithContext(ctx, wait); err != nil {
				return nil, err
			}
		}
		attemptsRun = attempt
		anyRetryableLeft := false

		for i, cand := range candidates {
			if dead[i] {
				continue
			}
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}

			data, err := cand.fetch(ctx)
			if err == nil {
				err = verifyBlockIntegrity(hash, data)
			}
			if err == nil {
				if hadRetryableFailure || attempt > 1 {
					log.Printf("[aran-client] block %s recovered via %s (attempt %d/%d)", shortHash(hash), cand.name, attempt, maxAttempts)
					Debugf("block", "block %s recovered via %s (attempt %d/%d)", hash, cand.name, attempt, maxAttempts)
				}
				return data, nil
			}
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}

			lastErr = fmt.Errorf("%s: %w", cand.name, err)

			if !isRetryableErr(ctx, err) {
				dead[i] = true
				Debugf("block", "block %s from %s non-retryable error (attempt %d/%d): %v", hash, cand.name, attempt, maxAttempts, err)
				continue
			}

			hadRetryableFailure = true
			anyRetryableLeft = true
			if errors.Is(err, aran.ErrBlockIntegrity) {
				log.Printf("[aran-client] block %s integrity mismatch from %s (attempt %d/%d): %v", shortHash(hash), cand.name, attempt, maxAttempts, err)
			} else if attempt < maxAttempts || i < len(candidates)-1 {
				log.Printf("[aran-client] block %s fetch from %s failed (attempt %d/%d): %v; retrying", shortHash(hash), cand.name, attempt, maxAttempts, err)
			}
			Debugf("block", "block %s from %s failed (attempt %d/%d): %v", hash, cand.name, attempt, maxAttempts, err)
		}

		if !anyRetryableLeft {
			break
		}
	}

	if lastErr != nil {
		log.Printf("[aran-client] block %s fetch failed after %d attempt(s): %v", shortHash(hash), attemptsRun, lastErr)
		Debugf("block", "block %s fetch failed after %d attempt(s): %v", hash, attemptsRun, lastErr)
		return nil, fmt.Errorf("fetch block %s failed after %d attempt(s): %w", hash, attemptsRun, lastErr)
	}
	return nil, fmt.Errorf("block %s not found", hash)
}

func (f *CachingBlockFetcher) directGet(ctx context.Context, src BlockSourceInfo, hash string) ([]byte, error) {
	base := strings.TrimRight(src.Endpoint, "/")
	var u string
	switch src.Kind {
	case protocol.BlockSourceBlockServer:
		if src.UsePublicMeta {
			u = base + "/meta/" + hash
		} else {
			u = base + "/v1/blocks/" + hash
		}
	case protocol.BlockSourceCDN:
		u = base + "/" + hash
	default:
		return nil, fmt.Errorf("unsupported direct kind %s", src.Kind)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	if src.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+src.APIKey)
	}
	for k, v := range src.ExtraHeaders {
		req.Header.Set(k, v)
	}
	resp, err := f.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, &httpStatusError{
			StatusCode: resp.StatusCode,
			RetryAfter: parseRetryAfter(resp.Header.Get("Retry-After")),
			Message:    strings.TrimSpace(string(snippet)),
		}
	}
	return readBoundedBody(resp.Body, resp.ContentLength, maxBlockTransferBytes)
}

func (f *CachingBlockFetcher) firstDirectWritable() (BlockSourceInfo, bool) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	if !f.directFetch {
		return BlockSourceInfo{}, false
	}
	for _, s := range f.sources {
		if s.Kind == protocol.BlockSourceBlockServer && s.AllowUpload && s.Endpoint != "" {
			return s, true
		}
	}
	return BlockSourceInfo{}, false
}

func autonomyUnavailableError(detail string) error {
	if strings.TrimSpace(detail) != "" {
		return fmt.Errorf("区域自治已启用但节点当前不可用（已阻止回退至 BlockServer）: %s", detail)
	}
	return errors.New("区域自治已启用但节点当前不可用（已阻止回退至 BlockServer）")
}

// FetchBlockRawForFill fetches a block using the caller's context WITHOUT participating in the foreground
// singleflight group and WITHOUT auto-inserting into TieredCache. This isolates background cache fills from
// cancelling active WebDAV/SMB/NFS reads and lets the filler enforce disk headroom before persisting.
func (f *CachingBlockFetcher) FetchBlockRawForFill(ctx context.Context, hash string) ([]byte, error) {
	if err := aran.ValidateHash(hash); err != nil {
		return nil, err
	}
	hash = strings.ToUpper(hash)

	f.mu.RLock()
	direct := f.directFetch
	proxyOK := f.proxyOK
	sources := append([]BlockSourceInfo(nil), f.sources...)
	vault := f.vaultSlug
	p2pNode := f.p2pNode
	raceHTTP := f.p2pRaceHTTP
	autoNode := f.autonomyNode
	autoCfg := f.autonomyCfg
	autoErr := f.autonomyErr
	f.mu.RUnlock()

	if autoCfg.Enabled {
		if autoNode != nil {
			if localData, ok := autoNode.Store().Get(hash); ok {
				return localData, nil
			}
			data, err := f.fetchFromAutonomySwarm(ctx, autoNode, p2pNode, hash)
			if err == nil {
				return data, nil
			}
			if ctx.Err() != nil || !autoCfg.AllowRemoteFallback {
				return nil, err
			}
			return f.fetchHTTP(ctx, hash, direct, proxyOK, sources, vault)
		}
		if !autoCfg.AllowRemoteFallback {
			return nil, autonomyUnavailableError(autoErr)
		}
		return f.fetchHTTP(ctx, hash, direct, proxyOK, sources, vault)
	}

	if autoNode != nil && (autoCfg.IsDomainAccelEnabled() || autoCfg.IsDomainCollabEnabled()) {
		if localData, ok := autoNode.Staging().Get(hash); ok {
			return localData, nil
		}
		if autoNode.HasOnlinePeers() {
			lanCtx, lanCancel := context.WithTimeout(ctx, 2*time.Second)
			lanData, _, lanErr := autoNode.FetchBlockWithSource(lanCtx, hash)
			lanCancel()
			if lanErr == nil && len(lanData) > 0 && verifyBlockIntegrity(hash, lanData) == nil {
				return lanData, nil
			}
		}
	}

	switch {
	case p2pNode != nil && raceHTTP:
		return f.fetchRaceP2PAndHTTP(ctx, p2pNode, hash, direct, proxyOK, sources, vault)
	case p2pNode != nil:
		data, err := p2pNode.FetchBlock(ctx, hash)
		if err == nil && aran.BlockHash(data) == hash {
			p2pNode.RecordWin(true)
			return data, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		data, httpErr := f.fetchHTTP(ctx, hash, direct, proxyOK, sources, vault)
		if httpErr == nil {
			p2pNode.RecordWin(false)
			return data, nil
		}
		return nil, httpErr
	default:
		return f.fetchHTTP(ctx, hash, direct, proxyOK, sources, vault)
	}
}

func (f *CachingBlockFetcher) CheckBlocks(ctx context.Context, hashes []string) (map[string]bool, error) {
	f.mu.RLock()
	autoEnabled := f.autonomyCfg.Enabled
	autoNode := f.autonomyNode
	autoErr := f.autonomyErr
	f.mu.RUnlock()
	if autoEnabled {
		if autoNode == nil {
			return nil, autonomyUnavailableError(autoErr)
		}
		// Regional Autonomy mode: check ownership strictly across local + peer cluster, never BlockServer.
		return autoNode.CheckBlocks(ctx, hashes), nil
	}

	if src, ok := f.firstDirectWritable(); ok {
		payload, _ := json.Marshal(map[string]any{"hashes": hashes})
		u := strings.TrimRight(src.Endpoint, "/") + "/v1/blocks/check"
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(payload))
		if err == nil {
			req.Header.Set("Content-Type", "application/json")
			if src.APIKey != "" {
				req.Header.Set("Authorization", "Bearer "+src.APIKey)
			}
			for k, v := range src.ExtraHeaders {
				req.Header.Set(k, v)
			}
			if resp, err := f.httpClient.Do(req); err == nil {
				defer resp.Body.Close()
				if resp.StatusCode == http.StatusOK {
					var out struct {
						Owned []string `json:"owned"`
					}
					if json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&out) == nil {
						res := make(map[string]bool, len(out.Owned))
						for _, h := range out.Owned {
							res[strings.ToUpper(h)] = true
						}
						return res, nil
					}
				}
			}
		}
	}
	if f.api != nil {
		f.mu.RLock()
		vault := f.vaultSlug
		f.mu.RUnlock()
		return f.api.CheckBlocksProxy(ctx, vault, hashes)
	}
	return map[string]bool{}, nil
}

func (f *CachingBlockFetcher) UploadBlock(ctx context.Context, ciphertext []byte) (string, error) {
	f.mu.RLock()
	autoCfg := f.autonomyCfg
	autoNode := f.autonomyNode
	autoErr := f.autonomyErr
	vault := f.vaultSlug
	f.mu.RUnlock()
	if autoCfg.Enabled {
		if autoNode == nil {
			return "", autonomyUnavailableError(autoErr)
		}
		// Regional Autonomy mode: persist locally and replicate to peers (2x/3x), NEVER upload to BlockServer.
		hash, _, err := autoNode.StoreAndReplicate(ctx, ciphertext)
		return hash, err
	}

	hash := aran.BlockHash(ciphertext)

	// Autonomy Domain Collaboration (default enabled):
	// Stage the block BEFORE remote BlockServer upload so other LAN clients in the same autonomy domain
	// can immediately fetch and use this un-uploaded block without waiting for WAN upload completion.
	staged := false
	if autoNode != nil && autoCfg.IsDomainCollabEnabled() && autoNode.Staging() != nil {
		state := "uploading"
		if autoCfg.CollabAsyncUpload {
			state = "pending"
		}
		if err := autoNode.Staging().Stage(hash, ciphertext, state, vault); err == nil {
			staged = true
		}
		if f.cache != nil {
			f.cache.Put(hash, ciphertext)
		}
		// Only return asynchronously if staging succeeded (when staging cap is full, fall back to sync upload).
		if autoCfg.CollabAsyncUpload && staged {
			f.triggerCollabFlush()
			return hash, nil
		}
	}

	got, err := f.uploadBlockRemote(ctx, vault, hash, ciphertext)
	if err != nil {
		if staged && autoNode != nil && autoNode.Staging() != nil {
			// Keep staged block available for peer use & background retry.
			autoNode.Staging().MarkPendingRetry(hash)
		}
		return "", err
	}
	if staged && autoNode != nil && autoNode.Staging() != nil {
		// Confirmed on BlockServer: remove from un-uploaded staging (still cached in TieredCache for Domain Accel).
		autoNode.Staging().MarkUploaded(hash)
	}
	return got, nil
}

func (f *CachingBlockFetcher) uploadBlockRemote(ctx context.Context, vault, hash string, ciphertext []byte) (string, error) {
	maxAttempts := f.uploadAttempts()
	baseDelay := f.retryDelay()
	var lastErr error

	if src, ok := f.firstDirectWritable(); ok {
		u := strings.TrimRight(src.Endpoint, "/") + "/v1/blocks"
		for attempt := 1; attempt <= maxAttempts; attempt++ {
			if ctx.Err() != nil {
				return "", ctx.Err()
			}
			if attempt > 1 {
				if err := sleepWithContext(ctx, retryBackoff(attempt-1, baseDelay, lastErr)); err != nil {
					return "", err
				}
			}
			req, err := http.NewRequestWithContext(ctx, http.MethodPut, u, bytes.NewReader(ciphertext))
			if err != nil {
				lastErr = err
				break
			}
			req.Header.Set("Content-Type", "application/octet-stream")
			if src.APIKey != "" {
				req.Header.Set("Authorization", "Bearer "+src.APIKey)
			}
			for k, v := range src.ExtraHeaders {
				req.Header.Set(k, v)
			}
			resp, err := f.httpClient.Do(req)
			var rawErr error
			if err != nil {
				rawErr = err
				lastErr = fmt.Errorf("direct upload %s: %w", src.Name, err)
			} else {
				snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
				_ = resp.Body.Close()
				if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusCreated {
					if attempt > 1 {
						log.Printf("[aran-client] block %s direct upload recovered via %s (attempt %d/%d)", shortHash(hash), src.Name, attempt, maxAttempts)
					}
					if f.cache != nil {
						f.cache.Put(hash, ciphertext)
					}
					return hash, nil
				}
				rawErr = &httpStatusError{
					StatusCode: resp.StatusCode,
					RetryAfter: parseRetryAfter(resp.Header.Get("Retry-After")),
					Message:    strings.TrimSpace(string(snippet)),
				}
				lastErr = fmt.Errorf("direct upload %s: %w", src.Name, rawErr)
			}
			if !isRetryableErr(ctx, rawErr) || attempt == maxAttempts {
				break
			}
			log.Printf("[aran-client] block %s direct upload via %s failed (attempt %d/%d): %v; retrying", shortHash(hash), src.Name, attempt, maxAttempts, rawErr)
			Debugf("block", "block %s direct upload failed (attempt %d/%d): %v", hash, attempt, maxAttempts, rawErr)
		}
		if lastErr != nil && f.api != nil {
			log.Printf("[aran-client] block %s direct upload failed (%v); falling back to MetaServer proxy", shortHash(hash), lastErr)
		}
	}

	if f.api != nil {
		if strings.TrimSpace(vault) == "" {
			f.mu.RLock()
			vault = f.vaultSlug
			f.mu.RUnlock()
		}
		for attempt := 1; attempt <= maxAttempts; attempt++ {
			if ctx.Err() != nil {
				return "", ctx.Err()
			}
			if attempt > 1 {
				if err := sleepWithContext(ctx, retryBackoff(attempt-1, baseDelay, lastErr)); err != nil {
					return "", err
				}
			}
			got, err := f.api.UploadBlockProxy(ctx, vault, ciphertext)
			if err == nil {
				if attempt > 1 {
					log.Printf("[aran-client] block %s proxy upload recovered (attempt %d/%d)", shortHash(hash), attempt, maxAttempts)
				}
				if f.cache != nil {
					f.cache.Put(hash, ciphertext)
				}
				if got == "" {
					got = hash
				}
				return got, nil
			}
			lastErr = fmt.Errorf("proxy upload: %w", err)
			if !isRetryableErr(ctx, err) || attempt == maxAttempts {
				break
			}
			log.Printf("[aran-client] block %s proxy upload failed (attempt %d/%d): %v; retrying", shortHash(hash), attempt, maxAttempts, err)
			Debugf("block", "block %s proxy upload failed (attempt %d/%d): %v", hash, attempt, maxAttempts, err)
		}
		log.Printf("[aran-client] block %s upload failed: %v", shortHash(hash), lastErr)
		return "", lastErr
	}
	if lastErr != nil {
		log.Printf("[aran-client] block %s upload failed: %v", shortHash(hash), lastErr)
		return "", lastErr
	}
	return "", fmt.Errorf("no writable block source available")
}

func (f *CachingBlockFetcher) triggerCollabFlush() {
	f.mu.RLock()
	ch := f.collabFlushCh
	f.mu.RUnlock()
	if ch != nil {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

func (f *CachingBlockFetcher) collabFlushLoop(ctx context.Context, node *AutonomyPeerNode, triggerCh <-chan struct{}) {
	defer f.collabWg.Done()
	flushPending := func() {
		if node == nil || node.Staging() == nil {
			return
		}
		pending := node.Staging().ListPending()
		if len(pending) == 0 {
			return
		}
		workers := defaultAutonomyWorkers
		if workers > len(pending) {
			workers = len(pending)
		}
		itemCh := make(chan StagedPendingItem, workers*2)
		var wg sync.WaitGroup
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for item := range itemCh {
					if ctx.Err() != nil {
						return
					}
					data, ok := node.Staging().Get(item.Hash)
					if !ok {
						continue
					}
					upCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
					_, err := f.uploadBlockRemote(upCtx, item.Vault, item.Hash, data)
					cancel()
					if err == nil {
						node.Staging().MarkUploaded(item.Hash)
					}
				}
			}()
		}
	FlushFeed:
		for _, item := range pending {
			select {
			case <-ctx.Done():
				break FlushFeed
			case itemCh <- item:
			}
		}
		close(itemCh)
		wg.Wait()
	}

	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-triggerCh:
			flushPending()
		case <-ticker.C:
			flushPending()
		}
	}
}

// WarmBlockHead issues an HTTP HEAD request against direct CDN/BlockServer sources to warm edge caches without downloading the ciphertext body into local disk cache.
func (f *CachingBlockFetcher) WarmBlockHead(ctx context.Context, hash string) error {
	if err := aran.ValidateHash(hash); err != nil {
		return err
	}
	hash = strings.ToUpper(hash)

	f.mu.RLock()
	if f.closed {
		f.mu.RUnlock()
		return fmt.Errorf("block fetcher is closed")
	}
	autoCfg := f.autonomyCfg
	autoErr := f.autonomyErr
	directFetch := f.directFetch
	sources := append([]BlockSourceInfo(nil), f.sources...)
	f.mu.RUnlock()

	if autoCfg.Enabled && !autoCfg.AllowRemoteFallback {
		return autonomyUnavailableError(autoErr)
	}
	if !directFetch {
		return fmt.Errorf("direct block fetch is disabled; skipping CDN/BlockServer HEAD warm-up")
	}

	// Prefer CDN edge sources first (warm all CDN sources); only fall back to origin BlockServer
	// when no CDN source is configured so hitting origin never skips CDN edge warming.
	var cdnSources, originSources []BlockSourceInfo
	for _, src := range sources {
		if strings.TrimSpace(src.Endpoint) == "" {
			continue
		}
		switch src.Kind {
		case protocol.BlockSourceCDN:
			cdnSources = append(cdnSources, src)
		case protocol.BlockSourceBlockServer:
			originSources = append(originSources, src)
		}
	}
	targetSources := cdnSources
	warmAll := len(cdnSources) > 0
	if len(targetSources) == 0 {
		targetSources = originSources
	}

	var attempted, succeeded int
	var lastErr error
	maxAttempts := f.fetchAttempts()
	baseDelay := f.retryDelay()
	for _, src := range targetSources {
		base := strings.TrimRight(strings.TrimSpace(src.Endpoint), "/")
		if base == "" {
			continue
		}
		var u string
		switch src.Kind {
		case protocol.BlockSourceBlockServer:
			if src.UsePublicMeta {
				u = base + "/meta/" + hash
			} else {
				u = base + "/v1/blocks/" + hash
			}
		case protocol.BlockSourceCDN:
			u = base + "/" + hash
		default:
			continue
		}
		attempted++
		srcOK := false
		for attempt := 1; attempt <= maxAttempts; attempt++ {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if attempt > 1 {
				if err := sleepWithContext(ctx, retryBackoff(attempt-1, baseDelay, lastErr)); err != nil {
					return err
				}
			}
			req, err := http.NewRequestWithContext(ctx, http.MethodHead, u, nil)
			if err != nil {
				lastErr = fmt.Errorf("head %s: %w", src.Name, redactURLError(err))
				break
			}
			if src.APIKey != "" {
				req.Header.Set("Authorization", "Bearer "+src.APIKey)
			}
			for k, v := range src.ExtraHeaders {
				req.Header.Set(k, v)
			}
			resp, err := f.httpClient.Do(req)
			if err != nil {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				lastErr = fmt.Errorf("head %s: %w", src.Name, redactURLError(err))
				if !isRetryableErr(ctx, err) || attempt == maxAttempts {
					break
				}
				continue
			}
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				srcOK = true
				break
			}
			statusErr := &httpStatusError{
				StatusCode: resp.StatusCode,
				RetryAfter: parseRetryAfter(resp.Header.Get("Retry-After")),
			}
			lastErr = fmt.Errorf("head %s: %w", src.Name, statusErr)
			if !isRetryableErr(ctx, statusErr) || attempt == maxAttempts {
				break
			}
		}
		if srcOK {
			succeeded++
			if !warmAll {
				return nil
			}
		}
	}
	if succeeded > 0 {
		return nil
	}
	if attempted == 0 {
		return fmt.Errorf("no direct CDN/BlockServer source configured for HEAD warm-up")
	}
	if lastErr != nil {
		return fmt.Errorf("head warm block %s failed: %w", hash, lastErr)
	}
	return fmt.Errorf("head warm block %s failed", hash)
}


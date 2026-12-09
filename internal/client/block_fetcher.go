package client

import (
	"bytes"
	"context"
	"encoding/json"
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
}

func NewCachingBlockFetcher(api *APIClient, cache *arancache.TieredCache, vaultSlug string, bundle *ConfigBundle) *CachingBlockFetcher {
	f := &CachingBlockFetcher{
		api:       api,
		cache:     cache,
		vaultSlug: vaultSlug,
		httpClient: &http.Client{
			Timeout: 60 * time.Second,
			Transport: &http.Transport{
				MaxIdleConns:        64,
				MaxIdleConnsPerHost: 32,
				IdleConnTimeout:     90 * time.Second,
			},
		},
	}
	f.UpdateBundle(bundle)
	return f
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

	cfg := b.Config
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
	f.p2pRaceHTTP = cfg.P2PRaceHTTP

	discURL := strings.TrimRight(strings.TrimSpace(cfg.P2PDiscovery), "/")
	if discURL == "" {
		for _, src := range b.BlockSources {
			if src.Kind == protocol.BlockSourceBlockServer && strings.TrimSpace(src.Endpoint) != "" {
				discURL = strings.TrimRight(strings.TrimSpace(src.Endpoint), "/") + "/p2p"
				break
			}
		}
	}
	group := strings.TrimSpace(cfg.P2PGroup)
	if group == "" {
		group = "default"
	}
	timeoutSecs := cfg.P2PTimeoutSecs
	if timeoutSecs <= 0 {
		timeoutSecs = 15
	}
	serveRate := cfg.P2PServeRateBPS
	if serveRate <= 0 {
		serveRate = 4 * 1024 * 1024
	}
	peers := make([]string, 0, len(cfg.P2PPeers))
	for _, p := range cfg.P2PPeers {
		if s := strings.TrimSpace(p); s != "" {
			peers = append(peers, s)
		}
	}

	sig := fmt.Sprintf("1|%s|%s|%s|%d|%s|%v|%d|%d",
		group, discURL, cfg.P2PToken, cfg.P2PPort, strings.Join(peers, ","),
		cfg.P2PServeEnabled, serveRate, timeoutSecs)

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
		Token:        cfg.P2PToken,
		Port:         cfg.P2PPort,
		StaticPeers:  peers,
		ServeEnabled: cfg.P2PServeEnabled,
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

// Close permanently shuts down the P2P UDP node (if running) and prevents in-flight
// config updates from restarting P2P after logout or account replacement.
func (f *CachingBlockFetcher) Close() {
	f.reconcileMu.Lock()
	defer f.reconcileMu.Unlock()

	f.mu.Lock()
	f.closed = true
	old := f.p2pNode
	f.p2pNode = nil
	f.p2pSig = ""
	f.mu.Unlock()
	if old != nil {
		old.Close()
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

	v, err, _ := f.sf.Do(hash, func() (any, error) {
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
		f.mu.RUnlock()

		var data []byte
		var err error

		switch {
		case p2pNode != nil && raceHTTP:
			data, err = f.fetchRaceP2PAndHTTP(ctx, p2pNode, hash, direct, proxyOK, sources, vault)
		case p2pNode != nil:
			data, err = p2pNode.FetchBlock(ctx, hash)
			if err == nil && aran.BlockHash(data) == hash {
				p2pNode.RecordWin(true)
			} else if ctx.Err() != nil {
				return nil, ctx.Err()
			} else {
				p2pErr := err
				data, err = f.fetchHTTP(ctx, hash, direct, proxyOK, sources, vault)
				if err == nil {
					p2pNode.RecordWin(false)
				} else if p2pErr != nil {
					err = fmt.Errorf("p2p (%v) and http (%w)", p2pErr, err)
				}
			}
		default:
			data, err = f.fetchHTTP(ctx, hash, direct, proxyOK, sources, vault)
		}

		if err != nil {
			return nil, err
		}
		if f.cache != nil {
			f.cache.Put(hash, data)
		}
		return data, nil
	})
	if err != nil {
		return nil, err
	}
	return v.([]byte), nil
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
			err = fmt.Errorf("p2p hash mismatch")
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
		return nil, fmt.Errorf("fetch block %s failed: %v", hash, errs)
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
	var lastErr error

	// Direct BlockServer / CDN fetch (bypassing MetaServer bandwidth)
	if direct {
		for _, src := range sources {
			data, err := f.directGet(ctx, src, hash)
			if err == nil && aran.BlockHash(data) == hash {
				return data, nil
			}
			if err != nil {
				lastErr = fmt.Errorf("direct %s: %w", src.Name, err)
			}
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
		}
	}

	// Fallback to MetaServer authenticated block proxy
	if proxyOK && f.api != nil {
		data, err := f.api.FetchBlockProxy(ctx, vault, hash)
		if err == nil && aran.BlockHash(data) == hash {
			return data, nil
		}
		if err != nil {
			lastErr = fmt.Errorf("proxy: %w", err)
		}
	}

	if lastErr != nil {
		return nil, fmt.Errorf("fetch block %s failed: %w", hash, lastErr)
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
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(resp.Body)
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

func (f *CachingBlockFetcher) CheckBlocks(ctx context.Context, hashes []string) (map[string]bool, error) {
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
					if json.NewDecoder(resp.Body).Decode(&out) == nil {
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
	hash := aran.BlockHash(ciphertext)

	if src, ok := f.firstDirectWritable(); ok {
		u := strings.TrimRight(src.Endpoint, "/") + "/v1/blocks"
		req, err := http.NewRequestWithContext(ctx, http.MethodPut, u, bytes.NewReader(ciphertext))
		if err == nil {
			req.Header.Set("Content-Type", "application/octet-stream")
			if src.APIKey != "" {
				req.Header.Set("Authorization", "Bearer "+src.APIKey)
			}
			for k, v := range src.ExtraHeaders {
				req.Header.Set(k, v)
			}
			if resp, err := f.httpClient.Do(req); err == nil {
				defer resp.Body.Close()
				if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusCreated {
					if f.cache != nil {
						f.cache.Put(hash, ciphertext)
					}
					return hash, nil
				}
			}
		}
	}

	if f.api != nil {
		f.mu.RLock()
		vault := f.vaultSlug
		f.mu.RUnlock()
		got, err := f.api.UploadBlockProxy(ctx, vault, ciphertext)
		if err != nil {
			return "", err
		}
		if f.cache != nil {
			f.cache.Put(hash, ciphertext)
		}
		if got == "" {
			got = hash
		}
		return got, nil
	}
	return "", fmt.Errorf("no writable block source available")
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
	sources := append([]BlockSourceInfo(nil), f.sources...)
	f.mu.RUnlock()

	var attempted int
	var lastErr error
	for _, src := range sources {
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
		req, err := http.NewRequestWithContext(ctx, http.MethodHead, u, nil)
		if err != nil {
			lastErr = fmt.Errorf("head %s: %w", src.Name, err)
			continue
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
			lastErr = fmt.Errorf("head %s: %w", src.Name, err)
			continue
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			return nil
		}
		lastErr = fmt.Errorf("head %s: HTTP %d", src.Name, resp.StatusCode)
	}
	if attempted == 0 {
		return fmt.Errorf("no direct CDN/BlockServer source configured for HEAD warm-up")
	}
	if lastErr != nil {
		return fmt.Errorf("head warm block %s failed: %w", hash, lastErr)
	}
	return fmt.Errorf("head warm block %s failed", hash)
}


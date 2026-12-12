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
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aran-fs/aran-core/aran"
	arancache "github.com/aran-fs/aran-core/cache"
	"github.com/aran-fs/aran-core/protocol"
	"github.com/google/uuid"
)

func captureStdLog(t *testing.T, fn func()) string {
	t.Helper()
	var buf bytes.Buffer
	origOut := log.Writer()
	origFlags := log.Flags()
	log.SetOutput(&buf)
	log.SetFlags(0)
	defer func() {
		log.SetOutput(origOut)
		log.SetFlags(origFlags)
	}()
	fn()
	return buf.String()
}

func makeTestBundle(sources ...BlockSourceInfo) *ConfigBundle {
	cfg := protocol.DefaultClientConfig(uuid.Nil)
	cfg.DirectBlockFetch = true
	return &ConfigBundle{
		Config:       cfg,
		BlockSources: sources,
	}
}

func TestBlockFetcherRetryTransient5xxAndLogging(t *testing.T) {
	payload := bytes.Repeat([]byte("retry-5xx-block-"), 64)
	hash := aran.BlockHash(payload)

	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts.Add(1)
		if n <= 2 {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("temporary overload"))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	c := arancache.NewTieredCache(4<<20, t.TempDir(), 8<<20)
	f := NewCachingBlockFetcher(nil, c, "default", makeTestBundle(BlockSourceInfo{
		Name:     "flaky-cdn",
		Kind:     protocol.BlockSourceCDN,
		Endpoint: srv.URL,
	}))
	f.retryBaseDelay = 5 * time.Millisecond
	defer f.Close()

	var got []byte
	var err error
	logs := captureStdLog(t, func() {
		got, err = f.FetchBlock(context.Background(), hash)
	})
	if err != nil {
		t.Fatalf("FetchBlock should have recovered on 3rd attempt, got err=%v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("payload mismatch")
	}
	if attempts.Load() != 3 {
		t.Fatalf("expected 3 attempts, got %d", attempts.Load())
	}
	if !strings.Contains(logs, "retrying") || !strings.Contains(logs, "recovered") {
		t.Fatalf("expected retry & recovery logs, got:\n%s", logs)
	}
}

func TestBlockFetcherRetryIntegrityMismatchAndPreservesErr(t *testing.T) {
	payload := bytes.Repeat([]byte("integrity-check-block-"), 64)
	hash := aran.BlockHash(payload)
	corrupt := bytes.Repeat([]byte("BAD-DATA-"), 64)

	t.Run("recovers_after_corrupt_response", func(t *testing.T) {
		var attempts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if attempts.Add(1) == 1 {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(corrupt)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(payload)
		}))
		defer srv.Close()

		c := arancache.NewTieredCache(4<<20, t.TempDir(), 8<<20)
		f := NewCachingBlockFetcher(nil, c, "default", makeTestBundle(BlockSourceInfo{
			Name:     "corrupt-once-cdn",
			Kind:     protocol.BlockSourceCDN,
			Endpoint: srv.URL,
		}))
		f.retryBaseDelay = 5 * time.Millisecond
		defer f.Close()

		var got []byte
		var err error
		logs := captureStdLog(t, func() {
			got, err = f.FetchBlock(context.Background(), hash)
		})
		if err != nil {
			t.Fatalf("expected recovery after corrupt attempt, got %v", err)
		}
		if !bytes.Equal(got, payload) {
			t.Fatalf("unexpected payload")
		}
		if attempts.Load() != 2 {
			t.Fatalf("expected 2 attempts, got %d", attempts.Load())
		}
		if !strings.Contains(logs, "integrity mismatch") {
			t.Fatalf("expected integrity mismatch log, got:\n%s", logs)
		}
	})

	t.Run("persistent_corruption_preserves_ErrBlockIntegrity_and_never_caches", func(t *testing.T) {
		var attempts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			attempts.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(corrupt)
		}))
		defer srv.Close()

		c := arancache.NewTieredCache(4<<20, t.TempDir(), 8<<20)
		f := NewCachingBlockFetcher(nil, c, "default", makeTestBundle(BlockSourceInfo{
			Name:     "always-corrupt-cdn",
			Kind:     protocol.BlockSourceCDN,
			Endpoint: srv.URL,
		}))
		f.retryBaseDelay = 5 * time.Millisecond
		defer f.Close()

		var err error
		logs := captureStdLog(t, func() {
			_, err = f.FetchBlock(context.Background(), hash)
		})
		if err == nil {
			t.Fatalf("expected error on persistently corrupt block")
		}
		if !errors.Is(err, aran.ErrBlockIntegrity) {
			t.Fatalf("expected ErrBlockIntegrity (not masked as not found), got: %v", err)
		}
		if attempts.Load() != 3 {
			t.Fatalf("expected 3 attempts, got %d", attempts.Load())
		}
		if _, cached := c.Get(hash); cached {
			t.Fatalf("corrupt block must never be stored in cache")
		}
		if !strings.Contains(logs, "fetch failed after 3 attempt(s)") {
			t.Fatalf("expected final failure log, got:\n%s", logs)
		}
	})
}

func TestBlockFetcherNonRetryable404SkipsRetryAndFailsOver(t *testing.T) {
	payload := []byte("fallback-cdn-block-data")
	hash := aran.BlockHash(payload)

	var primaryHits, backupHits atomic.Int32
	primary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		primaryHits.Add(1)
		http.NotFound(w, r)
	}))
	defer primary.Close()

	backup := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		backupHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(payload)
	}))
	defer backup.Close()

	f := NewCachingBlockFetcher(nil, nil, "default", makeTestBundle(
		BlockSourceInfo{Name: "cdn-primary", Kind: protocol.BlockSourceCDN, Endpoint: primary.URL},
		BlockSourceInfo{Name: "cdn-backup", Kind: protocol.BlockSourceCDN, Endpoint: backup.URL},
	))
	f.retryBaseDelay = 200 * time.Millisecond
	defer f.Close()

	got, err := f.FetchBlock(context.Background(), hash)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("expected fallback to backup CDN, got err=%v", err)
	}
	if primaryHits.Load() != 1 || backupHits.Load() != 1 {
		t.Fatalf("expected 1 hit each, got primary=%d backup=%d", primaryHits.Load(), backupHits.Load())
	}

	// Single source returning 404 must not waste backoff retries.
	var singleHits atomic.Int32
	only404 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		singleHits.Add(1)
		http.NotFound(w, r)
	}))
	defer only404.Close()

	f2 := NewCachingBlockFetcher(nil, nil, "default", makeTestBundle(
		BlockSourceInfo{Name: "only-404", Kind: protocol.BlockSourceCDN, Endpoint: only404.URL},
	))
	f2.retryBaseDelay = 5 * time.Second
	defer f2.Close()

	start := time.Now()
	_, err = f2.FetchBlock(context.Background(), hash)
	if err == nil {
		t.Fatalf("expected 404 error")
	}
	if singleHits.Load() != 1 {
		t.Fatalf("404 should not be retried, got %d hits", singleHits.Load())
	}
	if time.Since(start) > time.Second {
		t.Fatalf("404 took too long (%s), should not have slept for backoff", time.Since(start))
	}
}

func TestBlockFetcherFastFailoverPrimary502ToHealthyBackup(t *testing.T) {
	payload := []byte("healthy-backup-payload")
	hash := aran.BlockHash(payload)

	var primaryHits, backupHits atomic.Int32
	primary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		primaryHits.Add(1)
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer primary.Close()

	backup := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		backupHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(payload)
	}))
	defer backup.Close()

	f := NewCachingBlockFetcher(nil, nil, "default", makeTestBundle(
		BlockSourceInfo{Name: "primary-502", Kind: protocol.BlockSourceCDN, Endpoint: primary.URL},
		BlockSourceInfo{Name: "backup-ok", Kind: protocol.BlockSourceCDN, Endpoint: backup.URL},
	))
	// Large backoff ensures test fails if failover waited before trying backup.
	f.retryBaseDelay = 5 * time.Second
	defer f.Close()

	start := time.Now()
	got, err := f.FetchBlock(context.Background(), hash)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("expected immediate failover to backup, err=%v", err)
	}
	if time.Since(start) > time.Second {
		t.Fatalf("failover should happen in round 1 without backoff sleep, took %s", time.Since(start))
	}
	if primaryHits.Load() != 1 || backupHits.Load() != 1 {
		t.Fatalf("expected primary=1 backup=1, got primary=%d backup=%d", primaryHits.Load(), backupHits.Load())
	}
}

func TestBlockFetcherTruncatedBodyRetries(t *testing.T) {
	payload := bytes.Repeat([]byte("truncated-body-recovery-"), 128)
	hash := aran.BlockHash(payload)

	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if attempts.Add(1) == 1 {
			hj, ok := w.(http.Hijacker)
			if !ok {
				http.Error(w, "no hijack", http.StatusInternalServerError)
				return
			}
			conn, rw, err := hj.Hijack()
			if err != nil {
				return
			}
			// Advertise full Content-Length, write only half, then close connection abruptly.
			_, _ = fmt.Fprintf(rw, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n", len(payload))
			_, _ = rw.Write(payload[:len(payload)/2])
			_ = rw.Flush()
			_ = conn.Close()
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	f := NewCachingBlockFetcher(nil, nil, "default", makeTestBundle(BlockSourceInfo{
		Name:     "trunc-cdn",
		Kind:     protocol.BlockSourceCDN,
		Endpoint: srv.URL,
	}))
	f.retryBaseDelay = 5 * time.Millisecond
	defer f.Close()

	got, err := f.FetchBlock(context.Background(), hash)
	if err != nil {
		t.Fatalf("expected retry recovery from truncated body, got err=%v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("payload mismatch after truncated body retry")
	}
	if attempts.Load() != 2 {
		t.Fatalf("expected 2 attempts, got %d", attempts.Load())
	}
}

func TestBlockFetcherSingleflightForeignCancelIsolation(t *testing.T) {
	payload := []byte("shared-singleflight-block-data")
	hash := aran.BlockHash(payload)

	firstStarted := make(chan struct{})
	var reqCount atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if reqCount.Add(1) == 1 {
			close(firstStarted)
			// Block until caller A cancels its request context.
			<-r.Context().Done()
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	f := NewCachingBlockFetcher(nil, nil, "default", makeTestBundle(BlockSourceInfo{
		Name:     "sf-cdn",
		Kind:     protocol.BlockSourceCDN,
		Endpoint: srv.URL,
	}))
	f.retryBaseDelay = 5 * time.Millisecond
	defer f.Close()

	ctxA, cancelA := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	var errA, errB error
	var gotB []byte

	wg.Add(1)
	go func() {
		defer wg.Done()
		_, errA = f.FetchBlock(ctxA, hash)
	}()

	<-firstStarted
	wg.Add(1)
	go func() {
		defer wg.Done()
		gotB, errB = f.FetchBlock(context.Background(), hash)
	}()

	// Give goroutine B a moment to join the in-flight singleflight call, then cancel A.
	time.Sleep(40 * time.Millisecond)
	cancelA()
	wg.Wait()

	if !errors.Is(errA, context.Canceled) {
		t.Fatalf("expected caller A to get context.Canceled, got %v", errA)
	}
	if errB != nil || !bytes.Equal(gotB, payload) {
		t.Fatalf("caller B must not fail due to caller A cancellation: err=%v len=%d", errB, len(gotB))
	}
}

func TestBlockFetcherUploadRetryTransient503(t *testing.T) {
	payload := []byte("idempotent-upload-retry-block")
	wantHash := aran.BlockHash(payload)

	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut || r.URL.Path != "/v1/blocks" {
			http.NotFound(w, r)
			return
		}
		body, _ := io.ReadAll(r.Body)
		if !bytes.Equal(body, payload) {
			http.Error(w, "body mismatch", http.StatusBadRequest)
			return
		}
		if attempts.Add(1) <= 2 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusCreated)
	}))
	defer srv.Close()

	f := NewCachingBlockFetcher(nil, nil, "default", makeTestBundle(BlockSourceInfo{
		Name:        "flaky-bs",
		Kind:        protocol.BlockSourceBlockServer,
		Endpoint:    srv.URL,
		AllowUpload: true,
	}))
	f.retryBaseDelay = 5 * time.Millisecond
	defer f.Close()

	gotHash, err := f.UploadBlock(context.Background(), payload)
	if err != nil {
		t.Fatalf("UploadBlock should retry and succeed, got %v", err)
	}
	if gotHash != wantHash {
		t.Fatalf("hash mismatch: got %s want %s", gotHash, wantHash)
	}
	if attempts.Load() != 3 {
		t.Fatalf("expected 3 upload attempts, got %d", attempts.Load())
	}
}

func TestAPIClientGetManifestRetryOnTransient502(t *testing.T) {
	manifestBody := []byte(`{"block_list":["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA,5"],"block_size":1024,"method":"NONE","size":5}`)
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if attempts.Add(1) <= 2 {
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte(`{"error":"upstream timeout"}`))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(manifestBody)
	}))
	defer srv.Close()

	api := NewAPIClient(srv.URL, "tok")
	api.retryBaseDelay = 5 * time.Millisecond

	got, err := api.GetManifest(context.Background(), "default", "/doc.txt")
	if err != nil {
		t.Fatalf("GetManifest should recover after 502, got %v", err)
	}
	if !bytes.Equal(got, manifestBody) {
		t.Fatalf("manifest mismatch")
	}
	if attempts.Load() != 3 {
		t.Fatalf("expected 3 attempts, got %d", attempts.Load())
	}
}

func TestFetchFromCDNRetriesManifestAndFlakyBlock(t *testing.T) {
	plaintext := bytes.Repeat([]byte("aran-resilient-download-payload-0123456789\n"), 200)
	up := &memBlockUploader{blocks: make(map[string][]byte)}
	_, rawManifest, err := aran.EncryptStream(context.Background(), bytes.NewReader(plaintext), aran.EncryptOptions{
		Method:        "AES-GCM-DET",
		BlockSize:     4096,
		EmbedPlainKey: true,
	}, up)
	if err != nil {
		t.Fatalf("EncryptStream: %v", err)
	}

	var manifestHits atomic.Int32
	blockHits := make(map[string]int)
	var mu sync.Mutex

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/sample.txt.Aran" {
			if manifestHits.Add(1) == 1 {
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(rawManifest)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/meta/") {
			h := strings.ToUpper(strings.TrimPrefix(r.URL.Path, "/meta/"))
			mu.Lock()
			blockHits[h]++
			hit := blockHits[h]
			mu.Unlock()
			if hit == 1 {
				// First attempt returns 503
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			if hit == 2 {
				// Second attempt returns corrupted bytes (triggers integrity retry)
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("corrupt-block-frame"))
				return
			}
			if ct, ok := up.blocks[h]; ok {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(ct)
				return
			}
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	outPath := filepath.Join(t.TempDir(), "sample.txt")
	res, err := FetchFromCDN(context.Background(), FetchOptions{
		Source:      srv.URL + "/sample.txt.Aran",
		OutputPath:  outPath,
		CDNEndpoint: srv.URL + "/meta",
		CacheDir:    "-",
		Concurrency: 2,
	})
	if err != nil {
		t.Fatalf("FetchFromCDN should succeed via retries, got: %v", err)
	}
	if res.Bytes != int64(len(plaintext)) {
		t.Fatalf("size mismatch: got %d want %d", res.Bytes, len(plaintext))
	}
	got, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("downloaded file content mismatch")
	}
	if manifestHits.Load() < 2 {
		t.Fatalf("expected manifest retry, hits=%d", manifestHits.Load())
	}
}

func TestNFSOpenWriteSeedFailureAbortsInsteadOfTruncating(t *testing.T) {
	plaintext := []byte("important-data-must-not-be-silently-truncated")
	up := &memBlockUploader{blocks: make(map[string][]byte)}
	manifest, rawManifest, err := aran.EncryptStream(context.Background(), bytes.NewReader(plaintext), aran.EncryptOptions{
		Method:        "AES-GCM-DET",
		BlockSize:     4096,
		EmbedPlainKey: true,
	}, up)
	if err != nil {
		t.Fatalf("EncryptStream: %v", err)
	}

	// Block server always fails with 500 so seeding the existing file must fail.
	blockSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer blockSrv.Close()

	metaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/vaults/default/tree":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"entries": []TreeNode{
					{
						Name:      "note.txt",
						Path:      "/note.txt",
						IsDir:     false,
						SizeBytes: manifest.Size,
						ETag:      "etag-note",
						Manifest:  rawManifest,
						UpdatedAt: time.Now().UTC(),
					},
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/vaults/default/manifests":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(rawManifest)
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer metaSrv.Close()

	cfg := protocol.DefaultClientConfig(uuid.Nil)
	cfg.DirectBlockFetch = true
	cfg.DefaultVault = "default"
	cfg.CacheDir = "-"
	prof := &Profile{
		ServerURL: metaSrv.URL,
		Token:     "tok",
		Bundle: &ConfigBundle{
			Config: cfg,
			BlockSources: []BlockSourceInfo{
				{
					Name:     "failing-bs",
					Kind:     protocol.BlockSourceBlockServer,
					Endpoint: blockSrv.URL,
				},
			},
		},
	}

	ls, err := NewLocalServer(LocalServerOptions{
		Profile:          prof,
		DisableProtocols: true,
		CacheDir:         "-",
	})
	if err != nil {
		t.Fatalf("NewLocalServer: %v", err)
	}
	ls.allowWrite = true
	ls.fetcher.retryBaseDelay = 5 * time.Millisecond
	defer ls.Close()

	bfs := &aranBillyFS{
		srv: ls,
		dav: &localWebDAVFS{srv: ls, rawMode: false},
	}

	f, openErr := bfs.OpenFile("/note.txt", os.O_RDWR, 0o644)
	if openErr == nil {
		_ = f.Close()
		t.Fatalf("expected OpenFile(O_RDWR) to fail when seeding existing file blocks fails, not silently truncate")
	}
}

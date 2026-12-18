package client

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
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

	"github.com/aran-fs/aran-core/aran"
	arancache "github.com/aran-fs/aran-core/cache"
	"github.com/aran-fs/aran-core/protocol"
	"github.com/google/uuid"
)

func TestProfileSaveAndLoad(t *testing.T) {
	p := filepath.Join(t.TempDir(), "profile.json")
	in := &Profile{
		ServerURL:  "https://meta.example.com",
		Token:      "ms_live_test_token",
		Email:      "user@example.com",
		TenantSlug: "demo",
		Bundle: &ConfigBundle{
			Config: protocol.DefaultClientConfig(uuid.Nil),
		},
	}
	if err := SaveProfile(p, in); err != nil {
		t.Fatalf("SaveProfile: %v", err)
	}
	out, err := LoadProfile(p)
	if err != nil {
		t.Fatalf("LoadProfile: %v", err)
	}
	if out.ServerURL != in.ServerURL || out.Token != in.Token || out.TenantSlug != in.TenantSlug {
		t.Fatalf("profile mismatch: got %+v", out)
	}
}

func TestCachingBlockFetcherDirectBlockServerAndCacheHit(t *testing.T) {
	sample := bytes.Repeat([]byte("hello-aran-cli-block-"), 32)
	hash := aran.BlockHash(sample)

	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(strings.ToUpper(r.URL.Path), "/"+hash) {
			hits++
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(sample)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	cfg := protocol.DefaultClientConfig(uuid.Nil)
	cfg.DirectBlockFetch = true
	bundle := &ConfigBundle{
		Config: cfg,
		BlockSources: []BlockSourceInfo{
			{
				Name:     "test-bs",
				Kind:     protocol.BlockSourceBlockServer,
				Endpoint: srv.URL,
				Priority: 10,
			},
		},
	}

	c := arancache.NewTieredCache(4<<20, t.TempDir(), 8<<20)
	fetcher := NewCachingBlockFetcher(nil, c, "default", bundle)
	defer fetcher.Close()

	got1, err := fetcher.FetchBlock(context.Background(), hash)
	if err != nil || !bytes.Equal(got1, sample) {
		t.Fatalf("first FetchBlock failed: err=%v len=%d", err, len(got1))
	}
	got2, err := fetcher.FetchBlock(context.Background(), hash)
	if err != nil || !bytes.Equal(got2, sample) {
		t.Fatalf("second FetchBlock failed: err=%v len=%d", err, len(got2))
	}
	if hits != 1 {
		t.Fatalf("expected second read to hit local cache (1 HTTP hit), got %d hits", hits)
	}
}

type memBlockUploader struct {
	mu     sync.Mutex
	blocks map[string][]byte
}

func (m *memBlockUploader) CheckBlocks(_ context.Context, hashes []string) (map[string]bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[string]bool, len(hashes))
	for _, h := range hashes {
		if _, ok := m.blocks[strings.ToUpper(h)]; ok {
			out[strings.ToUpper(h)] = true
		}
	}
	return out, nil
}

func (m *memBlockUploader) UploadBlock(_ context.Context, ct []byte) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	h := aran.BlockHash(ct)
	m.blocks[h] = append([]byte(nil), ct...)
	return h, nil
}

func TestFetchFromCDNEndToEnd(t *testing.T) {
	plaintext := bytes.Repeat([]byte("cdn-ivjn-us-decrypted-stream-"), 128)
	store := &memBlockUploader{blocks: make(map[string][]byte)}
	_, manifestJSON, err := aran.EncryptStream(context.Background(), bytes.NewReader(plaintext), aran.EncryptOptions{
		Method:        "AES",
		BlockSize:     1024,
		EmbedPlainKey: true,
	}, store)
	if err != nil {
		t.Fatalf("EncryptStream: %v", err)
	}

	cdnSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/manifests/demo.txt.Aran" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(manifestJSON)
			return
		}
		h := strings.ToUpper(strings.TrimPrefix(r.URL.Path, "/"))
		store.mu.Lock()
		blk, ok := store.blocks[h]
		store.mu.Unlock()
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(blk)
	}))
	defer cdnSrv.Close()

	outFile := filepath.Join(t.TempDir(), "demo.txt")
	res, err := FetchFromCDN(context.Background(), FetchOptions{
		Source:      cdnSrv.URL + "/manifests/demo.txt.Aran",
		OutputPath:  outFile,
		CDNEndpoint: cdnSrv.URL,
		CacheDir:    "-",
	})
	if err != nil {
		t.Fatalf("FetchFromCDN: %v", err)
	}
	got, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatalf("read output: %v", err)
	}
	if !bytes.Equal(got, plaintext) || res.Bytes != int64(len(plaintext)) {
		t.Fatalf("decrypted output mismatch: got %d bytes, want %d", len(got), len(plaintext))
	}
}

func TestUploadAndDownloadFileRoundTrip(t *testing.T) {
	var mu sync.Mutex
	blocksMap := make(map[string][]byte)
	manifests := make(map[string][]byte)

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
				if _, ok := blocksMap[strings.ToUpper(h)]; ok {
					owned = append(owned, strings.ToUpper(h))
				}
			}
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"owned": owned})
		case r.Method == http.MethodPut && r.URL.Path == "/v1/client/blocks":
			ct, _ := io.ReadAll(r.Body)
			h := aran.BlockHash(ct)
			mu.Lock()
			blocksMap[h] = ct
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"hash": h})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/client/blocks/"):
			h := strings.ToUpper(strings.TrimPrefix(r.URL.Path, "/v1/client/blocks/"))
			mu.Lock()
			ct, ok := blocksMap[h]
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
			_ = json.NewEncoder(w).Encode(TreeNode{Path: p, Name: filepath.Base(p)})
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
		default:
			http.NotFound(w, r)
		}
	}))
	defer metaSrv.Close()

	cfg := protocol.DefaultClientConfig(uuid.Nil)
	cfg.DirectBlockFetch = false
	cfg.CacheDir = t.TempDir()
	prof := &Profile{
		ServerURL:  metaSrv.URL,
		Token:      "ms_live_test",
		TenantSlug: "demo",
		Bundle: &ConfigBundle{
			Config:        cfg,
			ProxyFallback: true,
		},
	}

	tmp := t.TempDir()
	srcFile := filepath.Join(tmp, "upload.bin")
	want := bytes.Repeat([]byte("upload-download-roundtrip-"), 200)
	if err := os.WriteFile(srcFile, want, 0o600); err != nil {
		t.Fatal(err)
	}

	upRes, err := UploadFile(context.Background(), prof, UploadOptions{
		LocalPath:  srcFile,
		RemotePath: "/docs/upload.bin",
		Method:     "AES",
		BlockSize:  1024,
	})
	if err != nil {
		t.Fatalf("UploadFile: %v", err)
	}
	if upRes.RemotePath != "/docs/upload.bin" || upRes.SizeBytes != int64(len(want)) {
		t.Fatalf("unexpected UploadResult: %+v", upRes)
	}

	dstFile := filepath.Join(tmp, "downloaded.bin")
	dlRes, err := DownloadFile(context.Background(), prof, DownloadOptions{
		RemotePath: "/docs/upload.bin",
		OutputPath: dstFile,
	})
	if err != nil {
		t.Fatalf("DownloadFile: %v", err)
	}
	got, err := os.ReadFile(dstFile)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) || dlRes.Bytes != int64(len(want)) {
		t.Fatalf("downloaded bytes mismatch: got %d want %d", len(got), len(want))
	}
}

func newTestMetaServer(t *testing.T) (*httptest.Server, *sync.Mutex, map[string][]byte) {
	t.Helper()
	var mu sync.Mutex
	blocksMap := make(map[string][]byte)
	manifests := make(map[string][]byte) // key: vault + ":" + path

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/client/blocks/check":
			var req struct {
				Hashes []string `json:"hashes"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			var owned []string
			mu.Lock()
			for _, h := range req.Hashes {
				if _, ok := blocksMap[strings.ToUpper(h)]; ok {
					owned = append(owned, strings.ToUpper(h))
				}
			}
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"owned": owned})
		case r.Method == http.MethodPut && r.URL.Path == "/v1/client/blocks":
			ct, _ := io.ReadAll(r.Body)
			h := aran.BlockHash(ct)
			mu.Lock()
			blocksMap[h] = ct
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"hash": h})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/client/blocks/"):
			h := strings.ToUpper(strings.TrimPrefix(r.URL.Path, "/v1/client/blocks/"))
			mu.Lock()
			ct, ok := blocksMap[h]
			mu.Unlock()
			if !ok {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write(ct)
		case strings.HasPrefix(r.URL.Path, "/v1/vaults/") && strings.HasSuffix(r.URL.Path, "/manifests"):
			parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/v1/vaults/"), "/")
			vault := parts[0]
			p := r.URL.Query().Get("path")
			if r.Method == http.MethodPut {
				raw, _ := io.ReadAll(r.Body)
				mu.Lock()
				manifests[vault+":"+p] = raw
				mu.Unlock()
				_ = json.NewEncoder(w).Encode(TreeNode{Path: p, Name: filepath.Base(p), UpdatedAt: time.Now().UTC()})
				return
			}
			if r.Method == http.MethodGet {
				mu.Lock()
				raw, ok := manifests[vault+":"+p]
				mu.Unlock()
				if !ok {
					http.NotFound(w, r)
					return
				}
				_, _ = w.Write(raw)
				return
			}
		case strings.HasPrefix(r.URL.Path, "/v1/vaults/") && strings.HasSuffix(r.URL.Path, "/tree"):
			parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/v1/vaults/"), "/")
			vault := parts[0]
			mu.Lock()
			var entries []TreeNode
			prefix := vault + ":"
			for k, raw := range manifests {
				if !strings.HasPrefix(k, prefix) {
					continue
				}
				p := strings.TrimPrefix(k, prefix)
				m, _ := aran.ParseManifest(raw)
				sz := int64(0)
				if m != nil {
					sz = m.Size
				}
				entries = append(entries, TreeNode{
					Name:          filepath.Base(p),
					Path:          p,
					SizeBytes:     sz,
					ManifestBytes: len(raw),
					UpdatedAt:     time.Now().UTC(),
				})
			}
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"entries": entries})
		default:
			http.NotFound(w, r)
		}
	}))
	return srv, &mu, manifests
}

func TestManagerSecurityHeadersAndCSRFGuards(t *testing.T) {
	metaSrv, _, _ := newTestMetaServer(t)
	defer metaSrv.Close()

	cfg := protocol.DefaultClientConfig(uuid.Nil)
	cfg.Version = 3
	cfg.AllowWrite = false
	cfg.CacheDir = t.TempDir()
	prof := &Profile{
		ServerURL:  metaSrv.URL,
		Token:      "ms_live_test",
		TenantSlug: "demo",
		Bundle: &ConfigBundle{
			Config:        cfg,
			ProxyFallback: true,
		},
	}
	mgr := NewManager(LocalServerOptions{Profile: prof}, "127.0.0.1:18080")
	defer mgr.Shutdown()
	h := mgr.Handler()

	// 1. UI framing & security headers
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:18080/_ui/", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /_ui/ = %d", rec.Code)
	}
	if !strings.Contains(rec.Header().Get("Content-Security-Policy"), "frame-ancestors 'none'") {
		t.Fatalf("missing frame-ancestors CSP: %q", rec.Header().Get("Content-Security-Policy"))
	}

	// 2. DNS rebinding Host rejected
	reqBadHost := httptest.NewRequest(http.MethodGet, "http://evil.attacker.test:18080/_api/status", nil)
	recBadHost := httptest.NewRecorder()
	h.ServeHTTP(recBadHost, reqBadHost)
	if recBadHost.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for foreign Host header, got %d", recBadHost.Code)
	}

	// 3. Cross-origin mutation rejected
	reqCSRF := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:18080/_api/cache/purge", strings.NewReader(`{"target":"all"}`))
	reqCSRF.Header.Set("Origin", "https://evil.example")
	reqCSRF.Header.Set("Content-Type", "application/json")
	recCSRF := httptest.NewRecorder()
	h.ServeHTTP(recCSRF, reqCSRF)
	if recCSRF.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-origin POST, got %d", recCSRF.Code)
	}

	// 4. allow_write=false blocks mkdir / move / delete / file PUT
	for _, tc := range []struct {
		method, path, body string
	}{
		{http.MethodPost, "/_api/mkdir", `{"path":"/newdir"}`},
		{http.MethodPost, "/_api/move", `{"src":"/a","dst":"/b"}`},
		{http.MethodDelete, "/_api/node?path=/a", ""},
		{http.MethodPut, "/_api/file?vault=default&path=/a.txt", "hello"},
	} {
		r := httptest.NewRequest(tc.method, "http://127.0.0.1:18080"+tc.path, strings.NewReader(tc.body))
		if tc.method != http.MethodPut && tc.body != "" {
			r.Header.Set("Content-Type", "application/json")
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusForbidden {
			t.Fatalf("%s %s with allow_write=false: got %d, want 403", tc.method, tc.path, w.Code)
		}
	}

	// 5. Stale config base_version returns 409 Conflict
	reqStale := httptest.NewRequest(http.MethodPut, "http://127.0.0.1:18080/_api/config", strings.NewReader(`{"base_version":1,"allow_write":true}`))
	reqStale.Header.Set("Content-Type", "application/json")
	recStale := httptest.NewRecorder()
	h.ServeHTTP(recStale, reqStale)
	if recStale.Code != http.StatusConflict {
		t.Fatalf("expected 409 for stale base_version, got %d (%s)", recStale.Code, recStale.Body.String())
	}
}

func TestUploadWrapPasswordExplicitVaultAndActiveContentIsolation(t *testing.T) {
	metaSrv, mu, manifests := newTestMetaServer(t)
	defer metaSrv.Close()

	cfg := protocol.DefaultClientConfig(uuid.Nil)
	cfg.AllowWrite = true
	cfg.WebDAVMode = "raw" // verify /_api/file works regardless of WebDAV mode!
	cfg.DirectBlockFetch = false
	cfg.CacheDir = t.TempDir()
	prof := &Profile{
		ServerURL:  metaSrv.URL,
		Token:      "ms_live_test",
		TenantSlug: "demo",
		Bundle: &ConfigBundle{
			Config:        cfg,
			ProxyFallback: true,
			Vaults: []VaultInfo{
				{Slug: "default", Name: "Default", DefaultMethod: "AES", DefaultBlockSize: 1024},
				{Slug: "secret", Name: "Secret", DefaultMethod: "AES", DefaultBlockSize: 1024, DefaultPassword: "vault-pass-123"},
			},
		},
	}
	mgr := NewManager(LocalServerOptions{Profile: prof}, "127.0.0.1:18080")
	defer mgr.Shutdown()
	h := mgr.Handler()

	// Upload active HTML file explicitly to vault "secret" while active vault is "default"
	htmlPayload := "<html><script>alert(1)</script></html>"
	reqPut := httptest.NewRequest(http.MethodPut, "http://127.0.0.1:18080/_api/file?vault=secret&path=/evil.html", strings.NewReader(htmlPayload))
	recPut := httptest.NewRecorder()
	h.ServeHTTP(recPut, reqPut)
	if recPut.Code != http.StatusCreated {
		t.Fatalf("PUT /_api/file = %d (%s)", recPut.Code, recPut.Body.String())
	}

	// Verify manifest stored in vault "secret" uses key_wrap (DefaultPassword applied!)
	mu.Lock()
	rawManifest, ok := manifests["secret:/evil.html"]
	mu.Unlock()
	if !ok {
		t.Fatalf("manifest not stored in explicit vault 'secret'")
	}
	m, err := aran.ParseManifest(rawManifest)
	if err != nil {
		t.Fatalf("ParseManifest: %v", err)
	}
	if m.KeyWrap == nil {
		t.Fatalf("expected key_wrap on manifest uploaded to password-protected vault")
	}

	// Verify GET /_api/file isolates active HTML content with nosniff, sandbox CSP, and attachment disposition
	reqGet := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:18080/_api/file?vault=secret&path=/evil.html", nil)
	recGet := httptest.NewRecorder()
	h.ServeHTTP(recGet, reqGet)
	if recGet.Code != http.StatusOK {
		t.Fatalf("GET /_api/file = %d (%s)", recGet.Code, recGet.Body.String())
	}
	if recGet.Body.String() != htmlPayload {
		t.Fatalf("decrypted body mismatch: got %q", recGet.Body.String())
	}
	if recGet.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing nosniff header")
	}
	if !strings.Contains(recGet.Header().Get("Content-Disposition"), "attachment") {
		t.Fatalf("expected attachment disposition for HTML, got %q", recGet.Header().Get("Content-Disposition"))
	}
	if !strings.Contains(recGet.Header().Get("Content-Security-Policy"), "sandbox") {
		t.Fatalf("expected sandbox CSP for HTML, got %q", recGet.Header().Get("Content-Security-Policy"))
	}
}

func TestTruncatedWriteDoesNotCommitAndFailedUnmountRetainsHandle(t *testing.T) {
	metaSrv, mu, manifests := newTestMetaServer(t)
	defer metaSrv.Close()

	cfg := protocol.DefaultClientConfig(uuid.Nil)
	cfg.AllowWrite = true
	cfg.CacheDir = t.TempDir()
	prof := &Profile{
		ServerURL:  metaSrv.URL,
		Token:      "ms_live_test",
		TenantSlug: "demo",
		Bundle:     &ConfigBundle{Config: cfg, ProxyFallback: true},
	}
	ls, err := NewLocalServer(LocalServerOptions{Profile: prof})
	if err != nil {
		t.Fatalf("NewLocalServer: %v", err)
	}
	defer ls.Close()

	// Truncated write (expectedLen=100, only wrote 5 bytes) must NOT commit in Close()
	wfs := &localWebDAVFS{srv: ls}
	ctx := context.WithValue(context.Background(), ctxKeyExpectedLen{}, int64(100))
	f, err := wfs.OpenFile(ctx, "/partial.bin", os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		t.Fatalf("OpenFile: %v", err)
	}
	if _, err := f.Write([]byte("short")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if err := f.Close(); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("expected ErrUnexpectedEOF on truncated Close, got %v", err)
	}
	mu.Lock()
	_, committed := manifests["default:/partial.bin"]
	mu.Unlock()
	if committed {
		t.Fatalf("truncated write must not commit manifest")
	}

	// Failed unmount retains handle so retry can succeed
	mgr := NewManager(LocalServerOptions{Profile: prof}, "127.0.0.1:18080")
	defer mgr.Shutdown()
	attempts := 0
	mgr.mountHandle = &MountHandle{
		MountPoint: "X:",
		Driver:     "winfsp",
		unmountFn: func() error {
			attempts++
			if attempts == 1 {
				return errors.New("drive busy")
			}
			return nil
		},
	}
	if err := mgr.UnmountLocal(); err == nil {
		t.Fatalf("expected first unmount to fail")
	}
	if mounted, _, _ := mgr.MountStatus(); !mounted {
		t.Fatalf("handle must be retained after failed unmount")
	}
	if err := mgr.UnmountLocal(); err != nil {
		t.Fatalf("expected retry unmount to succeed, got %v", err)
	}
	if mounted, _, _ := mgr.MountStatus(); mounted {
		t.Fatalf("handle should be cleared after successful unmount")
	}
}

func TestUploadDownloadAndWebDAVAESGCMDetWithMLKEM(t *testing.T) {
	metaSrv, _, _ := newTestMetaServer(t)
	defer metaSrv.Close()

	ek, dkSeed, err := aran.GenerateMLKEMKeypair("ml-kem-768")
	if err != nil {
		t.Fatalf("GenerateMLKEMKeypair: %v", err)
	}
	ekB64 := base64.StdEncoding.EncodeToString(ek)
	dkB64 := base64.StdEncoding.EncodeToString(dkSeed)

	tmp := t.TempDir()
	want := bytes.Repeat([]byte("Aran-CLI-AES-GCM-DET-ML-KEM-768-"), 150)
	srcFile := filepath.Join(tmp, "pqc.bin")
	if err := os.WriteFile(srcFile, want, 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := protocol.DefaultClientConfig(uuid.Nil)
	cfg.CacheDir = filepath.Join(tmp, "cache")
	prof := &Profile{
		ServerURL:  metaSrv.URL,
		Token:      "ms_live_pqc",
		TenantSlug: "pqc",
		Bundle: &ConfigBundle{
			Config:        cfg,
			ProxyFallback: true,
			Vaults: []VaultInfo{
				{Slug: "default", DefaultPassword: dkB64},
			},
		},
	}

	upRes, err := UploadFile(context.Background(), prof, UploadOptions{
		LocalPath:    srcFile,
		RemotePath:   "/vault/pqc.bin",
		Method:       "AES-GCM-DET",
		BlockSize:    1024,
		KEMPublicKey: ekB64,
		KEM:          "ml-kem-768",
	})
	if err != nil {
		t.Fatalf("UploadFile AES-GCM-DET + ML-KEM: %v", err)
	}
	if upRes.Method != "AES-GCM-DET" || upRes.SizeBytes != int64(len(want)) {
		t.Fatalf("unexpected UploadResult: %+v", upRes)
	}

	// Download via DownloadFile using explicit ML-KEM seed
	dstFile := filepath.Join(tmp, "pqc.out")
	dlRes, err := DownloadFile(context.Background(), prof, DownloadOptions{
		RemotePath: "/vault/pqc.bin",
		OutputPath: dstFile,
		Password:   dkB64,
	})
	if err != nil {
		t.Fatalf("DownloadFile ML-KEM: %v", err)
	}
	got, err := os.ReadFile(dstFile)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) || dlRes.Method != "AES-GCM-DET" {
		t.Fatalf("DownloadFile mismatch: got %d bytes method=%s", len(got), dlRes.Method)
	}

	// Read via LocalServer (WebDAV/SMB/NFS/WinFsp reader path)
	ls, err := NewLocalServer(LocalServerOptions{Profile: prof})
	if err != nil {
		t.Fatalf("NewLocalServer: %v", err)
	}
	defer ls.Close()
	r, err := ls.openDecryptedReaderForVault(context.Background(), "default", &TreeNode{Path: "/vault/pqc.bin"})
	if err != nil {
		t.Fatalf("openDecryptedReaderForVault ML-KEM: %v", err)
	}
	streamed, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if !bytes.Equal(streamed, want) {
		t.Fatalf("LocalServer ML-KEM stream mismatch")
	}
}

func TestParseAranURLAndFetchFromCDNAranSchemeAndSecretRejection(t *testing.T) {
	cases := []struct {
		raw      string
		manifest string
		base     string
		key      string
		pass     string
	}{
		{"aran://cdn.example.com/videos/demo.mp4.Aran?key=myk&pass=mypw", "https://cdn.example.com/videos/demo.mp4.Aran", "https://cdn.example.com/meta", "myk", "mypw"},
		{"web+aran://cdn.example.com/a.bin.Aran", "https://cdn.example.com/a.bin.Aran", "https://cdn.example.com/meta", "", ""},
		{"aran%3A%2F%2Fcdn.example.com%2Fdir%2Ffile.Aran%3Fkey%3Dk1", "https://cdn.example.com/dir/file.Aran", "https://cdn.example.com/meta", "k1", ""},
		{"aran://aran://cdn.example.com/double.Aran?key=k2", "https://cdn.example.com/double.Aran", "https://cdn.example.com/meta", "k2", ""},
	}
	for _, tc := range cases {
		info, err := ParseAranURL(tc.raw)
		if err != nil {
			t.Fatalf("ParseAranURL(%q): %v", tc.raw, err)
		}
		if info.ManifestURL != tc.manifest || info.BlockBase != tc.base || info.URLKey != tc.key || info.URLPass != tc.pass {
			t.Fatalf("ParseAranURL(%q) = %+v, want manifest=%s base=%s key=%s pass=%s",
				tc.raw, info, tc.manifest, tc.base, tc.key, tc.pass)
		}
	}

	// Build local offline PQC pool and serve it over TLS for end-to-end aran:// FetchFromCDN testing.
	tmp := t.TempDir()
	ek, dkSeed, err := aran.GenerateMLKEMKeypair("ml-kem-768")
	if err != nil {
		t.Fatal(err)
	}
	ekB64 := base64.StdEncoding.EncodeToString(ek)
	dkB64 := base64.StdEncoding.EncodeToString(dkSeed)

	want := bytes.Repeat([]byte("aran-scheme-pqc-stream-"), 110)
	inPath := filepath.Join(tmp, "sample.bin")
	if err := os.WriteFile(inPath, want, 0o600); err != nil {
		t.Fatal(err)
	}
	manifestPath := filepath.Join(tmp, "sample.bin.Aran")
	poolDir := filepath.Join(tmp, "meta")
	if _, err := EncryptLocalFile(context.Background(), LocalEncryptOptions{
		InputPath:    inPath,
		OutputPath:   manifestPath,
		PoolDir:      poolDir,
		Method:       "AES-GCM-DET",
		BlockSize:    512,
		KEMPublicKey: ekB64,
		KEM:          "ml-kem-768",
	}); err != nil {
		t.Fatalf("EncryptLocalFile: %v", err)
	}
	rawManifest, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}

	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/sub/sample.bin.Aran" {
			_, _ = w.Write(rawManifest)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/meta/") {
			h := strings.TrimPrefix(r.URL.Path, "/meta/")
			blk, rErr := os.ReadFile(filepath.Join(poolDir, strings.ToUpper(h)))
			if rErr != nil {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write(blk)
			return
		}
		http.NotFound(w, r)
	}))
	defer tlsSrv.Close()

	host := strings.TrimPrefix(tlsSrv.URL, "https://")
	aranURLWithPass := "aran://" + host + "/sub/sample.bin.Aran?pass=" + dkB64
	outFile := filepath.Join(tmp, "out.bin")

	// Strictly reject ML-KEM seed supplied only via URL ?pass=
	if _, err := FetchFromCDN(context.Background(), FetchOptions{
		Source:     aranURLWithPass,
		OutputPath: outFile,
		CacheDir:   "-",
		HTTPClient: tlsSrv.Client(),
	}); err == nil || !strings.Contains(err.Error(), "?pass=") {
		t.Fatalf("expected ML-KEM URL ?pass= rejection, got %v", err)
	}

	// Succeed when KEMPrivateKey is supplied out-of-band
	res, err := FetchFromCDN(context.Background(), FetchOptions{
		Source:        "aran://" + host + "/sub/sample.bin.Aran",
		OutputPath:    outFile,
		KEMPrivateKey: dkB64,
		CacheDir:      filepath.Join(tmp, "cdn-cache"),
		HTTPClient:    tlsSrv.Client(),
	})
	if err != nil {
		t.Fatalf("FetchFromCDN aran:// ML-KEM failed: %v", err)
	}
	got, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) || res.Method != "AES-GCM-DET" {
		t.Fatalf("fetched content mismatch: len=%d method=%s", len(got), res.Method)
	}
}

func TestOfflineEncryptInspectVerifyAndFaultDetection(t *testing.T) {
	tmp := t.TempDir()
	// Include duplicate full blocks to verify dedup ratio reporting
	blockA := bytes.Repeat([]byte("DEDUP-BLOCK-A-16"), 16) // 256 bytes
	blockB := bytes.Repeat([]byte("TAIL-"), 12)             // 60 bytes
	payload := append(append(append([]byte{}, blockA...), blockA...), blockB...)

	inPath := filepath.Join(tmp, "dup.bin")
	if err := os.WriteFile(inPath, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	manifestPath := filepath.Join(tmp, "dup.bin.Aran")
	poolDir := filepath.Join(tmp, "blocks")

	encRes, err := EncryptLocalFile(context.Background(), LocalEncryptOptions{
		InputPath:  inPath,
		OutputPath: manifestPath,
		PoolDir:    poolDir,
		Method:     "AES-GCM-DET",
		BlockSize:  256,
		Password:   "pw-test",
	})
	if err != nil {
		t.Fatalf("EncryptLocalFile: %v", err)
	}
	if encRes.Blocks != 3 || encRes.UniqueBlocks != 2 {
		t.Fatalf("expected 3 total / 2 unique blocks, got %+v", encRes)
	}

	insp, err := InspectManifest(context.Background(), manifestPath)
	if err != nil {
		t.Fatalf("InspectManifest: %v", err)
	}
	if insp.Method != "AES-GCM-DET" || insp.KeyMode != "password" || insp.UniqueBlocks != 2 || insp.DedupRatio <= 0 {
		t.Fatalf("unexpected ManifestInspection: %+v", insp)
	}

	ver, err := VerifyLocalManifest(manifestPath, poolDir)
	if err != nil || !ver.OK || ver.VerifiedBlocks != 2 {
		t.Fatalf("VerifyLocalManifest failed: ver=%+v err=%v", ver, err)
	}

	// Corrupt one block and verify detection
	entries, err := os.ReadDir(poolDir)
	if err != nil || len(entries) < 2 {
		t.Fatalf("unexpected pool entries: %v", err)
	}
	targetBlk := filepath.Join(poolDir, entries[0].Name())
	origBytes, err := os.ReadFile(targetBlk)
	if err != nil {
		t.Fatal(err)
	}
	corrupt := append([]byte{}, origBytes...)
	corrupt[0] ^= 0xff
	if err := os.WriteFile(targetBlk, corrupt, 0o644); err != nil {
		t.Fatal(err)
	}
	verCorrupt, err := VerifyLocalManifest(manifestPath, poolDir)
	if err != nil || verCorrupt.OK || len(verCorrupt.CorruptBlocks) != 1 {
		t.Fatalf("expected 1 corrupt block, got %+v err=%v", verCorrupt, err)
	}

	// Delete the other block and verify missing detection
	missingBlk := filepath.Join(poolDir, entries[1].Name())
	if err := os.Remove(missingBlk); err != nil {
		t.Fatal(err)
	}
	verMissing, err := VerifyLocalManifest(manifestPath, poolDir)
	if err != nil || verMissing.OK || len(verMissing.MissingBlocks) != 1 || len(verMissing.CorruptBlocks) != 1 {
		t.Fatalf("expected 1 missing + 1 corrupt block, got %+v err=%v", verMissing, err)
	}
}

func TestManifestCacheBoundedAndInvalidationCleared(t *testing.T) {
	metaSrv, _, _ := newTestMetaServer(t)
	defer metaSrv.Close()

	tmp := t.TempDir()
	cfg := protocol.DefaultClientConfig(uuid.Nil)
	cfg.CacheDir = filepath.Join(tmp, "cache")
	prof := &Profile{
		ServerURL: metaSrv.URL,
		Token:     "ms_live_cache",
		Bundle: &ConfigBundle{
			Config: cfg,
			Vaults: []VaultInfo{{Slug: "default", DefaultMethod: "AES-GCM-DET"}},
		},
	}
	ls, err := NewLocalServer(LocalServerOptions{Profile: prof})
	if err != nil {
		t.Fatalf("NewLocalServer: %v", err)
	}
	defer ls.Close()

	// Seed manifest on server so loadManifestForVault hits HTTP path for varying ETags
	if err := ls.commitFileToVault(context.Background(), "default", "/item.bin", false, bytes.NewReader([]byte("cached-item"))); err != nil {
		t.Fatalf("commitFileToVault: %v", err)
	}
	for i := 0; i < maxManifestCacheEntries+40; i++ {
		node := &TreeNode{
			Path: "/item.bin",
			ETag: uuid.NewString(),
		}
		if _, err := ls.loadManifestForVault(context.Background(), "default", node); err != nil {
			t.Fatalf("loadManifestForVault %d: %v", i, err)
		}
	}
	ls.dirCacheMu.RLock()
	gotLen := len(ls.manifestCache)
	gotOrderLen := len(ls.manifestOrder)
	ls.dirCacheMu.RUnlock()
	if gotLen != maxManifestCacheEntries || gotOrderLen != maxManifestCacheEntries {
		t.Fatalf("expected manifestCache capped at %d, got cache=%d order=%d", maxManifestCacheEntries, gotLen, gotOrderLen)
	}

	ls.InvalidateTreeCache()
	ls.dirCacheMu.RLock()
	clearedLen := len(ls.manifestCache)
	clearedOrderLen := len(ls.manifestOrder)
	ls.dirCacheMu.RUnlock()
	if clearedLen != 0 || clearedOrderLen != 0 {
		t.Fatalf("expected InvalidateTreeCache to clear manifestCache, got cache=%d order=%d", clearedLen, clearedOrderLen)
	}
}

func TestVaultMLKEMDefaultsStatusRedactionAndAPIPutMethodOverride(t *testing.T) {
	metaSrv, _, _ := newTestMetaServer(t)
	defer metaSrv.Close()

	ek, dkSeed, err := aran.GenerateMLKEMKeypair("ml-kem-1024")
	if err != nil {
		t.Fatal(err)
	}
	ekB64 := base64.StdEncoding.EncodeToString(ek)
	dkB64 := base64.StdEncoding.EncodeToString(dkSeed)

	tmp := t.TempDir()
	cfg := protocol.DefaultClientConfig(uuid.Nil)
	cfg.CacheDir = filepath.Join(tmp, "cache")
	cfg.AllowWrite = true
	prof := &Profile{
		ServerURL:  metaSrv.URL,
		Token:      "ms_live_vault_pqc",
		TenantSlug: "pqc-vault",
		Bundle: &ConfigBundle{
			Config:        cfg,
			ProxyFallback: true,
			Vaults: []VaultInfo{
				{
					Slug:                 "default",
					DefaultMethod:        "AES-GCM",
					DefaultBlockSize:     512,
					DefaultKEMPublicKey:  ekB64,
					DefaultKEM:           "ml-kem-1024",
					DefaultKEMPrivateKey: dkB64,
					// Ensure legacy DefaultPassword does not interfere when DefaultKEMPublicKey is present
					DefaultPassword: "legacy-pw-should-not-conflict",
				},
			},
		},
	}

	mgr := NewManager(LocalServerOptions{Profile: prof}, "127.0.0.1:18080")
	defer mgr.Shutdown()

	// 1. /_api/status redacts DefaultKEMPrivateKey and exposes presence booleans
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:18080/_api/status", nil)
	mgr.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("/_api/status HTTP %d: %s", rec.Code, rec.Body.String())
	}
	var stBody struct {
		Vaults []VaultInfo `json:"vaults"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &stBody); err != nil {
		t.Fatalf("decode status: %v", err)
	}
	if len(stBody.Vaults) != 1 {
		t.Fatalf("expected 1 vault, got %d", len(stBody.Vaults))
	}
	if stBody.Vaults[0].DefaultKEMPrivateKey != "" || !stBody.Vaults[0].HasDefaultKEMPrivateKey || !stBody.Vaults[0].HasDefaultKEMPublicKey {
		t.Fatalf("expected redacted DefaultKEMPrivateKey and true flags, got %+v", stBody.Vaults[0])
	}

	// 2. apiFilePut rejects invalid ?method=
	badRec := httptest.NewRecorder()
	badReq := httptest.NewRequest(http.MethodPut, "http://127.0.0.1:18080/_api/file?vault=default&path=/bad.bin&method=BOGUS", strings.NewReader("abc"))
	mgr.Handler().ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("expected HTTP 400 on invalid method, got %d: %s", badRec.Code, badRec.Body.String())
	}

	// 3. apiFilePut with ?method=AES-GCM-DET uses Vault ML-KEM-1024 defaults and decrypts via openDecryptedReaderForVault
	want := bytes.Repeat([]byte("vault-mlkem-default-"), 90)
	putRec := httptest.NewRecorder()
	putReq := httptest.NewRequest(http.MethodPut, "http://127.0.0.1:18080/_api/file?vault=default&path=/auto-pqc.bin&method=AES-GCM-DET", bytes.NewReader(want))
	mgr.Handler().ServeHTTP(putRec, putReq)
	if putRec.Code != http.StatusCreated {
		t.Fatalf("PUT /_api/file failed HTTP %d: %s", putRec.Code, putRec.Body.String())
	}

	ls := mgr.LocalServer()
	rawM, err := ls.api.GetManifest(context.Background(), "default", "/auto-pqc.bin")
	if err != nil {
		t.Fatal(err)
	}
	m, err := aran.ParseManifest(rawM)
	if err != nil {
		t.Fatal(err)
	}
	if m.Method != "AES-GCM-DET" || m.KeyWrap == nil || m.KeyWrap.KEM != "ml-kem-1024" {
		t.Fatalf("expected AES-GCM-DET + ml-kem-1024 manifest, got method=%s key_wrap=%+v", m.Method, m.KeyWrap)
	}

	r, err := ls.openDecryptedReaderForVault(context.Background(), "default", &TreeNode{Path: "/auto-pqc.bin"})
	if err != nil {
		t.Fatalf("openDecryptedReaderForVault: %v", err)
	}
	got, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("Vault ML-KEM roundtrip mismatch: got %d want %d bytes", len(got), len(want))
	}
}

func TestReviewFixesWhitespacePasswordCorruptPoolAndBoundedManifest(t *testing.T) {
	const paddedPass = "  padded pass  "

	// 1. resolveVaultWriteOptions preserves exact whitespace in explicit password
	opts, err := resolveVaultWriteOptions(nil, "AES-GCM-DET", 64, "k", paddedPass, "", "", false)
	if err != nil {
		t.Fatalf("resolveVaultWriteOptions: %v", err)
	}
	if string(opts.WrapPassword) != paddedPass {
		t.Fatalf("expected exact WrapPassword %q, got %q", paddedPass, string(opts.WrapPassword))
	}

	// 2. EncryptLocalFile preserves whitespace password AND detects/repairs corrupt block in local pool
	tmp := t.TempDir()
	inPath := filepath.Join(tmp, "payload.bin")
	payload := bytes.Repeat([]byte("R"), 64)
	if err := os.WriteFile(inPath, payload, 0o644); err != nil {
		t.Fatal(err)
	}
	manifestPath := filepath.Join(tmp, "payload.bin.Aran")
	poolDir := filepath.Join(tmp, "pool")

	encOpts := LocalEncryptOptions{
		InputPath:  inPath,
		OutputPath: manifestPath,
		PoolDir:    poolDir,
		Method:     "AES-GCM-DET",
		BlockSize:  64,
		Key:        "fixed-deterministic-repair-key!!",
		Password:   paddedPass,
	}
	if _, err := EncryptLocalFile(t.Context(), encOpts); err != nil {
		t.Fatalf("initial EncryptLocalFile: %v", err)
	}

	rawM, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	m, err := aran.ParseManifest(rawM)
	if err != nil {
		t.Fatal(err)
	}
	unwrappedKey, err := aran.ResolveKey(nil, m, []byte(paddedPass))
	if err != nil {
		t.Fatalf("ResolveKey with whitespace password failed: %v", err)
	}
	if string(unwrappedKey) != encOpts.Key {
		t.Fatalf("unexpected resolved key: got %q want %q", string(unwrappedKey), encOpts.Key)
	}
	if _, err := aran.ResolveKey(nil, m, []byte(strings.TrimSpace(paddedPass))); err == nil {
		t.Fatalf("expected trimmed password not to unwrap whitespace password")
	}

	// Corrupt the existing block in poolDir and verify VerifyLocalManifest flags it
	blkHash := m.UniqueHashes()[0]
	blkPath := filepath.Join(poolDir, blkHash)
	if err := os.WriteFile(blkPath, []byte("corrupt-pool-block"), 0o644); err != nil {
		t.Fatal(err)
	}
	badVerify, err := VerifyLocalManifest(manifestPath, poolDir)
	if err != nil {
		t.Fatal(err)
	}
	if badVerify.OK || len(badVerify.CorruptBlocks) != 1 {
		t.Fatalf("expected 1 corrupt block before repair, got %+v", badVerify)
	}

	// Re-running EncryptLocalFile repairs the corrupt block instead of trusting Stat-only
	if _, err := EncryptLocalFile(t.Context(), encOpts); err != nil {
		t.Fatalf("repair EncryptLocalFile: %v", err)
	}
	goodVerify, err := VerifyLocalManifest(manifestPath, poolDir)
	if err != nil {
		t.Fatal(err)
	}
	if !goodVerify.OK || len(goodVerify.CorruptBlocks) != 0 || goodVerify.VerifiedBlocks != 1 {
		t.Fatalf("expected repaired pool block to pass verify, got %+v", goodVerify)
	}

	// 3. readBoundedManifest enforces maxManifestBytes
	small := []byte(`{"block_size":64}`)
	gotSmall, err := readBoundedManifest(bytes.NewReader(small))
	if err != nil || !bytes.Equal(gotSmall, small) {
		t.Fatalf("readBoundedManifest small failed: err=%v len=%d", err, len(gotSmall))
	}
	oversized := bytes.NewReader(make([]byte, maxManifestBytes+1))
	if _, err := readBoundedManifest(oversized); err == nil {
		t.Fatalf("expected error for manifest exceeding maxManifestBytes")
	}
}

func TestPolishURLRedactionDynamicCacheAndRawPutCap(t *testing.T) {
	// 1. ParseAranURL rejects embedded userinfo
	if _, err := ParseAranURL("aran://user:pass@cdn.ivjn.us/demo.mp4.Aran"); err == nil {
		t.Fatalf("expected ParseAranURL to reject userinfo")
	}

	// 2. redactSourceURL strips query secrets and userinfo
	gotRedacted := redactSourceURL("https://user:sec@cdn.ivjn.us/a.Aran?key=secretKey&pass=secretPass&v=1")
	if gotRedacted != "https://cdn.ivjn.us/a.Aran?v=1" {
		t.Fatalf("unexpected redacted URL: %s", gotRedacted)
	}
	if gotAran := redactSourceURL("aran://cdn.ivjn.us/demo.mp4.Aran?key=abc&pass=xyz"); gotAran != "https://cdn.ivjn.us/demo.mp4.Aran" {
		t.Fatalf("unexpected redacted aran:// URL: %s", gotAran)
	}

	// End-to-end InspectManifest redacts secrets from Source field
	sampleM, _, err := aran.EncryptStream(t.Context(), strings.NewReader("inspect"), aran.EncryptOptions{
		Method:    "AES-GCM-DET",
		BlockSize: 64,
		Key:       []byte("inspect-redact-key"),
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	rawM, err := sampleM.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(rawM)
	}))
	defer ts.Close()
	insp, err := inspectManifestWithClient(t.Context(), ts.URL+"/demo.bin.Aran?key=secretVal&pass=pwVal&keep=ok", ts.Client())
	if err != nil {
		t.Fatalf("inspectManifestWithClient: %v", err)
	}
	if strings.Contains(insp.Source, "secretVal") || strings.Contains(insp.Source, "pwVal") || !strings.Contains(insp.Source, "keep=ok") {
		t.Fatalf("expected secret query params stripped from Source, got %q", insp.Source)
	}

	// 3. buildProfileFetcher honors percentage watermark ("80%") and explicit disable ("0")
	prof := &Profile{ServerURL: "https://meta.example.com", TenantSlug: "t"}
	pctCfg := protocol.DefaultClientConfig(uuid.Nil)
	pctCfg.CacheDir = t.TempDir()
	pctCfg.CacheDiskBytes = "80%"
	fPct := buildProfileFetcher(nil, prof, &ConfigBundle{Config: pctCfg}, "default")
	defer fPct.Close()
	if st := fPct.cache.Stats(); st.DiskMaxPercent != 80 {
		t.Fatalf("expected DiskMaxPercent=80, got %+v", st)
	}

	zeroCfg := protocol.DefaultClientConfig(uuid.Nil)
	zeroCfg.CacheDir = t.TempDir()
	zeroCfg.CacheDiskBytes = "0"
	zeroCfg.CacheMemBytes = "0"
	fZero := buildProfileFetcher(nil, prof, &ConfigBundle{Config: zeroCfg}, "default")
	defer fZero.Close()
	if st := fZero.cache.Stats(); st.DiskMaxBytes != 0 || st.DiskMaxPercent != 0 || st.MemMaxBytes != 0 {
		t.Fatalf("expected zero disk/mem limits preserved, got %+v", st)
	}

	// 4. apiFilePut rejects rawMode manifests exceeding maxManifestBytes with HTTP 413
	mgrCfg := protocol.DefaultClientConfig(uuid.Nil)
	mgrCfg.AllowWrite = true
	mgrCfg.CacheDir = t.TempDir()
	mgrProf := &Profile{
		ServerURL:  "https://meta.example.com",
		Token:      "ms_live_raw_cap",
		TenantSlug: "t",
		Bundle: &ConfigBundle{
			Config: mgrCfg,
			Vaults: []VaultInfo{{Slug: "default", DefaultMethod: "AES"}},
		},
	}
	mgr := NewManager(LocalServerOptions{Profile: mgrProf}, "127.0.0.1:18080")
	defer mgr.Shutdown()

	huge := bytes.Repeat([]byte("{"), maxManifestBytes+1)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPut, "http://127.0.0.1:18080/_api/file?vault=default&path=/huge.Aran&raw=1", bytes.NewReader(huge))
	mgr.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected HTTP 413 for oversized raw .Aran upload, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestBuildCDNBlockSources(t *testing.T) {
	// 1. HTTPS manifest URL without explicit --cdn infers <origin>/meta first, then <origin>, then defaults.
	srcs := buildCDNBlockSources("", "https://cdn.ivjn.cn/pronhub2.mp4.Aran", nil)
	if len(srcs) < 3 {
		t.Fatalf("expected >=3 sources, got %+v", srcs)
	}
	if srcs[0].Endpoint != "https://cdn.ivjn.cn/meta" {
		t.Fatalf("first endpoint = %q, want https://cdn.ivjn.cn/meta", srcs[0].Endpoint)
	}
	if srcs[1].Endpoint != "https://cdn.ivjn.cn" {
		t.Fatalf("second endpoint = %q, want https://cdn.ivjn.cn", srcs[1].Endpoint)
	}
	if srcs[2].Endpoint != "https://cdn.ivjn.us/meta" {
		t.Fatalf("third endpoint = %q, want https://cdn.ivjn.us/meta", srcs[2].Endpoint)
	}

	// 2. Local .Aran file without --cdn defaults to https://cdn.ivjn.cn/meta then https://cdn.ivjn.us/meta.
	localSrcs := buildCDNBlockSources("", "./demo.mp4.Aran", nil)
	if len(localSrcs) != 2 || localSrcs[0].Endpoint != DefaultCDNEndpoint || localSrcs[1].Endpoint != DefaultCDNFallbackEndpoint {
		t.Fatalf("unexpected local default CDN sources: %+v", localSrcs)
	}

	// 3. Explicit --cdn without /meta tries <cdn> first then <cdn>/meta fallback.
	expSrcs := buildCDNBlockSources("https://mirror.example.com", "./demo.mp4.Aran", nil)
	if len(expSrcs) != 2 || expSrcs[0].Endpoint != "https://mirror.example.com" || expSrcs[1].Endpoint != "https://mirror.example.com/meta" {
		t.Fatalf("unexpected explicit CDN sources: %+v", expSrcs)
	}
}

func TestFetchFromCDNParallelDefault4Threads(t *testing.T) {
	// Create an 8-block file (with 1 repeated block to verify deduplicated parallel WriteAt).
	const blockSize = 4096
	var plain bytes.Buffer
	var entries []aran.BlockEntry
	blocks := make(map[string][]byte)
	var repeatedBlock []byte
	for i := 0; i < 8; i++ {
		var blk []byte
		if i == 1 || i == 5 {
			if repeatedBlock == nil {
				repeatedBlock = bytes.Repeat([]byte("R"), blockSize)
			}
			blk = repeatedBlock
		} else {
			blk = bytes.Repeat([]byte{byte('A' + i)}, blockSize)
		}
		plain.Write(blk)
		h := aran.BlockHash(blk)
		blocks[h] = blk
		entries = append(entries, aran.BlockEntry{Hash: h, DataSize: len(blk)})
	}
	_, rawManifest, err := aran.BuildManifest(entries, blockSize, "NONE", int64(plain.Len()), "", nil)
	if err != nil {
		t.Fatalf("BuildManifest: %v", err)
	}

	var curInFlight atomic.Int32
	var maxInFlight atomic.Int32
	var totalGets atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/demo.bin.Aran" {
			_, _ = w.Write(rawManifest)
			return
		}
		h := strings.ToUpper(strings.TrimPrefix(r.URL.Path, "/meta/"))
		data, ok := blocks[h]
		if !ok {
			http.NotFound(w, r)
			return
		}
		totalGets.Add(1)
		n := curInFlight.Add(1)
		for {
			prev := maxInFlight.Load()
			if n <= prev || maxInFlight.CompareAndSwap(prev, n) {
				break
			}
		}
		time.Sleep(35 * time.Millisecond)
		curInFlight.Add(-1)
		_, _ = w.Write(data)
	}))
	defer srv.Close()

	outPath := filepath.Join(t.TempDir(), "demo.bin")
	res, err := FetchFromCDN(context.Background(), FetchOptions{
		Source:   srv.URL + "/demo.bin.Aran",
		OutputPath: outPath,
		CacheDir: "-",
	})
	if err != nil {
		t.Fatalf("FetchFromCDN: %v", err)
	}
	if res.Bytes != int64(plain.Len()) {
		t.Fatalf("downloaded %d bytes, want %d", res.Bytes, plain.Len())
	}
	got, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if !bytes.Equal(got, plain.Bytes()) {
		t.Fatalf("decrypted content mismatch")
	}
	if totalGets.Load() != 7 {
		t.Fatalf("expected 7 unique block HTTP GETs (block 1 & 5 deduped), got %d", totalGets.Load())
	}
	if maxInFlight.Load() < 2 || maxInFlight.Load() > 4 {
		t.Fatalf("expected default 4-thread parallel fetches (2..4 concurrent), got maxInFlight=%d", maxInFlight.Load())
	}
}

func TestUploadProgressReaderSuccessAndFailure(t *testing.T) {
	payload := bytes.Repeat([]byte("A"), 2048)

	// Failure / interrupted upload must NOT print "上传加密完成"
	var failBuf bytes.Buffer
	prFail, finishFail := newUploadProgressReader(bytes.NewReader(payload), int64(len(payload)), &failBuf, 4)
	tmp := make([]byte, 512)
	if _, err := prFail.Read(tmp); err != nil {
		t.Fatal(err)
	}
	finishFail(false)
	if strings.Contains(failBuf.String(), "上传加密完成") {
		t.Fatalf("failed upload must not print completion message, got %q", failBuf.String())
	}
	if !strings.Contains(failBuf.String(), "上传已中断") {
		t.Fatalf("expected interrupted message on finish(false), got %q", failBuf.String())
	}

	// Successful upload prints "上传加密完成"
	var okBuf bytes.Buffer
	prOK, finishOK := newUploadProgressReader(bytes.NewReader(payload), int64(len(payload)), &okBuf, 4)
	if _, err := io.ReadAll(prOK); err != nil {
		t.Fatal(err)
	}
	finishOK(true)
	if !strings.Contains(okBuf.String(), "上传加密完成") {
		t.Fatalf("expected completion message on finish(true), got %q", okBuf.String())
	}
}





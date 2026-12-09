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
	if rec.Header().Get("Content-Security-Policy") != "frame-ancestors 'none'" {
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

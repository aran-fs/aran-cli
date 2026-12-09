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
	"testing"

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

package client

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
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

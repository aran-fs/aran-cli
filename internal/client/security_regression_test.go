package client

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aran-fs/aran-core/aran"
)

func TestManagerHostAndFetchSiteGuardsAllRoutes(t *testing.T) {
	mgr := NewManager(LocalServerOptions{
		ProfilePath: filepath.Join(t.TempDir(), "profile.json"),
		CacheDir:    t.TempDir(),
	}, "127.0.0.1:18080")
	defer mgr.Shutdown()
	h := mgr.Handler()

	routes := []string{"/_status", "/_ui/", "/_api/debug", "/", "/raw/"}
	for _, route := range routes {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:18080"+route, nil)
		req.Host = "evil.attacker.example:18080"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("route %s with foreign Host: status=%d, want 403", route, rec.Code)
		}

		req2 := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:18080"+route, nil)
		req2.Host = "127.0.0.1:18080"
		req2.Header.Set("Sec-Fetch-Site", "cross-site")
		rec2 := httptest.NewRecorder()
		h.ServeHTTP(rec2, req2)
		if rec2.Code != http.StatusForbidden {
			t.Fatalf("route %s with Sec-Fetch-Site: cross-site: status=%d, want 403", route, rec2.Code)
		}
	}
}

func TestManagerDebugAPIRejectsArbitraryLogPath(t *testing.T) {
	profileDir := t.TempDir()
	outsideDir := t.TempDir()
	mgr := NewManager(LocalServerOptions{
		ProfilePath: filepath.Join(profileDir, "profile.json"),
		CacheDir:    t.TempDir(),
	}, "127.0.0.1:18080")
	defer mgr.Shutdown()
	defer CloseDiagnostics()
	h := mgr.Handler()

	badPaths := []string{
		filepath.Join(outsideDir, "escaped.log"),
		filepath.Join("..", "escaped.log"),
	}
	for _, bad := range badPaths {
		body, _ := json.Marshal(map[string]any{
			"enabled":  true,
			"log_file": bad,
		})
		req := httptest.NewRequest(http.MethodPut, "http://127.0.0.1:18080/_api/debug", bytes.NewReader(body))
		req.Host = "127.0.0.1:18080"
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("PUT /_api/debug with log_file=%q: status=%d, want 400 (body=%s)", bad, rec.Code, rec.Body.String())
		}
	}

	// A plain filename inside managed logs dir must succeed.
	goodBody, _ := json.Marshal(map[string]any{
		"enabled":  true,
		"log_file": "debug.log",
	})
	req := httptest.NewRequest(http.MethodPut, "http://127.0.0.1:18080/_api/debug", bytes.NewReader(goodBody))
	req.Host = "127.0.0.1:18080"
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT /_api/debug with managed filename: status=%d, want 200 (body=%s)", rec.Code, rec.Body.String())
	}
}

func TestSanitizeDerivedFilenameAndAranURLNormalization(t *testing.T) {
	cases := map[string]string{
		`..\..\evil.exe`:        "evil.exe",
		`C:\Windows\evil.dll`:   "evil.dll",
		`C:evil.txt`:            "download.bin",
		`CON`:                   "download.bin",
		`NUL.txt`:               "download.bin",
		`COM1.bin`:              "download.bin",
		`..`:                    "download.bin",
		`.`:                     "download.bin",
		"bad\x00name.txt":       "download.bin",
		"/folder/normal-1.mkv":  "normal-1.mkv",
	}
	for in, want := range cases {
		if got := sanitizeDerivedFilename(in); got != want {
			t.Fatalf("sanitizeDerivedFilename(%q) = %q, want %q", in, got, want)
		}
	}

	// Non-aran HTTPS URL containing "aran://" in query must NOT be treated as an aran:// URL.
	httpsWithQuery := "https://example.com/share?next=aran://evil.example/a/b"
	if IsAranURL(httpsWithQuery) {
		t.Fatalf("IsAranURL(%q) = true, want false", httpsWithQuery)
	}
	if got := normalizeAranURLInput(httpsWithQuery); got != httpsWithQuery {
		t.Fatalf("normalizeAranURLInput(%q) = %q, want unchanged", httpsWithQuery, got)
	}
	// Genuine doubled aran:// prefix must still normalize.
	if !IsAranURL("aran://aran://example.com/file.aran") {
		t.Fatal("expected doubled aran:// prefix to normalize as aran URL")
	}
}

func TestResolveVaultDecryptionKeyPriority(t *testing.T) {
	embeddedKey := "11111111111111111111111111111111"
	vaultDefaultKey := "22222222222222222222222222222222"
	vi := &VaultInfo{DefaultKey: vaultDefaultKey}

	// 1. Manifest with embedded key must use embedded key, NOT vi.DefaultKey.
	mEmbedded := &aran.Manifest{Key: embeddedKey}
	got, err := resolveVaultDecryptionKey(mEmbedded, vi, "", "", "")
	if err != nil {
		t.Fatalf("resolveVaultDecryptionKey(embedded): %v", err)
	}
	if string(got) != embeddedKey {
		t.Fatalf("got key %q, want embedded key %q", string(got), embeddedKey)
	}

	// 2. Manifest with no embedded key and no KeyWrap must fall back to vi.DefaultKey.
	mPlain := &aran.Manifest{}
	got2, err := resolveVaultDecryptionKey(mPlain, vi, "", "", "")
	if err != nil {
		t.Fatalf("resolveVaultDecryptionKey(default): %v", err)
	}
	if string(got2) != vaultDefaultKey {
		t.Fatalf("got key %q, want vault default key %q", string(got2), vaultDefaultKey)
	}
}

func TestRetryableErrRejectsTLSAndX509Errors(t *testing.T) {
	ctx := context.Background()
	x509Err := &url.Error{Op: "Get", URL: "https://example.com", Err: x509.UnknownAuthorityError{}}
	if isRetryableErr(ctx, x509Err) {
		t.Fatal("x509.UnknownAuthorityError wrapped in *url.Error must not be retryable")
	}
	tlsErr := &url.Error{Op: "Get", URL: "https://example.com", Err: tls.RecordHeaderError{Msg: "bad"}}
	if isRetryableErr(ctx, tlsErr) {
		t.Fatal("tls.RecordHeaderError wrapped in *url.Error must not be retryable")
	}
}

func TestScrubDiagnosticTextSecretsAndURLCreds(t *testing.T) {
	raw := `failed GET https://alice:supersecret@meta.example/v1/x {"token":"tok_123456","api_key":"ak_999"} password=my_pass Authorization: Bearer jwt.abc%2Bdef`
	scrubbed := scrubDiagnosticText(raw)
	for _, leaked := range []string{"supersecret", "tok_123456", "ak_999", "my_pass", "jwt.abc%2Bdef"} {
		if strings.Contains(scrubbed, leaked) {
			t.Fatalf("scrubDiagnosticText leaked %q in: %s", leaked, scrubbed)
		}
	}
}

func TestCompactLocalDirPruneRejectsExternalPool(t *testing.T) {
	targetDir := t.TempDir()
	externalPool := t.TempDir()
	sentinel := filepath.Join(externalPool, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	if err := os.WriteFile(sentinel, []byte("precious"), 0o600); err != nil {
		t.Fatal(err)
	}

	_, err := CompactLocalDir(context.Background(), CompactOptions{
		Target:            targetDir,
		PoolDir:           externalPool,
		Recursive:         true,
		PruneUnreferenced: true,
	})
	if err == nil {
		t.Fatal("expected CompactLocalDir --prune-unreferenced to reject external pool outside target")
	}
	if _, statErr := os.Stat(sentinel); statErr != nil {
		t.Fatalf("external pool block should not be touched: %v", statErr)
	}
}

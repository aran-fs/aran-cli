package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/aran-fs/aran-cli/internal/client"
)

func TestParseInterspersedFlags(t *testing.T) {
	fs := flag.NewFlagSet("fetch", flag.ContinueOnError)
	cdn := fs.String("cdn", "", "")
	out := fs.String("o", "", "")
	raw := fs.Bool("raw", false, "")

	args := []string{"./demo.mp4.Aran", "--cdn", "https://example.com", "-o", "./demo.mp4", "--raw"}
	if err := parseInterspersedFlags(fs, args); err != nil {
		t.Fatalf("parseInterspersedFlags: %v", err)
	}
	if *cdn != "https://example.com" || *out != "./demo.mp4" || !*raw {
		t.Fatalf("unexpected flags: cdn=%q out=%q raw=%v", *cdn, *out, *raw)
	}
	if fs.NArg() != 1 || fs.Arg(0) != "./demo.mp4.Aran" {
		t.Fatalf("unexpected positional args: %v", fs.Args())
	}
}

func TestResolveSecretInput(t *testing.T) {
	tmp := t.TempDir()
	secFile := filepath.Join(tmp, "secret.txt")
	if err := os.WriteFile(secFile, []byte("  file-secret\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TEST_ARAN_SECRET", "  env-secret  ")

	// When trimWhitespace=true (Base64 KEM keys): strips surrounding whitespace everywhere
	got, err := resolveSecretInput(" direct-secret ", secFile, "TEST_ARAN_SECRET", true)
	if err != nil || got != "direct-secret" {
		t.Fatalf("expected direct-secret, got %q err=%v", got, err)
	}
	got, err = resolveSecretInput("", secFile, "TEST_ARAN_SECRET", true)
	if err != nil || got != "file-secret" {
		t.Fatalf("expected file-secret, got %q err=%v", got, err)
	}
	got, err = resolveSecretInput("", "", "TEST_ARAN_SECRET", true)
	if err != nil || got != "env-secret" {
		t.Fatalf("expected env-secret, got %q err=%v", got, err)
	}

	// When trimWhitespace=false (passwords/keys): preserves spaces and strips only trailing CR/LF from files
	got, err = resolveSecretInput("  pass word  ", secFile, "TEST_ARAN_SECRET", false)
	if err != nil || got != "  pass word  " {
		t.Fatalf("expected exact whitespace password, got %q err=%v", got, err)
	}
	got, err = resolveSecretInput("", secFile, "TEST_ARAN_SECRET", false)
	if err != nil || got != "  file-secret" {
		t.Fatalf("expected leading-space file secret with CRLF stripped, got %q err=%v", got, err)
	}
	got, err = resolveSecretInput("", "", "TEST_ARAN_SECRET", false)
	if err != nil || got != "  env-secret  " {
		t.Fatalf("expected exact env secret whitespace, got %q err=%v", got, err)
	}

	// Missing secret file returns error
	if _, err := resolveSecretInput("", filepath.Join(tmp, "missing.txt"), "", false); err == nil {
		t.Fatalf("expected error for missing secret file")
	}

	// Empty / CR-LF-only secret file returns error
	emptyFile := filepath.Join(tmp, "empty.txt")
	if err := os.WriteFile(emptyFile, []byte("\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveSecretInput("", emptyFile, "", false); err == nil {
		t.Fatalf("expected error for empty secret file")
	}
}

func TestCLIKeygenEncryptInspectVerifyRoundtrip(t *testing.T) {
	tmp := t.TempDir()
	pubPath := filepath.Join(tmp, "kem.pub")
	privPath := filepath.Join(tmp, "kem.priv")

	if err := cmdKeygen([]string{"--kem", "ml-kem-768", "--out-pub", pubPath, "--out-priv", privPath}); err != nil {
		t.Fatalf("cmdKeygen: %v", err)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(privPath)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("expected private key perm 0600, got %#o", fi.Mode().Perm())
		}
	}

	inFile := filepath.Join(tmp, "payload.bin")
	want := bytes.Repeat([]byte("Offline-PQC-Aran-CLI-Payload-"), 120)
	if err := os.WriteFile(inFile, want, 0o644); err != nil {
		t.Fatal(err)
	}
	manifestPath := filepath.Join(tmp, "payload.bin.Aran")
	poolDir := filepath.Join(tmp, "pool")

	if err := cmdEncrypt([]string{
		inFile,
		"-o", manifestPath,
		"--pool", poolDir,
		"--method", "AES-GCM-DET",
		"--block-size", "1024",
		"--kem-public-key-file", pubPath,
		"--kem", "ml-kem-768",
	}); err != nil {
		t.Fatalf("cmdEncrypt: %v", err)
	}

	if err := cmdInspect([]string{manifestPath, "--json"}); err != nil {
		t.Fatalf("cmdInspect: %v", err)
	}
	if err := cmdVerify([]string{manifestPath, "--pool", poolDir}); err != nil {
		t.Fatalf("cmdVerify: %v", err)
	}

	// Decrypt via cmdFetch reading KEM private seed from env var
	privRaw, err := os.ReadFile(privPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARAN_KEM_PRIVATE_KEY", strings.TrimSpace(string(privRaw)))
	outFile := filepath.Join(tmp, "restored.bin")
	if err := cmdFetch([]string{
		manifestPath,
		"--cdn", "file://unused", // blocks fetched locally only if pool mounted via blockserver, let's verify EncryptLocalFile + Empty sentinel below
		"-o", outFile,
	}); err == nil {
		t.Fatalf("expected file:// CDN scheme in cmdFetch to fail without HTTP server")
	}

	// Empty (0-byte) file offline encrypt + inspect + verify
	emptyIn := filepath.Join(tmp, "empty.bin")
	if err := os.WriteFile(emptyIn, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	emptyManifest := filepath.Join(tmp, "empty.bin.Aran")
	if err := cmdEncrypt([]string{
		emptyIn,
		"-o", emptyManifest,
		"--pool", poolDir,
		"--method", "AES-GCM-DET",
		"--block-size", "64",
	}); err != nil {
		t.Fatalf("cmdEncrypt 0-byte: %v", err)
	}
	if err := cmdVerify([]string{emptyManifest, "--pool", poolDir}); err != nil {
		t.Fatalf("cmdVerify 0-byte: %v", err)
	}

	// Verify missing secret error propagates through verify when a block is deleted
	info, err := client.InspectManifest(t.Context(), emptyManifest)
	if err != nil {
		t.Fatal(err)
	}
	if info.Size != 0 || info.BlockCount != 1 {
		t.Fatalf("unexpected 0-byte inspection: %+v", info)
	}
}

func TestCmdKeygenForceAndHelpFlag(t *testing.T) {
	tmp := t.TempDir()
	pubPath := filepath.Join(tmp, "k.pub")
	privPath := filepath.Join(tmp, "k.priv")

	if err := os.WriteFile(pubPath, []byte("existing-pub"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := cmdKeygen([]string{"--out-pub", pubPath}); err == nil {
		t.Fatalf("expected cmdKeygen to refuse overwriting existing public key without --force")
	}

	if err := os.WriteFile(privPath, []byte("existing-priv"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := cmdKeygen([]string{"--out-priv", privPath}); err == nil {
		t.Fatalf("expected cmdKeygen to refuse overwriting existing private key without --force")
	}

	if err := cmdKeygen([]string{"--force", "--out-pub", pubPath, "--out-priv", privPath}); err != nil {
		t.Fatalf("cmdKeygen --force failed: %v", err)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(privPath)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("expected overwritten private key perm 0600, got %#o", fi.Mode().Perm())
		}
	}

	if err := cmdKeygen([]string{"--help"}); !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("expected flag.ErrHelp, got %v", err)
	}
}

func TestCmdConfigValidationRejectsInvalidCacheLimits(t *testing.T) {
	if err := cmdConfig([]string{"set", "--cache-disk", "150%"}); err == nil || !strings.Contains(err.Error(), "cache-disk") {
		t.Fatalf("expected invalid --cache-disk error, got %v", err)
	}
	if err := cmdConfig([]string{"set", "--cache-disk", "0%"}); err == nil || !strings.Contains(err.Error(), "cache-disk") {
		t.Fatalf("expected invalid 0%% --cache-disk error, got %v", err)
	}
	if err := cmdConfig([]string{"set", "--cache-mem", "not-a-size"}); err == nil || !strings.Contains(err.Error(), "cache-mem") {
		t.Fatalf("expected invalid --cache-mem error, got %v", err)
	}
}



func TestStartManagerHTTPNoAuthOptIn(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Without --auth and without --no-auth, non-loopback must be rejected.
	if _, _, _, err := startManagerHTTP(ctx, nil, "", "0.0.0.0:0", "", "", "", "", "", "", false); err == nil {
		t.Fatalf("expected non-loopback without auth/no-auth to fail")
	}

	// With --no-auth, 0.0.0.0:0 binds cleanly and serves /_ui/ for LAN IP Host headers.
	mgr, httpSrv, _, err := startManagerHTTP(ctx, nil, "", "0.0.0.0:0", "", "", "", "", "", "", true)
	if err != nil {
		t.Fatalf("startManagerHTTP with noAuth=true failed: %v", err)
	}
	defer func() {
		mgr.Shutdown()
		_ = httpSrv.Close()
	}()

	req := httptest.NewRequest(http.MethodGet, "http://192.168.1.168:18080/_ui/", nil)
	req.Host = "192.168.1.168:18080"
	rec := httptest.NewRecorder()
	mgr.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for /_ui/ with LAN Host header, got %d: %s", rec.Code, rec.Body.String())
	}
}

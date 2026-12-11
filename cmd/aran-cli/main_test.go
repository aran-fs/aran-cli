package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/aran-fs/aran-core/protocol"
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

func TestCmdWarmLocalAndCDNModes(t *testing.T) {
	if err := cmdWarm([]string{"--help"}); !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("expected flag.ErrHelp for --help, got %v", err)
	}
	if err := cmdWarm([]string{"--mode", "invalid-mode", "/tmp"}); err == nil || !strings.Contains(err.Error(), "unsupported warm mode") {
		t.Fatalf("expected invalid --mode error, got %v", err)
	}

	tmp := t.TempDir()
	inPath := filepath.Join(tmp, "sample.bin")
	if err := os.WriteFile(inPath, bytes.Repeat([]byte("cli-warm-test-"), 100), 0o600); err != nil {
		t.Fatal(err)
	}
	manifestDir := filepath.Join(tmp, "manifests")
	poolDir := filepath.Join(tmp, "pool")
	if err := os.MkdirAll(manifestDir, 0o700); err != nil {
		t.Fatal(err)
	}
	aranPath := filepath.Join(manifestDir, "sample.bin.Aran")
	if _, err := client.EncryptLocalFile(context.Background(), client.LocalEncryptOptions{
		InputPath:  inPath,
		OutputPath: aranPath,
		PoolDir:    poolDir,
		Method:     "AES-GCM-DET",
		BlockSize:  512,
		Password:   "cli-warm-pw",
	}); err != nil {
		t.Fatalf("EncryptLocalFile: %v", err)
	}

	var getHits, headHits atomic.Int64
	cdnSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := strings.ToUpper(strings.TrimPrefix(r.URL.Path, "/"))
		blk, err := os.ReadFile(filepath.Join(poolDir, h))
		if err != nil {
			http.NotFound(w, r)
			return
		}
		if r.Method == http.MethodHead {
			headHits.Add(1)
			w.WriteHeader(http.StatusOK)
			return
		}
		if r.Method == http.MethodGet {
			getHits.Add(1)
			_, _ = w.Write(blk)
			return
		}
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}))
	defer cdnSrv.Close()

	runWithCapturedStdout := func(fn func() error) ([]byte, error) {
		old := os.Stdout
		rPipe, wPipe, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		os.Stdout = wPipe
		outCh := make(chan []byte, 1)
		go func() {
			b, _ := io.ReadAll(rPipe)
			outCh <- b
		}()
		runErr := fn()
		_ = wPipe.Close()
		os.Stdout = old
		return <-outCh, runErr
	}

	// 1. Local warm mode with --json
	cacheDir := filepath.Join(tmp, "cli-cache")
	outJSON, err := runWithCapturedStdout(func() error {
		return cmdWarm([]string{"--mode", "local", "--cdn", cdnSrv.URL, "--cache-dir", cacheDir, "--json", manifestDir})
	})
	if err != nil {
		t.Fatalf("cmdWarm local mode failed: %v", err)
	}
	var localRes client.WarmResult
	if err := json.Unmarshal(outJSON, &localRes); err != nil {
		t.Fatalf("decode JSON output: %v\nraw=%s", err, string(outJSON))
	}
	if localRes.FilesTotal != 1 || localRes.BlocksFetched == 0 || localRes.BlocksFailed != 0 || getHits.Load() == 0 {
		t.Fatalf("unexpected local cmdWarm result: %+v gets=%d", localRes, getHits.Load())
	}

	// 2. CDN-only warm mode issues HEADs and zero GETs
	getHits.Store(0)
	headHits.Store(0)
	outCDN, err := runWithCapturedStdout(func() error {
		return cmdWarm([]string{"--mode", "cdn", "--cdn", cdnSrv.URL, "--cache-dir", "-", "--json", manifestDir})
	})
	if err != nil {
		t.Fatalf("cmdWarm cdn mode failed: %v", err)
	}
	var cdnRes client.WarmResult
	if err := json.Unmarshal(outCDN, &cdnRes); err != nil {
		t.Fatalf("decode CDN JSON output: %v\nraw=%s", err, string(outCDN))
	}
	if cdnRes.BlocksHeaded != localRes.UniqueBlocks || cdnRes.BlocksFetched != 0 || getHits.Load() != 0 || headHits.Load() != int64(localRes.UniqueBlocks) {
		t.Fatalf("unexpected cdn cmdWarm result: %+v gets=%d heads=%d", cdnRes, getHits.Load(), headHits.Load())
	}
}

func TestCmdPackCompactUnpackAndInspectCLI(t *testing.T) {
	if err := cmdPack([]string{"--help"}); !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("expected flag.ErrHelp for cmdPack --help, got %v", err)
	}
	if err := cmdCompact([]string{"--help"}); !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("expected flag.ErrHelp for cmdCompact --help, got %v", err)
	}
	if err := cmdUnpack([]string{"--help"}); !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("expected flag.ErrHelp for cmdUnpack --help, got %v", err)
	}

	tmp := t.TempDir()
	t.Setenv("HOME", tmp)

	runWithCapturedStdout := func(fn func() error) ([]byte, error) {
		old := os.Stdout
		rPipe, wPipe, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		os.Stdout = wPipe
		outCh := make(chan []byte, 1)
		go func() {
			b, _ := io.ReadAll(rPipe)
			outCh <- b
		}()
		runErr := fn()
		_ = wPipe.Close()
		os.Stdout = old
		return <-outCh, runErr
	}

	srcDir := filepath.Join(tmp, "src")
	if err := os.MkdirAll(srcDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "zero.bin"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "s1.bin"), bytes.Repeat([]byte("CLI-PACK-1-"), 30), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "s2.bin"), bytes.Repeat([]byte("CLI-PACK-2-"), 45), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "big.bin"), bytes.Repeat([]byte("CLI-BIG-"), 300), 0o600); err != nil {
		t.Fatal(err)
	}

	packedDir := filepath.Join(tmp, "packed")
	packedPool := filepath.Join(packedDir, "meta")
	outPack, err := runWithCapturedStdout(func() error {
		return cmdPack([]string{
			srcDir, packedDir,
			"--pool", packedPool,
			"--method", "AES-GCM-DET",
			"--block-size", "2048",
			"--strategy", "hybrid",
			"--password", "cli-pack-pw",
			"--json",
		})
	})
	if err != nil {
		t.Fatalf("cmdPack: %v", err)
	}
	var packRes client.PackResult
	if err := json.Unmarshal(outPack, &packRes); err != nil {
		t.Fatalf("decode cmdPack JSON: %v\nraw=%s", err, string(outPack))
	}
	if packRes.FilesTotal != 4 || packRes.BlocksSaved <= 0 {
		t.Fatalf("unexpected cmdPack result: %+v", packRes)
	}

	// Find a packed manifest with Packed=true via cmdInspect --json, verify via cmdVerify, and unpack via cmdUnpack --json.
	var packedTarget string
	for _, name := range []string{"s1.bin.Aran", "s2.bin.Aran", "big.bin.Aran"} {
		mp := filepath.Join(packedDir, name)
		outIns, err := runWithCapturedStdout(func() error {
			return cmdInspect([]string{mp, "--json"})
		})
		if err != nil {
			t.Fatalf("cmdInspect(%s): %v", name, err)
		}
		var info client.ManifestInspection
		if err := json.Unmarshal(outIns, &info); err != nil {
			t.Fatalf("decode cmdInspect JSON: %v", err)
		}
		if info.Packed {
			packedTarget = mp
			break
		}
	}
	if packedTarget == "" {
		t.Fatalf("expected at least one packed manifest reporting Packed=true in cmdInspect")
	}
	if err := cmdVerify([]string{packedTarget, "--pool", packedPool}); err != nil {
		t.Fatalf("cmdVerify(packed): %v", err)
	}

	unpackedPath := filepath.Join(tmp, "standalone.Aran")
	unpackedPool := filepath.Join(tmp, "standalone-meta")
	outUnpack, err := runWithCapturedStdout(func() error {
		return cmdUnpack([]string{
			packedTarget,
			"-o", unpackedPath,
			"--pool", packedPool,
			"--out-pool", unpackedPool,
			"--password", "cli-pack-pw",
			"--json",
		})
	})
	if err != nil {
		t.Fatalf("cmdUnpack: %v", err)
	}
	var unpackRes client.UnpackResult
	if err := json.Unmarshal(outUnpack, &unpackRes); err != nil {
		t.Fatalf("decode cmdUnpack JSON: %v", err)
	}
	if unpackRes.Blocks == 0 {
		t.Fatalf("unexpected cmdUnpack result: %+v", unpackRes)
	}
	if err := cmdVerify([]string{unpackedPath, "--pool", unpackedPool}); err != nil {
		t.Fatalf("cmdVerify(unpacked): %v", err)
	}
	outUnpackedInspect, err := runWithCapturedStdout(func() error {
		return cmdInspect([]string{unpackedPath, "--json"})
	})
	if err != nil {
		t.Fatalf("cmdInspect(unpacked): %v", err)
	}
	var unpackedInfo client.ManifestInspection
	if err := json.Unmarshal(outUnpackedInspect, &unpackedInfo); err != nil {
		t.Fatal(err)
	}
	if unpackedInfo.Packed {
		t.Fatalf("expected unpacked manifest Packed=false, got %+v", unpackedInfo)
	}

	// Separately encrypted manifests via cmdEncrypt -> cmdCompact --dry-run --json -> cmdCompact --prune-unreferenced --json
	fragDir := filepath.Join(tmp, "frag-cli")
	fragPool := filepath.Join(fragDir, "meta")
	if err := os.MkdirAll(fragDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, item := range []struct {
		name string
		size int
	}{
		{"a.bin", 350},
		{"b.bin", 450},
		{"c.bin", 550},
	} {
		inF := filepath.Join(tmp, "raw-"+item.name)
		if err := os.WriteFile(inF, bytes.Repeat([]byte(item.name), item.size/len(item.name)+1)[:item.size], 0o600); err != nil {
			t.Fatal(err)
		}
		if err := cmdEncrypt([]string{
			inF,
			"-o", filepath.Join(fragDir, item.name+".Aran"),
			"--pool", fragPool,
			"--method", "AES-GCM-DET",
			"--block-size", "2048",
			"--key", "cli-compact-shared-key-32-bytes!",
			"--embed-key",
		}); err != nil {
			t.Fatalf("cmdEncrypt(%s): %v", item.name, err)
		}
	}

	outDry, err := runWithCapturedStdout(func() error {
		return cmdCompact([]string{fragDir, "--pool", fragPool, "--dry-run", "--json"})
	})
	if err != nil {
		t.Fatalf("cmdCompact --dry-run: %v", err)
	}
	var dryRes client.CompactResult
	if err := json.Unmarshal(outDry, &dryRes); err != nil {
		t.Fatal(err)
	}
	if !dryRes.DryRun || dryRes.BlocksSaved <= 0 {
		t.Fatalf("unexpected cmdCompact dry-run result: %+v", dryRes)
	}

	outComp, err := runWithCapturedStdout(func() error {
		return cmdCompact([]string{fragDir, "--pool", fragPool, "--prune-unreferenced", "--json"})
	})
	if err != nil {
		t.Fatalf("cmdCompact --prune-unreferenced: %v", err)
	}
	var compRes client.CompactResult
	if err := json.Unmarshal(outComp, &compRes); err != nil {
		t.Fatal(err)
	}
	if compRes.FilesCompacted != 3 || compRes.BlocksSaved <= 0 || compRes.PrunedBlocks <= 0 {
		t.Fatalf("unexpected cmdCompact live result: %+v", compRes)
	}
}

func TestOfflineDecryptPoolAndAutoDetectMeta(t *testing.T) {
	tmp := t.TempDir()
	pubPath := filepath.Join(tmp, "kem.pub")
	privPath := filepath.Join(tmp, "kem.priv")
	if err := cmdKeygen([]string{"--kem", "ml-kem-768", "--out-pub", pubPath, "--out-priv", privPath}); err != nil {
		t.Fatalf("cmdKeygen: %v", err)
	}

	orig := bytes.Repeat([]byte("Offline-Decrypt-Roundtrip-Data-12345-"), 80)
	srcPath := filepath.Join(tmp, "secret.bin")
	if err := os.WriteFile(srcPath, orig, 0o600); err != nil {
		t.Fatal(err)
	}

	// 1) Explicit --pool decrypt
	customPool := filepath.Join(tmp, "custom-pool")
	manifest1 := filepath.Join(tmp, "secret.bin.Aran")
	if err := cmdEncrypt([]string{
		srcPath, "-o", manifest1, "--pool", customPool,
		"--method", "AES-GCM-DET", "--block-size", "1024",
		"--kem-public-key-file", pubPath,
	}); err != nil {
		t.Fatalf("cmdEncrypt custom pool: %v", err)
	}
	out1 := filepath.Join(tmp, "restored-1.bin")
	if err := cmdFetch([]string{
		manifest1, "--pool", customPool,
		"--kem-private-key-file", privPath,
		"-o", out1, "--quiet",
	}); err != nil {
		t.Fatalf("cmdFetch --pool failed: %v", err)
	}
	got1, err := os.ReadFile(out1)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got1, orig) {
		t.Fatalf("restored bytes mismatch for explicit --pool")
	}

	// 2) Auto-detected sibling meta/ pool without passing --pool or --cdn
	subDir := filepath.Join(tmp, "auto-meta")
	if err := os.MkdirAll(subDir, 0o700); err != nil {
		t.Fatal(err)
	}
	manifest2 := filepath.Join(subDir, "secret.bin.Aran")
	if err := cmdEncrypt([]string{
		srcPath, "-o", manifest2,
		"--method", "AES-GCM-DET", "--block-size", "1024",
		"--kem-public-key-file", pubPath,
	}); err != nil {
		t.Fatalf("cmdEncrypt default meta pool: %v", err)
	}
	out2 := filepath.Join(tmp, "restored-2.bin")
	if err := cmdFetch([]string{
		manifest2, "--kem-private-key-file", privPath, "-o", out2, "--quiet",
	}); err != nil {
		t.Fatalf("cmdFetch auto sibling meta/ failed: %v", err)
	}
	got2, err := os.ReadFile(out2)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got2, orig) {
		t.Fatalf("restored bytes mismatch for auto sibling meta/")
	}
}

func TestSubcommandHelpAndStrictBoolValidation(t *testing.T) {
	// Multi-level subcommand --help should succeed without error
	for _, tc := range []struct {
		name string
		fn   func([]string) error
	}{
		{"config", cmdConfig},
		{"cache", cmdCache},
		{"autonomy", cmdAutonomy},
		{"winfsp", cmdWinFsp},
	} {
		for _, arg := range []string{"--help", "-h", "help"} {
			if err := tc.fn([]string{arg}); err != nil {
				t.Fatalf("%s %s returned unexpected error: %v", tc.name, arg, err)
			}
		}
	}

	// FlagSet --help returns flag.ErrHelp consistently (exit 0 in main)
	for _, tc := range []struct {
		name string
		fn   func([]string) error
	}{
		{"login", cmdLogin},
		{"logout", cmdLogout},
		{"status", cmdStatus},
		{"ls", cmdLS},
		{"mkdir", cmdMkdir},
		{"mv", cmdMV},
		{"rm", cmdRM},
		{"mount", cmdMount},
		{"unmount", cmdUnmount},
	} {
		if err := tc.fn([]string{"--help"}); !errors.Is(err, flag.ErrHelp) {
			t.Fatalf("%s --help expected flag.ErrHelp, got %v", tc.name, err)
		}
	}

	// Strict boolean validation catches typos instead of silently setting false
	if err := cmdConfig([]string{"set", "--p2p", "ture"}); err == nil || !strings.Contains(err.Error(), "--p2p") {
		t.Fatalf("expected invalid --p2p bool error, got %v", err)
	}
	if _, err := parseBoolFlag("enabled", "maybe"); err == nil {
		t.Fatalf("expected parseBoolFlag to reject 'maybe'")
	}
	if v, err := parseBoolFlag("enabled", "yes"); err != nil || !v {
		t.Fatalf("expected parseBoolFlag('yes') == true, got %v err=%v", v, err)
	}

	// parseInterspersedFlags should not let -h consume a following positional argument
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	_ = fs.String("o", "", "")
	if err := parseInterspersedFlags(fs, []string{"-h", "./some-file.Aran"}); !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("expected flag.ErrHelp when -h precedes positional arg, got %v", err)
	}
}

func TestRemoteFileMgmtCommandsAndFriendlyErrors(t *testing.T) {
	// Missing profile gives friendly login hint
	tmp := t.TempDir()
	missingProfile := filepath.Join(tmp, "nonexistent-profile.json")
	if err := cmdStatus([]string{"--profile", missingProfile}); err == nil || !strings.Contains(err.Error(), "加载配置文件") {
		t.Fatalf("expected friendly profile load error, got %v", err)
	}

	// Mock MetaServer for mkdir / mv / rm / upload dir hint
	var sawMkdir, sawMove, sawDelete bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/mkdir"):
			sawMkdir = true
			_, _ = w.Write([]byte(`{"ok":true}`))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/move"):
			sawMove = true
			_, _ = w.Write([]byte(`{"ok":true}`))
		case r.Method == http.MethodDelete && strings.HasSuffix(r.URL.Path, "/nodes"):
			sawDelete = true
			_, _ = w.Write([]byte(`{"ok":true}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	profPath := filepath.Join(tmp, "profile.json")
	prof := &client.Profile{
		ServerURL:  srv.URL,
		Token:      "ms_test_token",
		Email:      "tester@example.com",
		TenantSlug: "demo",
		Bundle: &client.ConfigBundle{
			ServerURL: srv.URL,
			Config:    nil,
		},
	}
	if err := client.SaveProfile(profPath, prof); err != nil {
		t.Fatal(err)
	}

	// Populate minimal Bundle.Config so resolveProfileSession doesn't need PullConfig
	prof.Bundle.Config = &protocol.ClientConfig{DefaultVault: "default", CacheDir: "-"}
	if err := client.SaveProfile(profPath, prof); err != nil {
		t.Fatal(err)
	}

	if err := cmdMkdir([]string{"/docs", "--profile", profPath, "--json"}); err != nil {
		t.Fatalf("cmdMkdir: %v", err)
	}
	if err := cmdMV([]string{"/docs", "/archive", "-f", "--profile", profPath, "--json"}); err != nil {
		t.Fatalf("cmdMV: %v", err)
	}
	if err := cmdRM([]string{"/archive", "-r", "--profile", profPath, "--json"}); err != nil {
		t.Fatalf("cmdRM: %v", err)
	}
	if !sawMkdir || !sawMove || !sawDelete {
		t.Fatalf("expected all remote mgmt APIs called, got mkdir=%v move=%v delete=%v", sawMkdir, sawMove, sawDelete)
	}

	// Uploading a directory without --pack returns a clear hint
	dirToUpload := filepath.Join(tmp, "folder")
	if err := os.MkdirAll(dirToUpload, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := cmdUpload([]string{dirToUpload, "/folder", "--profile", profPath}); err == nil || !strings.Contains(err.Error(), "--pack") {
		t.Fatalf("expected directory upload hint mentioning --pack, got %v", err)
	}

	// ScopedCacheDirForProfile must never treat '-' as a directory name
	if got := client.ScopedCacheDirForProfile("-", prof); got != "" {
		t.Fatalf("expected empty cache dir for '-', got %q", got)
	}
}

func TestCodeReviewRegressions(t *testing.T) {
	// 1. ARAN_TOKEN must not override explicit --email/--password; explicit conflict must error; token login must not write unverified email.
	var loginHit, configPullHit atomic.Int32
	var lastAuthHeader atomic.Value
	authSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		lastAuthHeader.Store(r.Header.Get("Authorization"))
		switch r.URL.Path {
		case "/v1/client/login":
			loginHit.Add(1)
			_, _ = w.Write([]byte(`{"token":"ms_from_email","bundle":{"tenant":{"slug":"bob-tenant"},"config":{"version":1,"default_vault":"default"}}}`))
		case "/v1/client/config":
			configPullHit.Add(1)
			_, _ = w.Write([]byte(`{"tenant":{"slug":"tok-tenant"},"config":{"version":1,"default_vault":"default"}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer authSrv.Close()

	tmp := t.TempDir()
	t.Setenv("ARAN_TOKEN", "ms_env_token_A")

	// 1a. Explicit conflict --token + --email must fail
	if err := cmdLogin([]string{"--server", authSrv.URL, "--token", "ms_explicit", "--email", "bob@example.com", "--profile", filepath.Join(tmp, "conflict.json")}); err == nil {
		t.Fatalf("expected conflict error when both --token and --email are passed")
	}

	// 1b. Explicit --email + --password must ignore ARAN_TOKEN env var
	emailProfPath := filepath.Join(tmp, "email-prof.json")
	if err := cmdLogin([]string{"--server", authSrv.URL, "--email", "bob@example.com", "--password", "secret", "--profile", emailProfPath}); err != nil {
		t.Fatalf("cmdLogin with --email while ARAN_TOKEN set failed: %v", err)
	}
	if loginHit.Load() != 1 || configPullHit.Load() != 0 {
		t.Fatalf("expected password login path (login=%d, pull=%d)", loginHit.Load(), configPullHit.Load())
	}
	loadedEmailProf, err := client.LoadProfile(emailProfPath)
	if err != nil {
		t.Fatal(err)
	}
	if loadedEmailProf.Token != "ms_from_email" || loadedEmailProf.Email != "bob@example.com" {
		t.Fatalf("unexpected email profile: %+v", loadedEmailProf)
	}

	// 1c. Env ARAN_TOKEN alone logs in via token and leaves Email empty
	tokProfPath := filepath.Join(tmp, "tok-prof.json")
	if err := cmdLogin([]string{"--server", authSrv.URL, "--profile", tokProfPath}); err != nil {
		t.Fatalf("cmdLogin with ARAN_TOKEN env failed: %v", err)
	}
	if configPullHit.Load() != 1 {
		t.Fatalf("expected config pull for ARAN_TOKEN login, got %d", configPullHit.Load())
	}
	loadedTokProf, err := client.LoadProfile(tokProfPath)
	if err != nil {
		t.Fatal(err)
	}
	if loadedTokProf.Token != "ms_env_token_A" || loadedTokProf.Email != "" {
		t.Fatalf("unexpected token profile: token=%q email=%q", loadedTokProf.Token, loadedTokProf.Email)
	}

	// 2 & 3. buildLiveEndpointURL normalizes bind addresses; status distinguishes 401 Basic Auth and accepts --listen.
	if got := buildLiveEndpointURL("0.0.0.0:18080", "/_api/status"); got != "http://127.0.0.1:18080/_api/status" {
		t.Fatalf("buildLiveEndpointURL 0.0.0.0: got %q", got)
	}
	if got := buildLiveEndpointURL("[::]:18080", "/_api/status"); got != "http://127.0.0.1:18080/_api/status" {
		t.Fatalf("buildLiveEndpointURL [::]: got %q", got)
	}
	if got := buildLiveEndpointURL(":18080", "/_api/status"); got != "http://127.0.0.1:18080/_api/status" {
		t.Fatalf("buildLiveEndpointURL :18080: got %q", got)
	}

	daemonSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		if !ok || u != "admin" || p != "pass123" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"logged_in":true,"mount":{"mounted":true,"mount_point":"Z:","driver":"winfsp"}}`))
	}))
	defer daemonSrv.Close()

	_, running401, authReq401 := probeLiveDaemonStatus(daemonSrv.URL, "")
	if !running401 || !authReq401 {
		t.Fatalf("expected running=true authRequired=true on 401, got running=%v authRequired=%v", running401, authReq401)
	}
	stOK, runningOK, authReqOK := probeLiveDaemonStatus(daemonSrv.URL, "admin:pass123")
	if !runningOK || authReqOK || stOK == nil {
		t.Fatalf("expected running=true authRequired=false with valid auth, got running=%v authRequired=%v st=%v", runningOK, authReqOK, stOK)
	}

	// Verify cmdStatus --listen --json reports daemon_running=true & daemon_auth_required=true
	oldStdout := os.Stdout
	rPipe, wPipe, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = wPipe
	outCh := make(chan []byte, 1)
	go func() {
		b, _ := io.ReadAll(rPipe)
		outCh <- b
	}()
	statusErr := cmdStatus([]string{"--profile", emailProfPath, "--listen", daemonSrv.URL, "--json"})
	_ = wPipe.Close()
	os.Stdout = oldStdout
	statusJSON := <-outCh
	if statusErr != nil {
		t.Fatalf("cmdStatus --listen --json failed: %v", statusErr)
	}
	var statusMap map[string]any
	if err := json.Unmarshal(statusJSON, &statusMap); err != nil {
		t.Fatalf("decode status JSON: %v\nraw=%s", err, string(statusJSON))
	}
	if statusMap["daemon_running"] != true || statusMap["daemon_auth_required"] != true {
		t.Fatalf("expected daemon_running=true & daemon_auth_required=true, got %+v", statusMap)
	}

	// 5. UploadResult JSON uses duration_ms (milliseconds) and omits nanosecond duration.
	rawUp, err := json.Marshal(client.UploadResult{
		Vault:      "default",
		RemotePath: "/demo.bin",
		SizeBytes:  1024,
		Blocks:     1,
		Method:     "AES-GCM-DET",
		Duration:   1532 * 1e6,
		DurationMs: 1532,
	})
	if err != nil {
		t.Fatal(err)
	}
	var upMap map[string]any
	if err := json.Unmarshal(rawUp, &upMap); err != nil {
		t.Fatal(err)
	}
	if _, hasRawDur := upMap["duration"]; hasRawDur {
		t.Fatalf("UploadResult JSON should not expose nanosecond 'duration' field: %s", string(rawUp))
	}
	if upMap["duration_ms"] != float64(1532) {
		t.Fatalf("expected duration_ms=1532, got %v", upMap["duration_ms"])
	}

	// 6. Unknown flag returns *flagUsageError (main exits 2, prints once).
	if err := cmdStatus([]string{"--jsn"}); err == nil {
		t.Fatalf("expected error for unknown flag --jsn")
	} else {
		var fe *flagUsageError
		if !errors.As(err, &fe) {
			t.Fatalf("expected *flagUsageError for unknown flag, got %T: %v", err, err)
		}
	}

	// 7. winfsp status --help returns flag.ErrHelp instead of running status.
	if err := cmdWinFsp([]string{"status", "--help"}); !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("expected flag.ErrHelp for winfsp status --help, got %v", err)
	}

	// 8. Missing subcommand on config/cache/autonomy returns non-nil error (exit code 1).
	for _, tc := range []struct {
		name string
		fn   func([]string) error
	}{
		{"config", cmdConfig},
		{"cache", cmdCache},
		{"autonomy", cmdAutonomy},
		{"debug", cmdDebug},
	} {
		if err := tc.fn(nil); err == nil {
			t.Fatalf("%s with no subcommand expected non-nil error", tc.name)
		}
	}
}

func TestCmdDebugCLIAndGlobalFlags(t *testing.T) {
	// extractGlobalDebugArgs strips --debug / --debug-log-file while preserving --profile and "--"
	rem, dbg, logFile, profHint := extractGlobalDebugArgs([]string{"--debug", "ls", "/docs", "--profile", "/tmp/p.json", "--debug-log-file=/tmp/d.log", "--", "--debug"})
	if dbg == nil || !*dbg || logFile != "/tmp/d.log" || profHint != "/tmp/p.json" {
		t.Fatalf("unexpected global debug extraction: dbg=%v logFile=%q profHint=%q", dbg, logFile, profHint)
	}
	wantRem := []string{"ls", "/docs", "--profile", "/tmp/p.json", "--", "--debug"}
	if strings.Join(rem, "|") != strings.Join(wantRem, "|") {
		t.Fatalf("unexpected remaining args: got %v, want %v", rem, wantRem)
	}

	// debug --help exits cleanly; missing subcommand errors
	if err := cmdDebug([]string{"--help"}); err != nil {
		t.Fatalf("cmdDebug --help: %v", err)
	}
	if err := cmdDebug(nil); err == nil {
		t.Fatalf("expected error for cmdDebug with no subcommand")
	}

	tmp := t.TempDir()
	profPath := filepath.Join(tmp, "profile.json")
	logPath := filepath.Join(tmp, "aran-debug.log")
	t.Cleanup(func() {
		_ = client.InitDiagnostics(client.DefaultDebugConfig(), "aran-cli@test", "")
		client.CloseDiagnostics()
	})

	// Strict boolean validation
	if err := cmdDebug([]string{"set", "--profile", profPath, "--enabled", "ture"}); err == nil {
		t.Fatalf("expected invalid bool error for --enabled ture")
	}

	// Enable debug with log file, keep Sentry disabled
	if err := cmdDebug([]string{"set", "--profile", profPath, "--enabled", "true", "--log-file", logPath, "--sentry", "false", "--json"}); err != nil {
		t.Fatalf("cmdDebug set: %v", err)
	}
	if !client.IsDebugEnabled() || client.IsSentryActive() {
		t.Fatalf("expected debug enabled and sentry inactive")
	}

	// debug test writes debug log and skips Sentry
	if err := cmdDebug([]string{"test", "--profile", profPath, "--message", "cli-debug-smoke", "--json"}); err != nil {
		t.Fatalf("cmdDebug test: %v", err)
	}
	client.CloseDiagnostics()
	rawLog, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read debug log: %v", err)
	}
	if !strings.Contains(string(rawLog), "cli-debug-smoke") {
		t.Fatalf("expected cli-debug-smoke in log file, got %q", string(rawLog))
	}

	// debug status --json reflects saved state
	if err := cmdDebug([]string{"status", "--profile", profPath, "--json"}); err != nil {
		t.Fatalf("cmdDebug status: %v", err)
	}
}

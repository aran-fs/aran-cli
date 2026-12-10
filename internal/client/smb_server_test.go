package client

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aran-fs/aran-cli/third_party/go-smb-server/smb/vfs"
	"github.com/aran-fs/aran-core/aran"
	"github.com/aran-fs/aran-core/protocol"
	"github.com/google/uuid"
	smb2 "github.com/hirochachacha/go-smb2"
)

func newTestSMBMetaServer(t *testing.T) *httptest.Server {
	t.Helper()
	var mu sync.Mutex
	blocksMap := make(map[string][]byte)
	manifests := make(map[string][]byte) // key: vault + ":" + logicalPath
	dirs := make(map[string]bool)        // key: vault + ":" + dirPath

	ensureParentDirsLocked := func(vault, p string) {
		cur := path.Dir(p)
		for cur != "/" && cur != "." && cur != "" {
			dirs[vault+":"+cur] = true
			cur = path.Dir(cur)
		}
	}

	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
				ensureParentDirsLocked(vault, p)
				mu.Unlock()
				_ = json.NewEncoder(w).Encode(TreeNode{Path: p, Name: path.Base(p), UpdatedAt: time.Now().UTC()})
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

		case strings.HasPrefix(r.URL.Path, "/v1/vaults/") && strings.HasSuffix(r.URL.Path, "/mkdir"):
			parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/v1/vaults/"), "/")
			vault := parts[0]
			var req struct {
				Path string `json:"path"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			mu.Lock()
			dirs[vault+":"+req.Path] = true
			ensureParentDirsLocked(vault, req.Path)
			mu.Unlock()
			w.WriteHeader(http.StatusOK)

		case strings.HasPrefix(r.URL.Path, "/v1/vaults/") && strings.HasSuffix(r.URL.Path, "/move"):
			parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/v1/vaults/"), "/")
			vault := parts[0]
			var req struct {
				FromPath  string `json:"src"`
				ToPath    string `json:"dst"`
				Overwrite bool   `json:"overwrite"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			mu.Lock()
			raw, ok := manifests[vault+":"+req.FromPath]
			if !ok {
				mu.Unlock()
				http.NotFound(w, r)
				return
			}
			if !req.Overwrite {
				if _, exists := manifests[vault+":"+req.ToPath]; exists {
					mu.Unlock()
					http.Error(w, "exists", http.StatusConflict)
					return
				}
			}
			delete(manifests, vault+":"+req.FromPath)
			manifests[vault+":"+req.ToPath] = raw
			ensureParentDirsLocked(vault, req.ToPath)
			mu.Unlock()
			w.WriteHeader(http.StatusOK)

		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/v1/vaults/") && strings.HasSuffix(r.URL.Path, "/nodes"):
			parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/v1/vaults/"), "/")
			vault := parts[0]
			p := r.URL.Query().Get("path")
			mu.Lock()
			_, okFile := manifests[vault+":"+p]
			_, okDir := dirs[vault+":"+p]
			if !okFile && !okDir {
				mu.Unlock()
				http.NotFound(w, r)
				return
			}
			delete(manifests, vault+":"+p)
			delete(dirs, vault+":"+p)
			mu.Unlock()
			w.WriteHeader(http.StatusOK)

		case strings.HasPrefix(r.URL.Path, "/v1/vaults/") && strings.HasSuffix(r.URL.Path, "/tree"):
			parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/v1/vaults/"), "/")
			vault := parts[0]
			dirPath := r.URL.Query().Get("path")
			if dirPath == "" {
				dirPath = "/"
			}
			mu.Lock()
			var entries []TreeNode
			seenDir := make(map[string]bool)
			prefix := vault + ":"
			for k := range dirs {
				if !strings.HasPrefix(k, prefix) {
					continue
				}
				p := strings.TrimPrefix(k, prefix)
				if path.Dir(p) == dirPath && !seenDir[p] {
					seenDir[p] = true
					entries = append(entries, TreeNode{
						Name:      path.Base(p),
						Path:      p,
						IsDir:     true,
						UpdatedAt: time.Now().UTC(),
					})
				}
			}
			for k, raw := range manifests {
				if !strings.HasPrefix(k, prefix) {
					continue
				}
				p := strings.TrimPrefix(k, prefix)
				if path.Dir(p) != dirPath {
					continue
				}
				m, _ := aran.ParseManifest(raw)
				sz := int64(0)
				if m != nil {
					sz = m.Size
				}
				entries = append(entries, TreeNode{
					Name:          path.Base(p),
					Path:          p,
					SizeBytes:     sz,
					ManifestBytes: len(raw),
					ETag:          aran.BlockHash(raw)[:16],
					UpdatedAt:     time.Now().UTC(),
				})
			}
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"entries": entries})

		default:
			http.NotFound(w, r)
		}
	}))
}

func newTestSMBEnv(t *testing.T, allowWrite bool, mode, user, pass string) (*LocalServer, *SMBServer) {
	t.Helper()
	metaSrv := newTestSMBMetaServer(t)
	t.Cleanup(metaSrv.Close)

	tmp := t.TempDir()
	cfg := protocol.DefaultClientConfig(uuid.Nil)
	cfg.CacheDir = filepath.Join(tmp, "cache")
	cfg.AllowWrite = allowWrite
	cfg.WebDAVMode = mode
	cfg.SMBEnabled = false

	prof := &Profile{
		ServerURL:  metaSrv.URL,
		Token:      "ms_live_smb",
		TenantSlug: "smbtest",
		Bundle: &ConfigBundle{
			Config:        cfg,
			ProxyFallback: true,
			Vaults:        []VaultInfo{{Slug: "default"}},
		},
	}

	// Seed "/hello.txt" and "/movies/clip.mp4" via UploadFile
	f1 := filepath.Join(tmp, "hello.txt")
	if err := os.WriteFile(f1, []byte("hello-aran-smb-root"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := UploadFile(context.Background(), prof, UploadOptions{
		LocalPath:  f1,
		RemotePath: "/hello.txt",
		Method:     "AES",
		BlockSize:  1024,
	}); err != nil {
		t.Fatalf("seed hello.txt: %v", err)
	}

	f2 := filepath.Join(tmp, "clip.mp4")
	if err := os.WriteFile(f2, []byte("fake-mp4-stream-payload-123456"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := UploadFile(context.Background(), prof, UploadOptions{
		LocalPath:  f2,
		RemotePath: "/movies/clip.mp4",
		Method:     "AES",
		BlockSize:  1024,
	}); err != nil {
		t.Fatalf("seed clip.mp4: %v", err)
	}

	ls, err := NewLocalServer(LocalServerOptions{
		Profile: prof,
		Mode:    mode,
	})
	if err != nil {
		t.Fatalf("NewLocalServer: %v", err)
	}
	t.Cleanup(ls.Close)

	smb := NewSMBServer(ls, "127.0.0.1:0", user, pass)
	if err := smb.Start(); err != nil {
		t.Fatalf("SMBServer.Start: %v", err)
	}
	t.Cleanup(smb.Close)
	return ls, smb
}

func dialSMBClient(t *testing.T, addr, user, pass string) *smb2.Session {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	d := &smb2.Dialer{
		Initiator: &smb2.NTLMInitiator{
			User:     user,
			Password: pass,
		},
	}
	s, err := d.Dial(conn)
	if err != nil {
		t.Fatalf("smb2.Dial: %v", err)
	}
	t.Cleanup(func() { _ = s.Logoff() })
	return s
}

func TestSMBServer_RootAndRawLayoutAndNTLM(t *testing.T) {
	_, smb := newTestSMBEnv(t, true, "both", "alice", "secret123")
	st := smb.Status()
	if !st.Running || st.AuthMode != "ntlm" {
		t.Fatalf("unexpected SMBStatus: %+v", st)
	}

	sess := dialSMBClient(t, st.ListenAddr, "alice", "secret123")

	// 1. Share enumeration (used by VLC, OPlayer, Finder, Windows Explorer): single visible share "aran".
	shares, err := sess.ListSharenames()
	if err != nil {
		t.Fatalf("ListSharenames: %v", err)
	}
	if !slices.Contains(shares, "aran") || slices.Contains(shares, "raw") {
		t.Fatalf("expected only visible share aran (no duplicate raw share), got %v", shares)
	}

	// 2. Mount primary "aran" share: "/" is decrypted root, "/raw" is raw .Aran tree
	fs, err := sess.Mount("aran")
	if err != nil {
		t.Fatalf("Mount aran: %v", err)
	}
	defer fs.Umount()

	entries, err := fs.ReadDir(".")
	if err != nil {
		t.Fatalf("ReadDir root: %v", err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	if !slices.Contains(names, "raw") || !slices.Contains(names, "hello.txt") || !slices.Contains(names, "movies") {
		t.Fatalf("root entries = %v, want raw, hello.txt, movies", names)
	}

	// Read decrypted file from "/"
	gotDec, err := fs.ReadFile("hello.txt")
	if err != nil {
		t.Fatalf("ReadFile hello.txt: %v", err)
	}
	if string(gotDec) != "hello-aran-smb-root" {
		t.Fatalf("decrypted content = %q", gotDec)
	}

	// Browse "/raw" virtual directory
	rawEntries, err := fs.ReadDir("raw")
	if err != nil {
		t.Fatalf("ReadDir raw: %v", err)
	}
	var rawNames []string
	for _, e := range rawEntries {
		rawNames = append(rawNames, e.Name())
	}
	if !slices.Contains(rawNames, "hello.txt.Aran") || !slices.Contains(rawNames, "movies") {
		t.Fatalf("/raw entries = %v, want hello.txt.Aran, movies", rawNames)
	}

	// Read raw .Aran manifest from "/raw/movies/clip.mp4.Aran"
	gotRaw, err := fs.ReadFile(`raw\movies\clip.mp4.Aran`)
	if err != nil {
		t.Fatalf("ReadFile raw/movies/clip.mp4.Aran: %v", err)
	}
	if !bytes.Contains(gotRaw, []byte(`"blocks"`)) && !bytes.Contains(gotRaw, []byte(`"method"`)) {
		t.Fatalf("expected JSON .Aran manifest, got %q", string(gotRaw))
	}

	// Write new file under "/", read back, rename, and delete with different case!
	f, err := fs.Create("NewDoc.txt")
	if err != nil {
		t.Fatalf("Create NewDoc.txt: %v", err)
	}
	if _, err := f.Write([]byte("uploaded-over-smb")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	gotNew, err := fs.ReadFile("NewDoc.txt")
	if err != nil || string(gotNew) != "uploaded-over-smb" {
		t.Fatalf("ReadFile NewDoc.txt: err=%v data=%q", err, gotNew)
	}

	// Rename to RenamedDoc.txt
	if err := fs.Rename("NewDoc.txt", "RenamedDoc.txt"); err != nil {
		t.Fatalf("Rename: %v", err)
	}
	// Delete using different casing (Windows case-insensitive delete regression check!)
	if err := fs.Remove("renameddoc.txt"); err != nil {
		t.Fatalf("case-insensitive Remove failed: %v", err)
	}
	if _, err := fs.Stat("RenamedDoc.txt"); err == nil {
		t.Fatalf("expected RenamedDoc.txt to be deleted")
	}

	// Virtual /raw root must not be deletable
	if err := fs.Remove("raw"); err == nil {
		t.Fatalf("expected Remove(raw) to fail")
	}

	// 3. Legacy hidden share "aran-raw" remains mountable for backward compatibility.
	rfs, err := sess.Mount("aran-raw")
	if err != nil {
		t.Fatalf("Mount aran-raw: %v", err)
	}
	b, err := rfs.ReadFile("hello.txt.Aran")
	_ = rfs.Umount()
	if err != nil || len(b) == 0 {
		t.Fatalf("ReadFile on share aran-raw failed: err=%v len=%d", err, len(b))
	}
}

func TestSMBServer_GuestModeAndReadOnlyShare(t *testing.T) {
	_, smb := newTestSMBEnv(t, false, "both", "", "")
	st := smb.Status()
	if !st.Running || st.AuthMode != "guest" {
		t.Fatalf("unexpected SMBStatus: %+v", st)
	}

	sess := dialSMBClient(t, st.ListenAddr, "guest", "")
	fs, err := sess.Mount("aran")
	if err != nil {
		t.Fatalf("Mount aran guest: %v", err)
	}
	defer fs.Umount()

	f, err := fs.Open(`movies\clip.mp4`)
	if err != nil {
		t.Fatalf("Open clip.mp4: %v", err)
	}
	data, err := io.ReadAll(f)
	_ = f.Close()
	if err != nil || string(data) != "fake-mp4-stream-payload-123456" {
		t.Fatalf("guest read clip.mp4: err=%v data=%q", err, data)
	}

	// Write must fail when allowWrite == false
	if _, err := fs.Create("blocked.txt"); err == nil {
		t.Fatalf("expected Create on read-only share to fail")
	}
}

func TestSMBMDNSResponsePacketEncoding(t *testing.T) {
	adv := &smbMDNSAdvertiser{
		instanceName: "Aran-Test",
		instanceFQDN: "Aran-Test._smb._tcp.local.",
		hostFQDN:     "aran-test.local.",
		port:         14450,
		ips:          []net.IP{net.IPv4(192, 168, 1, 50)},
	}
	pkt := adv.buildResponsePacket(0x1234, true, true, true, true, 120)
	if len(pkt) < 12 {
		t.Fatalf("packet too short: %d", len(pkt))
	}
	if binary.BigEndian.Uint16(pkt[0:2]) != 0x1234 {
		t.Fatalf("txID mismatch")
	}
	if binary.BigEndian.Uint16(pkt[2:4]) != 0x8400 {
		t.Fatalf("flags = %#x, want 0x8400", binary.BigEndian.Uint16(pkt[2:4]))
	}
	anCount := binary.BigEndian.Uint16(pkt[6:8])
	if anCount != 5 {
		t.Fatalf("answer count = %d, want 5 (meta PTR, smb PTR, SRV, TXT, A)", anCount)
	}

	// Parse first record name to verify wire encoding
	name, nextOff, ok := parseDNSName(pkt, 12)
	if !ok || !strings.EqualFold(name, mdnsMetaQuery) || nextOff <= 12 {
		t.Fatalf("parseDNSName failed: name=%q ok=%v nextOff=%d", name, ok, nextOff)
	}

	// Explicit IPv6 bind must not advertise unrelated IPv4 addresses.
	if ips, _ := collectLANIPv4s("2001:db8::1"); len(ips) != 0 {
		t.Fatalf("expected no IPv4s for explicit IPv6 bind, got %v", ips)
	}

	// Legacy unicast reply (RFC 6762 §6.7) must echo Question, clear cache-flush bit, and cap TTL to 10s.
	qSec := append(encodeDNSName(mdnsServiceType), 0x00, byte(dnsTypePTR), 0x00, byte(dnsClassIN))
	legacy := adv.buildLegacyUnicastResponse(0xBEEF, 1, qSec, false, true, true, true)
	if binary.BigEndian.Uint16(legacy[0:2]) != 0xBEEF {
		t.Fatalf("legacy txID mismatch")
	}
	if binary.BigEndian.Uint16(legacy[4:6]) != 1 {
		t.Fatalf("legacy qdCount = %d, want 1", binary.BigEndian.Uint16(legacy[4:6]))
	}
	if !bytes.Equal(legacy[12:12+len(qSec)], qSec) {
		t.Fatalf("legacy response did not echo question section")
	}
	// Walk answer RRs to confirm no cache-flush bit (0x8000) and TTL <= 10.
	off := 12 + len(qSec)
	an := int(binary.BigEndian.Uint16(legacy[6:8]))
	for i := 0; i < an; i++ {
		_, next, ok := parseDNSName(legacy, off)
		if !ok || next+10 > len(legacy) {
			t.Fatalf("failed parsing legacy answer %d", i)
		}
		rclass := binary.BigEndian.Uint16(legacy[next+2 : next+4])
		ttl := binary.BigEndian.Uint32(legacy[next+4 : next+8])
		rdlen := int(binary.BigEndian.Uint16(legacy[next+8 : next+10]))
		if rclass&0x8000 != 0 {
			t.Fatalf("legacy answer %d has cache-flush bit set: %#x", i, rclass)
		}
		if ttl > 10 {
			t.Fatalf("legacy answer %d TTL = %d, want <= 10", i, ttl)
		}
		off = next + 10 + rdlen
	}
}

func TestSMBServer_DeleteOnCloseBoundToOpenedModeAndVault(t *testing.T) {
	ls, smb := newTestSMBEnv(t, true, "decrypted", "", "")
	// Create a real "/raw/keep.txt" and "/keep.txt" in decrypted mode.
	sess := dialSMBClient(t, smb.Status().ListenAddr, "guest", "")
	fs, err := sess.Mount("aran")
	if err != nil {
		t.Fatalf("mount: %v", err)
	}
	defer fs.Umount()

	if err := fs.Mkdir("raw", 0o755); err != nil {
		t.Fatalf("mkdir raw: %v", err)
	}
	if err := fs.WriteFile("keep.txt", []byte("root-keep"), 0o644); err != nil {
		t.Fatalf("write /keep.txt: %v", err)
	}
	if err := fs.WriteFile(`raw\keep.txt`, []byte("subdir-raw-keep"), 0o644); err != nil {
		t.Fatalf("write /raw/keep.txt: %v", err)
	}

	// Open /raw/keep.txt via VFS handle in decrypted mode, then switch LocalServer mode to "both"
	// BEFORE delete-on-close runs; it must delete /raw/keep.txt and leave /keep.txt untouched!
	backend := &smbAranBackend{
		srv:    ls,
		davDec: &localWebDAVFS{srv: ls, rawMode: false},
		davRaw: &localWebDAVFS{srv: ls, rawMode: true},
	}
	h, err := backend.Open(context.Background(), vfs.OpenOptions{
		Path:        "/raw/keep.txt",
		Disposition: vfs.DispositionOpen,
	})
	if err != nil {
		t.Fatalf("open /raw/keep.txt: %v", err)
	}
	ls.mu.Lock()
	ls.mode = "both"
	ls.mu.Unlock()
	if err := h.(vfs.HandleRemover).RemoveHandle(context.Background()); err != nil {
		t.Fatalf("RemoveHandle after mode switch: %v", err)
	}
	_ = h.Close(context.Background())
	// Root /keep.txt MUST still exist!
	got, err := fs.ReadFile("keep.txt")
	if err != nil || string(got) != "root-keep" {
		t.Fatalf("/keep.txt was unexpectedly affected: err=%v got=%q", err, got)
	}
}

func TestSMBServer_PartialWriteUsesCapturedVaultAfterSwitch(t *testing.T) {
	ls, _ := newTestSMBEnv(t, true, "both", "", "")
	ctx := context.Background()

	// Seed a different "/hello.txt" in vault "other".
	ls.mu.Lock()
	ls.vaultSlug = "other"
	ls.mu.Unlock()
	if err := ls.commitFileToVault(ctx, "other", "/hello.txt", false, bytes.NewReader([]byte("VAULT-OTHER-CONTENT"))); err != nil {
		t.Fatalf("seed other vault: %v", err)
	}
	// Switch back to "default" and open "/hello.txt" ("hello-aran-smb-root").
	ls.mu.Lock()
	ls.vaultSlug = "default"
	ls.mu.Unlock()
	ls.InvalidateTreeCache()

	backend := &smbAranBackend{
		srv:    ls,
		davDec: &localWebDAVFS{srv: ls, rawMode: false},
		davRaw: &localWebDAVFS{srv: ls, rawMode: true},
	}
	rt := backend.resolveRoute("/hello.txt")
	node, err := backend.lookupCaseAware(ctx, rt)
	if err != nil {
		t.Fatalf("lookup default /hello.txt: %v", err)
	}
	h := backend.newReadHandle(rt, "default", *node, "/hello.txt", false)

	// Switch active vault to "other" BEFORE making a partial write on handle opened in "default".
	ls.mu.Lock()
	ls.vaultSlug = "other"
	ls.mu.Unlock()

	if _, err := h.Write(ctx, 0, []byte("HELLO")); err != nil {
		t.Fatalf("partial Write: %v", err)
	}
	if err := h.Close(ctx); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Read back from "default" vault: must be "HELLO-aran-smb-root" (NOT mixed with "VAULT-OTHER-CONTENT"!).
	ls.mu.Lock()
	ls.vaultSlug = "default"
	ls.mu.Unlock()
	ls.InvalidateTreeCache()
	rt2 := backend.resolveRoute("/hello.txt")
	n2, err := backend.lookupCaseAware(ctx, rt2)
	if err != nil {
		t.Fatalf("re-lookup default /hello.txt: %v", err)
	}
	r, err := ls.openDecryptedReaderForVault(ctx, "default", n2)
	if err != nil {
		t.Fatalf("openDecryptedReaderForVault: %v", err)
	}
	got, err := io.ReadAll(r)
	_ = r.Close()
	if err != nil || string(got) != "HELLO-aran-smb-root" {
		t.Fatalf("default vault content after partial write = %q (err=%v), want %q", got, err, "HELLO-aran-smb-root")
	}
}

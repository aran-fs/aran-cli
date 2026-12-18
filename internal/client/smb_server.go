package client

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"iter"
	"log"
	"log/slog"
	"net"
	"os"
	"path"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/aran-fs/aran-cli/third_party/go-smb-server/smb/auth"
	"github.com/aran-fs/aran-cli/third_party/go-smb-server/smb/ntlmssp"
	smbserver "github.com/aran-fs/aran-cli/third_party/go-smb-server/smb/server"
	"github.com/aran-fs/aran-cli/third_party/go-smb-server/smb/vfs"
	"github.com/aran-fs/aran-cli/third_party/go-smb-server/smb/wire"

	"github.com/aran-fs/aran-core/aran"
	"github.com/aran-fs/aran-core/protocol"
)

const (
	smbAttrReadOnly  uint32 = 0x00000001
	smbAttrDirectory uint32 = 0x00000010
	smbAttrArchive   uint32 = 0x00000020
	smbAttrNormal    uint32 = 0x00000080
)

// SMBStatus reports live status of the embedded pure-Go SMB2/3 (Samba) server.
type SMBStatus struct {
	Enabled     bool     `json:"enabled"`
	Running     bool     `json:"running"`
	ListenAddr  string   `json:"listen_addr,omitempty"`
	Shares      []string `json:"shares,omitempty"`
	AuthMode    string   `json:"auth_mode,omitempty"` // ntlm | guest
	MDNSService string   `json:"mdns_service,omitempty"`
	ConnectHint string   `json:"connect_hint,omitempty"`
	LastError   string   `json:"last_error,omitempty"`
}

// SMBServer exposes a LocalServer's decrypted root "/" and raw "/raw" (.Aran) trees over SMB2/3 (Samba).
type SMBServer struct {
	local  *LocalServer
	addr   string
	user   string
	pass   string
	srv    *smbserver.Server
	mdns   *smbMDNSAdvertiser
	cancel context.CancelFunc
	doneCh chan struct{}

	mu          sync.RWMutex
	running     bool
	shares      []string
	mdnsService string
	lastErr     string
}

func NewSMBServer(local *LocalServer, listenAddr, user, pass string) *SMBServer {
	addr := strings.TrimSpace(listenAddr)
	if addr == "" {
		addr = "127.0.0.1:14450"
	}
	return &SMBServer{
		local:  local,
		addr:   addr,
		user:   strings.TrimSpace(user),
		pass:   pass,
		doneCh: make(chan struct{}),
	}
}

func (s *SMBServer) Start() error {
	isLoopback := isLoopbackHost(extractHostOnly(s.addr))
	hasCreds := s.user != "" && s.pass != ""
	if !isLoopback && !hasCreds {
		err := fmt.Errorf("refusing anonymous guest SMB listener on non-loopback address %q: configure smb_user and smb_pass first", s.addr)
		s.mu.Lock()
		s.lastErr = err.Error()
		s.mu.Unlock()
		return err
	}

	ln, err := net.Listen("tcp", s.addr)
	if err != nil {
		s.mu.Lock()
		s.lastErr = err.Error()
		s.mu.Unlock()
		return fmt.Errorf("smb listen %s: %w", s.addr, err)
	}
	actualAddr := ln.Addr().String()

	davDec := &localWebDAVFS{srv: s.local, rawMode: false}
	davRaw := &localWebDAVFS{srv: s.local, rawMode: true}

	// Single visible share "aran": unified "/" (decrypted root) + "/raw" (raw .Aran files), matching WebDAV.
	unifiedBackend := &smbAranBackend{
		srv:      s.local,
		davDec:   davDec,
		davRaw:   davRaw,
		forceRaw: false,
	}
	// Legacy hidden share "aran-raw" for backward compatibility without duplicating shares in Explorer/VLC/OPlayer.
	rawBackend := &smbAranBackend{
		srv:      s.local,
		davDec:   davDec,
		davRaw:   davRaw,
		forceRaw: true,
	}

	shares := []vfs.Share{
		vfs.NewDiskShare("aran", unifiedBackend),
	}
	shareNames := []string{"aran"}

	var authFactory auth.Factory
	if s.user != "" && s.pass != "" {
		authFactory = ntlmssp.NewServer(&smbSingleUserCreds{user: s.user, pass: s.pass}, "ARAN")
	} else {
		authFactory = ntlmssp.NewGuestServer("ARAN")
	}

	smbLogger := slog.New(slog.NewTextHandler(&smbLogWriter{}, &slog.HandlerOptions{
		Level: slog.LevelWarn,
	}))

	smbOpts := []smbserver.Option{
		smbserver.WithAddr(actualAddr),
		smbserver.WithShares(shares...),
		smbserver.WithHiddenShares(vfs.NewDiskShare("aran-raw", rawBackend)),
		smbserver.WithAuth(authFactory),
		smbserver.WithLogger(smbLogger),
	}
	if !isLoopback && hasCreds {
		smbOpts = append(smbOpts, smbserver.WithEncryptionRequired())
	}
	srv, err := smbserver.New(smbOpts...)
	if err != nil {
		_ = ln.Close()
		s.mu.Lock()
		s.lastErr = err.Error()
		s.mu.Unlock()
		return fmt.Errorf("init smb server: %w", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	s.srv = srv
	s.cancel = cancel
	s.addr = actualAddr

	var mdnsSvc string
	if hasCreds {
		if adv, advErr := startSMBMDNS(actualAddr); advErr == nil && adv != nil {
			s.mdns = adv
			mdnsSvc = adv.ServiceName()
		} else if advErr != nil {
			log.Printf("[aran-client] SMB mDNS discovery disabled: %v", advErr)
		}
	}

	s.mu.Lock()
	s.running = true
	s.shares = shareNames
	s.mdnsService = mdnsSvc
	s.lastErr = ""
	s.mu.Unlock()

	go func() {
		defer close(s.doneCh)
		err := srv.Serve(ctx, ln)
		s.mu.Lock()
		s.running = false
		if err != nil && ctx.Err() == nil {
			s.lastErr = err.Error()
			log.Printf("[aran-client] SMB server stopped: %v", err)
		}
		s.mu.Unlock()
	}()

	if mdnsSvc != "" {
		log.Printf("[aran-client] SMB2/3 (Samba) server listening on %s (shares=%v auth=%s mdns=%s)",
			actualAddr, shareNames, s.authMode(), mdnsSvc)
	} else {
		log.Printf("[aran-client] SMB2/3 (Samba) server listening on %s (shares=%v auth=%s)",
			actualAddr, shareNames, s.authMode())
	}
	return nil
}

type smbLogWriter struct{}

func (w *smbLogWriter) Write(p []byte) (int, error) {
	msg := strings.TrimSpace(string(p))
	if msg != "" {
		log.Printf("[aran-smb] %s", msg)
	}
	return len(p), nil
}

func (s *SMBServer) Close() {
	if s == nil {
		return
	}
	if s.mdns != nil {
		s.mdns.Close()
		s.mdns = nil
	}
	if s.cancel != nil {
		s.cancel()
	}
	if s.srv != nil {
		_ = s.srv.Shutdown()
	}
	select {
	case <-s.doneCh:
	case <-time.After(3 * time.Second):
	}
}

func (s *SMBServer) authMode() string {
	if s.user != "" && s.pass != "" {
		return "ntlm"
	}
	return "guest"
}

func (s *SMBServer) Status() SMBStatus {
	if s == nil {
		return SMBStatus{}
	}
	s.mu.RLock()
	running := s.running
	lastErr := s.lastErr
	mdnsSvc := s.mdnsService
	shares := append([]string(nil), s.shares...)
	s.mu.RUnlock()

	return SMBStatus{
		Enabled:     true,
		Running:     running,
		ListenAddr:  s.addr,
		Shares:      shares,
		AuthMode:    s.authMode(),
		MDNSService: mdnsSvc,
		ConnectHint: smbConnectHint(s.addr, s.user),
		LastError:   lastErr,
	}
}

func smbConnectHint(listenAddr, user string) string {
	host, port, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return "smb://" + listenAddr + "/aran"
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		if lanIP := firstLANIPv4(); lanIP != "" {
			host = lanIP
		} else {
			host = "127.0.0.1"
		}
	}
	if port == "445" {
		if runtime.GOOS == "windows" {
			return fmt.Sprintf(`\\%s\aran`, host)
		}
		return fmt.Sprintf("smb://%s/aran", host)
	}
	if runtime.GOOS == "linux" {
		authOpt := "guest"
		if user != "" {
			authOpt = "username=" + user
		}
		return fmt.Sprintf("sudo mount -t cifs //%s/aran /mnt/aran -o port=%s,vers=3.0,%s", host, port, authOpt)
	}
	return fmt.Sprintf("smb://%s:%s/aran  (根目录 / 为解密视图，/raw 为原始 .Aran；Windows 资源管理器直连需监听 :445)", host, port)
}

type smbSingleUserCreds struct {
	user string
	pass string
}

func (c *smbSingleUserCreds) LookupNTOWFv2(_ context.Context, domain, user string) ([]byte, error) {
	if !strings.EqualFold(user, c.user) {
		return nil, ntlmssp.ErrUnknownUser
	}
	return ntlmssp.NTOWFv2(c.pass, user, domain), nil
}

// --- SMB2/3 VFS Backend Implementation ---

type smbAranBackend struct {
	srv      *LocalServer
	davDec   *localWebDAVFS
	davRaw   *localWebDAVFS
	forceRaw bool
}

var (
	_ vfs.Backend = (*smbAranBackend)(nil)
	_ vfs.Mkdirer = (*smbAranBackend)(nil)
	_ vfs.Remover = (*smbAranBackend)(nil)
)

type smbRoute struct {
	rawMode          bool
	isVirtualRawRoot bool
	dav              *localWebDAVFS
	subPath          string // normalized path within the chosen dav view ("/" or "/foo/bar")
}

func cleanSMBPath(p string) string {
	s := strings.ReplaceAll(strings.TrimSpace(p), "\\", "/")
	if s == "" || s == "." || s == "/" {
		return "/"
	}
	if !strings.HasPrefix(s, "/") {
		s = "/" + s
	}
	return path.Clean(s)
}

func (b *smbAranBackend) currentMode() string {
	if b.forceRaw {
		return "raw"
	}
	b.srv.mu.RLock()
	m := strings.ToLower(strings.TrimSpace(b.srv.mode))
	b.srv.mu.RUnlock()
	if m == "" {
		return "both"
	}
	return m
}

func (b *smbAranBackend) resolveRoute(rawPath string) smbRoute {
	p := cleanSMBPath(rawPath)
	mode := b.currentMode()
	if mode == "raw" {
		return smbRoute{
			rawMode: true,
			dav:     b.davRaw,
			subPath: p,
		}
	}
	if mode == "both" {
		if strings.EqualFold(p, "/raw") {
			return smbRoute{
				rawMode:          true,
				isVirtualRawRoot: true,
				dav:              b.davRaw,
				subPath:          "/",
			}
		}
		if len(p) > 5 && strings.EqualFold(p[:5], "/raw/") {
			return smbRoute{
				rawMode: true,
				dav:     b.davRaw,
				subPath: p[4:], // preserves leading "/"
			}
		}
	}
	return smbRoute{
		rawMode: false,
		dav:     b.davDec,
		subPath: p,
	}
}

func (b *smbAranBackend) capturedVault() string {
	b.srv.mu.RLock()
	defer b.srv.mu.RUnlock()
	return b.srv.vaultSlug
}

func (b *smbAranBackend) lookupCaseAware(ctx context.Context, rt smbRoute) (*TreeNode, error) {
	if rt.isVirtualRawRoot {
		return &TreeNode{
			Name:      "raw",
			Path:      "/",
			IsDir:     true,
			UpdatedAt: time.Now().UTC(),
		}, nil
	}
	p := rt.subPath
	if n, err := rt.dav.lookupNode(ctx, p); err == nil {
		return n, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if p == "/" {
		return nil, os.ErrNotExist
	}
	parent, base := protocol.SplitPath(p)
	entries, err := rt.dav.listDirCached(ctx, parent)
	if err != nil {
		return nil, err
	}
	target := base
	wantAran := false
	if rt.rawMode {
		if stripped, ok := protocol.StripAranSuffix("/" + base); ok {
			target = strings.TrimPrefix(stripped, "/")
			wantAran = true
		}
	}
	for i := range entries {
		e := entries[i]
		if strings.EqualFold(e.Name, target) {
			if rt.rawMode && wantAran && e.IsDir {
				continue
			}
			if rt.rawMode && !wantAran && !e.IsDir {
				continue
			}
			return &e, nil
		}
	}
	return nil, os.ErrNotExist
}

func (b *smbAranBackend) Mkdir(ctx context.Context, p string) error {
	rt := b.resolveRoute(p)
	if rt.isVirtualRawRoot {
		return os.ErrExist
	}
	return rt.dav.Mkdir(ctx, rt.subPath, 0o755)
}

func (b *smbAranBackend) Remove(ctx context.Context, p string) error {
	rt := b.resolveRoute(p)
	if rt.isVirtualRawRoot || rt.subPath == "/" {
		return os.ErrPermission
	}
	// Resolve case-aware node so Windows case-mismatched DeleteOnClose / Disposition deletes succeed.
	if node, err := b.lookupCaseAware(ctx, rt); err == nil && node != nil && node.Path != "/" {
		return b.davDec.RemoveAll(ctx, node.Path)
	}
	return rt.dav.RemoveAll(ctx, rt.subPath)
}

func (b *smbAranBackend) Open(ctx context.Context, opts vfs.OpenOptions) (vfs.Handle, error) {
	cleaned := cleanSMBPath(opts.Path)
	vault := b.capturedVault()
	rt := b.resolveRoute(cleaned)
	node, lookupErr := b.lookupCaseAware(ctx, rt)
	exists := lookupErr == nil

	if lookupErr != nil && !errors.Is(lookupErr, os.ErrNotExist) {
		return nil, lookupErr
	}

	if opts.CreateDir {
		if exists {
			if !node.IsDir {
				return nil, wire.NewNTError(wire.StatusNotADirectory)
			}
			if opts.Disposition == vfs.DispositionCreate {
				return nil, os.ErrExist
			}
			return b.newReadHandle(rt, vault, *node, cleaned, false), nil
		}
		if opts.Disposition == vfs.DispositionOpen || opts.Disposition == vfs.DispositionOverwrite {
			return nil, os.ErrNotExist
		}
		if err := rt.dav.Mkdir(ctx, rt.subPath, 0o755); err != nil {
			return nil, err
		}
		now := time.Now().UTC()
		createdNode := TreeNode{Name: path.Base(rt.subPath), Path: rt.subPath, IsDir: true, UpdatedAt: now}
		return b.newReadHandle(rt, vault, createdNode, cleaned, true), nil
	}

	if opts.NonDir && exists && node.IsDir {
		return nil, wire.NewNTError(wire.StatusFileIsADirectory)
	}

	switch opts.Disposition {
	case vfs.DispositionOpen:
		if !exists {
			return nil, os.ErrNotExist
		}
		return b.newReadHandle(rt, vault, *node, cleaned, false), nil

	case vfs.DispositionCreate:
		if exists {
			return nil, os.ErrExist
		}
		return b.openWriteHandle(ctx, rt, vault, cleaned, true, nil)

	case vfs.DispositionOpenIf:
		if exists {
			return b.newReadHandle(rt, vault, *node, cleaned, false), nil
		}
		return b.openWriteHandle(ctx, rt, vault, cleaned, true, nil)

	case vfs.DispositionOverwrite:
		if !exists {
			return nil, os.ErrNotExist
		}
		if node.IsDir {
			return nil, wire.NewNTError(wire.StatusFileIsADirectory)
		}
		return b.openWriteHandle(ctx, rt, vault, cleaned, false, node)

	case vfs.DispositionOverwriteIf, vfs.DispositionSupersede:
		if exists && node.IsDir {
			return nil, wire.NewNTError(wire.StatusFileIsADirectory)
		}
		if exists {
			return b.openWriteHandle(ctx, rt, vault, cleaned, false, node)
		}
		return b.openWriteHandle(ctx, rt, vault, cleaned, true, nil)

	default:
		if !exists {
			return nil, os.ErrNotExist
		}
		return b.newReadHandle(rt, vault, *node, cleaned, false), nil
	}
}

func (b *smbAranBackend) newReadHandle(rt smbRoute, vault string, node TreeNode, smbPath string, created bool) *smbAranHandle {
	return &smbAranHandle{
		b:                b,
		dav:              rt.dav,
		rawMode:          rt.rawMode,
		isVirtualRawRoot: rt.isVirtualRawRoot,
		vault:            vault,
		node:             node,
		logicalPath:      node.Path,
		smbPath:          smbPath,
		isDir:            node.IsDir,
		created:          created,
	}
}

func (b *smbAranBackend) openWriteHandle(_ context.Context, rt smbRoute, vault, smbPath string, isNew bool, existing *TreeNode) (*smbAranHandle, error) {
	if !b.srv.AllowWrite() {
		return nil, os.ErrPermission
	}
	if rt.isVirtualRawRoot || rt.subPath == "/" {
		return nil, os.ErrPermission
	}
	var logical string
	if existing != nil && existing.Path != "" && existing.Path != "/" {
		logical = existing.Path
	} else {
		var err error
		logical, _, err = rt.dav.toLogical(rt.subPath)
		if err != nil || logical == "/" {
			return nil, os.ErrInvalid
		}
	}
	tmp, err := os.CreateTemp("", "aran-smb-upload-*")
	if err != nil {
		return nil, err
	}
	return &smbAranHandle{
		b:           b,
		dav:         rt.dav,
		rawMode:     rt.rawMode,
		vault:       vault,
		node:        TreeNode{Name: path.Base(logical), Path: logical, UpdatedAt: time.Now().UTC()},
		logicalPath: logical,
		smbPath:     smbPath,
		tmp:         tmp,
		dirty:       true,
		writable:    true,
		created:     isNew,
		isNew:       isNew,
	}, nil
}

type smbAranHandle struct {
	mu               sync.Mutex
	b                *smbAranBackend
	dav              *localWebDAVFS
	rawMode          bool
	isVirtualRawRoot bool
	vault            string
	node             TreeNode
	logicalPath      string
	smbPath          string
	isDir            bool
	rawR             *bytes.Reader
	decR             *aran.Reader
	tmp              *os.File
	dirty            bool
	writable         bool
	created          bool
	isNew            bool
	noReplace        bool
	closed           bool
}

var (
	_ vfs.Handle        = (*smbAranHandle)(nil)
	_ vfs.HandleRemover = (*smbAranHandle)(nil)
	_ vfs.Renamer       = (*smbAranHandle)(nil)
	_ vfs.SetInfoer     = (*smbAranHandle)(nil)
)

func (h *smbAranHandle) WasCreated() bool {
	return h.created
}

func (h *smbAranHandle) RemoveHandle(ctx context.Context) error {
	if !h.b.srv.AllowWrite() {
		return os.ErrPermission
	}
	h.mu.Lock()
	isVirt := h.isVirtualRawRoot
	vault := h.vault
	logical := h.logicalPath
	h.mu.Unlock()

	if isVirt || logical == "" || logical == "/" {
		return os.ErrPermission
	}
	if err := h.b.srv.api.DeleteNode(ctx, vault, logical, true); err != nil {
		if errors.Is(err, ErrNotFound) {
			return os.ErrNotExist
		}
		return err
	}
	h.b.srv.InvalidateTreeCache()
	return nil
}

func (h *smbAranHandle) ensureReaderLocked(ctx context.Context) error {
	if h.rawMode {
		if h.rawR != nil {
			return nil
		}
		raw, err := h.b.srv.loadManifestForVault(ctx, h.vault, &h.node)
		if err != nil {
			return err
		}
		h.node.ManifestBytes = len(raw)
		h.rawR = bytes.NewReader(raw)
		return nil
	}
	if h.decR != nil {
		return nil
	}
	r, err := h.b.srv.openDecryptedReaderForVault(ctx, h.vault, &h.node)
	if err != nil {
		return err
	}
	h.decR = r
	return nil
}

func (h *smbAranHandle) ensureWritableLocked(ctx context.Context) error {
	if h.closed {
		return os.ErrClosed
	}
	if h.tmp != nil {
		return nil
	}
	if !h.b.srv.AllowWrite() || h.isDir || h.isVirtualRawRoot {
		return os.ErrPermission
	}
	tmp, err := os.CreateTemp("", "aran-smb-rw-*")
	if err != nil {
		return err
	}
	// Seed existing file content from the handle's captured vault.
	if err := h.ensureReaderLocked(ctx); err != nil {
		if !errors.Is(err, os.ErrNotExist) && !errors.Is(err, ErrNotFound) {
			name := tmp.Name()
			_ = tmp.Close()
			_ = os.Remove(name)
			return err
		}
	} else {
		var copyErr error
		if h.rawMode && h.rawR != nil {
			_, _ = h.rawR.Seek(0, io.SeekStart)
			_, copyErr = io.Copy(tmp, h.rawR)
		} else if h.decR != nil {
			_, _ = h.decR.Seek(0, io.SeekStart)
			_, copyErr = io.Copy(tmp, h.decR)
		}
		if copyErr != nil {
			name := tmp.Name()
			_ = tmp.Close()
			_ = os.Remove(name)
			log.Printf("[aran-smb] open-write seed copy failed for %s (aborted to prevent truncation): %v", h.logicalPath, copyErr)
			return copyErr
		}
	}
	h.tmp = tmp
	h.writable = true
	return nil
}

func (h *smbAranHandle) Read(ctx context.Context, offset int64, p []byte) (int, error) {
	if h.isDir {
		return 0, wire.NewNTError(wire.StatusFileIsADirectory)
	}
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return 0, os.ErrClosed
	}
	if h.tmp != nil {
		tmp := h.tmp
		h.mu.Unlock()
		return tmp.ReadAt(p, offset)
	}
	if err := h.ensureReaderLocked(ctx); err != nil {
		logical := h.logicalPath
		h.mu.Unlock()
		log.Printf("[aran-smb] open reader failed for %s: %v", logical, err)
		return 0, err
	}
	rawR := h.rawR
	decR := h.decR
	logical := h.logicalPath
	h.mu.Unlock()

	if h.rawMode {
		return rawR.ReadAt(p, offset)
	}
	n, err := decR.ReadAt(p, offset)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, context.Canceled) {
		log.Printf("[aran-smb] readAt(%d) failed for %s: %v", offset, logical, err)
		Debugf("smb", "readAt(%d) failed for %s: %v", offset, logical, err)
	}
	return n, err
}

func (h *smbAranHandle) Write(ctx context.Context, offset int64, p []byte) (int, error) {
	if h.isDir {
		return 0, wire.NewNTError(wire.StatusFileIsADirectory)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return 0, os.ErrClosed
	}
	if err := h.ensureWritableLocked(ctx); err != nil {
		return 0, err
	}
	n, err := h.tmp.WriteAt(p, offset)
	if n > 0 {
		h.dirty = true
	}
	return n, err
}

func (h *smbAranHandle) Stat(_ context.Context) (vfs.FileInfo, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.isVirtualRawRoot {
		now := time.Now().UTC()
		attr := smbAttrDirectory
		if !h.b.srv.AllowWrite() {
			attr |= smbAttrReadOnly
		}
		return vfs.FileInfo{
			Name:         "raw",
			Size:         0,
			IsDir:        true,
			Attributes:   attr,
			CreationTime: now,
			LastAccess:   now,
			LastWrite:    now,
			ChangeTime:   now,
		}, nil
	}
	if h.tmp != nil {
		st, err := h.tmp.Stat()
		if err != nil {
			return vfs.FileInfo{}, err
		}
		mod := st.ModTime()
		name := path.Base(h.logicalPath)
		if h.rawMode && !strings.HasSuffix(strings.ToLower(name), ".aran") {
			name += ".Aran"
		}
		return vfs.FileInfo{
			Name:         name,
			Size:         st.Size(),
			IsDir:        false,
			Attributes:   smbAttrArchive,
			CreationTime: mod,
			LastAccess:   mod,
			LastWrite:    mod,
			ChangeTime:   mod,
		}, nil
	}
	return treeNodeToSMBInfo(&h.node, h.rawMode, h.b.srv.AllowWrite()), nil
}

func (h *smbAranHandle) Enumerate(ctx context.Context, pattern string) iter.Seq2[vfs.FileInfo, error] {
	return func(yield func(vfs.FileInfo, error) bool) {
		h.mu.Lock()
		isDir := h.isDir
		dirPath := h.node.Path
		rawMode := h.rawMode
		dav := h.dav
		h.mu.Unlock()

		if !isDir {
			return
		}
		entries, err := dav.listDirCached(ctx, dirPath)
		if err != nil {
			yield(vfs.FileInfo{}, err)
			return
		}
		injectRaw := !rawMode && !h.b.forceRaw && dirPath == "/" && h.b.currentMode() == "both"
		if injectRaw {
			if matchSMBPattern(pattern, "raw") {
				now := time.Now().UTC()
				attr := smbAttrDirectory
				if !h.b.srv.AllowWrite() {
					attr |= smbAttrReadOnly
				}
				rawFI := vfs.FileInfo{
					Name:         "raw",
					Size:         0,
					IsDir:        true,
					Attributes:   attr,
					CreationTime: now,
					LastAccess:   now,
					LastWrite:    now,
					ChangeTime:   now,
				}
				if !yield(rawFI, nil) {
					return
				}
			}
		}
		for i := range entries {
			if injectRaw && strings.EqualFold(entries[i].Name, "raw") {
				continue
			}
			fi := treeNodeToSMBInfo(&entries[i], rawMode, h.b.srv.AllowWrite())
			if !matchSMBPattern(pattern, fi.Name) {
				continue
			}
			if !yield(fi, nil) {
				return
			}
		}
	}
}

func (h *smbAranHandle) existsRemoteUncached(ctx context.Context, vault, logical string) (bool, error) {
	parent, base := protocol.SplitPath(logical)
	entries, err := h.b.srv.api.ListTree(ctx, vault, parent, false)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return false, nil
		}
		return false, err
	}
	for i := range entries {
		if strings.EqualFold(entries[i].Name, base) {
			return true, nil
		}
	}
	return false, nil
}

func (h *smbAranHandle) Rename(ctx context.Context, newPath string, replaceIfExists bool) error {
	if !h.b.srv.AllowWrite() || h.isVirtualRawRoot {
		return os.ErrPermission
	}
	cleanedNew := cleanSMBPath(newPath)
	dstRoute := h.b.resolveRoute(cleanedNew)
	if dstRoute.isVirtualRawRoot || dstRoute.subPath == "/" || dstRoute.rawMode != h.rawMode {
		return os.ErrInvalid
	}
	dstLogical, _, err := dstRoute.dav.toLogical(dstRoute.subPath)
	if err != nil || dstLogical == "/" {
		return os.ErrInvalid
	}

	h.mu.Lock()
	defer h.mu.Unlock()

	if !replaceIfExists && !strings.EqualFold(dstLogical, h.logicalPath) {
		exists, checkErr := h.existsRemoteUncached(ctx, h.vault, dstLogical)
		if checkErr != nil {
			return checkErr
		}
		if exists {
			return os.ErrExist
		}
	}

	// If this handle created a brand-new uncommitted file:
	// - In decrypted mode, commit & atomically MoveNode with overwrite=replaceIfExists so the server
	//   enforces no-replace atomically even under concurrent writers.
	// - In raw mode with empty temp file (not yet valid JSON), retarget and enforce noReplace at Close.
	if h.isNew && h.tmp != nil {
		st, statErr := h.tmp.Stat()
		if !h.rawMode || (statErr == nil && st.Size() > 0) {
			if _, err := h.tmp.Seek(0, io.SeekStart); err != nil {
				return err
			}
			if err := h.b.srv.commitFileToVault(ctx, h.vault, h.logicalPath, h.rawMode, h.tmp); err != nil {
				return err
			}
			if err := h.b.srv.api.MoveNode(ctx, h.vault, h.logicalPath, dstLogical, replaceIfExists); err != nil {
				_ = h.b.srv.api.DeleteNode(ctx, h.vault, h.logicalPath, false)
				h.b.srv.InvalidateTreeCache()
				if errors.Is(err, ErrConflict) {
					return os.ErrExist
				}
				if errors.Is(err, ErrNotFound) {
					return os.ErrNotExist
				}
				return err
			}
			h.b.srv.InvalidateTreeCache()
			h.isNew = false
			h.dirty = false
			h.noReplace = false
			h.logicalPath = dstLogical
			h.smbPath = cleanedNew
			h.node.Path = dstLogical
			h.node.Name = path.Base(dstLogical)
			return nil
		}
		h.noReplace = !replaceIfExists
		h.logicalPath = dstLogical
		h.smbPath = cleanedNew
		h.node.Path = dstLogical
		h.node.Name = path.Base(dstLogical)
		return nil
	}

	// Flush pending edits before moving the remote node so Close() won't commit to the stale path.
	if h.tmp != nil && h.dirty {
		if _, err := h.tmp.Seek(0, io.SeekStart); err != nil {
			return err
		}
		if err := h.b.srv.commitFileToVault(ctx, h.vault, h.logicalPath, h.rawMode, h.tmp); err != nil {
			return err
		}
		h.dirty = false
	}

	if err := h.b.srv.api.MoveNode(ctx, h.vault, h.logicalPath, dstLogical, replaceIfExists); err != nil {
		if errors.Is(err, ErrConflict) {
			return os.ErrExist
		}
		if errors.Is(err, ErrNotFound) {
			return os.ErrNotExist
		}
		return err
	}
	h.b.srv.InvalidateTreeCache()
	h.logicalPath = dstLogical
	h.smbPath = cleanedNew
	h.node.Path = dstLogical
	h.node.Name = path.Base(dstLogical)
	return nil
}

func (h *smbAranHandle) SetInfo(ctx context.Context, info *vfs.SetInfoRequest) error {
	if info == nil {
		return nil
	}
	if info.EndOfFile != nil {
		const maxSMBEndOfFile = int64(16) << 30 // 16 GiB safety cap against sparse truncation DoS
		if *info.EndOfFile < 0 || *info.EndOfFile > maxSMBEndOfFile {
			return os.ErrInvalid
		}
		h.mu.Lock()
		defer h.mu.Unlock()
		if h.closed {
			return os.ErrClosed
		}
		if err := h.ensureWritableLocked(ctx); err != nil {
			return err
		}
		if err := h.tmp.Truncate(*info.EndOfFile); err != nil {
			return err
		}
		h.dirty = true
	}
	return nil
}

func (h *smbAranHandle) Close(ctx context.Context) error {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return nil
	}
	h.closed = true
	decR := h.decR
	h.decR = nil
	tmp := h.tmp
	dirty := h.dirty
	noReplace := h.noReplace
	logical := h.logicalPath
	vault := h.vault
	dav := h.dav
	h.tmp = nil
	h.mu.Unlock()

	if decR != nil {
		_ = decR.Close()
	}
	if tmp != nil {
		if dirty {
			if noReplace {
				exists, checkErr := h.existsRemoteUncached(ctx, vault, logical)
				if checkErr != nil {
					name := tmp.Name()
					_ = tmp.Close()
					_ = os.Remove(name)
					return checkErr
				}
				if exists {
					name := tmp.Name()
					_ = tmp.Close()
					_ = os.Remove(name)
					return os.ErrExist
				}
			}
			lw := &localWriteFile{
				fs:          dav,
				ctx:         ctx,
				vault:       vault,
				logical:     logical,
				tmp:         tmp,
				expectedLen: -1,
			}
			return lw.Close()
		}
		name := tmp.Name()
		_ = tmp.Close()
		_ = os.Remove(name)
	}
	return nil
}

func treeNodeToSMBInfo(n *TreeNode, rawMode, allowWrite bool) vfs.FileInfo {
	mod := n.UpdatedAt
	if mod.IsZero() {
		mod = time.Now().UTC()
	}
	if n.IsDir {
		name := n.Name
		if n.Path == "/" {
			name = ""
		}
		attr := smbAttrDirectory
		if !allowWrite {
			attr |= smbAttrReadOnly
		}
		return vfs.FileInfo{
			Name:         name,
			Size:         0,
			IsDir:        true,
			Attributes:   attr,
			CreationTime: mod,
			LastAccess:   mod,
			LastWrite:    mod,
			ChangeTime:   mod,
		}
	}
	attr := smbAttrArchive
	if !allowWrite {
		attr |= smbAttrReadOnly
	}
	if rawMode {
		name := n.AranName
		if name == "" {
			name = n.Name + ".Aran"
		}
		sz := int64(len(n.Manifest))
		if sz == 0 {
			sz = int64(n.ManifestBytes)
		}
		return vfs.FileInfo{
			Name:         name,
			Size:         sz,
			IsDir:        false,
			Attributes:   attr,
			CreationTime: mod,
			LastAccess:   mod,
			LastWrite:    mod,
			ChangeTime:   mod,
		}
	}
	return vfs.FileInfo{
		Name:         n.Name,
		Size:         n.SizeBytes,
		IsDir:        false,
		Attributes:   attr,
		CreationTime: mod,
		LastAccess:   mod,
		LastWrite:    mod,
		ChangeTime:   mod,
	}
}

func matchSMBPattern(pattern, name string) bool {
	p := strings.TrimSpace(pattern)
	if p == "" || p == "*" || p == "*.*" {
		return true
	}
	// Translate Windows SMB legacy wildcards ('<' -> '*', '>' -> '?', '"' -> '.')
	r := strings.NewReplacer("<", "*", ">", "?", "\"", ".")
	p = r.Replace(p)
	ok, err := path.Match(strings.ToLower(p), strings.ToLower(name))
	if err != nil {
		return strings.EqualFold(p, name)
	}
	return ok
}

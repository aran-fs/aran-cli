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
	ConnectHint string   `json:"connect_hint,omitempty"`
	LastError   string   `json:"last_error,omitempty"`
}

// SMBServer exposes a LocalServer's decrypted & raw .Aran trees over SMB2/3 (Samba).
type SMBServer struct {
	local  *LocalServer
	addr   string
	user   string
	pass   string
	srv    *smbserver.Server
	cancel context.CancelFunc
	doneCh chan struct{}

	mu      sync.RWMutex
	running bool
	shares  []string
	lastErr string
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
	// Pre-check that the TCP address is bindable so callers get immediate error feedback.
	probe, err := net.Listen("tcp", s.addr)
	if err != nil {
		s.mu.Lock()
		s.lastErr = err.Error()
		s.mu.Unlock()
		return fmt.Errorf("smb listen %s: %w", s.addr, err)
	}
	actualAddr := probe.Addr().String()
	_ = probe.Close()

	decBackend := &smbAranBackend{
		srv:     s.local,
		dav:     &localWebDAVFS{srv: s.local, rawMode: false},
		rawMode: false,
	}
	rawBackend := &smbAranBackend{
		srv:     s.local,
		dav:     &localWebDAVFS{srv: s.local, rawMode: true},
		rawMode: true,
	}

	shares := []vfs.Share{
		vfs.NewDiskShare("aran", decBackend),
		vfs.NewDiskShare("aran-raw", rawBackend),
	}
	shareNames := []string{"aran", "aran-raw"}

	var authFactory auth.Factory
	if s.user != "" && s.pass != "" {
		authFactory = ntlmssp.NewServer(&smbSingleUserCreds{user: s.user, pass: s.pass}, "ARAN")
	} else {
		authFactory = ntlmssp.NewGuestServer("ARAN")
	}

	srv, err := smbserver.New(
		smbserver.WithAddr(actualAddr),
		smbserver.WithShares(shares...),
		smbserver.WithAuth(authFactory),
		smbserver.WithLogger(slog.New(slog.NewTextHandler(io.Discard, nil))),
	)
	if err != nil {
		s.mu.Lock()
		s.lastErr = err.Error()
		s.mu.Unlock()
		return fmt.Errorf("init smb server: %w", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	s.srv = srv
	s.cancel = cancel
	s.addr = actualAddr
	s.mu.Lock()
	s.running = true
	s.shares = shareNames
	s.lastErr = ""
	s.mu.Unlock()

	go func() {
		defer close(s.doneCh)
		err := srv.ListenAndServe(ctx)
		s.mu.Lock()
		s.running = false
		if err != nil && ctx.Err() == nil {
			s.lastErr = err.Error()
			log.Printf("[aran-client] SMB server stopped: %v", err)
		}
		s.mu.Unlock()
	}()

	// Brief yield so ListenAndServe binds the port
	time.Sleep(40 * time.Millisecond)
	log.Printf("[aran-client] SMB2/3 (Samba) server listening on %s (shares=%v auth=%s)",
		actualAddr, shareNames, s.authMode())
	return nil
}

func (s *SMBServer) Close() {
	if s == nil {
		return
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
	shares := append([]string(nil), s.shares...)
	s.mu.RUnlock()

	return SMBStatus{
		Enabled:     true,
		Running:     running,
		ListenAddr:  s.addr,
		Shares:      shares,
		AuthMode:    s.authMode(),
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
		host = "127.0.0.1"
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
	return fmt.Sprintf("smb://%s:%s/aran  (注：Windows 资源管理器直连需监听 :445)", host, port)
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
	srv     *LocalServer
	dav     *localWebDAVFS
	rawMode bool
}

var (
	_ vfs.Backend = (*smbAranBackend)(nil)
	_ vfs.Mkdirer = (*smbAranBackend)(nil)
	_ vfs.Remover = (*smbAranBackend)(nil)
)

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

func (b *smbAranBackend) lookupCaseAware(ctx context.Context, rawPath string) (*TreeNode, error) {
	p := cleanSMBPath(rawPath)
	if n, err := b.dav.lookupNode(ctx, p); err == nil {
		return n, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if p == "/" {
		return nil, os.ErrNotExist
	}
	parent, base := protocol.SplitPath(p)
	entries, err := b.dav.listDirCached(ctx, parent)
	if err != nil {
		return nil, err
	}
	target := base
	wantAran := false
	if b.rawMode {
		if stripped, ok := protocol.StripAranSuffix("/" + base); ok {
			target = strings.TrimPrefix(stripped, "/")
			wantAran = true
		}
	}
	for i := range entries {
		e := entries[i]
		if strings.EqualFold(e.Name, target) {
			if b.rawMode && wantAran && e.IsDir {
				continue
			}
			if b.rawMode && !wantAran && !e.IsDir {
				continue
			}
			return &e, nil
		}
	}
	return nil, os.ErrNotExist
}

func (b *smbAranBackend) Mkdir(ctx context.Context, p string) error {
	return b.dav.Mkdir(ctx, cleanSMBPath(p), 0o755)
}

func (b *smbAranBackend) Remove(ctx context.Context, p string) error {
	return b.dav.RemoveAll(ctx, cleanSMBPath(p))
}

func (b *smbAranBackend) Open(ctx context.Context, opts vfs.OpenOptions) (vfs.Handle, error) {
	p := cleanSMBPath(opts.Path)
	node, lookupErr := b.lookupCaseAware(ctx, p)
	exists := lookupErr == nil

	if lookupErr != nil && !errors.Is(lookupErr, os.ErrNotExist) {
		return nil, lookupErr
	}

	if opts.CreateDir {
		if exists {
			if !node.IsDir {
				return nil, os.ErrExist
			}
			if opts.Disposition == vfs.DispositionCreate {
				return nil, os.ErrExist
			}
			return &smbAranHandle{b: b, node: *node, isDir: true, path: node.Path}, nil
		}
		if opts.Disposition == vfs.DispositionOpen || opts.Disposition == vfs.DispositionOverwrite {
			return nil, os.ErrNotExist
		}
		if err := b.dav.Mkdir(ctx, p, 0o755); err != nil {
			return nil, err
		}
		now := time.Now().UTC()
		return &smbAranHandle{
			b:     b,
			node:  TreeNode{Name: path.Base(p), Path: p, IsDir: true, UpdatedAt: now},
			isDir: true,
			path:  p,
		}, nil
	}

	switch opts.Disposition {
	case vfs.DispositionOpen:
		if !exists {
			return nil, os.ErrNotExist
		}
		if node.IsDir {
			return &smbAranHandle{b: b, node: *node, isDir: true, path: node.Path}, nil
		}
		return &smbAranHandle{b: b, node: *node, path: node.Path}, nil

	case vfs.DispositionCreate:
		if exists {
			return nil, os.ErrExist
		}
		return b.openWriteHandle(ctx, p, false, nil)

	case vfs.DispositionOpenIf:
		if exists {
			if node.IsDir {
				return &smbAranHandle{b: b, node: *node, isDir: true, path: node.Path}, nil
			}
			return &smbAranHandle{b: b, node: *node, path: node.Path}, nil
		}
		return b.openWriteHandle(ctx, p, false, nil)

	case vfs.DispositionOverwrite:
		if !exists {
			return nil, os.ErrNotExist
		}
		if node.IsDir {
			return nil, os.ErrInvalid
		}
		return b.openWriteHandle(ctx, node.Path, true, nil)

	case vfs.DispositionOverwriteIf, vfs.DispositionSupersede:
		if exists && node.IsDir {
			return nil, os.ErrInvalid
		}
		targetPath := p
		if exists {
			targetPath = node.Path
		}
		return b.openWriteHandle(ctx, targetPath, true, nil)

	default:
		if !exists {
			return nil, os.ErrNotExist
		}
		return &smbAranHandle{b: b, node: *node, isDir: node.IsDir, path: node.Path}, nil
	}
}

func (b *smbAranBackend) openWriteHandle(_ context.Context, p string, _ bool, seed []byte) (*smbAranHandle, error) {
	if !b.srv.allowWrite {
		return nil, os.ErrPermission
	}
	logical, _, err := b.dav.toLogical(p)
	if err != nil || logical == "/" {
		return nil, os.ErrInvalid
	}
	tmp, err := os.CreateTemp("", "aran-smb-upload-*")
	if err != nil {
		return nil, err
	}
	if len(seed) > 0 {
		_, _ = tmp.Write(seed)
		_, _ = tmp.Seek(0, io.SeekStart)
	}
	return &smbAranHandle{
		b:       b,
		node:    TreeNode{Name: path.Base(logical), Path: logical, UpdatedAt: time.Now().UTC()},
		path:    logical,
		tmp:     tmp,
		dirty:   true,
		writable: true,
	}, nil
}

type smbAranHandle struct {
	mu       sync.Mutex
	b        *smbAranBackend
	node     TreeNode
	path     string
	isDir    bool
	rawR     *bytes.Reader
	decR     *aran.Reader
	tmp      *os.File
	dirty    bool
	writable bool
	closed   bool
}

var (
	_ vfs.Handle    = (*smbAranHandle)(nil)
	_ vfs.Renamer   = (*smbAranHandle)(nil)
	_ vfs.SetInfoer = (*smbAranHandle)(nil)
)

func (h *smbAranHandle) ensureReaderLocked(ctx context.Context) error {
	if h.b.rawMode {
		if h.rawR != nil {
			return nil
		}
		raw, err := h.b.srv.loadManifestCached(ctx, &h.node)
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
	r, err := h.b.srv.openDecryptedReader(ctx, &h.node)
	if err != nil {
		return err
	}
	h.decR = r
	return nil
}

func (h *smbAranHandle) ensureWritableLocked(ctx context.Context) error {
	if h.tmp != nil {
		return nil
	}
	if !h.b.srv.allowWrite || h.isDir {
		return os.ErrPermission
	}
	tmp, err := os.CreateTemp("", "aran-smb-rw-*")
	if err != nil {
		return err
	}
	// Seed existing file content if any
	if err := h.ensureReaderLocked(ctx); err == nil {
		if h.b.rawMode && h.rawR != nil {
			_, _ = h.rawR.Seek(0, io.SeekStart)
			_, _ = io.Copy(tmp, h.rawR)
		} else if h.decR != nil {
			_, _ = h.decR.Seek(0, io.SeekStart)
			_, _ = io.Copy(tmp, h.decR)
		}
	}
	h.tmp = tmp
	h.writable = true
	return nil
}

func (h *smbAranHandle) Read(ctx context.Context, offset int64, p []byte) (int, error) {
	if h.isDir {
		return 0, os.ErrInvalid
	}
	h.mu.Lock()
	if h.tmp != nil {
		tmp := h.tmp
		h.mu.Unlock()
		return tmp.ReadAt(p, offset)
	}
	if err := h.ensureReaderLocked(ctx); err != nil {
		h.mu.Unlock()
		return 0, err
	}
	rawR := h.rawR
	decR := h.decR
	h.mu.Unlock()

	if h.b.rawMode {
		return rawR.ReadAt(p, offset)
	}
	return decR.ReadAt(p, offset)
}

func (h *smbAranHandle) Write(ctx context.Context, offset int64, p []byte) (int, error) {
	if h.isDir {
		return 0, os.ErrInvalid
	}
	h.mu.Lock()
	defer h.mu.Unlock()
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
	if h.tmp != nil {
		st, err := h.tmp.Stat()
		if err != nil {
			return vfs.FileInfo{}, err
		}
		mod := st.ModTime()
		return vfs.FileInfo{
			Name:         path.Base(h.path),
			Size:         st.Size(),
			IsDir:        false,
			Attributes:   smbAttrArchive,
			CreationTime: mod,
			LastAccess:   mod,
			LastWrite:    mod,
			ChangeTime:   mod,
		}, nil
	}
	return treeNodeToSMBInfo(&h.node, h.b.rawMode, h.b.srv.allowWrite), nil
}

func (h *smbAranHandle) Enumerate(ctx context.Context, pattern string) iter.Seq2[vfs.FileInfo, error] {
	return func(yield func(vfs.FileInfo, error) bool) {
		if !h.isDir {
			return
		}
		entries, err := h.b.dav.listDirCached(ctx, h.node.Path)
		if err != nil {
			yield(vfs.FileInfo{}, err)
			return
		}
		for i := range entries {
			fi := treeNodeToSMBInfo(&entries[i], h.b.rawMode, h.b.srv.allowWrite)
			if !matchSMBPattern(pattern, fi.Name) {
				continue
			}
			if !yield(fi, nil) {
				return
			}
		}
	}
}

func (h *smbAranHandle) Rename(ctx context.Context, newPath string, _ bool) error {
	if !h.b.srv.allowWrite {
		return os.ErrPermission
	}
	return h.b.dav.Rename(ctx, h.path, cleanSMBPath(newPath))
}

func (h *smbAranHandle) SetInfo(ctx context.Context, info *vfs.SetInfoRequest) error {
	if info == nil {
		return nil
	}
	if info.EndOfFile != nil {
		h.mu.Lock()
		defer h.mu.Unlock()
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
	h.tmp = nil
	h.mu.Unlock()

	if decR != nil {
		_ = decR.Close()
	}
	if tmp != nil {
		if dirty {
			lw := &localWriteFile{
				fs:      h.b.dav,
				ctx:     ctx,
				logical: h.path,
				tmp:     tmp,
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
		return vfs.FileInfo{
			Name:         name,
			Size:         0,
			IsDir:        true,
			Attributes:   smbAttrDirectory,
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

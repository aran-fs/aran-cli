package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/go-git/go-billy/v5"
	nfs "github.com/willscott/go-nfs"
	nfsfile "github.com/willscott/go-nfs/file"
	nfshelper "github.com/willscott/go-nfs/helpers"

	"github.com/aran-fs/aran-core/aran"
)

// NFSStatus reports live status of the embedded pure-Go NFSv3 server.
type NFSStatus struct {
	Enabled    bool   `json:"enabled"`
	Running    bool   `json:"running"`
	ListenAddr string `json:"listen_addr,omitempty"`
	ExportPath string `json:"export_path,omitempty"`
	MountHint  string `json:"mount_hint,omitempty"`
	LastError  string `json:"last_error,omitempty"`
}

// NFSServer exposes a LocalServer's decrypted filesystem over pure-Go NFSv3 (no root/portmap required).
type NFSServer struct {
	local  *LocalServer
	addr   string
	ln     net.Listener
	doneCh chan struct{}

	mu      sync.RWMutex
	running bool
	lastErr string
}

func NewNFSServer(local *LocalServer, listenAddr string) *NFSServer {
	addr := strings.TrimSpace(listenAddr)
	if addr == "" {
		addr = "127.0.0.1:12049"
	}
	return &NFSServer{
		local:  local,
		addr:   addr,
		doneCh: make(chan struct{}),
	}
}

func (s *NFSServer) Start() error {
	ln, err := net.Listen("tcp", s.addr)
	if err != nil {
		s.mu.Lock()
		s.lastErr = err.Error()
		s.mu.Unlock()
		return fmt.Errorf("nfs listen %s: %w", s.addr, err)
	}
	s.ln = ln
	s.addr = ln.Addr().String()

	bfs := &aranBillyFS{
		srv:  s.local,
		dav:  &localWebDAVFS{srv: s.local, rawMode: false},
		root: "/",
	}
	handler := nfshelper.NewCachingHandler(nfshelper.NewNullAuthHandler(bfs), 2048)

	s.mu.Lock()
	s.running = true
	s.lastErr = ""
	s.mu.Unlock()

	go func() {
		defer close(s.doneCh)
		err := nfs.Serve(ln, handler)
		s.mu.Lock()
		s.running = false
		if err != nil && !errors.Is(err, net.ErrClosed) {
			s.lastErr = err.Error()
			log.Printf("[aran-client] NFSv3 server stopped: %v", err)
		}
		s.mu.Unlock()
	}()

	log.Printf("[aran-client] NFSv3 server listening on %s (export=/)", s.addr)
	return nil
}

func (s *NFSServer) Close() {
	if s == nil {
		return
	}
	if s.ln != nil {
		_ = s.ln.Close()
	}
	select {
	case <-s.doneCh:
	case <-time.After(3 * time.Second):
	}
}

func (s *NFSServer) Status() NFSStatus {
	if s == nil {
		return NFSStatus{}
	}
	s.mu.RLock()
	running := s.running
	lastErr := s.lastErr
	s.mu.RUnlock()
	return NFSStatus{
		Enabled:    true,
		Running:    running,
		ListenAddr: s.addr,
		ExportPath: "/",
		MountHint:  nfsMountHint(s.addr),
		LastError:  lastErr,
	}
}

func nfsMountHint(listenAddr string) string {
	host, port, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return "nfs://" + listenAddr + "/"
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	switch runtime.GOOS {
	case "darwin":
		return fmt.Sprintf("mount -t nfs -o vers=3,tcp,nolock,port=%s,mountport=%s %s:/ ~/Aran", port, port, host)
	case "linux":
		return fmt.Sprintf("sudo mount -t nfs -o vers=3,tcp,nolock,noacl,port=%s,mountport=%s %s:/ /mnt/aran", port, port, host)
	default:
		return fmt.Sprintf("nfs://%s:%s/  (macOS/Linux: mount -t nfs -o vers=3,tcp,nolock,port=%s,mountport=%s %s:/ /mnt/aran)", host, port, port, port, host)
	}
}

// --- go-billy Filesystem Adapter for NFSv3 ---

type aranBillyFS struct {
	srv  *LocalServer
	dav  *localWebDAVFS
	root string
}

var _ billy.Filesystem = (*aranBillyFS)(nil)

func (fs *aranBillyFS) resolve(p string) string {
	s := strings.ReplaceAll(strings.TrimSpace(p), "\\", "/")
	if s == "" || s == "." || s == "/" {
		return fs.root
	}
	if strings.HasPrefix(s, "/") {
		return path.Clean(path.Join(fs.root, s))
	}
	return path.Clean(path.Join(fs.root, s))
}

func (fs *aranBillyFS) Join(elem ...string) string {
	return path.Join(elem...)
}

func (fs *aranBillyFS) Root() string { return fs.root }

func (fs *aranBillyFS) Chroot(p string) (billy.Filesystem, error) {
	return &aranBillyFS{srv: fs.srv, dav: fs.dav, root: fs.resolve(p)}, nil
}

func (fs *aranBillyFS) Stat(filename string) (os.FileInfo, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	node, err := fs.dav.lookupNode(ctx, fs.resolve(filename))
	if err != nil {
		return nil, err
	}
	return &nfsFileInfoWrapper{localFileInfo: newLocalFileInfo(node, false)}, nil
}

func (fs *aranBillyFS) Lstat(filename string) (os.FileInfo, error) {
	return fs.Stat(filename)
}

func (fs *aranBillyFS) ReadDir(p string) ([]os.FileInfo, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	entries, err := fs.dav.listDirCached(ctx, fs.resolve(p))
	if err != nil {
		return nil, err
	}
	out := make([]os.FileInfo, 0, len(entries))
	for i := range entries {
		out = append(out, &nfsFileInfoWrapper{localFileInfo: newLocalFileInfo(&entries[i], false)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name() < out[j].Name() })
	return out, nil
}

func (fs *aranBillyFS) MkdirAll(filename string, perm os.FileMode) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	p := fs.resolve(filename)
	if p == "/" {
		return nil
	}
	return fs.dav.Mkdir(ctx, p, perm)
}

func (fs *aranBillyFS) Remove(filename string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return fs.dav.RemoveAll(ctx, fs.resolve(filename))
}

func (fs *aranBillyFS) Rename(oldpath, newpath string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return fs.dav.Rename(ctx, fs.resolve(oldpath), fs.resolve(newpath))
}

func (fs *aranBillyFS) Create(filename string) (billy.File, error) {
	return fs.OpenFile(filename, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o644)
}

func (fs *aranBillyFS) Open(filename string) (billy.File, error) {
	return fs.OpenFile(filename, os.O_RDONLY, 0)
}

func (fs *aranBillyFS) OpenFile(filename string, flag int, _ os.FileMode) (billy.File, error) {
	p := fs.resolve(filename)
	isWrite := flag&(os.O_WRONLY|os.O_RDWR|os.O_CREATE|os.O_TRUNC|os.O_APPEND) != 0

	if isWrite {
		if !fs.srv.allowWrite {
			return nil, os.ErrPermission
		}
		tmp, err := os.CreateTemp("", "aran-nfs-upload-*")
		if err != nil {
			return nil, err
		}
		if flag&os.O_TRUNC == 0 {
			existing, lookupErr := fs.dav.lookupNode(context.Background(), p)
			if lookupErr != nil {
				if !errors.Is(lookupErr, os.ErrNotExist) && !errors.Is(lookupErr, ErrNotFound) {
					name := tmp.Name()
					_ = tmp.Close()
					_ = os.Remove(name)
					log.Printf("[aran-client] NFS open-write lookup failed for %s: %v", p, lookupErr)
					return nil, lookupErr
				}
			} else if !existing.IsDir {
				r, openErr := fs.srv.openDecryptedReader(context.Background(), existing)
				if openErr != nil {
					name := tmp.Name()
					_ = tmp.Close()
					_ = os.Remove(name)
					log.Printf("[aran-client] NFS open-write reader failed for %s: %v", p, openErr)
					return nil, openErr
				}
				_, copyErr := io.Copy(tmp, r)
				_ = r.Close()
				if copyErr != nil {
					name := tmp.Name()
					_ = tmp.Close()
					_ = os.Remove(name)
					log.Printf("[aran-client] NFS open-write seed copy failed for %s (aborted to prevent truncation): %v", p, copyErr)
					return nil, copyErr
				}
				if flag&os.O_APPEND == 0 {
					if _, seekErr := tmp.Seek(0, io.SeekStart); seekErr != nil {
						name := tmp.Name()
						_ = tmp.Close()
						_ = os.Remove(name)
						return nil, seekErr
					}
				}
			}
		}
		return &aranBillyFile{
			fs:      fs,
			name:    p,
			tmp:     tmp,
			dirty:   flag&(os.O_CREATE|os.O_TRUNC) != 0,
		}, nil
	}

	node, err := fs.dav.lookupNode(context.Background(), p)
	if err != nil {
		return nil, err
	}
	if node.IsDir {
		return nil, os.ErrInvalid
	}
	return &aranBillyFile{
		fs:   fs,
		name: p,
		node: *node,
	}, nil
}

func (fs *aranBillyFS) TempFile(dir, prefix string) (billy.File, error) {
	name := path.Join(fs.resolve(dir), fmt.Sprintf("%s%d", prefix, time.Now().UnixNano()))
	return fs.Create(name)
}

func (fs *aranBillyFS) Symlink(_, _ string) error   { return billy.ErrNotSupported }
func (fs *aranBillyFS) Readlink(_ string) (string, error) { return "", billy.ErrNotSupported }

// nfsFileInfoWrapper provides cross-platform POSIX metadata (*nfsfile.FileInfo) via Sys().
type nfsFileInfoWrapper struct {
	*localFileInfo
}

func (w *nfsFileInfoWrapper) Sys() any {
	nlink := uint32(1)
	if w.IsDir() {
		nlink = 2
	}
	return &nfsfile.FileInfo{
		Nlink: nlink,
		UID:   0,
		GID:   0,
	}
}

type aranBillyFile struct {
	mu     sync.Mutex
	fs     *aranBillyFS
	name   string
	node   TreeNode
	r      *aran.Reader
	tmp    *os.File
	dirty  bool
	closed bool
}

func (f *aranBillyFile) Name() string { return f.name }
func (f *aranBillyFile) Lock() error   { return nil }
func (f *aranBillyFile) Unlock() error { return nil }

func (f *aranBillyFile) ensureReaderLocked() error {
	if f.r != nil {
		return nil
	}
	r, err := f.fs.srv.openDecryptedReader(context.Background(), &f.node)
	if err != nil {
		return err
	}
	f.r = r
	return nil
}

func (f *aranBillyFile) Read(p []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.tmp != nil {
		return f.tmp.Read(p)
	}
	if err := f.ensureReaderLocked(); err != nil {
		return 0, err
	}
	n, err := f.r.Read(p)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, context.Canceled) {
		log.Printf("[aran-client] NFS read failed for %s: %v", f.name, err)
		Debugf("nfs", "read failed for %s: %v", f.name, err)
	}
	return n, err
}

func (f *aranBillyFile) ReadAt(p []byte, off int64) (int, error) {
	f.mu.Lock()
	if f.tmp != nil {
		tmp := f.tmp
		f.mu.Unlock()
		return tmp.ReadAt(p, off)
	}
	if err := f.ensureReaderLocked(); err != nil {
		f.mu.Unlock()
		log.Printf("[aran-client] NFS open reader failed for %s: %v", f.name, err)
		return 0, err
	}
	r := f.r
	f.mu.Unlock()
	n, err := r.ReadAt(p, off)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, context.Canceled) {
		log.Printf("[aran-client] NFS readAt(%d) failed for %s: %v", off, f.name, err)
		Debugf("nfs", "readAt(%d) failed for %s: %v", off, f.name, err)
	}
	return n, err
}

func (f *aranBillyFile) Seek(off int64, whence int) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.tmp != nil {
		return f.tmp.Seek(off, whence)
	}
	if err := f.ensureReaderLocked(); err != nil {
		return 0, err
	}
	return f.r.Seek(off, whence)
}

func (f *aranBillyFile) Write(p []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.tmp == nil {
		return 0, os.ErrPermission
	}
	n, err := f.tmp.Write(p)
	if n > 0 {
		f.dirty = true
	}
	return n, err
}

func (f *aranBillyFile) Truncate(size int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.tmp == nil {
		return os.ErrPermission
	}
	if err := f.tmp.Truncate(size); err != nil {
		return err
	}
	f.dirty = true
	return nil
}

func (f *aranBillyFile) Close() error {
	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		return nil
	}
	f.closed = true
	r := f.r
	f.r = nil
	tmp := f.tmp
	dirty := f.dirty
	f.tmp = nil
	f.mu.Unlock()

	if r != nil {
		_ = r.Close()
	}
	if tmp != nil {
		if dirty {
			lw := &localWriteFile{
				fs:          f.fs.dav,
				ctx:         context.Background(),
				logical:     f.name,
				tmp:         tmp,
				expectedLen: -1,
			}
			err := lw.Close()
			if err != nil {
				log.Printf("[aran-client] NFS commit failed for %s: %v", f.name, err)
			}
			return err
		}
		name := tmp.Name()
		_ = tmp.Close()
		_ = os.Remove(name)
	}
	return nil
}

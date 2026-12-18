//go:build windows

package client

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/winfsp/go-winfsp"
	"github.com/winfsp/go-winfsp/gofs"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/aran-fs/aran-core/aran"
	"github.com/aran-fs/aran-core/protocol"
)

var (
	winfspInstallMu  sync.Mutex
	winfspInstalling bool
	winfspLastErr    string
)

func winfspDLLName() string {
	switch runtime.GOARCH {
	case "arm64":
		return "winfsp-a64.dll"
	case "386":
		return "winfsp-x86.dll"
	default:
		return "winfsp-x64.dll"
	}
}

func findWinFspDLL() string {
	dll := winfspDLLName()
	var dirs []string
	// 1. Official registry InstallDir (HKLM\SOFTWARE\WinFsp & WOW6432Node)
	for _, keyPath := range []string{`SOFTWARE\WinFsp`, `SOFTWARE\WOW6432Node\WinFsp`} {
		if k, err := registry.OpenKey(registry.LOCAL_MACHINE, keyPath, registry.QUERY_VALUE); err == nil {
			if dir, _, err := k.GetStringValue("InstallDir"); err == nil && strings.TrimSpace(dir) != "" {
				dirs = append(dirs, filepath.Join(strings.TrimSpace(dir), "bin"))
			}
			_ = k.Close()
		}
	}
	// 2. Standard Program Files paths
	if pf86 := os.Getenv("ProgramFiles(x86)"); pf86 != "" {
		dirs = append(dirs, filepath.Join(pf86, "WinFsp", "bin"))
	}
	if pf := os.Getenv("ProgramFiles"); pf != "" {
		dirs = append(dirs, filepath.Join(pf, "WinFsp", "bin"))
	}
	dirs = append(dirs, `C:\Program Files (x86)\WinFsp\bin`, `C:\Program Files\WinFsp\bin`)

	for _, d := range dirs {
		p := filepath.Join(d, dll)
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			return p
		}
	}
	return ""
}

func platformDetectWinFsp() WinFspStatus {
	dllPath := findWinFspDLL()
	winfspInstallMu.Lock()
	installing := winfspInstalling
	lastErr := winfspLastErr
	winfspInstallMu.Unlock()
	return WinFspStatus{
		Supported:    true,
		Installed:    dllPath != "",
		DLLPath:      dllPath,
		InstallerURL: DefaultWinFspInstallerURL,
		Installing:   installing,
		LastError:    lastErr,
	}
}

func isAllowedWinFspDownloadURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || !strings.EqualFold(u.Scheme, "https") {
		return false
	}
	host := strings.ToLower(u.Hostname())
	return host == "github.com" || host == "objects.githubusercontent.com" || host == "release-assets.githubusercontent.com"
}

func newWinFspHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout:   timeout,
		Transport: newResilientHTTPTransport(),
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("too many redirects")
			}
			if !isAllowedWinFspDownloadURL(req.URL.String()) {
				return fmt.Errorf("refused redirect to untrusted host %q", req.URL.Host)
			}
			return nil
		},
	}
}

func systemPowerShellPath() string {
	if root := strings.TrimSpace(os.Getenv("SystemRoot")); root != "" {
		p := filepath.Join(root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
}

func resolveLatestWinFspMSIURL(ctx context.Context) string {
	reqCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, "https://api.github.com/repos/winfsp/winfsp/releases/latest", nil)
	if err != nil {
		return DefaultWinFspInstallerURL
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "aran-client")
	hc := &http.Client{
		Timeout:   8 * time.Second,
		Transport: newResilientHTTPTransport(),
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if !strings.EqualFold(req.URL.Scheme, "https") {
				return errors.New("refused non-HTTPS redirect")
			}
			return nil
		},
	}
	resp, err := hc.Do(req)
	if err != nil {
		return DefaultWinFspInstallerURL
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return DefaultWinFspInstallerURL
	}
	var rel struct {
		Assets []struct {
			Name string `json:"name"`
			URL  string `json:"browser_download_url"`
		} `json:"assets"`
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&rel) == nil {
		for _, a := range rel.Assets {
			if strings.HasSuffix(strings.ToLower(a.Name), ".msi") && isAllowedWinFspDownloadURL(a.URL) {
				return a.URL
			}
		}
	}
	return DefaultWinFspInstallerURL
}

func platformInstallWinFsp(ctx context.Context) (WinFspStatus, error) {
	if st := platformDetectWinFsp(); st.Installed {
		return st, nil
	}

	winfspInstallMu.Lock()
	if winfspInstalling {
		winfspInstallMu.Unlock()
		return platformDetectWinFsp(), errors.New("WinFsp 正在下载安装中，请稍候")
	}
	winfspInstalling = true
	winfspLastErr = ""
	winfspInstallMu.Unlock()

	defer func() {
		winfspInstallMu.Lock()
		winfspInstalling = false
		winfspInstallMu.Unlock()
	}()

	msiURL := resolveLatestWinFspMSIURL(ctx)
	log.Printf("[aran-client] downloading WinFsp MSI from %s ...", msiURL)

	dlCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(dlCtx, http.MethodGet, msiURL, nil)
	if err != nil {
		winfspInstallMu.Lock()
		winfspLastErr = err.Error()
		winfspInstallMu.Unlock()
		return platformDetectWinFsp(), err
	}
	req.Header.Set("User-Agent", "aran-client")
	resp, err := newWinFspHTTPClient(5 * time.Minute).Do(req)
	if err != nil {
		winfspInstallMu.Lock()
		winfspLastErr = "下载 WinFsp 安装包失败: " + err.Error()
		winfspInstallMu.Unlock()
		return platformDetectWinFsp(), fmt.Errorf("下载 WinFsp 安装包失败: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		err = fmt.Errorf("下载 WinFsp 安装包返回 HTTP %d", resp.StatusCode)
		winfspInstallMu.Lock()
		winfspLastErr = err.Error()
		winfspInstallMu.Unlock()
		return platformDetectWinFsp(), err
	}

	f, err := os.CreateTemp("", "winfsp-setup-*.msi")
	if err != nil {
		winfspInstallMu.Lock()
		winfspLastErr = err.Error()
		winfspInstallMu.Unlock()
		return platformDetectWinFsp(), err
	}
	msiPath := f.Name()
	const maxWinFspMSIBytes = 64 << 20
	n, cpErr := io.Copy(f, io.LimitReader(resp.Body, maxWinFspMSIBytes+1))
	_ = f.Close()
	defer os.Remove(msiPath)
	if cpErr != nil || n < 100*1024 || n > maxWinFspMSIBytes {
		err = fmt.Errorf("WinFsp 安装包下载不完整或超出大小限制 (%d bytes): %v", n, cpErr)
		winfspInstallMu.Lock()
		winfspLastErr = err.Error()
		winfspInstallMu.Unlock()
		return platformDetectWinFsp(), err
	}

	// Hold a read-only shared handle (FILE_SHARE_READ only, denying FILE_SHARE_WRITE/DELETE)
	// across Authenticode verification and elevated msiexec execution to prevent %TEMP% TOCTOU replacement.
	var lockHandle windows.Handle
	if p16, uErr := windows.UTF16PtrFromString(msiPath); uErr == nil {
		if h, cErr := windows.CreateFile(p16, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0); cErr == nil {
			lockHandle = h
			defer windows.CloseHandle(lockHandle)
		}
	}

	if vErr := verifyWinFspMSI(ctx, msiPath); vErr != nil {
		err = fmt.Errorf("WinFsp 安装包安全校验失败，已拒绝提权安装: %w", vErr)
		winfspInstallMu.Lock()
		winfspLastErr = err.Error()
		winfspInstallMu.Unlock()
		return platformDetectWinFsp(), err
	}

	log.Printf("[aran-client] downloaded WinFsp MSI (%d bytes, signature verified), launching elevated msiexec...", n)
	// Launch msiexec with UAC elevation (-Verb RunAs) and explicitly quoted msiPath to prevent space/argument splitting.
	escapedMSI := strings.ReplaceAll(strings.ReplaceAll(msiPath, `"`, `\"`), "'", "''")
	psScript := fmt.Sprintf(
		`$p = Start-Process -FilePath msiexec.exe -ArgumentList '/i','"%s"','/passive','/norestart' -Verb RunAs -Wait -PassThru; exit $p.ExitCode`,
		escapedMSI,
	)
	cmd := exec.CommandContext(ctx, systemPowerShellPath(), "-NoProfile", "-WindowStyle", "Hidden", "-Command", psScript)
	out, runErr := cmd.CombinedOutput()
	if runErr != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = runErr.Error()
		}
		err = fmt.Errorf("安装 WinFsp 失败（可能取消了 UAC 提权）: %s", msg)
		winfspInstallMu.Lock()
		winfspLastErr = err.Error()
		winfspInstallMu.Unlock()
		return platformDetectWinFsp(), err
	}

	st := platformDetectWinFsp()
	if !st.Installed {
		err = errors.New("WinFsp 安装程序已退出，但未检测到 winfsp DLL，请稍后重试或重启后查看")
		winfspInstallMu.Lock()
		winfspLastErr = err.Error()
		winfspInstallMu.Unlock()
		return st, err
	}
	log.Printf("[aran-client] WinFsp installed successfully: %s", st.DLLPath)
	return st, nil
}

func verifyWinFspMSI(ctx context.Context, msiPath string) error {
	if expected := strings.TrimSpace(os.Getenv("ARAN_WINFSP_SHA256")); expected != "" {
		f, err := os.Open(msiPath)
		if err != nil {
			return fmt.Errorf("open MSI for SHA-256 check: %w", err)
		}
		h := sha256.New()
		_, cpErr := io.Copy(h, f)
		_ = f.Close()
		if cpErr != nil {
			return fmt.Errorf("hash MSI: %w", cpErr)
		}
		got := hex.EncodeToString(h.Sum(nil))
		if !strings.EqualFold(got, expected) {
			return fmt.Errorf("MSI SHA-256 mismatch: got %s, want %s", got, expected)
		}
	}

	psVerify := fmt.Sprintf(
		`$s = Get-AuthenticodeSignature -FilePath '%s'; [pscustomobject]@{Status=$s.Status.ToString(); Subject=if($s.SignerCertificate){$s.SignerCertificate.Subject}else{''}} | ConvertTo-Json -Compress`,
		strings.ReplaceAll(msiPath, "'", "''"),
	)
	vCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	var stderrBuf bytes.Buffer
	cmd := exec.CommandContext(vCtx, systemPowerShellPath(), "-NoProfile", "-WindowStyle", "Hidden", "-Command", psVerify)
	cmd.Stderr = &stderrBuf
	out, err := cmd.Output()
	if err != nil {
		detail := strings.TrimSpace(stderrBuf.String())
		if detail == "" {
			detail = strings.TrimSpace(string(out))
		}
		return fmt.Errorf("Authenticode signature check failed: %v (%s)", err, detail)
	}
	var sig struct {
		Status  string `json:"Status"`
		Subject string `json:"Subject"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(out), &sig); err != nil {
		return fmt.Errorf("parse Authenticode check output: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	if !strings.EqualFold(strings.TrimSpace(sig.Status), "Valid") {
		return fmt.Errorf("invalid MSI Authenticode status %q (subject=%q)", sig.Status, sig.Subject)
	}
	subj := strings.ToLower(sig.Subject)
	if !strings.Contains(subj, "navimatics") && !strings.Contains(subj, "bill zissimopoulos") {
		return fmt.Errorf("unexpected MSI signer certificate subject %q", sig.Subject)
	}
	return nil
}

// --- Direct Native WinFsp Mount (pure Go via github.com/winfsp/go-winfsp/gofs) ---

func mountWithWinFsp(opts MountOptions) (*MountHandle, error) {
	if !platformDetectWinFsp().Installed {
		return nil, ErrWinFspNotInstalled
	}
	if opts.LocalServer == nil {
		return nil, errors.New("winfsp 直连挂载需要 LocalServer 实例")
	}

	mp, err := normalizeWindowsDrive(opts.MountPoint)
	if err != nil {
		return nil, err
	}
	fsAdapter := &winfspAranFS{
		dav:      &localWebDAVFS{srv: opts.LocalServer, rawMode: opts.RawMode},
		srv:      opts.LocalServer,
		rawMode:  opts.RawMode,
		readOnly: opts.ReadOnly,
	}

	beh, err := gofs.NewOptions(fsAdapter,
		gofs.WithCaseInsensitive(false),
	)
	if err != nil {
		return nil, fmt.Errorf("init winfsp gofs: %w", err)
	}

	volName := strings.TrimSpace(opts.VolumeName)
	if volName == "" {
		volName = "Aran"
	}
	fspFS, err := winfsp.Mount(
		beh,
		mp,
		winfsp.FileSystemName(volName),
		winfsp.CasePreserveNames(true),
		winfsp.CaseSensitive(false),
	)
	if err != nil {
		return nil, fmt.Errorf("winfsp mount %s failed: %w", mp, err)
	}

	var unmountOnce sync.Once
	return &MountHandle{
		Driver:     "winfsp",
		MountPoint: mp,
		WebDAVURL:  opts.WebDAVURL,
		unmountFn: func() error {
			unmountOnce.Do(func() {
				fspFS.Unmount()
			})
			return nil
		},
	}, nil
}

type winfspAranFS struct {
	dav      *localWebDAVFS
	srv      *LocalServer
	rawMode  bool
	readOnly bool
}

var _ gofs.FileSystem = (*winfspAranFS)(nil)

func cleanWinFspPath(name string) string {
	s := strings.ReplaceAll(strings.TrimSpace(name), "\\", "/")
	if s == "" || s == "." || s == "/" {
		return "/"
	}
	if !strings.HasPrefix(s, "/") {
		s = "/" + s
	}
	return path.Clean(s)
}

func (w *winfspAranFS) lookupCaseAware(ctx context.Context, rawName string) (*TreeNode, error) {
	p := cleanWinFspPath(rawName)
	if n, err := w.dav.lookupNode(ctx, p); err == nil {
		return n, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	// Case-insensitive fallback within cached parent directory for Windows Explorer compatibility
	if p == "/" {
		return nil, os.ErrNotExist
	}
	parent, base := protocol.SplitPath(p)
	entries, err := w.dav.listDirCached(ctx, parent)
	if err != nil {
		return nil, err
	}
	target := base
	wantAran := false
	if w.rawMode {
		if stripped, ok := protocol.StripAranSuffix("/" + base); ok {
			target = strings.TrimPrefix(stripped, "/")
			wantAran = true
		}
	}
	for i := range entries {
		e := entries[i]
		if strings.EqualFold(e.Name, target) {
			if w.rawMode && wantAran && e.IsDir {
				continue
			}
			if w.rawMode && !wantAran && !e.IsDir {
				continue
			}
			return &e, nil
		}
	}
	return nil, os.ErrNotExist
}

func (w *winfspAranFS) Stat(name string) (os.FileInfo, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	node, err := w.lookupCaseAware(ctx, name)
	if err != nil {
		return nil, err
	}
	return newLocalFileInfo(node, w.rawMode), nil
}

func (w *winfspAranFS) Mkdir(name string, perm os.FileMode) error {
	if w.readOnly {
		return os.ErrPermission
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return w.dav.Mkdir(ctx, cleanWinFspPath(name), perm)
}

func (w *winfspAranFS) Remove(name string) error {
	if w.readOnly {
		return os.ErrPermission
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return w.dav.RemoveAll(ctx, cleanWinFspPath(name))
}

func (w *winfspAranFS) Rename(source, target string) error {
	if w.readOnly {
		return os.ErrPermission
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return w.dav.Rename(ctx, cleanWinFspPath(source), cleanWinFspPath(target))
}

func (w *winfspAranFS) OpenFile(name string, flag int, perm os.FileMode) (gofs.File, error) {
	p := cleanWinFspPath(name)
	ctx := context.Background()

	isWrite := flag&(os.O_WRONLY|os.O_RDWR|os.O_CREATE|os.O_TRUNC|os.O_APPEND) != 0
	if isWrite {
		if w.readOnly || !w.srv.AllowWrite() {
			return nil, os.ErrPermission
		}
		logical, _, err := w.dav.toLogical(p)
		if err != nil || logical == "/" {
			return nil, os.ErrInvalid
		}
		tmp, err := os.CreateTemp("", "aran-winfsp-upload-*")
		if err != nil {
			return nil, err
		}
		existedBefore := false
		// Check existing node even when O_TRUNC is set so we refuse to overwrite a directory.
		existing, lookupErr := w.lookupCaseAware(ctx, p)
		if lookupErr != nil {
			if !errors.Is(lookupErr, os.ErrNotExist) && !errors.Is(lookupErr, ErrNotFound) {
				tmpName := tmp.Name()
				_ = tmp.Close()
				_ = os.Remove(tmpName)
				log.Printf("[winfsp] open-write lookup failed for %s: %v", p, lookupErr)
				return nil, lookupErr
			}
		} else if existing != nil {
			if existing.IsDir {
				tmpName := tmp.Name()
				_ = tmp.Close()
				_ = os.Remove(tmpName)
				return nil, os.ErrInvalid
			}
			existedBefore = true
			if flag&os.O_TRUNC == 0 {
				rf, openErr := w.openReadFile(existing)
				if openErr != nil {
					tmpName := tmp.Name()
					_ = tmp.Close()
					_ = os.Remove(tmpName)
					log.Printf("[winfsp] open-write reader failed for %s: %v", p, openErr)
					return nil, openErr
				}
				_, copyErr := io.Copy(tmp, rf)
				_ = rf.Close()
				if copyErr != nil {
					tmpName := tmp.Name()
					_ = tmp.Close()
					_ = os.Remove(tmpName)
					log.Printf("[winfsp] open-write seed copy failed for %s (aborted to prevent truncation): %v", p, copyErr)
					return nil, copyErr
				}
				if flag&os.O_APPEND == 0 {
					if _, seekErr := tmp.Seek(0, io.SeekStart); seekErr != nil {
						tmpName := tmp.Name()
						_ = tmp.Close()
						_ = os.Remove(tmpName)
						return nil, seekErr
					}
				}
			}
		}
		capturedVault := w.srv.VaultSlug()
		// Only mark dirty initially when creating a brand-new file or explicitly truncating.
		initialDirty := (!existedBefore && flag&os.O_CREATE != 0) || (flag&os.O_TRUNC != 0)
		return &winfspWriteFile{
			dav:     w.dav,
			vault:   capturedVault,
			logical: logical,
			tmp:     tmp,
			dirty:   initialDirty,
		}, nil
	}

	node, err := w.lookupCaseAware(ctx, p)
	if err != nil {
		return nil, err
	}
	if node.IsDir {
		entries, err := w.dav.listDirCached(ctx, node.Path)
		if err != nil {
			return nil, err
		}
		infos := make([]os.FileInfo, 0, len(entries))
		for i := range entries {
			infos = append(infos, newLocalFileInfo(&entries[i], w.rawMode))
		}
		return &winfspDirFile{
			info:     newLocalFileInfo(node, w.rawMode),
			children: infos,
		}, nil
	}
	return w.openReadFile(node)
}

func (w *winfspAranFS) openReadFile(node *TreeNode) (gofs.File, error) {
	return &winfspReadFile{
		srv:     w.srv,
		node:    *node,
		rawMode: w.rawMode,
		info:    newLocalFileInfo(node, w.rawMode),
	}, nil
}

// --- gofs.File Implementations ---

type winfspDirFile struct {
	mu       sync.Mutex
	info     *localFileInfo
	children []os.FileInfo
	pos      int
}

func (d *winfspDirFile) Close() error                                { return nil }
func (d *winfspDirFile) Read([]byte) (int, error)                    { return 0, os.ErrInvalid }
func (d *winfspDirFile) ReadAt([]byte, int64) (int, error)           { return 0, os.ErrInvalid }
func (d *winfspDirFile) Write([]byte) (int, error)                   { return 0, os.ErrPermission }
func (d *winfspDirFile) WriteAt([]byte, int64) (int, error)          { return 0, os.ErrPermission }
func (d *winfspDirFile) Seek(int64, int) (int64, error)              { return 0, os.ErrInvalid }
func (d *winfspDirFile) Stat() (os.FileInfo, error)                  { return d.info, nil }
func (d *winfspDirFile) Sync() error                                 { return nil }
func (d *winfspDirFile) Truncate(int64) error                        { return os.ErrPermission }
func (d *winfspDirFile) Readdir(count int) ([]os.FileInfo, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if count <= 0 {
		out := append([]os.FileInfo(nil), d.children[d.pos:]...)
		d.pos = len(d.children)
		return out, nil
	}
	if d.pos >= len(d.children) {
		return nil, io.EOF
	}
	end := d.pos + count
	if end > len(d.children) {
		end = len(d.children)
	}
	out := append([]os.FileInfo(nil), d.children[d.pos:end]...)
	d.pos = end
	return out, nil
}

type winfspReadFile struct {
	mu      sync.Mutex
	srv     *LocalServer
	node    TreeNode
	rawMode bool
	info    *localFileInfo
	rawR    *bytes.Reader
	decR    *aran.Reader
}

func (f *winfspReadFile) ensureLocked() error {
	if f.rawMode {
		if f.rawR != nil {
			return nil
		}
		raw, err := f.srv.loadManifestCached(context.Background(), &f.node)
		if err != nil {
			return err
		}
		f.info.size = int64(len(raw))
		f.rawR = bytes.NewReader(raw)
		return nil
	}
	if f.decR != nil {
		return nil
	}
	r, err := f.srv.openDecryptedReader(context.Background(), &f.node)
	if err != nil {
		return err
	}
	f.decR = r
	return nil
}

func (f *winfspReadFile) Read(p []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.ensureLocked(); err != nil {
		return 0, err
	}
	if f.rawMode {
		return f.rawR.Read(p)
	}
	n, err := f.decR.Read(p)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, context.Canceled) {
		log.Printf("[winfsp] read failed for %s: %v", f.node.Path, err)
		Debugf("winfsp", "read failed for %s: %v", f.node.Path, err)
	}
	return n, err
}

func (f *winfspReadFile) ReadAt(p []byte, off int64) (int, error) {
	f.mu.Lock()
	if err := f.ensureLocked(); err != nil {
		f.mu.Unlock()
		log.Printf("[winfsp] open reader failed for %s: %v", f.node.Path, err)
		return 0, err
	}
	rawR := f.rawR
	decR := f.decR
	f.mu.Unlock()

	if f.rawMode {
		return rawR.ReadAt(p, off)
	}
	n, err := decR.ReadAt(p, off)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, context.Canceled) {
		log.Printf("[winfsp] readAt(%d) failed for %s: %v", off, f.node.Path, err)
		Debugf("winfsp", "readAt(%d) failed for %s: %v", off, f.node.Path, err)
	}
	return n, err
}

func (f *winfspReadFile) Seek(off int64, whence int) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.ensureLocked(); err != nil {
		return 0, err
	}
	if f.rawMode {
		return f.rawR.Seek(off, whence)
	}
	return f.decR.Seek(off, whence)
}

func (f *winfspReadFile) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.decR != nil {
		err := f.decR.Close()
		f.decR = nil
		return err
	}
	return nil
}

func (f *winfspReadFile) Write([]byte) (int, error)          { return 0, os.ErrPermission }
func (f *winfspReadFile) WriteAt([]byte, int64) (int, error) { return 0, os.ErrPermission }
func (f *winfspReadFile) Readdir(int) ([]os.FileInfo, error) { return nil, os.ErrInvalid }
func (f *winfspReadFile) Stat() (os.FileInfo, error)         { return f.info, nil }
func (f *winfspReadFile) Sync() error                        { return nil }
func (f *winfspReadFile) Truncate(int64) error               { return os.ErrPermission }

type winfspWriteFile struct {
	mu      sync.Mutex
	dav     *localWebDAVFS
	vault   string
	logical string
	tmp     *os.File
	dirty   bool
	closed  bool
}

func (f *winfspWriteFile) Read(p []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed || f.tmp == nil {
		return 0, os.ErrClosed
	}
	return f.tmp.Read(p)
}
func (f *winfspWriteFile) ReadAt(p []byte, off int64) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed || f.tmp == nil {
		return 0, os.ErrClosed
	}
	return f.tmp.ReadAt(p, off)
}
func (f *winfspWriteFile) Write(p []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed || f.tmp == nil {
		return 0, os.ErrClosed
	}
	n, err := f.tmp.Write(p)
	if n > 0 {
		f.dirty = true
	}
	return n, err
}
func (f *winfspWriteFile) WriteAt(p []byte, off int64) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed || f.tmp == nil {
		return 0, os.ErrClosed
	}
	n, err := f.tmp.WriteAt(p, off)
	if n > 0 {
		f.dirty = true
	}
	return n, err
}
func (f *winfspWriteFile) Seek(off int64, whence int) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed || f.tmp == nil {
		return 0, os.ErrClosed
	}
	return f.tmp.Seek(off, whence)
}
func (f *winfspWriteFile) Readdir(int) ([]os.FileInfo, error) { return nil, os.ErrInvalid }
func (f *winfspWriteFile) Sync() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed || f.tmp == nil {
		return os.ErrClosed
	}
	if err := f.tmp.Sync(); err != nil {
		return err
	}
	if !f.dirty {
		return nil
	}
	origOff, seekErr := f.tmp.Seek(0, io.SeekCurrent)
	lw := &localWriteFile{
		fs:          f.dav,
		ctx:         context.Background(),
		vault:       f.vault,
		logical:     f.logical,
		tmp:         f.tmp,
		expectedLen: -1,
	}
	commitErr := lw.commit()
	if seekErr == nil {
		_, _ = f.tmp.Seek(origOff, io.SeekStart)
	}
	if commitErr != nil {
		return commitErr
	}
	f.dirty = false
	return nil
}
func (f *winfspWriteFile) Truncate(size int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed || f.tmp == nil {
		return os.ErrClosed
	}
	if err := f.tmp.Truncate(size); err != nil {
		return err
	}
	f.dirty = true
	return nil
}
func (f *winfspWriteFile) Stat() (os.FileInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed || f.tmp == nil {
		return nil, os.ErrClosed
	}
	st, err := f.tmp.Stat()
	if err != nil {
		return nil, err
	}
	return &localFileInfo{
		name:    path.Base(f.logical),
		size:    st.Size(),
		modTime: st.ModTime(),
	}, nil
}

func (f *winfspWriteFile) Close() error {
	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		return nil
	}
	f.closed = true
	dirty := f.dirty
	f.dirty = false
	tmp := f.tmp
	f.tmp = nil
	f.mu.Unlock()

	if tmp == nil {
		return nil
	}
	if !dirty {
		tmpPath := tmp.Name()
		err := tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	lw := &localWriteFile{
		fs:          f.dav,
		ctx:         context.Background(),
		vault:       f.vault,
		logical:     f.logical,
		tmp:         tmp,
		expectedLen: -1,
	}
	err := lw.Close()
	if err != nil {
		log.Printf("[winfsp] remote commit failed for %s: %v", f.logical, err)
	}
	return err
}

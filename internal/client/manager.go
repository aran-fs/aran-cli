package client

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"net"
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

	"github.com/aran-fs/aran-core/aran"
	arancache "github.com/aran-fs/aran-core/cache"
	"github.com/aran-fs/aran-core/protocol"
)

//go:embed client_ui.html
var clientUIHTML string

// Manager wraps LocalServer with live login/logout, runtime OS mount management,
// and an embedded Web UI (/_ui) + JSON control API (/_api/*).
// It can start even before the user has logged in.
type Manager struct {
	profilePath string
	boundAddr   string
	authUser    string
	authPass    string
	defaultOpts LocalServerOptions

	mu          sync.RWMutex
	mountOpMu   sync.Mutex
	closed      bool
	mountBusy   bool
	localSrv    *LocalServer
	syncCancel  context.CancelFunc
	mountHandle *MountHandle
	mountMode   string
	mountErr    string

	warmMu     sync.RWMutex
	warmActive bool
	warmCancel context.CancelFunc
	warmState  *WarmJobStatus

	compactMu     sync.RWMutex
	compactActive bool
	compactCancel context.CancelFunc
	compactState  *CompactJobStatus
}

func NewManager(opts LocalServerOptions, boundAddr string) *Manager {
	m := &Manager{
		profilePath: opts.ProfilePath,
		boundAddr:   boundAddr,
		authUser:    opts.BasicUser,
		authPass:    opts.BasicPass,
		defaultOpts: opts,
	}
	if opts.Profile != nil {
		if ls, err := NewLocalServer(opts); err == nil {
			m.localSrv = ls
		}
	}
	return m
}

func (m *Manager) SetBoundAddr(addr string) {
	m.mu.Lock()
	m.boundAddr = addr
	m.mu.Unlock()
}

func (m *Manager) LocalServer() *LocalServer {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.localSrv
}

// StartSync starts background config synchronization if logged in.
func (m *Manager) StartSync(parent context.Context) {
	m.mu.Lock()
	if m.syncCancel != nil {
		m.syncCancel()
		m.syncCancel = nil
	}
	ls := m.localSrv
	if ls != nil {
		ctx, cancel := context.WithCancel(parent)
		m.syncCancel = cancel
		m.mu.Unlock()
		go func() {
			sctx, sc := context.WithTimeout(ctx, 10*time.Second)
			_, _ = ls.SyncNow(sctx)
			sc()
			ls.StartSyncLoop(ctx)
		}()
		return
	}
	m.mu.Unlock()
}

// resetSession cleanly unmounts any active OS mount, cancels background jobs, and closes LocalServer.
// When markClosed is true, no subsequent MountLocal or apiLogin may re-open resources.
func (m *Manager) resetSession(markClosed bool) {
	m.cancelWarmJob(false)
	m.cancelCompactJob(false)

	m.mountOpMu.Lock()
	m.mu.Lock()
	if markClosed {
		m.closed = true
	}
	if m.syncCancel != nil {
		m.syncCancel()
		m.syncCancel = nil
	}
	mh := m.mountHandle
	m.mountHandle = nil
	ls := m.localSrv
	m.localSrv = nil
	m.mu.Unlock()
	if mh != nil {
		_ = mh.Unmount()
	}
	m.mountOpMu.Unlock()

	if ls != nil {
		ls.Close()
	}
}

// Shutdown cleanly unmounts any active OS mount, stops P2P/Autonomy/SMB/NFS nodes, and stops background sync.
func (m *Manager) Shutdown() {
	m.resetSession(true)
}

// MountStatus returns the current OS mount state.
func (m *Manager) MountStatus() (mounted bool, mountPoint, driver string) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.mountHandle == nil {
		return false, "", ""
	}
	return true, m.mountHandle.MountPoint, m.mountHandle.Driver
}

func localConnectAddr(bound string) string {
	if bound == "" {
		return ""
	}
	host, port, err := net.SplitHostPort(bound)
	if err != nil {
		return bound
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		return net.JoinHostPort("127.0.0.1", port)
	}
	return bound
}

// MountLocal mounts the local WebDAV server onto the host OS and tracks the handle.
func (m *Manager) MountLocal(mountPoint, driver, mode string, readOnly bool) (*MountHandle, error) {
	if !m.mountOpMu.TryLock() {
		return nil, errors.New("挂载或卸载操作正在进行中，请稍候")
	}
	defer m.mountOpMu.Unlock()

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil, errors.New("服务已关闭")
	}
	ls := m.localSrv
	if ls == nil {
		m.mu.Unlock()
		return nil, errors.New("请先登录账号再挂载")
	}
	if m.mountHandle != nil {
		mp := m.mountHandle.MountPoint
		m.mu.Unlock()
		return nil, fmt.Errorf("当前已挂载在 %s，请先卸载", mp)
	}
	m.mountBusy = true
	bound := m.boundAddr
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		m.mountBusy = false
		m.mu.Unlock()
	}()

	if bound == "" {
		return nil, errors.New("本地监听地址未知")
	}
	if strings.TrimSpace(mountPoint) == "" {
		ls.mu.RLock()
		if ls.bundle != nil && ls.bundle.Config != nil && ls.bundle.Config.MountPoint != "" {
			mountPoint = ls.bundle.Config.MountPoint
		}
		ls.mu.RUnlock()
	}
	davURL := "http://" + localConnectAddr(bound) + "/"
	mode = strings.ToLower(strings.TrimSpace(mode))
	ls.mu.RLock()
	srvMode := ls.mode
	ls.mu.RUnlock()
	if mode == "raw" {
		// In raw-only server mode, raw manifests are served directly at "/"; in both mode, at "/raw/".
		if srvMode != "raw" {
			davURL = "http://" + localConnectAddr(bound) + "/raw/"
		}
	} else {
		mode = "decrypted"
	}

	h, err := Mount(context.Background(), MountOptions{
		WebDAVURL:   davURL,
		MountPoint:  strings.TrimSpace(mountPoint),
		Driver:      strings.TrimSpace(driver),
		ReadOnly:    readOnly,
		RawMode:     mode == "raw",
		VolumeName:  "Aran",
		LocalServer: ls,
	})
	if err != nil {
		m.mu.Lock()
		m.mountErr = err.Error()
		m.mu.Unlock()
		CaptureError(err, "mount", map[string]string{"driver": strings.TrimSpace(driver), "mode": mode})
		return nil, err
	}

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		_ = h.Unmount()
		return nil, errors.New("服务已关闭")
	}
	m.mountHandle = h
	m.mountMode = mode
	m.mountErr = ""
	m.mu.Unlock()

	if h.WaitCh != nil {
		origCh := h.WaitCh
		forwardCh := make(chan error, 1)
		h.WaitCh = forwardCh
		go func(handle *MountHandle) {
			err := <-origCh
			m.mu.Lock()
			if m.mountHandle == handle {
				m.mountHandle = nil
				if err != nil {
					m.mountErr = err.Error()
				}
			}
			m.mu.Unlock()
			forwardCh <- err
			close(forwardCh)
		}(h)
	}
	return h, nil
}

// UnmountLocal cleanly unmounts the currently active OS mount.
// If the OS unmount call fails, the handle is retained so the user can retry.
func (m *Manager) UnmountLocal() error {
	if !m.mountOpMu.TryLock() {
		return errors.New("挂载或卸载操作正在进行中，请稍候")
	}
	defer m.mountOpMu.Unlock()

	m.mu.Lock()
	mh := m.mountHandle
	if mh == nil {
		m.mu.Unlock()
		return nil
	}
	m.mountBusy = true
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		m.mountBusy = false
		m.mu.Unlock()
	}()

	if err := mh.Unmount(); err != nil {
		m.mu.Lock()
		m.mountErr = err.Error()
		m.mu.Unlock()
		return err
	}
	m.mu.Lock()
	if m.mountHandle == mh {
		m.mountHandle = nil
	}
	m.mountErr = ""
	m.mu.Unlock()
	return nil
}

// ToggleMount mounts if unmounted, or unmounts if currently mounted.
func (m *Manager) ToggleMount(defaultPoint string, rawMode bool) (mounted bool, mountPoint string, err error) {
	if isMounted, _, _ := m.MountStatus(); isMounted {
		return false, "", m.UnmountLocal()
	}
	mode := "decrypted"
	if rawMode {
		mode = "raw"
	}
	h, err := m.MountLocal(defaultPoint, "auto", mode, false)
	if err != nil {
		return false, "", err
	}
	return true, h.MountPoint, nil
}

// OpenBrowser opens an HTTP(S) URL in the user's default browser.
func OpenBrowser(rawURL string) {
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || parsed.Host == "" {
		return
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return
	}
	u := parsed.String()
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", u)
	case "darwin":
		cmd = exec.Command("open", u)
	default:
		cmd = exec.Command("xdg-open", u)
	}
	if err := cmd.Start(); err == nil {
		go func() { _ = cmd.Wait() }()
	}
}

// OpenPath opens an existing local folder or Windows drive in Explorer / Finder / file manager.
func OpenPath(p string) {
	p = strings.TrimSpace(p)
	if p == "" || strings.ContainsRune(p, 0) || strings.HasPrefix(p, "-") || strings.HasPrefix(p, `\\`) {
		return
	}
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		if len(p) == 2 && p[1] == ':' && ((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')) {
			p = strings.ToUpper(p[:1]) + `:\`
		} else {
			fi, err := os.Stat(p)
			if err != nil || !fi.IsDir() {
				return
			}
		}
		cmd = exec.Command("explorer", p)
	case "darwin":
		fi, err := os.Stat(p)
		if err != nil || !fi.IsDir() {
			return
		}
		cmd = exec.Command("open", "--", p)
	default:
		fi, err := os.Stat(p)
		if err != nil || !fi.IsDir() {
			return
		}
		cmd = exec.Command("xdg-open", p)
	}
	if err := cmd.Start(); err == nil {
		go func() { _ = cmd.Wait() }()
	}
}

type debugStatusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *debugStatusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

func (r *debugStatusRecorder) Unwrap() http.ResponseWriter {
	return r.ResponseWriter
}

func (m *Manager) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var start time.Time
		var rec *debugStatusRecorder
		if IsDebugEnabled() {
			start = time.Now()
			rec = &debugStatusRecorder{ResponseWriter: w, status: http.StatusOK}
			w = rec
			defer func() {
				Debugf("http", "%s %s -> %d (%s)", r.Method, r.URL.Path, rec.status, time.Since(start).Round(time.Millisecond))
			}()
		}
		defer func() {
			if rv := recover(); rv != nil {
				CapturePanic(rv, "http", map[string]string{
					"method": r.Method,
					"path":   r.URL.Path,
				})
				writeLocalError(w, http.StatusInternalServerError, "internal server error")
			}
		}()

		// Optional Basic Auth if user explicitly bound to non-loopback with --auth
		if m.authUser != "" || m.authPass != "" {
			u, p, ok := r.BasicAuth()
			if !ok || !constantTimeBasicAuth(u, p, m.authUser, m.authPass) {
				w.Header().Set("WWW-Authenticate", `Basic realm="Aran Local Client"`)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
		}

		// Block DNS-rebinding across ALL routes (/_ui, /_api/*, /_status, and WebDAV / & /raw/)
		if !m.validateHostHeader(r) {
			writeLocalError(w, http.StatusForbidden, "forbidden Host header")
			return
		}
		// Reject browser cross-site requests on all routes (non-browser WebDAV/CLI clients omit Sec-Fetch-Site)
		if sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); sfs == "cross-site" {
			writeLocalError(w, http.StatusForbidden, "cross-site request blocked")
			return
		}

		// Embedded Web UI
		if r.URL.Path == "/_ui" || r.URL.Path == "/_ui/" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
			w.Header().Set("X-Frame-Options", "DENY")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("Referrer-Policy", "no-referrer")
			_, _ = w.Write([]byte(clientUIHTML))
			return
		}

		// Browser visiting root "/" directly -> redirect to /_ui/ (WebDAV clients don't send text/html on PROPFIND/OPTIONS)
		if r.Method == http.MethodGet && r.URL.Path == "/" && strings.Contains(r.Header.Get("Accept"), "text/html") {
			http.Redirect(w, r, "/_ui/", http.StatusFound)
			return
		}

		// Local Management API
		if strings.HasPrefix(r.URL.Path, "/_api/") {
			m.handleAPI(w, r)
			return
		}

		// Delegate WebDAV + /_status to LocalServer if logged in
		ls := m.LocalServer()
		if ls == nil {
			if r.URL.Path == "/_status" {
				writeLocalJSON(w, http.StatusOK, map[string]any{"status": "not_logged_in", "logged_in": false})
				return
			}
			writeLocalError(w, http.StatusUnauthorized, "aran-client not logged in; open /_ui/ to sign in")
			return
		}
		ls.Handler().ServeHTTP(w, r)
	})
}

func isLoopbackHost(h string) bool {
	h = strings.ToLower(strings.TrimSpace(h))
	h = strings.TrimPrefix(h, "[")
	h = strings.TrimSuffix(h, "]")
	if h == "" || h == "localhost" || h == "127.0.0.1" || h == "::1" {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

func extractHostOnly(hostPort string) string {
	hostPort = strings.TrimSpace(hostPort)
	if hostPort == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(hostPort); err == nil {
		return strings.ToLower(strings.Trim(h, "[]"))
	}
	return strings.ToLower(strings.Trim(hostPort, "[]"))
}

// validateHostHeader blocks DNS-rebinding attacks against loopback-bound management listeners.
func (m *Manager) validateHostHeader(r *http.Request) bool {
	m.mu.RLock()
	bound := m.boundAddr
	m.mu.RUnlock()
	if bound == "" {
		return true
	}
	boundHost := extractHostOnly(bound)
	// Wildcard listeners (0.0.0.0 / ::) are accessed over LAN IPs/hostnames (and require --auth).
	if boundHost == "" || boundHost == "0.0.0.0" || boundHost == "::" {
		return true
	}
	reqHost := extractHostOnly(r.Host)
	if reqHost == "" {
		return false
	}
	if isLoopbackHost(boundHost) {
		return isLoopbackHost(reqHost)
	}
	return reqHost == boundHost || isLoopbackHost(reqHost)
}

func (m *Manager) validateManagementRequest(w http.ResponseWriter, r *http.Request, allowBinaryBody bool) bool {
	if !m.validateHostHeader(r) {
		writeLocalError(w, http.StatusForbidden, "forbidden Host header")
		return false
	}
	if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions {
		return true
	}
	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
		u, err := url.Parse(origin)
		if err != nil || !strings.EqualFold(u.Host, r.Host) {
			writeLocalError(w, http.StatusForbidden, "cross-origin management request blocked")
			return false
		}
	}
	if sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); sfs != "" {
		if sfs != "same-origin" && sfs != "none" {
			writeLocalError(w, http.StatusForbidden, "cross-site management request blocked")
			return false
		}
	}
	if !allowBinaryBody {
		ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
		if strings.HasPrefix(ct, "application/x-www-form-urlencoded") ||
			strings.HasPrefix(ct, "multipart/form-data") ||
			strings.HasPrefix(ct, "text/plain") {
			writeLocalError(w, http.StatusUnsupportedMediaType, "JSON content-type required")
			return false
		}
	}
	return true
}

func (m *Manager) handleAPI(w http.ResponseWriter, r *http.Request) {
	sub := strings.TrimPrefix(r.URL.Path, "/_api")
	if !m.validateManagementRequest(w, r, sub == "/file") {
		return
	}
	switch {
	case sub == "/status" && r.Method == http.MethodGet:
		m.apiStatus(w, r)
	case sub == "/login" && r.Method == http.MethodPost:
		m.apiLogin(w, r)
	case sub == "/logout" && r.Method == http.MethodPost:
		m.apiLogout(w, r)
	case sub == "/sync" && r.Method == http.MethodPost:
		m.apiSync(w, r)
	case sub == "/config" && r.Method == http.MethodPut:
		m.apiUpdateConfig(w, r)
	case sub == "/vault" && r.Method == http.MethodPost:
		m.apiSwitchVault(w, r)
	case sub == "/mount" && r.Method == http.MethodPost:
		m.apiMount(w, r)
	case sub == "/unmount" && r.Method == http.MethodPost:
		m.apiUnmount(w, r)
	case sub == "/winfsp/install" && r.Method == http.MethodPost:
		m.apiInstallWinFsp(w, r)
	case sub == "/cache/purge" && r.Method == http.MethodPost:
		m.apiPurgeCache(w, r)
	case sub == "/cache/best-effort" && r.Method == http.MethodGet:
		m.apiBestEffortGet(w, r)
	case sub == "/cache/best-effort" && r.Method == http.MethodPut:
		m.apiBestEffortPut(w, r)
	case sub == "/cache/fill" && r.Method == http.MethodPost:
		m.apiBestEffortFill(w, r)
	case sub == "/cache/fill/cancel" && r.Method == http.MethodPost:
		m.apiBestEffortCancel(w, r)
	case sub == "/autonomy" && r.Method == http.MethodGet:
		m.apiAutonomyGet(w, r)
	case sub == "/autonomy" && r.Method == http.MethodPut:
		m.apiAutonomyPut(w, r)
	case sub == "/autonomy/heal" && r.Method == http.MethodPost:
		m.apiAutonomyHeal(w, r)
	case sub == "/debug" && r.Method == http.MethodGet:
		m.apiDebugGet(w, r)
	case sub == "/debug" && r.Method == http.MethodPut:
		m.apiDebugPut(w, r)
	case sub == "/debug/test" && r.Method == http.MethodPost:
		m.apiDebugTest(w, r)
	case sub == "/tree" && r.Method == http.MethodGet:
		m.apiTree(w, r)
	case sub == "/file" && (r.Method == http.MethodGet || r.Method == http.MethodHead):
		m.apiFileGet(w, r)
	case sub == "/file" && r.Method == http.MethodPut:
		m.apiFilePut(w, r)
	case sub == "/mkdir" && r.Method == http.MethodPost:
		m.apiMkdir(w, r)
	case sub == "/move" && r.Method == http.MethodPost:
		m.apiMove(w, r)
	case sub == "/node" && r.Method == http.MethodDelete:
		m.apiDelete(w, r)
	case sub == "/warm" && r.Method == http.MethodGet:
		m.apiWarmStatus(w, r)
	case sub == "/warm" && r.Method == http.MethodPost:
		m.apiWarmStart(w, r)
	case sub == "/warm/cancel" && r.Method == http.MethodPost:
		m.apiWarmCancel(w, r)
	case sub == "/compact" && r.Method == http.MethodGet:
		m.apiCompactStatus(w, r)
	case sub == "/compact" && r.Method == http.MethodPost:
		m.apiCompactStart(w, r)
	case sub == "/compact/cancel" && r.Method == http.MethodPost:
		m.apiCompactCancel(w, r)
	default:
		writeLocalError(w, http.StatusNotFound, "unknown local api route")
	}
}

func (m *Manager) apiStatus(w http.ResponseWriter, r *http.Request) {
	m.mu.RLock()
	ls := m.localSrv
	mh := m.mountHandle
	mountBusy := m.mountBusy
	mountMode := m.mountMode
	mountErr := m.mountErr
	bound := m.boundAddr
	m.mu.RUnlock()

	baseURL := ""
	if bound != "" {
		boundHost := extractHostOnly(bound)
		if (boundHost == "" || boundHost == "0.0.0.0" || boundHost == "::") && r != nil && r.Host != "" {
			scheme := "http"
			if r.TLS != nil {
				scheme = "https"
			}
			baseURL = scheme + "://" + r.Host
		} else {
			baseURL = "http://" + localConnectAddr(bound)
		}
	}

	mountInfo := map[string]any{
		"mounted":       mh != nil,
		"busy":          mountBusy,
		"default_point": DefaultMountPoint(),
		"hint":          MountHint(baseURL+"/", DefaultMountPoint()),
		"last_error":    mountErr,
	}
	if mh != nil {
		mountInfo["driver"] = mh.Driver
		mountInfo["mount_point"] = mh.MountPoint
		mountInfo["webdav_url"] = mh.WebDAVURL
		mountInfo["mode"] = mountMode
	}

	if ls == nil {
		writeLocalJSON(w, http.StatusOK, map[string]any{
			"logged_in":   false,
			"os":          runtime.GOOS,
			"arch":        runtime.GOARCH,
			"webdav_base": baseURL,
			"mount":       mountInfo,
			"winfsp":      DetectWinFsp(),
			"debug":       CurrentDiagnosticsStatus(),
			"default_url": "https://meta.ivjn.us",
		})
		return
	}

	ls.mu.RLock()
	bundle := ls.bundle
	vaultSlug := ls.vaultSlug
	mode := ls.mode
	allowWrite := ls.allowWrite
	prof := ls.profile
	ls.mu.RUnlock()

	var cfg *protocol.ClientConfig
	var vaults []VaultInfo
	var sources []map[string]any
	if bundle != nil {
		if bundle.Config != nil {
			cc := *bundle.Config
			cc.HasP2PToken = cc.HasP2PToken || strings.TrimSpace(cc.P2PToken) != ""
			cc.P2PToken = "" // never echo raw discovery token to browser UI status
			cc.HasSMBPass = cc.HasSMBPass || cc.SMBPass != ""
			cc.SMBPass = "" // never echo raw SMB password to browser UI status
			cfg = &cc
		}
		for _, v := range bundle.Vaults {
			v.HasDefaultKey = v.HasDefaultKey || v.DefaultKey != ""
			v.DefaultKey = ""
			v.HasDefaultPassword = v.HasDefaultPassword || v.DefaultPassword != ""
			v.DefaultPassword = ""
			v.HasDefaultKEMPublicKey = v.HasDefaultKEMPublicKey || strings.TrimSpace(v.DefaultKEMPublicKey) != ""
			v.HasDefaultKEMPrivateKey = v.HasDefaultKEMPrivateKey || strings.TrimSpace(v.DefaultKEMPrivateKey) != ""
			v.DefaultKEMPrivateKey = ""
			vaults = append(vaults, v)
		}
		for _, s := range bundle.BlockSources {
			sources = append(sources, map[string]any{
				"id":              s.ID,
				"name":            s.Name,
				"kind":            s.Kind,
				"endpoint":        s.Endpoint,
				"use_public_meta": s.UsePublicMeta,
				"allow_upload":    s.AllowUpload,
				"priority":        s.Priority,
			})
		}
	}

	var cacheStats arancache.CacheStats
	if ls.cache != nil {
		cacheStats = ls.cache.Stats()
	}

	davDec := ""
	davRaw := ""
	switch mode {
	case "raw":
		davRaw = baseURL + "/"
	case "decrypted":
		davDec = baseURL + "/"
	default:
		davDec = baseURL + "/"
		davRaw = baseURL + "/raw/"
	}

	writeLocalJSON(w, http.StatusOK, map[string]any{
		"logged_in":        true,
		"os":               runtime.GOOS,
		"arch":             runtime.GOARCH,
		"server_url":       prof.ServerURL,
		"email":            prof.Email,
		"tenant_slug":      prof.TenantSlug,
		"vault":            vaultSlug,
		"mode":             mode,
		"allow_write":      allowWrite,
		"webdav_base":      baseURL,
		"webdav_decrypted": davDec,
		"webdav_raw":       davRaw,
		"config":           cfg,
		"vaults":           vaults,
		"block_sources":    sources,
		"cache":             cacheStats,
		"best_effort_cache": ls.BestEffortStatus(),
		"autonomy":          ls.AutonomyStatus(),
		"p2p":               ls.P2PStats(),
		"smb":              ls.SMBStatus(),
		"nfs":              ls.NFSStatus(),
		"winfsp":           DetectWinFsp(),
		"mount":            mountInfo,
		"warm":             m.WarmStatus(),
		"compact":          m.CompactStatus(),
		"debug":            CurrentDiagnosticsStatus(),
	})
}

func (m *Manager) apiLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ServerURL  string `json:"server_url"`
		Email      string `json:"email"`
		Password   string `json:"password"`
		Token      string `json:"token"`
		DeviceName string `json:"device_name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeLocalError(w, http.StatusBadRequest, "invalid json")
		return
	}
	srvURL := strings.TrimRight(strings.TrimSpace(req.ServerURL), "/")
	if srvURL == "" {
		srvURL = "https://meta.ivjn.us"
	}
	dev := strings.TrimSpace(req.DeviceName)
	if dev == "" {
		if h, err := os.Hostname(); err == nil && h != "" {
			dev = fmt.Sprintf("%s-%s", h, runtime.GOOS)
		} else {
			dev = runtime.GOOS
		}
	}

	var prof *Profile
	if strings.TrimSpace(req.Token) != "" {
		api := NewAPIClient(srvURL, req.Token)
		bundle, err := api.PullConfig(r.Context(), true)
		if err != nil {
			writeLocalError(w, http.StatusUnauthorized, "Token 验证失败: "+err.Error())
			return
		}
		slug := ""
		if bundle.Tenant != nil {
			slug = bundle.Tenant.Slug
		}
		prof = &Profile{
			ServerURL:  srvURL,
			Token:      strings.TrimSpace(req.Token),
			Email:      strings.TrimSpace(req.Email),
			TenantSlug: slug,
			Bundle:     bundle,
		}
	} else {
		if strings.TrimSpace(req.Email) == "" || req.Password == "" {
			writeLocalError(w, http.StatusBadRequest, "请输入邮箱和密码，或直接填写 API Token")
			return
		}
		api := NewAPIClient(srvURL, "")
		res, err := api.Login(r.Context(), strings.TrimSpace(req.Email), req.Password, dev)
		if err != nil {
			writeLocalError(w, http.StatusUnauthorized, "登录失败: "+err.Error())
			return
		}
		slug := ""
		if res.Bundle != nil && res.Bundle.Tenant != nil {
			slug = res.Bundle.Tenant.Slug
		}
		prof = &Profile{
			ServerURL:  srvURL,
			Token:      res.Token,
			Email:      strings.TrimSpace(req.Email),
			TenantSlug: slug,
			Bundle:     res.Bundle,
		}
	}

	if err := SaveProfile(m.profilePath, prof); err != nil {
		writeLocalError(w, http.StatusInternalServerError, "保存配置失败: "+err.Error())
		return
	}

	// Tear down any existing session/mount/protocol listeners BEFORE starting the new LocalServer
	// so re-login never collides on SMB/NFS/Autonomy ports or leaves a dangling mount pointing at prevLS.
	m.resetSession(false)

	opts := m.defaultOpts
	opts.Profile = prof
	opts.ProfilePath = m.profilePath
	ls, err := NewLocalServer(opts)
	if err != nil {
		writeLocalError(w, http.StatusInternalServerError, err.Error())
		return
	}

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		ls.Close()
		writeLocalError(w, http.StatusServiceUnavailable, "service shutting down")
		return
	}
	prevCancel := m.syncCancel
	prevLS := m.localSrv
	m.localSrv = ls
	ctx, cancel := context.WithCancel(context.Background())
	m.syncCancel = cancel
	m.mu.Unlock()
	if prevCancel != nil {
		prevCancel()
	}
	if prevLS != nil {
		prevLS.Close()
	}
	ls.StartSyncLoop(ctx)

	m.apiStatus(w, r)
}

func (m *Manager) apiLogout(w http.ResponseWriter, _ *http.Request) {
	m.cancelWarmJob(true)
	m.cancelCompactJob(true)
	m.resetSession(false)
	_ = DeleteProfile(m.profilePath)
	writeLocalJSON(w, http.StatusOK, map[string]any{"logged_in": false})
}

func (m *Manager) apiSync(w http.ResponseWriter, r *http.Request) {
	ls := m.LocalServer()
	if ls == nil {
		writeLocalError(w, http.StatusUnauthorized, "not logged in")
		return
	}
	b, err := ls.SyncNow(r.Context())
	if err != nil {
		writeLocalError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeLocalJSON(w, http.StatusOK, map[string]any{"ok": true, "version": b.Config.Version})
}

func (m *Manager) apiUpdateConfig(w http.ResponseWriter, r *http.Request) {
	ls := m.LocalServer()
	if ls == nil {
		writeLocalError(w, http.StatusUnauthorized, "not logged in")
		return
	}
	var patch map[string]any
	if err := json.NewDecoder(r.Body).Decode(&patch); err != nil {
		writeLocalError(w, http.StatusBadRequest, "invalid json")
		return
	}
	if bvRaw, hasBV := patch["base_version"]; hasBV {
		delete(patch, "base_version")
		var baseVer int64
		switch v := bvRaw.(type) {
		case float64:
			baseVer = int64(v)
		}
		ls.mu.RLock()
		curVer := int64(0)
		if ls.bundle != nil && ls.bundle.Config != nil {
			curVer = ls.bundle.Config.Version
		}
		ls.mu.RUnlock()
		if baseVer > 0 && curVer > 0 && baseVer != curVer {
			writeLocalError(w, http.StatusConflict, fmt.Sprintf("云端配置已被其他设备更新至 v%d（当前表单基于 v%d），请先重新拉取最新配置", curVer, baseVer))
			return
		}
	}
	if _, err := ls.api.PushConfig(r.Context(), patch); err != nil {
		writeLocalError(w, http.StatusBadRequest, err.Error())
		return
	}
	b, err := ls.SyncNow(r.Context())
	if err != nil {
		writeLocalError(w, http.StatusBadGateway, err.Error())
		return
	}
	if b.Config != nil && b.Config.WebDAVMode != "" {
		ls.mu.Lock()
		if !ls.modeOverride {
			ls.mode = strings.ToLower(strings.TrimSpace(b.Config.WebDAVMode))
		}
		ls.mu.Unlock()
	}
	if b.Config != nil {
		cc := *b.Config
		cc.HasP2PToken = cc.HasP2PToken || strings.TrimSpace(cc.P2PToken) != ""
		cc.P2PToken = ""
		cc.HasSMBPass = cc.HasSMBPass || cc.SMBPass != ""
		cc.SMBPass = ""
		writeLocalJSON(w, http.StatusOK, &cc)
		return
	}
	writeLocalJSON(w, http.StatusOK, b.Config)
}

func (m *Manager) apiSwitchVault(w http.ResponseWriter, r *http.Request) {
	ls := m.LocalServer()
	if ls == nil {
		writeLocalError(w, http.StatusUnauthorized, "not logged in")
		return
	}
	var req struct {
		Vault string `json:"vault"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.Vault) == "" {
		writeLocalError(w, http.StatusBadRequest, "vault is required")
		return
	}
	slug := strings.TrimSpace(req.Vault)
	ls.mu.Lock()
	ls.vaultSlug = slug
	ls.mu.Unlock()
	ls.fetcher.mu.Lock()
	ls.fetcher.vaultSlug = slug
	ls.fetcher.mu.Unlock()
	ls.InvalidateTreeCache()
	writeLocalJSON(w, http.StatusOK, map[string]any{"vault": slug})
}

func (m *Manager) apiMount(w http.ResponseWriter, r *http.Request) {
	var req struct {
		MountPoint string `json:"mount_point"`
		Driver     string `json:"driver"`
		Mode       string `json:"mode"` // decrypted | raw
		ReadOnly   bool   `json:"read_only"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)

	h, err := m.MountLocal(req.MountPoint, req.Driver, req.Mode, req.ReadOnly)
	if err != nil {
		if errors.Is(err, ErrWinFspNotInstalled) {
			writeLocalJSON(w, http.StatusPreconditionRequired, map[string]any{
				"error":  err.Error(),
				"code":   "winfsp_not_installed",
				"winfsp": DetectWinFsp(),
			})
			return
		}
		code := http.StatusBadRequest
		if strings.Contains(err.Error(), "请先登录") {
			code = http.StatusUnauthorized
		} else if strings.Contains(err.Error(), "已挂载") || strings.Contains(err.Error(), "正在进行中") {
			code = http.StatusConflict
		}
		writeLocalError(w, code, err.Error())
		return
	}
	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode != "raw" {
		mode = "decrypted"
	}
	writeLocalJSON(w, http.StatusOK, map[string]any{
		"mounted":     true,
		"driver":      h.Driver,
		"mount_point": h.MountPoint,
		"webdav_url":  h.WebDAVURL,
		"mode":        mode,
	})
}

func (m *Manager) apiUnmount(w http.ResponseWriter, _ *http.Request) {
	if err := m.UnmountLocal(); err != nil {
		writeLocalError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeLocalJSON(w, http.StatusOK, map[string]any{"mounted": false})
}

func (m *Manager) apiInstallWinFsp(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Confirm bool `json:"confirm"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || !req.Confirm {
		writeLocalError(w, http.StatusBadRequest, "必须显式确认 (confirm: true) 才允许下载并安装 WinFsp")
		return
	}
	st, err := InstallWinFsp(r.Context())
	if err != nil {
		writeLocalJSON(w, http.StatusInternalServerError, map[string]any{
			"error":  err.Error(),
			"winfsp": st,
		})
		return
	}
	writeLocalJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"winfsp": st,
	})
}

func (m *Manager) apiPurgeCache(w http.ResponseWriter, r *http.Request) {
	ls := m.LocalServer()
	if ls == nil {
		writeLocalError(w, http.StatusUnauthorized, "not logged in")
		return
	}
	var req struct {
		Target string `json:"target"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	if req.Target == "" {
		req.Target = "all"
	}
	ls.cache.Purge(req.Target)
	ls.InvalidateTreeCache()
	writeLocalJSON(w, http.StatusOK, map[string]any{"purged": req.Target, "cache": ls.cache.Stats()})
}

func (m *Manager) apiTree(w http.ResponseWriter, r *http.Request) {
	ls := m.LocalServer()
	if ls == nil {
		writeLocalError(w, http.StatusUnauthorized, "not logged in")
		return
	}
	p := r.URL.Query().Get("path")
	if p == "" {
		p = "/"
	}
	if r.URL.Query().Get("refresh") == "1" {
		ls.InvalidateTreeCache()
	}
	wfs := &localWebDAVFS{srv: ls}
	entries, err := wfs.listDirCached(r.Context(), p)
	if err != nil {
		code := http.StatusBadGateway
		if errors.Is(err, os.ErrNotExist) {
			code = http.StatusNotFound
		}
		writeLocalError(w, code, err.Error())
		return
	}
	if entries == nil {
		entries = []TreeNode{}
	}
	writeLocalJSON(w, http.StatusOK, map[string]any{
		"vault":   ls.VaultSlug(),
		"path":    p,
		"entries": entries,
	})
}

func (m *Manager) apiFileGet(w http.ResponseWriter, r *http.Request) {
	ls := m.LocalServer()
	if ls == nil {
		writeLocalError(w, http.StatusUnauthorized, "not logged in")
		return
	}
	vault := strings.TrimSpace(r.URL.Query().Get("vault"))
	if vault == "" {
		ls.mu.RLock()
		vault = ls.vaultSlug
		ls.mu.RUnlock()
	}
	normPath, err := protocol.NormalizePath(r.URL.Query().Get("path"))
	if err != nil || normPath == "/" {
		writeLocalError(w, http.StatusBadRequest, "valid file path is required")
		return
	}
	rawMode := r.URL.Query().Get("raw") == "1" || strings.EqualFold(r.URL.Query().Get("raw"), "true")
	forceDownload := r.URL.Query().Get("download") == "1" || strings.EqualFold(r.URL.Query().Get("download"), "true")

	parentPath, baseName := protocol.SplitPath(normPath)
	entries, err := ls.api.ListTree(r.Context(), vault, parentPath, false)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeLocalError(w, http.StatusNotFound, "file not found")
			return
		}
		writeLocalError(w, http.StatusBadGateway, err.Error())
		return
	}
	var node *TreeNode
	for i := range entries {
		if entries[i].Path == normPath {
			cp := entries[i]
			node = &cp
			break
		}
	}
	if node == nil || node.IsDir {
		writeLocalError(w, http.StatusNotFound, "file not found")
		return
	}

	w.Header().Set("X-Content-Type-Options", "nosniff")
	if rawMode {
		rawBytes, err := ls.loadManifestForVault(r.Context(), vault, node)
		if err != nil {
			writeLocalError(w, http.StatusBadGateway, err.Error())
			return
		}
		dlName := node.AranName
		if dlName == "" {
			dlName = baseName + ".Aran"
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		if forceDownload {
			w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": dlName}))
		}
		http.ServeContent(w, r, dlName, node.UpdatedAt, bytes.NewReader(rawBytes))
		return
	}

	reader, err := ls.openDecryptedReaderForVault(r.Context(), vault, node)
	if err != nil {
		writeLocalError(w, http.StatusBadGateway, err.Error())
		return
	}
	defer reader.Close()

	ct := strings.TrimSpace(node.ContentType)
	if ct == "" {
		if ext := path.Ext(node.Name); ext != "" {
			ct = mime.TypeByExtension(ext)
		}
		if ct == "" {
			ct = "application/octet-stream"
		}
	}
	w.Header().Set("Content-Type", ct)
	if forceDownload || isActiveBrowserContent(node.Name, ct) {
		w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
		w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": node.Name}))
	}
	http.ServeContent(w, r, node.Name, node.UpdatedAt, &loggingReadSeeker{
		rs:   reader,
		path: node.Path,
	})
}

type loggingReadSeeker struct {
	rs   io.ReadSeeker
	path string
}

func (l *loggingReadSeeker) Read(p []byte) (int, error) {
	n, err := l.rs.Read(p)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, context.Canceled) {
		log.Printf("[aran-client] web download stream read failed for %s: %v", l.path, err)
		Debugf("http", "download stream read failed for %s: %v", l.path, err)
	}
	return n, err
}

func (l *loggingReadSeeker) Seek(offset int64, whence int) (int64, error) {
	return l.rs.Seek(offset, whence)
}

func (m *Manager) apiFilePut(w http.ResponseWriter, r *http.Request) {
	ls := m.LocalServer()
	if ls == nil {
		writeLocalError(w, http.StatusUnauthorized, "not logged in")
		return
	}
	if !ls.AllowWrite() {
		writeLocalError(w, http.StatusForbidden, "当前配置已禁用本地写入 (allow_write=false)")
		return
	}
	vault := strings.TrimSpace(r.URL.Query().Get("vault"))
	if vault == "" {
		ls.mu.RLock()
		vault = ls.vaultSlug
		ls.mu.RUnlock()
	}
	rawMode := r.URL.Query().Get("raw") == "1" || strings.EqualFold(r.URL.Query().Get("raw"), "true")
	normPath, err := protocol.NormalizePath(r.URL.Query().Get("path"))
	if err != nil || normPath == "/" {
		writeLocalError(w, http.StatusBadRequest, "valid file path is required")
		return
	}
	methodOverride := strings.TrimSpace(r.URL.Query().Get("method"))
	if !rawMode && methodOverride != "" {
		normMethod, mErr := ValidateCipherMethod(methodOverride)
		if mErr != nil {
			writeLocalError(w, http.StatusBadRequest, mErr.Error())
			return
		}
		methodOverride = normMethod
	}
	kemAlg := strings.TrimSpace(r.URL.Query().Get("kem"))
	if !rawMode && kemAlg != "" && !strings.EqualFold(kemAlg, "ml-kem-768") && !strings.EqualFold(kemAlg, "ml-kem-1024") {
		writeLocalError(w, http.StatusBadRequest, "unsupported kem parameter (expected ml-kem-768 or ml-kem-1024)")
		return
	}
	kemPubHdr := strings.TrimSpace(r.Header.Get("X-Aran-Kem-Public-Key"))
	pwHdr := r.Header.Get("X-Aran-Password")
	if !rawMode && kemPubHdr != "" && pwHdr != "" {
		writeLocalError(w, http.StatusBadRequest, "X-Aran-Kem-Public-Key and X-Aran-Password are mutually exclusive")
		return
	}
	logical := normPath
	if rawMode {
		if stripped, ok := protocol.StripAranSuffix(normPath); ok {
			logical = stripped
		}
	}

	if rawMode && r.ContentLength > int64(maxManifestBytes) {
		writeLocalError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("raw .Aran manifest exceeds maximum size of %d bytes", maxManifestBytes))
		return
	}

	tmp, err := os.CreateTemp("", "aran-ui-put-*")
	if err != nil {
		writeLocalError(w, http.StatusInternalServerError, err.Error())
		return
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	defer tmp.Close()

	var copySrc io.Reader = r.Body
	if rawMode {
		copySrc = io.LimitReader(r.Body, int64(maxManifestBytes)+1)
	}
	n, copyErr := io.Copy(tmp, copySrc)
	if copyErr != nil {
		writeLocalError(w, http.StatusBadRequest, "upload stream interrupted: "+copyErr.Error())
		return
	}
	if rawMode && n > int64(maxManifestBytes) {
		writeLocalError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("raw .Aran manifest exceeds maximum size of %d bytes", maxManifestBytes))
		return
	}
	if r.Context().Err() != nil {
		writeLocalError(w, http.StatusRequestTimeout, "upload cancelled")
		return
	}
	if r.ContentLength >= 0 && n != r.ContentLength {
		writeLocalError(w, http.StatusBadRequest, "incomplete upload body")
		return
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		writeLocalError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := ls.commitFileToVaultWithOpts(r.Context(), vault, logical, rawMode, tmp, CommitOptions{
		Method:       methodOverride,
		KEM:          kemAlg,
		KEMPublicKey: kemPubHdr,
		Password:     pwHdr,
	}); err != nil {
		writeLocalError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeLocalJSON(w, http.StatusCreated, map[string]any{"ok": true, "vault": vault, "path": logical})
}

func (m *Manager) apiMkdir(w http.ResponseWriter, r *http.Request) {
	ls := m.LocalServer()
	if ls == nil {
		writeLocalError(w, http.StatusUnauthorized, "not logged in")
		return
	}
	if !ls.AllowWrite() {
		writeLocalError(w, http.StatusForbidden, "当前配置已禁用本地写入 (allow_write=false)")
		return
	}
	var req struct {
		Path string `json:"path"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil || strings.TrimSpace(req.Path) == "" {
		writeLocalError(w, http.StatusBadRequest, "path is required")
		return
	}
	normPath, err := protocol.NormalizePath(req.Path)
	if err != nil || normPath == "/" {
		writeLocalError(w, http.StatusBadRequest, "valid path is required")
		return
	}
	if err := ls.api.Mkdir(r.Context(), ls.VaultSlug(), normPath); err != nil {
		writeLocalError(w, http.StatusBadRequest, err.Error())
		return
	}
	ls.InvalidateTreeCache()
	writeLocalJSON(w, http.StatusCreated, map[string]any{"ok": true})
}

func (m *Manager) apiMove(w http.ResponseWriter, r *http.Request) {
	ls := m.LocalServer()
	if ls == nil {
		writeLocalError(w, http.StatusUnauthorized, "not logged in")
		return
	}
	if !ls.AllowWrite() {
		writeLocalError(w, http.StatusForbidden, "当前配置已禁用本地写入 (allow_write=false)")
		return
	}
	var req struct {
		Src string `json:"src"`
		Dst string `json:"dst"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil || strings.TrimSpace(req.Src) == "" || strings.TrimSpace(req.Dst) == "" {
		writeLocalError(w, http.StatusBadRequest, "src and dst are required")
		return
	}
	normSrc, err := protocol.NormalizePath(req.Src)
	if err != nil || normSrc == "/" {
		writeLocalError(w, http.StatusBadRequest, "valid src path is required")
		return
	}
	normDst, err := protocol.NormalizePath(req.Dst)
	if err != nil || normDst == "/" {
		writeLocalError(w, http.StatusBadRequest, "valid dst path is required")
		return
	}
	if err := ls.api.MoveNode(r.Context(), ls.VaultSlug(), normSrc, normDst, false); err != nil {
		writeLocalError(w, http.StatusBadRequest, err.Error())
		return
	}
	ls.InvalidateTreeCache()
	writeLocalJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (m *Manager) apiDelete(w http.ResponseWriter, r *http.Request) {
	ls := m.LocalServer()
	if ls == nil {
		writeLocalError(w, http.StatusUnauthorized, "not logged in")
		return
	}
	if !ls.AllowWrite() {
		writeLocalError(w, http.StatusForbidden, "当前配置已禁用本地写入 (allow_write=false)")
		return
	}
	normPath, err := protocol.NormalizePath(r.URL.Query().Get("path"))
	if err != nil || normPath == "/" {
		writeLocalError(w, http.StatusBadRequest, "valid path is required")
		return
	}
	if err := ls.api.DeleteNode(r.Context(), ls.VaultSlug(), normPath, true); err != nil {
		writeLocalError(w, http.StatusBadRequest, err.Error())
		return
	}
	ls.InvalidateTreeCache()
	writeLocalJSON(w, http.StatusOK, map[string]any{"deleted": normPath})
}

// WarmStatus returns a snapshot of the current or most recent background warm-up job (or nil if none).
func (m *Manager) WarmStatus() *WarmJobStatus {
	m.warmMu.RLock()
	defer m.warmMu.RUnlock()
	if m.warmState == nil {
		return nil
	}
	cp := *m.warmState
	if m.warmState.FinishedAt != nil {
		f := *m.warmState.FinishedAt
		cp.FinishedAt = &f
	}
	if m.warmState.Result != nil {
		rCopy := *m.warmState.Result
		if len(m.warmState.Result.Errors) > 0 {
			rCopy.Errors = append([]string(nil), m.warmState.Result.Errors...)
		}
		cp.Result = &rCopy
	}
	return &cp
}

func (m *Manager) cancelWarmJob(clearState bool) bool {
	m.warmMu.Lock()
	wasActive := m.warmActive
	cancel := m.warmCancel
	m.warmCancel = nil
	if clearState {
		m.warmActive = false
		m.warmState = nil
	}
	m.warmMu.Unlock()
	if cancel != nil {
		cancel()
	}
	return wasActive
}

func (m *Manager) apiWarmStatus(w http.ResponseWriter, _ *http.Request) {
	st := m.WarmStatus()
	if st == nil {
		writeLocalJSON(w, http.StatusOK, WarmJobStatus{Running: false})
		return
	}
	writeLocalJSON(w, http.StatusOK, st)
}

func (m *Manager) apiWarmStart(w http.ResponseWriter, r *http.Request) {
	ls := m.LocalServer()
	if ls == nil {
		writeLocalError(w, http.StatusUnauthorized, "not logged in")
		return
	}

	var req struct {
		Vault       string `json:"vault"`
		Path        string `json:"path"`
		Recursive   *bool  `json:"recursive"`
		Mode        string `json:"mode"`
		Concurrency int    `json:"concurrency"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		writeLocalError(w, http.StatusBadRequest, "invalid JSON request body: "+err.Error())
		return
	}
	mode, err := NormalizeWarmMode(req.Mode)
	if err != nil {
		writeLocalError(w, http.StatusBadRequest, err.Error())
		return
	}
	normPath, err := protocol.NormalizePath(req.Path)
	if err != nil {
		writeLocalError(w, http.StatusBadRequest, "invalid path: "+err.Error())
		return
	}
	vault := strings.TrimSpace(req.Vault)
	if vault == "" {
		ls.mu.RLock()
		vault = ls.vaultSlug
		ls.mu.RUnlock()
	}
	recursive := true
	if req.Recursive != nil {
		recursive = *req.Recursive
	}

	ctx, cancel := context.WithCancel(context.Background())
	now := time.Now()
	jobID := fmt.Sprintf("warm-%d", now.UnixNano())

	m.warmMu.Lock()
	if m.warmActive {
		m.warmMu.Unlock()
		cancel()
		writeLocalError(w, http.StatusConflict, "已有预热任务正在运行，请等待完成或先取消")
		return
	}
	m.warmActive = true
	m.warmCancel = cancel
	m.warmState = &WarmJobStatus{
		ID:        jobID,
		Running:   true,
		Vault:     vault,
		Target:    normPath,
		Mode:      mode,
		Recursive: recursive,
		StartedAt: now,
		Progress: WarmProgress{
			Phase:  "scanning",
			Target: normPath,
			Vault:  vault,
			Mode:   mode,
		},
	}
	initial := *m.warmState
	m.warmMu.Unlock()

	go func() {
		defer cancel()
		res, warmErr := WarmVaultWithServer(ctx, ls, WarmVaultOptions{
			Vault:       vault,
			Path:        normPath,
			Recursive:   recursive,
			Mode:        mode,
			Concurrency: req.Concurrency,
			OnProgress: func(p WarmProgress) {
				m.warmMu.Lock()
				if m.warmState != nil && m.warmState.ID == jobID {
					m.warmState.Progress = p
				}
				m.warmMu.Unlock()
			},
		})

		fin := time.Now()
		m.warmMu.Lock()
		defer m.warmMu.Unlock()
		if m.warmState == nil || m.warmState.ID != jobID {
			return
		}
		m.warmActive = false
		m.warmCancel = nil
		m.warmState.Running = false
		m.warmState.FinishedAt = &fin
		m.warmState.Result = res
		if res != nil {
			m.warmState.Target = res.Target
			m.warmState.Progress = WarmProgress{
				Phase:         "done",
				Target:        res.Target,
				Vault:         res.Vault,
				Mode:          res.Mode,
				DirsScanned:   res.DirsScanned,
				FilesTotal:    res.FilesTotal,
				FilesFailed:   res.FilesFailed,
				BlocksTotal:   res.UniqueBlocks,
				BlocksDone:    res.BlocksCached + res.BlocksFetched + res.BlocksFailed,
				BlocksCached:  res.BlocksCached,
				BlocksFetched: res.BlocksFetched,
				BlocksHeaded:  res.BlocksHeaded,
				BlocksFailed:  res.BlocksFailed,
				BytesCached:   res.BytesCached,
				BytesFetched:  res.BytesFetched,
				ElapsedMs:     res.DurationMs,
			}
			if res.Mode == WarmModeCDN {
				m.warmState.Progress.BlocksDone = res.BlocksHeaded + res.BlocksFailed
			}
			if m.warmState.Progress.BlocksDone > res.UniqueBlocks {
				m.warmState.Progress.BlocksDone = res.UniqueBlocks
			}
		}
		if warmErr != nil {
			m.warmState.Error = warmErr.Error()
			m.warmState.Progress.LastError = warmErr.Error()
			if errors.Is(warmErr, context.Canceled) {
				m.warmState.Progress.Phase = "cancelled"
			} else {
				m.warmState.Progress.Phase = "failed"
			}
		} else if res != nil && (res.BlocksFailed > 0 || res.FilesFailed > 0) {
			msg := fmt.Sprintf("预热完成但有部分失败（%d 个文件错误，%d 个块失败）", res.FilesFailed, res.BlocksFailed)
			m.warmState.Error = msg
			m.warmState.Progress.LastError = msg
			m.warmState.Progress.Phase = "failed"
		} else {
			m.warmState.Progress.Phase = "done"
		}
	}()

	writeLocalJSON(w, http.StatusAccepted, initial)
}

func (m *Manager) apiWarmCancel(w http.ResponseWriter, _ *http.Request) {
	cancelled := m.cancelWarmJob(false)
	writeLocalJSON(w, http.StatusOK, map[string]any{"ok": true, "cancelled": cancelled})
}

// CompactStatus returns a snapshot of the current or most recent background compaction job (or nil if none).
func (m *Manager) CompactStatus() *CompactJobStatus {
	m.compactMu.RLock()
	defer m.compactMu.RUnlock()
	if m.compactState == nil {
		return nil
	}
	cp := *m.compactState
	if m.compactState.FinishedAt != nil {
		f := *m.compactState.FinishedAt
		cp.FinishedAt = &f
	}
	if m.compactState.Result != nil {
		rCopy := *m.compactState.Result
		if len(m.compactState.Result.Errors) > 0 {
			rCopy.Errors = append([]string(nil), m.compactState.Result.Errors...)
		}
		cp.Result = &rCopy
	}
	return &cp
}

func (m *Manager) cancelCompactJob(clearState bool) bool {
	m.compactMu.Lock()
	wasActive := m.compactActive
	cancel := m.compactCancel
	m.compactCancel = nil
	if clearState {
		m.compactActive = false
		m.compactState = nil
	}
	m.compactMu.Unlock()
	if cancel != nil {
		cancel()
	}
	return wasActive
}

func (m *Manager) apiCompactStatus(w http.ResponseWriter, _ *http.Request) {
	st := m.CompactStatus()
	if st == nil {
		writeLocalJSON(w, http.StatusOK, CompactJobStatus{Running: false})
		return
	}
	writeLocalJSON(w, http.StatusOK, st)
}

func (m *Manager) apiCompactStart(w http.ResponseWriter, r *http.Request) {
	ls := m.LocalServer()
	if ls == nil {
		writeLocalError(w, http.StatusUnauthorized, "not logged in")
		return
	}

	var req struct {
		Vault       string  `json:"vault"`
		Path        string  `json:"path"`
		Recursive   *bool   `json:"recursive"`
		Strategy    string  `json:"strategy"`
		Threshold   float64 `json:"threshold"`
		DryRun      bool    `json:"dry_run"`
		Concurrency int     `json:"concurrency"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		writeLocalError(w, http.StatusBadRequest, "invalid JSON request body: "+err.Error())
		return
	}

	ls.mu.RLock()
	allowWrite := ls.allowWrite
	defaultVault := ls.vaultSlug
	ls.mu.RUnlock()
	if !req.DryRun && !allowWrite {
		writeLocalError(w, http.StatusForbidden, "writes are disabled by policy (allow_write=false); use dry_run=true to preview")
		return
	}

	strat, err := aran.NormalizePackStrategy(req.Strategy)
	if err != nil {
		writeLocalError(w, http.StatusBadRequest, err.Error())
		return
	}
	normPath, err := protocol.NormalizePath(req.Path)
	if err != nil {
		writeLocalError(w, http.StatusBadRequest, "invalid path: "+err.Error())
		return
	}
	vault := strings.TrimSpace(req.Vault)
	if vault == "" {
		vault = defaultVault
	}
	if vault == "" {
		vault = "default"
	}
	recursive := true
	if req.Recursive != nil {
		recursive = *req.Recursive
	}
	threshold := req.Threshold
	if threshold <= 0 || threshold > 1 {
		threshold = defaultCompactThreshold
	}

	ctx, cancel := context.WithCancel(context.Background())
	now := time.Now()
	jobID := fmt.Sprintf("compact-%d", now.UnixNano())

	m.compactMu.Lock()
	if m.compactActive {
		m.compactMu.Unlock()
		cancel()
		writeLocalError(w, http.StatusConflict, "已有碎片整理任务正在运行，请等待完成或先取消")
		return
	}
	m.compactActive = true
	m.compactCancel = cancel
	m.compactState = &CompactJobStatus{
		ID:        jobID,
		Running:   true,
		Vault:     vault,
		Target:    normPath,
		Strategy:  strat,
		DryRun:    req.DryRun,
		Recursive: recursive,
		StartedAt: now,
		Progress: CompactProgress{
			Phase:    "scanning",
			Target:   normPath,
			Vault:    vault,
			Strategy: strat,
			DryRun:   req.DryRun,
		},
	}
	initial := *m.compactState
	m.compactMu.Unlock()

	go func() {
		defer cancel()
		res, cErr := CompactVaultWithServer(ctx, ls, CompactOptions{
			Vault:       vault,
			Target:      normPath,
			Recursive:   recursive,
			Strategy:    strat,
			Threshold:   threshold,
			DryRun:      req.DryRun,
			Concurrency: req.Concurrency,
			OnProgress: func(p CompactProgress) {
				m.compactMu.Lock()
				if m.compactState != nil && m.compactState.ID == jobID {
					m.compactState.Progress = p
				}
				m.compactMu.Unlock()
			},
		})

		fin := time.Now()
		m.compactMu.Lock()
		defer m.compactMu.Unlock()
		if m.compactState == nil || m.compactState.ID != jobID {
			return
		}
		m.compactActive = false
		m.compactCancel = nil
		m.compactState.Running = false
		m.compactState.FinishedAt = &fin
		m.compactState.Result = res
		if res != nil {
			m.compactState.Target = res.Target
			m.compactState.Progress = CompactProgress{
				Phase:          "done",
				Target:         res.Target,
				Vault:          res.Vault,
				Strategy:       res.Strategy,
				DryRun:         res.DryRun,
				FilesScanned:   res.FilesScanned,
				FilesEligible:  res.FilesEligible,
				FilesCompacted: res.FilesCompacted,
				FilesSkipped:   res.FilesSkipped,
				FilesFailed:    res.FilesFailed,
				OldBlocks:      res.OldBlocksReplaced,
				NewBlocks:      res.NewPackBlocks,
				BlocksSaved:    res.BlocksSaved,
				BytesSavedEst:  res.BytesSavedEst,
				ElapsedMs:      res.DurationMs,
			}
		}
		if cErr != nil {
			m.compactState.Error = cErr.Error()
			m.compactState.Progress.LastError = cErr.Error()
			if errors.Is(cErr, context.Canceled) {
				m.compactState.Progress.Phase = "cancelled"
			} else {
				m.compactState.Progress.Phase = "failed"
			}
		} else if res != nil && res.FilesFailed > 0 {
			msg := fmt.Sprintf("整理完成但有部分失败（%d 个文件错误）", res.FilesFailed)
			m.compactState.Error = msg
			m.compactState.Progress.LastError = msg
			m.compactState.Progress.Phase = "failed"
		} else {
			m.compactState.Progress.Phase = "done"
		}
	}()

	writeLocalJSON(w, http.StatusAccepted, initial)
}

func (m *Manager) apiCompactCancel(w http.ResponseWriter, _ *http.Request) {
	cancelled := m.cancelCompactJob(false)
	writeLocalJSON(w, http.StatusOK, map[string]any{"ok": true, "cancelled": cancelled})
}

func (m *Manager) apiBestEffortGet(w http.ResponseWriter, _ *http.Request) {
	ls := m.LocalServer()
	if ls == nil {
		writeLocalError(w, http.StatusUnauthorized, "not logged in")
		return
	}
	writeLocalJSON(w, http.StatusOK, ls.BestEffortStatus())
}

func (m *Manager) apiBestEffortPut(w http.ResponseWriter, r *http.Request) {
	ls := m.LocalServer()
	if ls == nil {
		writeLocalError(w, http.StatusUnauthorized, "not logged in")
		return
	}
	var req BestEffortCacheConfig
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeLocalError(w, http.StatusBadRequest, "invalid json")
		return
	}
	if req.Strategy != "" {
		if _, err := NormalizeBestEffortStrategy(req.Strategy); err != nil {
			writeLocalError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	if err := ls.UpdateBestEffortConfig(req); err != nil {
		writeLocalError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeLocalJSON(w, http.StatusOK, ls.BestEffortStatus())
}

func (m *Manager) apiBestEffortFill(w http.ResponseWriter, r *http.Request) {
	ls := m.LocalServer()
	if ls == nil {
		writeLocalError(w, http.StatusUnauthorized, "not logged in")
		return
	}
	var override *BestEffortCacheConfig
	if r.Body != nil {
		raw, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if len(bytes.TrimSpace(raw)) > 0 {
			cur := ls.BestEffortStatus().Config
			var patch struct {
				TargetPercent *float64 `json:"target_percent"`
				Strategy      *string  `json:"strategy"`
				HeadBlocks    *int     `json:"head_blocks"`
				Concurrency   *int     `json:"concurrency"`
			}
			if err := json.Unmarshal(raw, &patch); err != nil {
				writeLocalError(w, http.StatusBadRequest, "invalid json")
				return
			}
			if patch.TargetPercent != nil {
				cur.TargetPercent = *patch.TargetPercent
			}
			if patch.Strategy != nil {
				if _, err := NormalizeBestEffortStrategy(*patch.Strategy); err != nil {
					writeLocalError(w, http.StatusBadRequest, err.Error())
					return
				}
				cur.Strategy = *patch.Strategy
			}
			if patch.HeadBlocks != nil {
				cur.HeadBlocks = *patch.HeadBlocks
			}
			if patch.Concurrency != nil {
				cur.Concurrency = *patch.Concurrency
			}
			override = &cur
		}
	}
	st, err := ls.TriggerBestEffortFill(override)
	if err != nil {
		writeLocalError(w, http.StatusConflict, err.Error())
		return
	}
	writeLocalJSON(w, http.StatusAccepted, st)
}

func (m *Manager) apiBestEffortCancel(w http.ResponseWriter, _ *http.Request) {
	ls := m.LocalServer()
	if ls == nil {
		writeLocalError(w, http.StatusUnauthorized, "not logged in")
		return
	}
	cancelled := ls.CancelBestEffortFill()
	writeLocalJSON(w, http.StatusOK, map[string]any{"ok": true, "cancelled": cancelled})
}

func (m *Manager) apiAutonomyGet(w http.ResponseWriter, _ *http.Request) {
	ls := m.LocalServer()
	if ls == nil {
		writeLocalError(w, http.StatusUnauthorized, "not logged in")
		return
	}
	writeLocalJSON(w, http.StatusOK, ls.AutonomyStatus())
}

func (m *Manager) apiAutonomyPut(w http.ResponseWriter, r *http.Request) {
	ls := m.LocalServer()
	if ls == nil {
		writeLocalError(w, http.StatusUnauthorized, "not logged in")
		return
	}
	var req struct {
		Enabled             *bool     `json:"enabled"`
		DomainAccel         *bool     `json:"domain_accel"`
		DomainCollab        *bool     `json:"domain_collab"`
		CollabAsyncUpload   *bool     `json:"collab_async_upload"`
		IdentityMode        *string   `json:"identity_mode"`
		RegionID            *string   `json:"region_id"`
		Secret              *string   `json:"secret"`
		ClearSecret         bool      `json:"clear_secret"`
		Replicas            *int      `json:"replicas"`
		StrictReplicas      *bool     `json:"strict_replicas"`
		ListenAddr          *string   `json:"listen_addr"`
		BeaconPort          *int      `json:"beacon_port"`
		StaticPeers         *[]string `json:"static_peers"`
		StoreDir            *string   `json:"store_dir"`
		AllowRemoteFallback *bool     `json:"allow_remote_fallback"`
		HealIntervalSecs    *int      `json:"heal_interval_secs"`
		GenerateRegionID    bool      `json:"generate_region_id"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeLocalError(w, http.StatusBadRequest, "invalid json")
		return
	}
	// Preserve existing fields (such as custom store_dir, heal_interval_secs, secret) when omitted by the caller.
	cfg := ls.EffectiveAutonomyConfig()
	if req.Enabled != nil {
		cfg.Enabled = *req.Enabled
	}
	if req.DomainAccel != nil {
		cfg.DomainAccel = BoolPtr(*req.DomainAccel)
	}
	if req.DomainCollab != nil {
		cfg.DomainCollab = BoolPtr(*req.DomainCollab)
	}
	if req.CollabAsyncUpload != nil {
		cfg.CollabAsyncUpload = *req.CollabAsyncUpload
	}
	if req.IdentityMode != nil {
		cfg.IdentityMode = *req.IdentityMode
	}
	if req.RegionID != nil {
		cfg.RegionID = *req.RegionID
	}
	if req.ClearSecret {
		cfg.Secret = ""
	} else if req.Secret != nil && strings.TrimSpace(*req.Secret) != "" {
		cfg.Secret = strings.TrimSpace(*req.Secret)
	}
	if req.Replicas != nil {
		cfg.Replicas = *req.Replicas
	}
	if req.StrictReplicas != nil {
		cfg.StrictReplicas = *req.StrictReplicas
	}
	if req.ListenAddr != nil {
		cfg.ListenAddr = *req.ListenAddr
	}
	if req.BeaconPort != nil {
		cfg.BeaconPort = *req.BeaconPort
	}
	if req.StaticPeers != nil {
		cfg.StaticPeers = append([]string(nil), (*req.StaticPeers)...)
	}
	if req.StoreDir != nil {
		cfg.StoreDir = strings.TrimSpace(*req.StoreDir)
	}
	if req.AllowRemoteFallback != nil {
		cfg.AllowRemoteFallback = *req.AllowRemoteFallback
	}
	if req.HealIntervalSecs != nil {
		cfg.HealIntervalSecs = *req.HealIntervalSecs
	}
	if req.GenerateRegionID {
		cfg.IdentityMode = AutonomyIdentityRegionID
		cfg.RegionID = GenerateRandomRegionID()
	}
	if err := ls.UpdateAutonomyConfig(cfg); err != nil {
		writeLocalError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeLocalJSON(w, http.StatusOK, ls.AutonomyStatus())
}

func (m *Manager) apiAutonomyHeal(w http.ResponseWriter, r *http.Request) {
	ls := m.LocalServer()
	if ls == nil {
		writeLocalError(w, http.StatusUnauthorized, "not logged in")
		return
	}
	repaired, remaining, err := ls.HealAutonomyNow(r.Context())
	if err != nil {
		writeLocalError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeLocalJSON(w, http.StatusOK, map[string]any{
		"ok":                      true,
		"repaired":                repaired,
		"under_replicated_blocks": remaining,
		"status":                  ls.AutonomyStatus(),
	})
}

func (m *Manager) apiDebugGet(w http.ResponseWriter, _ *http.Request) {
	writeLocalJSON(w, http.StatusOK, CurrentDiagnosticsStatus())
}

func (m *Manager) apiDebugPut(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled           *bool    `json:"enabled"`
		LogFile           *string  `json:"log_file"`
		ClearLogFile      bool     `json:"clear_log_file"`
		SentryEnabled     *bool    `json:"sentry_enabled"`
		SentryDSN         *string  `json:"sentry_dsn"`
		ClearSentryDSN    bool     `json:"clear_sentry_dsn"`
		SentryEnvironment *string  `json:"sentry_environment"`
		SentrySampleRate  *float64 `json:"sentry_sample_rate"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeLocalError(w, http.StatusBadRequest, "invalid json")
		return
	}
	cfg := CurrentDebugConfig()
	if req.Enabled != nil {
		cfg.Enabled = *req.Enabled
	}
	if req.ClearLogFile {
		cfg.LogFile = ""
	} else if req.LogFile != nil {
		rawLF := strings.TrimSpace(*req.LogFile)
		if rawLF == "" {
			cfg.LogFile = ""
		} else {
			safeLF, lfErr := validateManagedLogFile(m.profilePath, rawLF)
			if lfErr != nil {
				writeLocalError(w, http.StatusBadRequest, lfErr.Error())
				return
			}
			cfg.LogFile = safeLF
		}
	}
	if req.SentryEnabled != nil {
		cfg.SentryEnabled = *req.SentryEnabled
	}
	if req.ClearSentryDSN {
		cfg.SentryDSN = ""
	} else if req.SentryDSN != nil && strings.TrimSpace(*req.SentryDSN) != "" {
		dsn := strings.TrimSpace(*req.SentryDSN)
		if dsnErr := ValidateSentryDSN(dsn); dsnErr != nil {
			writeLocalError(w, http.StatusBadRequest, dsnErr.Error())
			return
		}
		cfg.SentryDSN = dsn
	}
	if req.SentryEnvironment != nil && strings.TrimSpace(*req.SentryEnvironment) != "" {
		cfg.SentryEnvironment = strings.TrimSpace(*req.SentryEnvironment)
	}
	if req.SentrySampleRate != nil {
		if *req.SentrySampleRate <= 0 || *req.SentrySampleRate > 1 {
			writeLocalError(w, http.StatusBadRequest, "sentry_sample_rate 必须在 (0, 1] 范围内")
			return
		}
		cfg.SentrySampleRate = *req.SentrySampleRate
	}
	cfg.Normalize()

	cfgPath, saveErr := SaveDebugConfig(m.profilePath, cfg)
	if saveErr != nil {
		writeLocalError(w, http.StatusInternalServerError, fmt.Sprintf("保存调试配置失败: %v", saveErr))
		return
	}
	if initErr := InitDiagnostics(cfg, "", cfgPath); initErr != nil {
		writeLocalError(w, http.StatusBadRequest, initErr.Error())
		return
	}
	writeLocalJSON(w, http.StatusOK, CurrentDiagnosticsStatus())
}

func (m *Manager) apiDebugTest(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Message string `json:"message"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req)
	msg := strings.TrimSpace(req.Message)
	if msg == "" {
		msg = "aran-cli diagnostics test event"
	}
	debugLogged := IsDebugEnabled()
	if debugLogged {
		Debugf("diagnostics", "test event: %s", msg)
	}
	eventID := ""
	flushed := true
	if IsSentryActive() {
		eventID = CaptureMessage("info", "diagnostics", msg, map[string]string{"source": "web_ui"})
		flushed = FlushDiagnostics(2 * time.Second)
	}
	writeLocalJSON(w, http.StatusOK, map[string]any{
		"ok":           true,
		"debug_logged": debugLogged,
		"sentry_sent":  eventID != "",
		"event_id":     eventID,
		"flushed":      flushed,
		"status":       CurrentDiagnosticsStatus(),
	})
}

func writeLocalJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeLocalError(w http.ResponseWriter, code int, msg string) {
	writeLocalJSON(w, code, map[string]any{"error": msg})
}

// validateManagedLogFile restricts Web API log_file configuration to files inside
// the managed logs directory adjacent to profile.json, blocking arbitrary file append/symlink attacks.
func validateManagedLogFile(profilePath, raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	if strings.ContainsRune(raw, 0) {
		return "", errors.New("log_file contains invalid NUL byte")
	}
	pPath := strings.TrimSpace(profilePath)
	if pPath == "" {
		if defP, dErr := DefaultProfilePath(); dErr == nil {
			pPath = defP
		}
	}
	logsRoot, err := filepath.Abs(filepath.Join(filepath.Dir(pPath), "logs"))
	if err != nil {
		return "", fmt.Errorf("resolve logs root: %w", err)
	}
	var candidate string
	if filepath.IsAbs(raw) {
		candidate = filepath.Clean(raw)
	} else {
		candidate = filepath.Clean(filepath.Join(logsRoot, raw))
	}
	rel, err := filepath.Rel(logsRoot, candidate)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", fmt.Errorf("log_file via HTTP API must reside inside %s (use CLI --debug-log-file for custom paths)", logsRoot)
	}
	// Resolve symlinks on logsRoot and the nearest existing ancestor of candidate
	// so a symlinked subdirectory inside logs/ cannot escape logsRoot.
	resolvedRoot := logsRoot
	if evalRoot, rErr := filepath.EvalSymlinks(logsRoot); rErr == nil {
		resolvedRoot = evalRoot
	}
	anc := filepath.Dir(candidate)
	for {
		if info, aErr := os.Lstat(anc); aErr == nil {
			if info.Mode()&os.ModeSymlink != 0 {
				return "", errors.New("log_file ancestor must not be a symlink")
			}
			if evalAnc, eErr := filepath.EvalSymlinks(anc); eErr == nil {
				if rAnc, rErr := filepath.Rel(resolvedRoot, evalAnc); rErr != nil || rAnc == ".." || strings.HasPrefix(rAnc, ".."+string(filepath.Separator)) || filepath.IsAbs(rAnc) {
					// If logsRoot itself did not exist yet, allow anc == filepath.Dir(logsRoot) (profile dir).
					if evalAnc != filepath.Dir(resolvedRoot) {
						return "", fmt.Errorf("log_file resolves outside %s", logsRoot)
					}
				}
			}
			break
		}
		parent := filepath.Dir(anc)
		if parent == anc {
			break
		}
		anc = parent
	}
	if info, lErr := os.Lstat(candidate); lErr == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return "", errors.New("log_file must not be a symlink")
		}
		if info.IsDir() {
			return "", errors.New("log_file must not be a directory")
		}
	}
	return candidate, nil
}

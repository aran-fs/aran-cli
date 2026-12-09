package client

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"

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
	localSrv    *LocalServer
	syncCancel  context.CancelFunc
	mountHandle *MountHandle
	mountMode   string
	mountErr    string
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

// Shutdown cleanly unmounts any active OS mount, stops P2P node, and stops background sync.
func (m *Manager) Shutdown() {
	m.mu.Lock()
	if m.syncCancel != nil {
		m.syncCancel()
		m.syncCancel = nil
	}
	mh := m.mountHandle
	m.mountHandle = nil
	ls := m.localSrv
	m.mu.Unlock()
	if mh != nil {
		_ = mh.Unmount()
	}
	if ls != nil {
		ls.Close()
	}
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
	ls := m.LocalServer()
	if ls == nil {
		return nil, errors.New("请先登录账号再挂载")
	}
	m.mu.Lock()
	if m.mountHandle != nil {
		mp := m.mountHandle.MountPoint
		m.mu.Unlock()
		return nil, fmt.Errorf("当前已挂载在 %s，请先卸载", mp)
	}
	bound := m.boundAddr
	m.mu.Unlock()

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
		return nil, err
	}

	m.mu.Lock()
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
func (m *Manager) UnmountLocal() error {
	m.mu.Lock()
	mh := m.mountHandle
	m.mountHandle = nil
	m.mountErr = ""
	m.mu.Unlock()
	if mh == nil {
		return nil
	}
	return mh.Unmount()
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

// OpenBrowser opens a URL in the user's default browser.
func OpenBrowser(u string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", u)
	case "darwin":
		cmd = exec.Command("open", u)
	default:
		cmd = exec.Command("xdg-open", u)
	}
	_ = cmd.Start()
}

// OpenPath opens a local folder or Windows drive in Explorer / Finder / file manager.
func OpenPath(p string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		if len(p) == 2 && p[1] == ':' {
			p += `\`
		}
		cmd = exec.Command("explorer", p)
	case "darwin":
		cmd = exec.Command("open", p)
	default:
		cmd = exec.Command("xdg-open", p)
	}
	_ = cmd.Start()
}

func (m *Manager) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Optional Basic Auth if user explicitly bound to non-loopback with --auth
		if m.authUser != "" || m.authPass != "" {
			u, p, ok := r.BasicAuth()
			if !ok || u != m.authUser || p != m.authPass {
				w.Header().Set("WWW-Authenticate", `Basic realm="Aran Local Client"`)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
		}

		// Embedded Web UI
		if r.URL.Path == "/_ui" || r.URL.Path == "/_ui/" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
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

func (m *Manager) handleAPI(w http.ResponseWriter, r *http.Request) {
	sub := strings.TrimPrefix(r.URL.Path, "/_api")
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
	case sub == "/tree" && r.Method == http.MethodGet:
		m.apiTree(w, r)
	case sub == "/mkdir" && r.Method == http.MethodPost:
		m.apiMkdir(w, r)
	case sub == "/move" && r.Method == http.MethodPost:
		m.apiMove(w, r)
	case sub == "/node" && r.Method == http.MethodDelete:
		m.apiDelete(w, r)
	default:
		writeLocalError(w, http.StatusNotFound, "unknown local api route")
	}
}

func (m *Manager) apiStatus(w http.ResponseWriter, _ *http.Request) {
	m.mu.RLock()
	ls := m.localSrv
	mh := m.mountHandle
	mountMode := m.mountMode
	mountErr := m.mountErr
	bound := m.boundAddr
	m.mu.RUnlock()

	baseURL := ""
	if bound != "" {
		baseURL = "http://" + localConnectAddr(bound)
	}

	mountInfo := map[string]any{
		"mounted":       mh != nil,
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
			"default_url": "https://meta.ivjn.us",
		})
		return
	}

	ls.mu.RLock()
	bundle := ls.bundle
	vaultSlug := ls.vaultSlug
	mode := ls.mode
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
			v.DefaultKey = ""
			v.DefaultPassword = ""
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

	writeLocalJSON(w, http.StatusOK, map[string]any{
		"logged_in":        true,
		"os":               runtime.GOOS,
		"arch":             runtime.GOARCH,
		"server_url":       prof.ServerURL,
		"email":            prof.Email,
		"tenant_slug":      prof.TenantSlug,
		"vault":            vaultSlug,
		"mode":             mode,
		"webdav_base":      baseURL,
		"webdav_decrypted": baseURL + "/",
		"webdav_raw":       baseURL + "/raw/",
		"config":           cfg,
		"vaults":           vaults,
		"block_sources":    sources,
		"cache":            cacheStats,
		"p2p":              ls.P2PStats(),
		"smb":              ls.SMBStatus(),
		"nfs":              ls.NFSStatus(),
		"winfsp":           DetectWinFsp(),
		"mount":            mountInfo,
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

	opts := m.defaultOpts
	opts.Profile = prof
	opts.ProfilePath = m.profilePath
	ls, err := NewLocalServer(opts)
	if err != nil {
		writeLocalError(w, http.StatusInternalServerError, err.Error())
		return
	}

	m.mu.Lock()
	if m.syncCancel != nil {
		m.syncCancel()
		m.syncCancel = nil
	}
	prevLS := m.localSrv
	m.localSrv = ls
	ctx, cancel := context.WithCancel(context.Background())
	m.syncCancel = cancel
	m.mu.Unlock()
	if prevLS != nil {
		prevLS.Close()
	}
	ls.StartSyncLoop(ctx)

	m.apiStatus(w, r)
}

func (m *Manager) apiLogout(w http.ResponseWriter, _ *http.Request) {
	m.Shutdown()
	m.mu.Lock()
	m.localSrv = nil
	m.mu.Unlock()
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
		ls.mode = b.Config.WebDAVMode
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
		} else if strings.Contains(err.Error(), "已挂载") {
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
		"vault":   ls.vaultSlug,
		"path":    p,
		"entries": entries,
	})
}

func (m *Manager) apiMkdir(w http.ResponseWriter, r *http.Request) {
	ls := m.LocalServer()
	if ls == nil {
		writeLocalError(w, http.StatusUnauthorized, "not logged in")
		return
	}
	var req struct {
		Path string `json:"path"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Path == "" {
		writeLocalError(w, http.StatusBadRequest, "path is required")
		return
	}
	if err := ls.api.Mkdir(r.Context(), ls.vaultSlug, req.Path); err != nil {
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
	var req struct {
		Src string `json:"src"`
		Dst string `json:"dst"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Src == "" || req.Dst == "" {
		writeLocalError(w, http.StatusBadRequest, "src and dst are required")
		return
	}
	if err := ls.api.MoveNode(r.Context(), ls.vaultSlug, req.Src, req.Dst, false); err != nil {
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
	p := r.URL.Query().Get("path")
	if p == "" || p == "/" {
		writeLocalError(w, http.StatusBadRequest, "valid path is required")
		return
	}
	if err := ls.api.DeleteNode(r.Context(), ls.vaultSlug, p, true); err != nil {
		writeLocalError(w, http.StatusBadRequest, err.Error())
		return
	}
	ls.InvalidateTreeCache()
	writeLocalJSON(w, http.StatusOK, map[string]any{"deleted": p})
}

func writeLocalJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeLocalError(w http.ResponseWriter, code int, msg string) {
	writeLocalJSON(w, code, map[string]any{"error": msg})
}

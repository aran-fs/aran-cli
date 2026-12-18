package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"

	"github.com/aran-fs/aran-core/aran"
	arancache "github.com/aran-fs/aran-core/cache"
	"github.com/aran-fs/aran-core/protocol"
	"github.com/aran-fs/aran-cli/internal/client"
)

var version = "0.7.2"

var (
	cliDebugOverride   *bool
	cliLogFileOverride string
)

func isHeadlessLinux() bool {
	if runtime.GOOS != "linux" {
		return false
	}
	return strings.TrimSpace(os.Getenv("DISPLAY")) == "" && strings.TrimSpace(os.Getenv("WAYLAND_DISPLAY")) == ""
}

func isHelpArg(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "-h", "--help", "-help", "help":
		return true
	default:
		return false
	}
}

func parseBoolFlag(name, raw string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "true", "1", "t", "yes", "y", "on":
		return true, nil
	case "false", "0", "f", "no", "n", "off":
		return false, nil
	}
	v, err := strconv.ParseBool(strings.TrimSpace(raw))
	if err != nil {
		return false, fmt.Errorf("无效的 --%s 参数值 %q（请传 true 或 false）", name, raw)
	}
	return v, nil
}

func loadProfileOrHint(profilePath string) (*client.Profile, error) {
	prof, err := client.LoadProfile(profilePath)
	if err != nil {
		if strings.TrimSpace(profilePath) == "" && errors.Is(err, os.ErrNotExist) {
			return nil, errors.New("尚未登录，请先执行 'aran-cli login' 登录账号")
		}
		if strings.TrimSpace(profilePath) != "" {
			return nil, fmt.Errorf("加载配置文件 %s 失败: %w", profilePath, err)
		}
		return nil, fmt.Errorf("尚未登录，请先执行 'aran-cli login' (%w)", err)
	}
	return prof, nil
}

func formatHumanBytes(n int64) string {
	if n < 0 {
		return "0 B"
	}
	if n < 1024 {
		return fmt.Sprintf("%d B", n)
	}
	units := []string{"KiB", "MiB", "GiB", "TiB", "PiB"}
	v := float64(n)
	i := -1
	for v >= 1024 && i < len(units)-1 {
		v /= 1024
		i++
	}
	if v >= 100 {
		return fmt.Sprintf("%.0f %s", v, units[i])
	}
	if v >= 10 {
		return fmt.Sprintf("%.1f %s", v, units[i])
	}
	return fmt.Sprintf("%.2f %s", v, units[i])
}

func extractGlobalDebugArgs(rawArgs []string) (remaining []string, debugOverride *bool, logFileOverride string, profileHint string) {
	remaining = make([]string, 0, len(rawArgs))
	for i := 0; i < len(rawArgs); i++ {
		a := rawArgs[i]
		if a == "--" {
			remaining = append(remaining, rawArgs[i:]...)
			break
		}
		if a == "--debug" || a == "-debug" {
			v := true
			debugOverride = &v
			continue
		}
		if strings.HasPrefix(a, "--debug=") || strings.HasPrefix(a, "-debug=") {
			val := a[strings.IndexByte(a, '=')+1:]
			if v, err := parseBoolFlag("debug", val); err == nil {
				debugOverride = &v
				continue
			}
		}
		if a == "--debug-log-file" || a == "-debug-log-file" {
			if i+1 < len(rawArgs) {
				i++
				logFileOverride = rawArgs[i]
				continue
			}
		}
		if strings.HasPrefix(a, "--debug-log-file=") || strings.HasPrefix(a, "-debug-log-file=") {
			logFileOverride = a[strings.IndexByte(a, '=')+1:]
			continue
		}
		if a == "--profile" || a == "-profile" {
			if i+1 < len(rawArgs) {
				profileHint = rawArgs[i+1]
			}
		} else if strings.HasPrefix(a, "--profile=") || strings.HasPrefix(a, "-profile=") {
			profileHint = a[strings.IndexByte(a, '=')+1:]
		}
		remaining = append(remaining, a)
	}
	return remaining, debugOverride, logFileOverride, profileHint
}

func main() {
	cliArgs, debugOverride, logFileOverride, profileHint := extractGlobalDebugArgs(os.Args[1:])
	cliDebugOverride = debugOverride
	cliLogFileOverride = logFileOverride

	diagCfg, diagPath, loadDiagErr := client.LoadDebugConfig(profileHint)
	if loadDiagErr != nil {
		fmt.Fprintf(os.Stderr, "读取调试配置警告: %v\n", loadDiagErr)
	}
	diagCfg = client.ApplyDebugEnvOverrides(diagCfg)
	if debugOverride != nil {
		diagCfg.Enabled = *debugOverride
	}
	if logFileOverride != "" {
		if logFileOverride == "-" {
			diagCfg.LogFile = ""
		} else {
			diagCfg.LogFile = logFileOverride
		}
	}
	if initErr := client.InitDiagnostics(diagCfg, "aran-cli@"+version, diagPath); initErr != nil {
		fmt.Fprintf(os.Stderr, "调试/Sentry 初始化警告: %v\n", initErr)
	}
	defer client.CloseDiagnostics()
	defer func() {
		if rv := recover(); rv != nil {
			client.CapturePanic(rv, "cli", nil)
			client.CloseDiagnostics()
			fmt.Fprintf(os.Stderr, "内部异常: %v\n", rv)
			os.Exit(1)
		}
	}()

	// Launching with no arguments starts resident system tray mode on desktop OSes,
	// or prints usage cleanly in headless Linux environments.
	if len(cliArgs) < 1 {
		if isHeadlessLinux() {
			printUsage()
			fmt.Fprintln(os.Stderr, "\n提示: 检测到无图形桌面环境，无头服务请运行 'aran-cli serve' 或 'aran-cli ui --no-open'。")
			return
		}
		client.Debugf("cli", "start cmd=tray (default) version=%s os=%s/%s", version, runtime.GOOS, runtime.GOARCH)
		if err := cmdTray(nil); err != nil {
			client.CaptureError(err, "cli", map[string]string{"command": "tray"})
			client.CloseDiagnostics()
			fmt.Fprintf(os.Stderr, "错误: %v\n", err)
			os.Exit(1)
		}
		return
	}

	cmd := cliArgs[0]
	args := cliArgs[1:]

	if cmd == "help" && len(args) > 0 {
		cmd = args[0]
		if len(args) >= 2 && !strings.HasPrefix(args[1], "-") {
			rebuilt := make([]string, 0, len(args))
			rebuilt = append(rebuilt, args[1], "--help")
			rebuilt = append(rebuilt, args[2:]...)
			args = rebuilt
		} else {
			args = append([]string{"--help"}, args[1:]...)
		}
	}

	client.Debugf("cli", "start cmd=%s version=%s os=%s/%s", cmd, version, runtime.GOOS, runtime.GOARCH)

	var err error
	switch cmd {
	case "tray":
		err = cmdTray(args)
	case "ui":
		err = cmdUI(args)
	case "login":
		err = cmdLogin(args)
	case "logout":
		err = cmdLogout(args)
	case "status":
		err = cmdStatus(args)
	case "config":
		err = cmdConfig(args)
	case "serve":
		err = cmdServe(args)
	case "mount":
		err = cmdMount(args)
	case "unmount", "umount":
		err = cmdUnmount(args)
	case "winfsp":
		err = cmdWinFsp(args)
	case "cache":
		err = cmdCache(args)
	case "autonomy":
		err = cmdAutonomy(args)
	case "debug":
		err = cmdDebug(args)
	case "fetch", "decrypt":
		err = cmdFetch(args)
	case "ls", "list":
		err = cmdLS(args)
	case "mkdir":
		err = cmdMkdir(args)
	case "mv", "move", "rename":
		err = cmdMV(args)
	case "rm", "del", "delete":
		err = cmdRM(args)
	case "upload", "put":
		err = cmdUpload(args)
	case "download", "get", "dl":
		err = cmdDownload(args)
	case "keygen":
		err = cmdKeygen(args)
	case "encrypt":
		err = cmdEncrypt(args)
	case "pack", "merge":
		err = cmdPack(args)
	case "compact", "defrag":
		err = cmdCompact(args)
	case "unpack", "detach":
		err = cmdUnpack(args)
	case "inspect":
		err = cmdInspect(args)
	case "verify":
		err = cmdVerify(args)
	case "warm", "warmup", "preheat":
		err = cmdWarm(args)
	case "version", "-v", "--version":
		fmt.Printf("aran-cli %s (aran-client, %s/%s)\n", version, runtime.GOOS, runtime.GOARCH)
		return
	case "help", "-h", "--help":
		printUsage()
		return
	default:
		fmt.Fprintf(os.Stderr, "未知子命令: %s\n运行 'aran-cli --help' 查看所有可用命令。\n", cmd)
		client.CloseDiagnostics()
		os.Exit(1)
	}

	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			client.CloseDiagnostics()
			os.Exit(0)
		}
		var fe *flagUsageError
		if errors.As(err, &fe) {
			fmt.Fprintf(os.Stderr, "参数错误: %v\n运行 'aran-cli help %s' 查看用法。\n", fe.err, cmd)
			client.CloseDiagnostics()
			os.Exit(2)
		}
		client.CaptureError(err, "cli", map[string]string{"command": cmd})
		client.CloseDiagnostics()
		fmt.Fprintf(os.Stderr, "错误: %v\n", err)
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Printf(`aran-cli %s — Aran MetaServer 全平台本地缓存客户端与 .Aran 离线工具

用法:
  aran-cli <子命令> [参数]    (运行 'aran-cli help <子命令>' 或 '<子命令> --help' 查看详细选项)
  aran-cli                    (桌面环境默认启动系统托盘常驻与本地 Web 控制台)

离线工具与后量子加密 (无需登录):
  keygen     生成 ML-KEM-768/1024 后量子密钥对 (私钥自动 0600 权限)
  encrypt    离线加密本地文件为 .Aran 清单 + 本地块池 (meta/)
  decrypt    离线/在线解密 .Aran 文件 (fetch 的别名，自动探测本地 meta/ 块池或 --pool)
  fetch      从本地块池(--pool)、HTTPS CDN、BlockServer 或 aran:// 链接解密下载
  inspect    查看 .Aran 清单元数据 (支持本地文件、HTTP/S 或 aran://)
  verify     校验本地 .Aran 清单与块池 SHA-1 完整性
  pack       打包合并目录内零碎小文件与文件尾部至共享 4MB 块 (支持离线与 Vault)
  compact    碎片整理：合并低利用率小块与尾部 (支持 --dry-run / --prune-unreferenced)
  unpack     将拼块 .Aran 拆分为独立块 (可选重加密)

云端仓库文件管理 (需先 login):
  login      登录 MetaServer 并同步云端配置与块源
  logout     退出登录并清除本地凭证
  status     查看登录账号、配置、缓存与常驻服务状态 (支持 --json)
  ls         列出远端目录文件 (别名: list)
  upload     加密去重上传文件，或 --pack 打包上传目录 (别名: put)
  download   下载并解密远端文件，支持 --raw 仅导出清单 (别名: get, dl)
  mkdir      创建远端目录
  mv         移动或重命名远端文件/目录 (别名: move, rename)
  rm         删除远端文件或目录 (支持 -r 递归删除，别名: del, delete)
  warm       预热单文件或整个目录到本地缓存 / CDN 边缘 (别名: warmup, preheat)

本地网关与磁盘挂载:
  tray       系统托盘常驻 + 本地 Web UI + WebDAV/SMB2/NFSv3
  ui         前台启动本地 Web 控制台 (默认 http://127.0.0.1:18080/_ui/)
  serve      无头启动本地缓存 WebDAV + Web UI (非回环监听需 --auth 或 --no-auth)
  mount      一键挂载为本机磁盘/目录 (Windows 原生 WinFsp / macOS / Linux)
  unmount    卸载已挂载的磁盘/目录 (别名: umount)
  winfsp     检查或一键安装 Windows 原生 WinFsp 驱动 (status | install)

配置、缓存与自治域:
  config     查看、拉取或修改云端同步配置 (show | pull | set)
  cache      本地缓存统计、清空与尽力缓存策略 (stats | clear | policy | fill)
  autonomy   局域网自治域加速/协同与纯区域自治管理 (status | set | gen-id | heal)
  debug      调试日志与 Sentry 上报开关管理（默认关闭，仅开启后才 log 与 capture）

全局选项:
  --debug              本次运行临时开启 Debug 日志（覆盖本地配置）
  --debug-log-file     本次运行将 Debug 日志追加写入指定文件（传 - 取消）

环境变量 (推荐与 *-file 配合使用，避免命令行暴露密钥):
  ARAN_KEY / ARAN_PASSWORD / ARAN_KEM_PUBLIC_KEY / ARAN_KEM_PRIVATE_KEY
  ARAN_TOKEN / ARAN_AUTH
  ARAN_DEBUG / ARAN_DEBUG_LOG_FILE / ARAN_SENTRY_ENABLED / ARAN_SENTRY_DSN / ARAN_SENTRY_ENV
`, version)
}

func cmdTray(args []string) error {
	fs := flag.NewFlagSet("tray", flag.ContinueOnError)
	profilePath := fs.String("profile", "", "配置文件路径")
	listen := fs.String("listen", "", "监听地址（默认 127.0.0.1:18080）")
	autoMount := fs.Bool("auto-mount", false, "已登录时启动即自动挂载默认磁盘")
	mountPt := fs.String("mount", "", "默认挂载点 (Windows: Z:, macOS: ~/Aran, Linux: ~/aran)")
	rawMode := fs.Bool("raw", false, "托盘一键挂载默认使用纯 .Aran 视图")
	openUI := fs.Bool("open", false, "启动时始终自动打开浏览器 Web 控制台")
	noOpen := fs.Bool("no-open", false, "启动时不自动打开浏览器（即使未登录）")
	cacheDir := fs.String("cache-dir", "", "本地磁盘缓存目录")
	cacheMem := fs.String("cache-mem", "", "内存缓存上限")
	cacheDisk := fs.String("cache-disk", "", "磁盘缓存上限")
	auth := fs.String("auth", "", "可选本地 Basic Auth (user:pass)")
	noAuth := fs.Bool("no-auth", false, "允许非回环地址无认证监听（仅限可信局域网）")
	if err := parseInterspersedFlags(fs, args); err != nil {
		return err
	}

	prof, _ := client.LoadProfile(*profilePath)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	mgr, httpSrv, boundAddr, err := startManagerHTTP(ctx, prof, *profilePath, *listen, "", "", *cacheDir, *cacheMem, *cacheDisk, *auth, *noAuth)
	if err != nil {
		return err
	}
	defer mgr.Shutdown()

	uiURL := buildBrowserUIURL(boundAddr)
	log.Printf("[aran-cli] 系统托盘常驻已启动 (%s/%s) | Web UI: %s | WebDAV: http://%s/ (查看命令帮助请运行 'aran-cli --help')",
		runtime.GOOS, runtime.GOARCH, uiURL, boundAddr)

	shouldOpen := *openUI || (!*noOpen && prof == nil)
	return client.RunTray(ctx, mgr, client.TrayOptions{
		UIURL:          uiURL,
		AutoOpenUI:     shouldOpen,
		AutoMount:      *autoMount,
		AutoMountPoint: *mountPt,
		AutoMountRaw:   *rawMode,
		OnQuit: func() {
			shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = httpSrv.Shutdown(shutCtx)
			mgr.Shutdown()
		},
	})
}

func buildBrowserUIURL(boundAddr string) string {
	host, port, err := net.SplitHostPort(strings.TrimSpace(boundAddr))
	if err == nil {
		h := strings.Trim(strings.TrimSpace(host), "[]")
		if h == "" || h == "0.0.0.0" || h == "::" {
			return fmt.Sprintf("http://%s/_ui/", net.JoinHostPort("127.0.0.1", port))
		}
	}
	return fmt.Sprintf("http://%s/_ui/", boundAddr)
}

func isLoopbackListenAddr(addr string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return false
	}
	host = strings.Trim(strings.ToLower(strings.TrimSpace(host)), "[]")
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func startManagerHTTP(ctx context.Context, prof *client.Profile, profilePath, listen, vault, mode, cacheDir, cacheMem, cacheDisk, auth string, noAuth bool) (*client.Manager, *http.Server, string, error) {
	if strings.TrimSpace(auth) == "" {
		auth = strings.TrimSpace(os.Getenv("ARAN_AUTH"))
	}
	var authUser, authPass string
	if auth != "" {
		parts := strings.SplitN(auth, ":", 2)
		if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
			return nil, nil, "", errors.New("--auth / ARAN_AUTH 格式应为非空的 user:pass")
		}
		authUser, authPass = parts[0], parts[1]
	}

	addr := strings.TrimSpace(listen)
	if addr == "" && prof != nil && prof.Bundle != nil && prof.Bundle.Config != nil {
		addr = prof.Bundle.Config.WebDAVListen
	}
	if addr == "" {
		addr = "127.0.0.1:18080"
	}
	if !isLoopbackListenAddr(addr) && (authUser == "" || authPass == "") {
		if !noAuth {
			return nil, nil, "", fmt.Errorf("拒绝无认证监听非回环地址 %q：请传 --auth user:pass（或设 ARAN_AUTH）、--no-auth（仅限可信局域网），或绑定 127.0.0.1", addr)
		}
		log.Printf("[aran-client] 警告: 已启用 --no-auth 在 %s 无认证监听，请确保仅在可信局域网内访问", addr)
	}

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, nil, "", fmt.Errorf("监听 %s 失败: %w", addr, err)
	}
	boundAddr := ln.Addr().String()

	if strings.TrimSpace(profilePath) == "" {
		if dp, err := client.DefaultProfilePath(); err == nil {
			profilePath = dp
		}
	}

	mgr := client.NewManager(client.LocalServerOptions{
		ProfilePath:    profilePath,
		PersistProfile: true,
		Profile:        prof,
		Vault:          vault,
		Mode:           mode,
		CacheDir:       cacheDir,
		CacheMem:       cacheMem,
		CacheDisk:      cacheDisk,
		BasicUser:      authUser,
		BasicPass:      authPass,
	}, boundAddr)
	mgr.StartSync(ctx)

	httpSrv := &http.Server{
		Handler:           mgr.Handler(),
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
	go func() {
		if err := httpSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("[aran-client] HTTP 服务退出: %v", err)
		}
	}()
	return mgr, httpSrv, boundAddr, nil
}

func cmdUI(args []string) error {
	fs := flag.NewFlagSet("ui", flag.ContinueOnError)
	profilePath := fs.String("profile", "", "配置文件路径")
	listen := fs.String("listen", "", "监听地址（默认 127.0.0.1:18080）")
	noOpen := fs.Bool("no-open", false, "启动时不自动打开浏览器")
	cacheDir := fs.String("cache-dir", "", "本地磁盘缓存目录")
	cacheMem := fs.String("cache-mem", "", "内存缓存上限")
	cacheDisk := fs.String("cache-disk", "", "磁盘缓存上限")
	auth := fs.String("auth", "", "可选本地 Basic Auth (user:pass)")
	noAuth := fs.Bool("no-auth", false, "允许非回环地址无认证监听（仅限可信局域网）")
	if err := parseInterspersedFlags(fs, args); err != nil {
		return err
	}

	// Profile is optional in `ui` mode: user can log in directly in the browser!
	prof, _ := client.LoadProfile(*profilePath)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	mgr, httpSrv, boundAddr, err := startManagerHTTP(ctx, prof, *profilePath, *listen, "", "", *cacheDir, *cacheMem, *cacheDisk, *auth, *noAuth)
	if err != nil {
		return err
	}
	defer mgr.Shutdown()

	uiURL := buildBrowserUIURL(boundAddr)
	fmt.Printf("Aran Client Web 控制台已启动 (%s/%s)\n", runtime.GOOS, runtime.GOARCH)
	fmt.Printf("  Web 控制台:     %s\n", uiURL)
	fmt.Printf("  本地解密WebDAV: http://%s/\n", boundAddr)
	fmt.Printf("  纯 .Aran WebDAV: http://%s/raw/\n", boundAddr)
	if !*noOpen {
		client.OpenBrowser(uiURL)
	}
	fmt.Println("按 Ctrl+C 停止服务并自动卸载挂载点。")

	<-ctx.Done()
	fmt.Println("\n正在关闭 Aran Client…")
	shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return httpSrv.Shutdown(shutCtx)
}

func cmdLogin(args []string) error {
	fs := flag.NewFlagSet("login", flag.ContinueOnError)
	serverURL := fs.String("server", "https://meta.ivjn.us", "MetaServer URL")
	email := fs.String("email", "", "用户邮箱")
	password := fs.String("password", "", "用户密码（留空则交互式输入，也可用 --password-file 或 ARAN_LOGIN_PASSWORD）")
	passwordFile := fs.String("password-file", "", "从文件读取登录密码")
	token := fs.String("token", "", "直接使用 API Token (ms_live_xxx) 登录（也可用 --token-file 或 ARAN_TOKEN）")
	tokenFile := fs.String("token-file", "", "从文件读取 API Token")
	device := fs.String("device", "", "设备名称（默认主机名）")
	profilePath := fs.String("profile", "", "配置文件路径")
	if err := parseInterspersedFlags(fs, args); err != nil {
		return err
	}

	srv := strings.TrimRight(strings.TrimSpace(*serverURL), "/")
	if srv == "" {
		return errors.New("--server 不能为空")
	}
	if !strings.HasPrefix(srv, "http://") && !strings.HasPrefix(srv, "https://") {
		srv = "https://" + srv
	}
	dev := strings.TrimSpace(*device)
	if dev == "" {
		if h, err := os.Hostname(); err == nil && h != "" {
			dev = fmt.Sprintf("%s-%s", h, runtime.GOOS)
		} else {
			dev = runtime.GOOS
		}
	}

	hasExplicitToken := strings.TrimSpace(*token) != "" || strings.TrimSpace(*tokenFile) != ""
	hasExplicitPassAuth := strings.TrimSpace(*email) != "" || *password != "" || strings.TrimSpace(*passwordFile) != ""
	if hasExplicitToken && hasExplicitPassAuth {
		return errors.New("--token/--token-file 不能与 --email/--password/--password-file 同时使用，请二选一")
	}

	var resolvedToken string
	var err error
	if hasExplicitToken {
		resolvedToken, err = resolveSecretInput(*token, *tokenFile, "", true)
	} else if !hasExplicitPassAuth {
		resolvedToken, err = resolveSecretInput("", "", "ARAN_TOKEN", true)
	}
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	var prof *client.Profile
	if resolvedToken != "" {
		api := client.NewAPIClient(srv, resolvedToken)
		bundle, err := api.PullConfig(ctx, true)
		if err != nil {
			return fmt.Errorf("使用 Token 拉取配置失败: %w", err)
		}
		slug := ""
		if bundle.Tenant != nil {
			slug = bundle.Tenant.Slug
		}
		prof = &client.Profile{
			ServerURL:  srv,
			Token:      resolvedToken,
			TenantSlug: slug,
			Bundle:     bundle,
		}
	} else {
		mail := strings.TrimSpace(*email)
		if mail == "" {
			fmt.Print("邮箱: ")
			reader := bufio.NewReader(os.Stdin)
			line, _ := reader.ReadString('\n')
			mail = strings.TrimSpace(line)
		}
		if mail == "" {
			return errors.New("请提供 --email 或 --token")
		}
		pw, err := resolveSecretInput(*password, *passwordFile, "ARAN_LOGIN_PASSWORD", false)
		if err != nil {
			return err
		}
		if pw == "" {
			fmt.Print("密码: ")
			if term.IsTerminal(int(os.Stdin.Fd())) {
				b, err := term.ReadPassword(int(os.Stdin.Fd()))
				fmt.Println()
				if err != nil {
					return err
				}
				pw = string(b)
			} else {
				reader := bufio.NewReader(os.Stdin)
				line, _ := reader.ReadString('\n')
				pw = strings.TrimRight(line, "\r\n")
			}
		}
		api := client.NewAPIClient(srv, "")
		res, err := api.Login(ctx, mail, pw, dev)
		if err != nil {
			return fmt.Errorf("登录失败: %w", err)
		}
		slug := ""
		if res.Bundle != nil && res.Bundle.Tenant != nil {
			slug = res.Bundle.Tenant.Slug
		}
		prof = &client.Profile{
			ServerURL:  srv,
			Token:      res.Token,
			Email:      mail,
			TenantSlug: slug,
			Bundle:     res.Bundle,
		}
	}

	if err := client.SaveProfile(*profilePath, prof); err != nil {
		return fmt.Errorf("保存本地配置失败: %w", err)
	}
	cfgVer := int64(1)
	vaultCnt := 0
	srcCnt := 0
	if prof.Bundle != nil {
		vaultCnt = len(prof.Bundle.Vaults)
		srcCnt = len(prof.Bundle.BlockSources)
		if prof.Bundle.Config != nil {
			cfgVer = prof.Bundle.Config.Version
		}
	}
	fmt.Printf("登录成功！\n")
	fmt.Printf("  服务端: %s\n", prof.ServerURL)
	fmt.Printf("  租户:   %s\n", prof.TenantSlug)
	fmt.Printf("  配置版本: v%d (仓库: %d, 直连块源: %d)\n", cfgVer, vaultCnt, srcCnt)
	fmt.Printf("  下一步: 运行 'aran-cli ui' 打开本地 Web 界面，或 'aran-cli mount' 一键挂载\n")
	return nil
}

func cmdLogout(args []string) error {
	fs := flag.NewFlagSet("logout", flag.ContinueOnError)
	profilePath := fs.String("profile", "", "配置文件路径")
	if err := parseInterspersedFlags(fs, args); err != nil {
		return err
	}
	if err := client.DeleteProfile(*profilePath); err != nil {
		return err
	}
	fmt.Println("已退出登录并清除本地凭证。")
	return nil
}

func newLiveProbeHTTPClient(timeout time.Duration, loopbackTarget bool) *http.Client {
	tr := &http.Transport{
		DialContext:           (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
		ResponseHeaderTimeout: timeout,
	}
	if !loopbackTarget {
		tr.Proxy = http.ProxyFromEnvironment
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func isSafeLiveProbeTarget(listenAddr string, explicit bool) (string, bool, bool) {
	u, err := buildLiveEndpointURLChecked(listenAddr, "")
	if err != nil {
		return "", false, false
	}
	parsed, err := url.Parse(u)
	if err != nil {
		return "", false, false
	}
	host := parsed.Hostname()
	isLoop := isLoopbackListenAddr(net.JoinHostPort(host, "1"))
	if !explicit && !isLoop {
		return "", false, false
	}
	return listenAddr, isLoop, true
}

func probeLiveDaemonStatus(listenAddr, auth string) (status map[string]any, running bool, authRequired bool) {
	return probeLiveDaemonStatusEx(listenAddr, auth, false)
}

func probeLiveDaemonStatusEx(listenAddr, auth string, explicit bool) (status map[string]any, running bool, authRequired bool) {
	if strings.TrimSpace(listenAddr) == "" {
		return nil, false, false
	}
	_, isLoop, okTarget := isSafeLiveProbeTarget(listenAddr, explicit)
	if !okTarget {
		return nil, false, false
	}
	u := buildLiveEndpointURL(listenAddr, "/_api/status")
	req, err := http.NewRequest(http.MethodGet, u, nil)
	if err != nil {
		return nil, false, false
	}
	if isLoop || explicit || strings.HasPrefix(strings.ToLower(u), "https://") {
		applyLiveBasicAuth(req, auth)
	}
	hc := newLiveProbeHTTPClient(800*time.Millisecond, isLoop)
	resp, err := hc.Do(req)
	if err != nil {
		return nil, false, false
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized {
		return nil, true, true
	}
	if resp.StatusCode != http.StatusOK {
		return nil, false, false
	}
	var out map[string]any
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil {
		return nil, false, false
	}
	return out, true, false
}

func cmdStatus(args []string) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	profilePath := fs.String("profile", "", "配置文件路径")
	listen := fs.String("listen", "", "可选：查询正在运行的本地服务地址（如 127.0.0.1:18080）")
	auth := fs.String("auth", "", "可选：查询常驻服务状态的 Basic Auth 凭据 (user:pass，也可设 ARAN_AUTH)")
	asJSON := fs.Bool("json", false, "以 JSON 格式输出")
	if err := parseInterspersedFlags(fs, args); err != nil {
		return err
	}
	prof, err := loadProfileOrHint(*profilePath)
	if err != nil {
		return err
	}
	cacheBaseDir := client.DefaultCacheDir()
	listenAddr := "127.0.0.1:18080"
	if prof.Bundle != nil && prof.Bundle.Config != nil {
		if prof.Bundle.Config.CacheDir != "" {
			cacheBaseDir = prof.Bundle.Config.CacheDir
		}
		if prof.Bundle.Config.WebDAVListen != "" {
			listenAddr = prof.Bundle.Config.WebDAVListen
		}
	}
	explicitListen := strings.TrimSpace(*listen) != ""
	if explicitListen {
		listenAddr = strings.TrimSpace(*listen)
	}
	cacheDir := client.ScopedCacheDirForProfile(cacheBaseDir, prof)
	st := arancache.NewTieredCache(0, cacheDir, 1).Stats()
	wf := client.DetectWinFsp()

	liveAuth := strings.TrimSpace(*auth)
	if liveAuth == "" {
		liveAuth = strings.TrimSpace(os.Getenv("ARAN_AUTH"))
	}
	liveStatus, daemonRunning, daemonAuthRequired := probeLiveDaemonStatusEx(listenAddr, liveAuth, explicitListen)
	uiURL := buildLiveEndpointURL(listenAddr, "/_ui/")

	if *asJSON {
		out := map[string]any{
			"server_url":           prof.ServerURL,
			"email":                prof.Email,
			"tenant_slug":          prof.TenantSlug,
			"updated_at":           prof.UpdatedAt,
			"cache_dir":            cacheDir,
			"cache_disk_bytes":     st.DiskBytes,
			"winfsp":               wf,
			"daemon_running":       daemonRunning,
			"daemon_auth_required": daemonAuthRequired,
			"daemon_listen":        listenAddr,
		}
		if prof.Bundle != nil && prof.Bundle.Config != nil {
			cc := *prof.Bundle.Config
			cc.HasP2PToken = cc.HasP2PToken || strings.TrimSpace(cc.P2PToken) != ""
			cc.P2PToken = ""
			cc.HasSMBPass = cc.HasSMBPass || cc.SMBPass != ""
			cc.SMBPass = ""
			out["config"] = &cc
		}
		if daemonRunning && !daemonAuthRequired {
			if m, ok := liveStatus["mount"]; ok {
				out["mount"] = m
			}
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(out)
	}

	fmt.Printf("服务端:   %s\n", prof.ServerURL)
	fmt.Printf("账号:     %s (租户: %s)\n", prof.Email, prof.TenantSlug)
	if prof.Bundle != nil && prof.Bundle.Config != nil {
		c := prof.Bundle.Config
		fmt.Printf("配置版本: v%d (同步于 %s)\n", c.Version, prof.UpdatedAt.Local().Format(time.RFC3339))
		fmt.Printf("默认仓库: %s | WebDAV: http://%s/ (模式: %s)\n", c.DefaultVault, c.WebDAVListen, c.WebDAVMode)
		fmt.Printf("缓存上限: 内存 %s / 磁盘 %s | 预读: %d | 直连块源: %v\n",
			c.CacheMemBytes, c.CacheDiskBytes, c.PrefetchAhead, c.DirectBlockFetch)
		fmt.Printf("P2P UDP:  启用=%v | 分组=%s | 竞速=%v | 做种=%v | Discovery=%s | 静态节点=%d\n",
			c.P2PEnabled, c.P2PGroup, c.P2PRaceHTTP, c.P2PServeEnabled, c.P2PDiscovery, len(c.P2PPeers))
		fmt.Printf("SMB2/3:   启用=%v | 监听=%s | 用户=%s | NFSv3: 启用=%v | 监听=%s\n",
			c.SMBEnabled, c.SMBListen, c.SMBUser, c.NFSEnabled, c.NFSListen)
	}
	if daemonRunning {
		if daemonAuthRequired {
			fmt.Printf("常驻服务: 运行中 (%s，需要 Basic Auth；请传 --auth user:pass 或设置 ARAN_AUTH 查看挂载状态)\n", uiURL)
		} else {
			mountSummary := "未挂载"
			if m, ok := liveStatus["mount"].(map[string]any); ok {
				if mounted, _ := m["mounted"].(bool); mounted {
					mountSummary = fmt.Sprintf("已挂载 %v (%v)", m["mount_point"], m["driver"])
				}
			}
			fmt.Printf("常驻服务: 运行中 (%s) | 挂载状态: %s\n", uiURL, mountSummary)
		}
	} else {
		fmt.Printf("常驻服务: 未运行 (可运行 'aran-cli ui' 或 'aran-cli tray' 启动)\n")
	}
	if wf.Supported {
		if wf.Installed {
			fmt.Printf("WinFsp:   已安装 (%s)\n", wf.DLLPath)
		} else {
			fmt.Printf("WinFsp:   未安装（运行 'aran-cli winfsp install' 可确认下载并安装）\n")
		}
	}
	if cacheDir == "" {
		fmt.Printf("本地磁盘缓存: 已禁用 (--cache-dir -)\n")
	} else if st.DiskVolumeTotalBytes > 0 {
		fmt.Printf("本地磁盘缓存目录: %s (当前占用 %.2f MiB | 所在分区 %.1f%% / %.1f GiB)\n",
			cacheDir, float64(st.DiskBytes)/(1024*1024), st.DiskVolumeUsedPercent, float64(st.DiskVolumeTotalBytes)/(1024*1024*1024))
	} else {
		fmt.Printf("本地磁盘缓存目录: %s (当前占用 %.2f MiB)\n", cacheDir, float64(st.DiskBytes)/(1024*1024))
	}
	return nil
}

func cmdConfig(args []string) error {
	const usage = `用法: aran-cli config <show | pull | set> [选项]

子命令:
  show    以 JSON 格式查看本地已同步的配置、仓库与直连块源
  pull    从 MetaServer 拉取最新配置并保存到本地
  set     修改配置并同步至云端（运行 'aran-cli config set --help' 查看所有选项）`
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, usage)
		return errors.New("缺少 config 子命令（支持 show | pull | set）")
	}
	if isHelpArg(args[0]) {
		fmt.Println(usage)
		return nil
	}
	sub := args[0]
	rest := args[1:]

	switch sub {
	case "show":
		fs := flag.NewFlagSet("config show", flag.ContinueOnError)
		profilePath := fs.String("profile", "", "配置文件路径")
		if err := parseInterspersedFlags(fs, rest); err != nil {
			return err
		}
		prof, err := loadProfileOrHint(*profilePath)
		if err != nil {
			return err
		}
		out := map[string]any{
			"server_url":  prof.ServerURL,
			"tenant_slug": prof.TenantSlug,
			"email":       prof.Email,
			"config":      nil,
			"vaults":      []string{},
			"sources":     []string{},
		}
		if prof.Bundle != nil {
			if prof.Bundle.Config != nil {
				cc := *prof.Bundle.Config
				cc.HasP2PToken = cc.HasP2PToken || strings.TrimSpace(cc.P2PToken) != ""
				cc.P2PToken = ""
				cc.HasSMBPass = cc.HasSMBPass || cc.SMBPass != ""
				cc.SMBPass = ""
				out["config"] = &cc
			}
			var vs []string
			for _, v := range prof.Bundle.Vaults {
				vs = append(vs, fmt.Sprintf("%s (%s)", v.Slug, v.DefaultMethod))
			}
			out["vaults"] = vs
			var ss []string
			for _, s := range prof.Bundle.BlockSources {
				ss = append(ss, fmt.Sprintf("%s -> %s", s.Name, client.RedactSourceURL(s.Endpoint)))
			}
			out["sources"] = ss
		}
		raw, _ := json.MarshalIndent(out, "", "  ")
		fmt.Println(string(raw))
		return nil

	case "pull":
		fs := flag.NewFlagSet("config pull", flag.ContinueOnError)
		profilePath := fs.String("profile", "", "配置文件路径")
		if err := parseInterspersedFlags(fs, rest); err != nil {
			return err
		}
		prof, err := loadProfileOrHint(*profilePath)
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		bundle, err := client.NewAPIClient(prof.ServerURL, prof.Token).PullConfig(ctx, true)
		if err != nil {
			return err
		}
		prof.Bundle = bundle
		if err := client.SaveProfile(*profilePath, prof); err != nil {
			return err
		}
		cfgVer := int64(0)
		vaultCnt, srcCnt := 0, 0
		if bundle != nil {
			vaultCnt = len(bundle.Vaults)
			srcCnt = len(bundle.BlockSources)
			if bundle.Config != nil {
				cfgVer = bundle.Config.Version
			}
		}
		fmt.Printf("已从服务端拉取最新配置 v%d（仓库: %d, 直连块源: %d）。\n", cfgVer, vaultCnt, srcCnt)
		return nil

	case "set":
		fs := flag.NewFlagSet("config set", flag.ContinueOnError)
		profilePath := fs.String("profile", "", "配置文件路径")
		vault := fs.String("vault", "", "默认仓库 slug")
		listen := fs.String("listen", "", "本地 WebDAV 监听地址 (如 127.0.0.1:18080)")
		mode := fs.String("mode", "", "WebDAV 模式: both | decrypted | raw")
		mountPt := fs.String("mount", "", "默认挂载点 (如 Z: / ~/Aran / ~/aran)")
		cacheDir := fs.String("cache-dir", "", "本地缓存目录")
		cacheMem := fs.String("cache-mem", "", "内存缓存上限 (如 256MB)")
		cacheDisk := fs.String("cache-disk", "", "磁盘缓存上限 (如 8GB 或 80% 动态水位)")
		prefetch := fs.Int("prefetch", -1, "预读块数 (0-16)")
		syncSecs := fs.Int("sync-interval", -1, "同步周期秒数 (5-3600)")
		directStr := fs.String("direct", "", "是否优先直连块源 (true|false)")
		writeStr := fs.String("write", "", "是否允许写入 (true|false)")
		p2pStr := fs.String("p2p", "", "是否启用 P2P UDP 加速 (true|false)")
		p2pGroup := fs.String("p2p-group", "", "P2P 分组名 (默认 default)")
		p2pDisc := fs.String("p2p-discovery", "", "P2P Discovery URL (留空自动使用主 BlockServer /p2p)")
		p2pToken := fs.String("p2p-token", "", "P2P Discovery Token")
		p2pPort := fs.Int("p2p-port", -1, "P2P UDP 监听端口 (0=随机)")
		p2pPeers := fs.String("p2p-peers", "", "静态 P2P 节点列表 (逗号分隔 ip:port；传 '-' 清空)")
		p2pRace := fs.String("p2p-race", "", "是否与 HTTP 并行竞速 (true|false)")
		p2pServe := fs.String("p2p-serve", "", "是否开启本地缓存做种 (true|false)")
		p2pTimeout := fs.Int("p2p-timeout", -1, "P2P 单块超时秒数 (2-120)")
		smbStr := fs.String("smb", "", "是否启用 SMB2/3 (Samba) 服务 (true|false)")
		smbListen := fs.String("smb-listen", "", "SMB2/3 监听地址 (如 127.0.0.1:14450 或 0.0.0.0:445)")
		smbUser := fs.String("smb-user", "", "SMB 用户名 (传 '-' 清空为访客模式)")
		smbPass := fs.String("smb-pass", "", "SMB 密码 (传 '-' 清空)")
		nfsStr := fs.String("nfs", "", "是否启用 NFSv3 服务 (true|false)")
		nfsListen := fs.String("nfs-listen", "", "NFSv3 监听地址 (如 127.0.0.1:12049)")
		if err := parseInterspersedFlags(fs, rest); err != nil {
			return err
		}

		patch := map[string]any{}
		if *vault != "" {
			patch["default_vault"] = *vault
		}
		if *listen != "" {
			patch["webdav_listen"] = *listen
		}
		if *mode != "" {
			patch["webdav_mode"] = *mode
		}
		if *mountPt != "" {
			patch["mount_point"] = *mountPt
		}
		if *cacheDir != "" {
			patch["cache_dir"] = *cacheDir
		}
		if *cacheMem != "" {
			if _, err := protocol.ParseByteSize(*cacheMem); err != nil {
				return fmt.Errorf("无效的 --cache-mem %q: %w", *cacheMem, err)
			}
			patch["cache_mem_bytes"] = *cacheMem
		}
		if *cacheDisk != "" {
			if _, _, err := protocol.ParseDiskCacheLimit(*cacheDisk); err != nil {
				return fmt.Errorf("无效的 --cache-disk %q: %w", *cacheDisk, err)
			}
			patch["cache_disk_bytes"] = *cacheDisk
		}
		if *prefetch >= 0 {
			patch["prefetch_ahead"] = *prefetch
		}
		if *syncSecs >= 0 {
			patch["sync_interval_secs"] = *syncSecs
		}
		if *directStr != "" {
			v, err := parseBoolFlag("direct", *directStr)
			if err != nil {
				return err
			}
			patch["direct_block_fetch"] = v
		}
		if *writeStr != "" {
			v, err := parseBoolFlag("write", *writeStr)
			if err != nil {
				return err
			}
			patch["allow_write"] = v
		}
		if *p2pStr != "" {
			v, err := parseBoolFlag("p2p", *p2pStr)
			if err != nil {
				return err
			}
			patch["p2p_enabled"] = v
		}
		if *p2pGroup != "" {
			patch["p2p_group"] = *p2pGroup
		}
		if *p2pDisc != "" {
			if *p2pDisc == "-" {
				patch["p2p_discovery"] = ""
			} else {
				patch["p2p_discovery"] = *p2pDisc
			}
		}
		if *p2pToken != "" {
			if *p2pToken == "-" {
				patch["clear_p2p_token"] = true
			} else {
				patch["p2p_token"] = *p2pToken
			}
		}
		if *p2pPort >= 0 {
			patch["p2p_port"] = *p2pPort
		}
		if *p2pPeers != "" {
			if *p2pPeers == "-" {
				patch["p2p_peers"] = []string{}
			} else {
				var ps []string
				for _, item := range strings.Split(*p2pPeers, ",") {
					if s := strings.TrimSpace(item); s != "" {
						ps = append(ps, s)
					}
				}
				patch["p2p_peers"] = ps
			}
		}
		if *p2pRace != "" {
			v, err := parseBoolFlag("p2p-race", *p2pRace)
			if err != nil {
				return err
			}
			patch["p2p_race_http"] = v
		}
		if *p2pServe != "" {
			v, err := parseBoolFlag("p2p-serve", *p2pServe)
			if err != nil {
				return err
			}
			patch["p2p_serve_enabled"] = v
		}
		if *p2pTimeout >= 0 {
			patch["p2p_timeout_secs"] = *p2pTimeout
		}
		if *smbStr != "" {
			v, err := parseBoolFlag("smb", *smbStr)
			if err != nil {
				return err
			}
			patch["smb_enabled"] = v
		}
		if *smbListen != "" {
			patch["smb_listen"] = *smbListen
		}
		if *smbUser != "" {
			if *smbUser == "-" {
				patch["smb_user"] = ""
			} else {
				patch["smb_user"] = *smbUser
			}
		}
		if *smbPass != "" {
			if *smbPass == "-" {
				patch["clear_smb_pass"] = true
			} else {
				patch["smb_pass"] = *smbPass
			}
		}
		if *nfsStr != "" {
			v, err := parseBoolFlag("nfs", *nfsStr)
			if err != nil {
				return err
			}
			patch["nfs_enabled"] = v
		}
		if *nfsListen != "" {
			patch["nfs_listen"] = *nfsListen
		}
		if len(patch) == 0 {
			return errors.New("未指定任何修改项，请传入 --cache-disk / --p2p / --smb / --nfs / --listen / --mode 等参数")
		}

		prof, err := loadProfileOrHint(*profilePath)
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		api := client.NewAPIClient(prof.ServerURL, prof.Token)
		if _, err := api.PushConfig(ctx, patch); err != nil {
			return fmt.Errorf("下发配置失败: %w", err)
		}
		bundle, err := api.PullConfig(ctx, true)
		if err != nil {
			return err
		}
		prof.Bundle = bundle
		if err := client.SaveProfile(*profilePath, prof); err != nil {
			return fmt.Errorf("云端配置已更新，但保存到本地失败: %w", err)
		}
		cfgVer := int64(0)
		if bundle != nil && bundle.Config != nil {
			cfgVer = bundle.Config.Version
		}
		fmt.Printf("云端配置已更新并同步至本地 (v%d)。\n", cfgVer)
		return nil

	default:
		return fmt.Errorf("未知 config 子命令: %s（支持 show | pull | set）", sub)
	}
}

func cmdServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	profilePath := fs.String("profile", "", "配置文件路径")
	listen := fs.String("listen", "", "监听地址（默认读取云端配置 127.0.0.1:18080）")
	vault := fs.String("vault", "", "仓库 slug（默认读取云端配置）")
	mode := fs.String("mode", "", "模式: both | decrypted | raw")
	cacheDir := fs.String("cache-dir", "", "本地磁盘缓存目录")
	cacheMem := fs.String("cache-mem", "", "内存缓存上限")
	cacheDisk := fs.String("cache-disk", "", "磁盘缓存上限")
	auth := fs.String("auth", "", "可选本地 Basic Auth (user:pass)")
	noAuth := fs.Bool("no-auth", false, "允许非回环地址无认证监听（仅限可信局域网）")
	if err := parseInterspersedFlags(fs, args); err != nil {
		return err
	}

	prof, _ := client.LoadProfile(*profilePath)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	mgr, httpSrv, boundAddr, err := startManagerHTTP(ctx, prof, *profilePath, *listen, *vault, *mode, *cacheDir, *cacheMem, *cacheDisk, *auth, *noAuth)
	if err != nil {
		return err
	}
	defer mgr.Shutdown()

	baseURL := "http://" + boundAddr
	fmt.Printf("Aran 本地缓存 WebDAV + Web UI 已启动 (%s/%s)\n", runtime.GOOS, runtime.GOARCH)
	fmt.Printf("  Web 控制台:     %s/_ui/\n", baseURL)
	fmt.Printf("  在线解密根目录: %s/\n", baseURL)
	fmt.Printf("  纯 .Aran 结构:  %s/raw/\n", baseURL)
	fmt.Printf("  手动挂载提示:   %s\n", client.MountHint(baseURL+"/", ""))
	fmt.Println("按 Ctrl+C 停止服务。")

	<-ctx.Done()
	fmt.Println("\n正在关闭本地 WebDAV 服务…")
	shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return httpSrv.Shutdown(shutCtx)
}

func cmdMount(args []string) error {
	fs := flag.NewFlagSet("mount", flag.ContinueOnError)
	profilePath := fs.String("profile", "", "配置文件路径")
	listen := fs.String("listen", "", "本地 WebDAV 监听地址")
	mountPt := fs.String("mount", "", "挂载点 (Windows: Z:, macOS: ~/Aran, Linux: ~/aran)")
	driver := fs.String("driver", "auto", "挂载驱动: auto | winfsp | webclient | native | rclone | davfs2 | gio")
	vault := fs.String("vault", "", "仓库 slug")
	rawMode := fs.Bool("raw", false, "挂载纯 .Aran 清单与路径结构（而非解密视图）")
	readOnly := fs.Bool("read-only", false, "只读挂载")
	cacheDir := fs.String("cache-dir", "", "本地磁盘缓存目录")
	cacheMem := fs.String("cache-mem", "", "内存缓存上限")
	cacheDisk := fs.String("cache-disk", "", "磁盘缓存上限")
	printOnly := fs.Bool("print-only", false, "仅打印本平台推荐挂载命令")
	if err := parseInterspersedFlags(fs, args); err != nil {
		return err
	}

	prof, err := loadProfileOrHint(*profilePath)
	if err != nil {
		return err
	}

	targetMount := strings.TrimSpace(*mountPt)
	if targetMount == "" && prof.Bundle != nil && prof.Bundle.Config != nil {
		targetMount = prof.Bundle.Config.MountPoint
	}
	if targetMount == "" {
		targetMount = client.DefaultMountPoint()
	}

	if *printOnly {
		addr := *listen
		if addr == "" {
			addr = "127.0.0.1:18080"
		}
		u := "http://" + addr + "/"
		if *rawMode {
			u = "http://" + addr + "/raw/"
		}
		fmt.Println(client.MountHint(u, targetMount))
		return nil
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	mountListen := strings.TrimSpace(*listen)
	if mountListen == "" {
		if prof.Bundle != nil && prof.Bundle.Config != nil && isLoopbackListenAddr(prof.Bundle.Config.WebDAVListen) {
			mountListen = prof.Bundle.Config.WebDAVListen
		} else {
			mountListen = "127.0.0.1:18080"
		}
	}
	mgr, httpSrv, boundAddr, err := startManagerHTTP(ctx, prof, *profilePath, mountListen, *vault, "both", *cacheDir, *cacheMem, *cacheDisk, "", false)
	if err != nil {
		return err
	}
	defer func() {
		mgr.Shutdown()
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutCtx)
	}()

	mountMode := "decrypted"
	if *rawMode {
		mountMode = "raw"
	}
	handle, err := mgr.MountLocal(targetMount, *driver, mountMode, *readOnly)
	if errors.Is(err, client.ErrWinFspNotInstalled) {
		wf := client.DetectWinFsp()
		fmt.Printf("未检测到 WinFsp 驱动。\n官方安装包: %s\n是否现在下载并安装 WinFsp（将弹出 UAC 提权确认）？[y/N]: ", wf.InstallerURL)
		ans, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		ans = strings.ToLower(strings.TrimSpace(ans))
		if ans == "y" || ans == "yes" {
			fmt.Println("正在下载并安装 WinFsp…")
			if _, iErr := client.InstallWinFsp(ctx); iErr != nil {
				return iErr
			}
			fmt.Println("WinFsp 安装成功，正在重新挂载…")
			handle, err = mgr.MountLocal(targetMount, *driver, mountMode, *readOnly)
		}
	}
	if err != nil {
		return err
	}
	defer func() {
		fmt.Printf("\n正在卸载 %s …\n", handle.MountPoint)
		if uErr := mgr.UnmountLocal(); uErr != nil {
			log.Printf("卸载警告: %v", uErr)
		}
	}()

	fmt.Printf("挂载成功！\n")
	fmt.Printf("  驱动:       %s\n", handle.Driver)
	fmt.Printf("  挂载点:     %s\n", handle.MountPoint)
	fmt.Printf("  本地源:     %s\n", handle.WebDAVURL)
	fmt.Printf("  Web 控制台: http://%s/_ui/\n", boundAddr)
	fmt.Println("保持前台运行，按 Ctrl+C 自动卸载并退出。")

	if handle.WaitCh != nil {
		select {
		case <-ctx.Done():
		case wErr := <-handle.WaitCh:
			if wErr != nil && ctx.Err() == nil {
				return fmt.Errorf("挂载进程异常退出: %w", wErr)
			}
		}
	} else {
		<-ctx.Done()
	}
	return nil
}

func cmdUnmount(args []string) error {
	fs := flag.NewFlagSet("unmount", flag.ContinueOnError)
	mountPt := fs.String("mount", "", "挂载点（也可直接作为位置参数传入）")
	if err := parseInterspersedFlags(fs, args); err != nil {
		return err
	}
	mp := strings.TrimSpace(*mountPt)
	if mp == "" && fs.NArg() >= 1 {
		mp = strings.TrimSpace(fs.Arg(0))
	}
	if mp == "" {
		mp = client.DefaultMountPoint()
	}
	if err := client.Unmount(mp); err != nil {
		return err
	}
	fmt.Printf("已卸载 %s\n", mp)
	return nil
}

func cmdWinFsp(args []string) error {
	if len(args) > 0 && isHelpArg(args[0]) {
		fmt.Println(`用法: aran-cli winfsp <status | install> [选项]

子命令:
  status           检测 Windows 原生 WinFsp 驱动安装状态
  install [--yes]  下载官方 WinFsp MSI 安装包并提权安装（支持 UAC 确认）`)
		return nil
	}
	sub := "status"
	rest := []string(nil)
	if len(args) > 0 {
		sub = args[0]
		rest = args[1:]
	}
	switch sub {
	case "status":
		fs := flag.NewFlagSet("winfsp status", flag.ContinueOnError)
		if err := parseInterspersedFlags(fs, rest); err != nil {
			return err
		}
		st := client.DetectWinFsp()
		if !st.Supported {
			fmt.Println("当前系统不是 Windows，不支持 WinFsp。")
			return nil
		}
		if st.Installed {
			fmt.Printf("WinFsp 已安装: %s\n", st.DLLPath)
		} else {
			fmt.Printf("WinFsp 未安装。\n下载地址: %s\n运行 'aran-cli winfsp install' 确认下载并安装。\n", st.InstallerURL)
		}
		return nil

	case "install":
		fs := flag.NewFlagSet("winfsp install", flag.ContinueOnError)
		yes := fs.Bool("yes", false, "跳过交互式确认直接下载并安装 WinFsp")
		if err := parseInterspersedFlags(fs, rest); err != nil {
			return err
		}

		st := client.DetectWinFsp()
		if !st.Supported {
			return errors.New("WinFsp 仅支持 Windows 系统")
		}
		if st.Installed {
			fmt.Printf("WinFsp 已安装: %s\n", st.DLLPath)
			return nil
		}
		if !*yes {
			fmt.Printf("将从 GitHub 官方发布页下载并安装 WinFsp 驱动：\n  %s\n安装过程会弹出 Windows UAC 提权确认框。\n确认下载并安装？[y/N]: ", st.InstallerURL)
			ans, _ := bufio.NewReader(os.Stdin).ReadString('\n')
			ans = strings.ToLower(strings.TrimSpace(ans))
			if ans != "y" && ans != "yes" {
				fmt.Println("已取消安装。")
				return nil
			}
		}
		fmt.Println("正在下载并安装官方 WinFsp 驱动…")
		installCtx, stopInstall := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stopInstall()
		out, err := client.InstallWinFsp(installCtx)
		if err != nil {
			return err
		}
		fmt.Printf("WinFsp 安装成功！驱动路径: %s\n", out.DLLPath)
		return nil

	default:
		return fmt.Errorf("未知 winfsp 子命令: %s (支持 status | install)", sub)
	}
}

func cmdCache(args []string) error {
	const usage = `用法: aran-cli cache <stats | clear | policy | fill> [选项]

子命令:
  stats    查看本地磁盘缓存目录、当前占用与尽力缓存策略
  clear    清空本地磁盘块缓存
  policy   查看或修改后台尽力缓存策略（运行 'aran-cli cache policy --help' 查看选项）
  fill     立即执行一次尽力缓存填充（运行 'aran-cli cache fill --help' 查看选项）`
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, usage)
		return errors.New("缺少 cache 子命令（支持 stats | clear | policy | fill）")
	}
	if isHelpArg(args[0]) {
		fmt.Println(usage)
		return nil
	}
	sub := args[0]
	rest := args[1:]

	switch sub {
	case "stats", "clear":
		fs := flag.NewFlagSet("cache "+sub, flag.ContinueOnError)
		profilePath := fs.String("profile", "", "配置文件路径")
		if err := parseInterspersedFlags(fs, rest); err != nil {
			return err
		}
		baseDir := client.DefaultCacheDir()
		prof, profErr := client.LoadProfile(*profilePath)
		if profErr != nil && strings.TrimSpace(*profilePath) != "" {
			return fmt.Errorf("加载指定配置文件 %s 失败: %w", *profilePath, profErr)
		}
		if profErr == nil && prof.Bundle != nil && prof.Bundle.Config != nil && prof.Bundle.Config.CacheDir != "" {
			baseDir = prof.Bundle.Config.CacheDir
		}
		dir := baseDir
		if strings.TrimSpace(baseDir) == "-" {
			dir = ""
		} else if profErr == nil {
			dir = client.ScopedCacheDirForProfile(baseDir, prof)
		}
		if dir == "" {
			fmt.Println("本地磁盘缓存已禁用 (--cache-dir -)。")
			return nil
		}
		cache := arancache.NewTieredCache(0, dir, 1)
		if sub == "stats" {
			st := cache.Stats()
			fmt.Printf("缓存目录: %s\n", filepath.Clean(dir))
			fmt.Printf("磁盘占用: %s (%d bytes)\n", formatHumanBytes(st.DiskBytes), st.DiskBytes)
			if profErr == nil {
				be := prof.EffectiveBestEffortCache()
				fmt.Printf("尽力缓存: enabled=%v target=%.0f%% strategy=%s head_blocks=%d interval=%dm concurrency=%d\n",
					be.Enabled, be.TargetPercent, be.Strategy, be.HeadBlocks, be.IntervalMinutes, be.Concurrency)
			}
			return nil
		}
		cache.Purge("disk")
		fmt.Printf("已清空本地磁盘缓存: %s\n", filepath.Clean(dir))
		return nil

	case "policy":
		fs := flag.NewFlagSet("cache policy", flag.ContinueOnError)
		profilePath := fs.String("profile", "", "配置文件路径")
		enabledStr := fs.String("enabled", "", "是否启用后台定时尽力缓存 (true|false)")
		targetPct := fs.Float64("target", -1, "尽力缓存目标占比 (10-95, 默认 80)")
		strategy := fs.String("strategy", "", "缓存策略: head(首包优先) | usage(使用优先) | random(随机)")
		headBlocks := fs.Int("head-blocks", -1, "首包优先策略每个文件预缓存块数 (1-16)")
		intervalMin := fs.Int("interval", -1, "后台定时检查周期（分钟，1-1440）")
		concurrency := fs.Int("concurrency", -1, "并发拉块协程数 (1-16)")
		asJSON := fs.Bool("json", false, "以 JSON 格式输出")
		if err := parseInterspersedFlags(fs, rest); err != nil {
			return err
		}
		prof, err := loadProfileOrHint(*profilePath)
		if err != nil {
			return err
		}
		cfg := prof.EffectiveBestEffortCache()
		changed := false
		if *enabledStr != "" {
			v, err := parseBoolFlag("enabled", *enabledStr)
			if err != nil {
				return err
			}
			cfg.Enabled = v
			changed = true
		}
		if *targetPct > 0 {
			cfg.TargetPercent = *targetPct
			changed = true
		}
		if strings.TrimSpace(*strategy) != "" {
			norm, err := client.NormalizeBestEffortStrategy(*strategy)
			if err != nil {
				return err
			}
			cfg.Strategy = norm
			changed = true
		}
		if *headBlocks > 0 {
			cfg.HeadBlocks = *headBlocks
			changed = true
		}
		if *intervalMin > 0 {
			cfg.IntervalMinutes = *intervalMin
			changed = true
		}
		if *concurrency > 0 {
			cfg.Concurrency = *concurrency
			changed = true
		}
		cfg.Normalize()
		if changed {
			prof.BestEffortCache = &cfg
			if err := client.SaveProfile(*profilePath, prof); err != nil {
				return fmt.Errorf("保存本地配置失败: %w", err)
			}
		}
		if *asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(cfg)
		}
		if changed {
			fmt.Println("已更新尽力缓存策略并保存到本地配置（若后台常驻服务正在运行，可通过 Web UI 或重启生效）:")
		}
		fmt.Printf("启用后台尽力缓存: %v\n", cfg.Enabled)
		fmt.Printf("目标缓存占用:     %.0f%%\n", cfg.TargetPercent)
		fmt.Printf("填充策略:         %s\n", cfg.Strategy)
		fmt.Printf("首包预缓块数:     %d\n", cfg.HeadBlocks)
		fmt.Printf("巡检周期:         %d 分钟\n", cfg.IntervalMinutes)
		fmt.Printf("并发度:           %d\n", cfg.Concurrency)
		return nil

	case "fill":
		fs := flag.NewFlagSet("cache fill", flag.ContinueOnError)
		profilePath := fs.String("profile", "", "配置文件路径")
		vault := fs.String("vault", "", "仓库名（默认使用配置中的 default_vault）")
		targetPct := fs.Float64("target", -1, "目标缓存上限占比 (10-95, 默认沿用策略 80%)")
		strategy := fs.String("strategy", "", "缓存策略: head(首包优先) | usage(使用优先) | random(随机)")
		headBlocks := fs.Int("head-blocks", -1, "首包优先策略每个文件预缓存块数 (1-16)")
		concurrency := fs.Int("concurrency", -1, "并发拉块协程数 (1-16)")
		concShort := fs.Int("j", -1, "并发拉块协程数（同 --concurrency）")
		cacheDir := fs.String("cache-dir", "", "覆盖本地磁盘缓存目录")
		cacheDisk := fs.String("cache-disk", "", "覆盖磁盘缓存上限 (如 4GB 或 80%)")
		asJSON := fs.Bool("json", false, "以 JSON 格式输出结果")
		if err := parseInterspersedFlags(fs, rest); err != nil {
			return err
		}
		prof, err := loadProfileOrHint(*profilePath)
		if err != nil {
			return err
		}
		cfg := prof.EffectiveBestEffortCache()
		if *targetPct > 0 {
			cfg.TargetPercent = *targetPct
		}
		if strings.TrimSpace(*strategy) != "" {
			norm, err := client.NormalizeBestEffortStrategy(*strategy)
			if err != nil {
				return err
			}
			cfg.Strategy = norm
		}
		if *headBlocks > 0 {
			cfg.HeadBlocks = *headBlocks
		}
		if *concShort > 0 {
			cfg.Concurrency = *concShort
		} else if *concurrency > 0 {
			cfg.Concurrency = *concurrency
		}
		cfg.Normalize()

		// For one-shot CLI fill, disable background loop on LocalServer.
		profCopy := *prof
		bgOff := cfg
		bgOff.Enabled = false
		profCopy.BestEffortCache = &bgOff
		ac := profCopy.EffectiveAutonomy()
		if ac.NeedsDomainMesh() {
			ac.ListenAddr = "127.0.0.1:0"
			ac.BeaconPort = -1
			profCopy.Autonomy = &ac
		}

		ls, err := client.NewLocalServer(client.LocalServerOptions{
			Profile:          &profCopy,
			DisableProtocols: true,
			Vault:            *vault,
			CacheDir:         *cacheDir,
			CacheDisk:        *cacheDisk,
		})
		if err != nil {
			return err
		}
		defer ls.Close()

		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()
		if !*asJSON {
			fmt.Printf("开始尽力缓存填充: strategy=%s target=%.0f%% head_blocks=%d concurrency=%d ...\n",
				cfg.Strategy, cfg.TargetPercent, cfg.HeadBlocks, cfg.Concurrency)
		}
		st, runErr := ls.RunBestEffortFillSync(ctx, &cfg)
		if *asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(st)
			return runErr
		}
		fmt.Printf("尽力缓存完成 [%s]: 当前 %.2f MiB / 目标 %.2f MiB (上限 %.2f MiB, 占比 %.1f%%)\n",
			st.Phase,
			float64(st.CurrentBytes)/(1024*1024),
			float64(st.TargetBytes)/(1024*1024),
			float64(st.BudgetBytes)/(1024*1024),
			st.FillPercent)
		fmt.Printf("扫描文件: %d | 新拉取块: %d (%.2f MiB) | 已命中跳过: %d | 失败: %d\n",
			st.FilesScanned, st.BlocksFetched, float64(st.BytesFetched)/(1024*1024), st.BlocksAlreadyCached, st.BlocksFailed)
		return runErr

	default:
		return fmt.Errorf("未知 cache 子命令: %s（支持 stats | clear | policy | fill）", sub)
	}
}

func cmdAutonomy(args []string) error {
	const usage = `用法: aran-cli autonomy <status | set | gen-id | heal> [选项]

子命令:
  status   查看自治域加速/协同与纯区域自治状态（自动连接本地常驻服务获取实时状态）
  set      配置自治域加速、协同与纯区域自治参数（运行 'aran-cli autonomy set --help' 查看选项）
  gen-id   随机生成一个区域自治 ID (reg-...)
  heal     立即触发一次副本自愈巡检与补齐`
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, usage)
		return errors.New("缺少 autonomy 子命令（支持 status | set | gen-id | heal）")
	}
	if isHelpArg(args[0]) {
		fmt.Println(usage)
		return nil
	}
	sub := args[0]
	rest := args[1:]

	switch sub {
	case "gen-id":
		fs := flag.NewFlagSet("autonomy gen-id", flag.ContinueOnError)
		if err := parseInterspersedFlags(fs, rest); err != nil {
			return err
		}
		fmt.Println(client.GenerateRandomRegionID())
		return nil

	case "status":
		fs := flag.NewFlagSet("autonomy status", flag.ContinueOnError)
		profilePath := fs.String("profile", "", "配置文件路径")
		listen := fs.String("listen", "", "可选：查询正在运行的本地服务地址 (如 127.0.0.1:18080)")
		auth := fs.String("auth", "", "可选：常驻服务的 Basic Auth 凭据 (user:pass，也可设 ARAN_AUTH)")
		asJSON := fs.Bool("json", false, "以 JSON 格式输出")
		if err := parseInterspersedFlags(fs, rest); err != nil {
			return err
		}
		prof, err := loadProfileOrHint(*profilePath)
		if err != nil {
			return err
		}
		cfg := prof.EffectiveAutonomy()
		expectedGroup, _, _ := client.ResolveAutonomyIdentity(prof, cfg)
		explicitListen := strings.TrimSpace(*listen) != ""
		addr := strings.TrimSpace(*listen)
		if addr == "" && prof.Bundle != nil && prof.Bundle.Config != nil {
			addr = prof.Bundle.Config.WebDAVListen
		}
		if addr == "" {
			addr = "127.0.0.1:18080"
		}
		liveAuth := strings.TrimSpace(*auth)
		if liveAuth == "" {
			liveAuth = strings.TrimSpace(os.Getenv("ARAN_AUTH"))
		}
		liveSt, ok, authErr := fetchLiveAutonomyStatus(addr, liveAuth, explicitListen)
		if authErr != nil {
			return authErr
		}
		if ok {
			if !explicitListen && expectedGroup != "" && liveSt.Group != "" && liveSt.Group != expectedGroup {
				// Running daemon belongs to a different account/region profile; do not mix its telemetry.
				ok = false
			}
		}
		if ok {
			if *asJSON {
				enc := json.NewEncoder(os.Stdout)
				enc.SetIndent("", "  ")
				return enc.Encode(liveSt)
			}
			printAutonomyStatus(liveSt, true)
			return nil
		}

		group, _, idErr := client.ResolveAutonomyIdentity(prof, cfg)
		baseDir := client.DefaultCacheDir()
		if prof.Bundle != nil && prof.Bundle.Config != nil && prof.Bundle.Config.CacheDir != "" {
			baseDir = prof.Bundle.Config.CacheDir
		}
		storeDir := cfg.StoreDir
		if storeDir == "" && group != "" {
			storeDir = filepath.Join(baseDir, "autonomy", group)
		}
		var blocks, totalBytes int64
		if storeDir != "" {
			if st, sErr := client.NewAutonomyStore(storeDir); sErr == nil {
				blocks, totalBytes = st.Stats()
			}
		}
		hasSecret := strings.TrimSpace(cfg.Secret) != ""
		cfgClean := cfg
		cfgClean.Secret = ""
		st := client.AutonomyStatus{
			Config:              cfgClean,
			Enabled:             cfg.Enabled,
			DomainAccelEnabled:  cfg.IsDomainAccelEnabled(),
			DomainCollabEnabled: cfg.IsDomainCollabEnabled(),
			CollabAsyncUpload:   cfg.CollabAsyncUpload,
			Running:             false,
			IdentityMode:        cfg.IdentityMode,
			RegionID:            cfg.RegionID,
			HasSecret:           hasSecret,
			Group:               group,
			ListenAddr:          cfg.ListenAddr,
			StoreDir:            storeDir,
			Replicas:            cfg.Replicas,
			StrictReplicas:      cfg.StrictReplicas,
			AllowRemoteFallback: cfg.AllowRemoteFallback,
			LocalBlocks:         blocks,
			LocalBytes:          totalBytes,
		}
		if idErr != nil {
			st.LastError = idErr.Error()
		}
		if *asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(st)
		}
		printAutonomyStatus(st, false)
		return nil

	case "set":
		fs := flag.NewFlagSet("autonomy set", flag.ContinueOnError)
		profilePath := fs.String("profile", "", "配置文件路径")
		enabledStr := fs.String("enabled", "", "是否启用纯区域自治——不上传 BlockServer (true|false)")
		accelStr := fs.String("accel", "", "是否启用自治域加速——复用局域网同伴缓存 (true|false, 默认 true)")
		collabStr := fs.String("collab", "", "是否启用自治域协同——未上传块客户端间立即可用 (true|false, 默认 true)")
		asyncUploadStr := fs.String("async-upload", "", "是否启用协同后台异步上传 (true|false, 默认 false)")
		mode := fs.String("mode", "", "P2P 分组识别方式: account(按登录账号) | region_id(区域自治ID)")
		regionID := fs.String("region-id", "", "手动指定区域自治 ID（隐含 --mode region_id）")
		genID := fs.Bool("generate-id", false, "自动随机生成新的区域自治 ID（隐含 --mode region_id）")
		secret := fs.String("secret", "", "可选：独立集群共享认证密钥（mTLS + 信标认证；传 '-' 清空）")
		replicas := fs.Int("replicas", -1, "块冗余副本数: 1(单副本) | 2(双备份) | 3(三备份) [1-5]")
		strictStr := fs.String("strict", "", "节点不足是否严格拒绝写入 (true|false)")
		listenAddr := fs.String("listen", "", "区域自治节点监听地址 (默认 0.0.0.0:19451)")
		beaconPort := fs.Int("beacon-port", -2, "局域网 UDP 发现端口 (默认 19450; -1 禁用)")
		peers := fs.String("peers", "", "静态同伴地址列表 (逗号分隔 ip:port; 传 '-' 清空)")
		fallbackStr := fs.String("fallback", "", "同伴缺失时是否允许回退远端只读拉取 (true|false)")
		storeDir := fs.String("store-dir", "", "本地持久化块存储目录 (传 '-' 恢复默认)")
		healInterval := fs.Int("heal-interval", -1, "后台副本自愈巡检秒数 (5-3600)")
		asJSON := fs.Bool("json", false, "以 JSON 格式输出")
		if err := parseInterspersedFlags(fs, rest); err != nil {
			return err
		}
		prof, err := loadProfileOrHint(*profilePath)
		if err != nil {
			return err
		}
		cfg := prof.EffectiveAutonomy()
		if *enabledStr != "" {
			v, err := parseBoolFlag("enabled", *enabledStr)
			if err != nil {
				return err
			}
			cfg.Enabled = v
		}
		if *accelStr != "" {
			v, err := parseBoolFlag("accel", *accelStr)
			if err != nil {
				return err
			}
			cfg.DomainAccel = client.BoolPtr(v)
		}
		if *collabStr != "" {
			v, err := parseBoolFlag("collab", *collabStr)
			if err != nil {
				return err
			}
			cfg.DomainCollab = client.BoolPtr(v)
		}
		if *asyncUploadStr != "" {
			v, err := parseBoolFlag("async-upload", *asyncUploadStr)
			if err != nil {
				return err
			}
			cfg.CollabAsyncUpload = v
		}
		if *mode != "" {
			switch strings.ToLower(strings.TrimSpace(*mode)) {
			case client.AutonomyIdentityAccount, "acct":
				cfg.IdentityMode = client.AutonomyIdentityAccount
			case client.AutonomyIdentityRegionID, "region", "id":
				cfg.IdentityMode = client.AutonomyIdentityRegionID
			default:
				return fmt.Errorf("不支持的 --mode %q（仅支持 account 或 region_id）", *mode)
			}
		}
		if *genID {
			cfg.IdentityMode = client.AutonomyIdentityRegionID
			cfg.RegionID = client.GenerateRandomRegionID()
		} else if strings.TrimSpace(*regionID) != "" {
			cfg.IdentityMode = client.AutonomyIdentityRegionID
			cfg.RegionID = strings.TrimSpace(*regionID)
		}
		if *secret != "" {
			if *secret == "-" {
				cfg.Secret = ""
			} else {
				cfg.Secret = strings.TrimSpace(*secret)
			}
		}
		if *replicas > 0 {
			cfg.Replicas = *replicas
		}
		if *strictStr != "" {
			v, err := parseBoolFlag("strict", *strictStr)
			if err != nil {
				return err
			}
			cfg.StrictReplicas = v
		}
		if strings.TrimSpace(*listenAddr) != "" {
			cfg.ListenAddr = strings.TrimSpace(*listenAddr)
		}
		if *beaconPort >= -1 {
			cfg.BeaconPort = *beaconPort
		}
		if *peers != "" {
			if *peers == "-" {
				cfg.StaticPeers = nil
			} else {
				var list []string
				for _, p := range strings.Split(*peers, ",") {
					if p = strings.TrimSpace(p); p != "" {
						list = append(list, p)
					}
				}
				cfg.StaticPeers = list
			}
		}
		if *fallbackStr != "" {
			v, err := parseBoolFlag("fallback", *fallbackStr)
			if err != nil {
				return err
			}
			cfg.AllowRemoteFallback = v
		}
		if *storeDir != "" {
			if *storeDir == "-" {
				cfg.StoreDir = ""
			} else {
				cfg.StoreDir = strings.TrimSpace(*storeDir)
			}
		}
		if *healInterval > 0 {
			cfg.HealIntervalSecs = *healInterval
		}
		cfg.Normalize()

		if cfg.Enabled && cfg.IdentityMode == client.AutonomyIdentityRegionID && strings.TrimSpace(cfg.RegionID) == "" {
			cfg.RegionID = client.GenerateRandomRegionID()
		}
		group, _, idErr := client.ResolveAutonomyIdentity(prof, cfg)
		if cfg.Enabled && idErr != nil {
			return idErr
		}
		prof.Autonomy = &cfg
		if err := client.SaveProfile(*profilePath, prof); err != nil {
			return fmt.Errorf("保存本地配置失败: %w", err)
		}
		if *asJSON {
			hasSecret := strings.TrimSpace(cfg.Secret) != ""
			cfgOut := cfg
			cfgOut.Secret = ""
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(map[string]any{
				"config":     cfgOut,
				"has_secret": hasSecret,
				"group":      group,
			})
		}
		fmt.Println("已保存自治域配置到本地 profile.json:")
		fmt.Printf("自治域加速:     %v (复用局域网同伴缓存)\n", cfg.IsDomainAccelEnabled())
		fmt.Printf("自治域协同:     %v (未上传块客户端间立即可用, 异步上传=%v)\n", cfg.IsDomainCollabEnabled(), cfg.CollabAsyncUpload)
		fmt.Printf("纯区域自治:     %v (不上传 BlockServer)\n", cfg.Enabled)
		fmt.Printf("分组识别方式:   %s\n", cfg.IdentityMode)
		if cfg.RegionID != "" {
			fmt.Printf("区域自治 ID:    %s\n", cfg.RegionID)
		}
		fmt.Printf("P2P 自治分组:   %s\n", group)
		fmt.Printf("块副本数:       %d (严格副本=%v)\n", cfg.Replicas, cfg.StrictReplicas)
		fmt.Printf("自治监听地址:   %s (局域网发现端口=%d)\n", cfg.ListenAddr, cfg.BeaconPort)
		if len(cfg.StaticPeers) > 0 {
			fmt.Printf("静态同伴节点:   %s\n", strings.Join(cfg.StaticPeers, ", "))
		}
		fmt.Printf("远端只读回退:   %v\n", cfg.AllowRemoteFallback)
		return nil

	case "heal":
		fs := flag.NewFlagSet("autonomy heal", flag.ContinueOnError)
		profilePath := fs.String("profile", "", "配置文件路径")
		listen := fs.String("listen", "", "可选：正在运行的本地服务地址 (如 127.0.0.1:18080)")
		auth := fs.String("auth", "", "可选：常驻服务的 Basic Auth 凭据 (user:pass，也可设 ARAN_AUTH)")
		waitSecs := fs.Int("wait", 4, "离线模式下等待局域网同伴发现的秒数")
		asJSON := fs.Bool("json", false, "以 JSON 格式输出")
		if err := parseInterspersedFlags(fs, rest); err != nil {
			return err
		}
		prof, err := loadProfileOrHint(*profilePath)
		if err != nil {
			return err
		}
		cfg := prof.EffectiveAutonomy()
		expectedGroup, _, _ := client.ResolveAutonomyIdentity(prof, cfg)
		explicitListen := strings.TrimSpace(*listen) != ""
		addr := strings.TrimSpace(*listen)
		if addr == "" && prof.Bundle != nil && prof.Bundle.Config != nil {
			addr = prof.Bundle.Config.WebDAVListen
		}
		if addr == "" {
			addr = "127.0.0.1:18080"
		}
		liveAuth := strings.TrimSpace(*auth)
		if liveAuth == "" {
			liveAuth = strings.TrimSpace(os.Getenv("ARAN_AUTH"))
		}
		// Verify daemon identity BEFORE issuing a mutating heal request so --profile never heals the wrong cluster.
		liveSt, liveOK, statusAuthErr := fetchLiveAutonomyStatus(addr, liveAuth, explicitListen)
		if statusAuthErr != nil {
			return statusAuthErr
		}
		if liveOK && expectedGroup != "" && liveSt.Group != "" && liveSt.Group != expectedGroup {
			if explicitListen {
				return fmt.Errorf("目标常驻服务 (%s) 运行的是不同自治分组 (%s != %s)，已拒绝跨账号执行 heal", addr, liveSt.Group, expectedGroup)
			}
			liveOK = false
		}
		if liveOK {
			res, ok, authErr := triggerLiveAutonomyHeal(addr, liveAuth, explicitListen)
			if authErr != nil {
				return authErr
			}
			if ok {
				if *asJSON {
					enc := json.NewEncoder(os.Stdout)
					enc.SetIndent("", "  ")
					return enc.Encode(res)
				}
				fmt.Printf("已通过常驻服务完成副本巡检: 补齐 %v 块, 仍不足副本 %v 块\n", res["repaired"], res["under_replicated_blocks"])
				return nil
			}
		}

		if !cfg.Enabled {
			return errors.New("区域自治未启用，请先执行 aran-cli autonomy set --enabled true")
		}
		cfg.ListenAddr = "127.0.0.1:0"
		baseDir := client.DefaultCacheDir()
		if prof.Bundle != nil && prof.Bundle.Config != nil && prof.Bundle.Config.CacheDir != "" {
			baseDir = prof.Bundle.Config.CacheDir
		}
		node, err := client.NewAutonomyPeerNode(prof, cfg, baseDir, nil, nil)
		if err != nil {
			return err
		}
		if err := node.Start(); err != nil {
			return err
		}
		defer node.Close()

		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()
		if *waitSecs > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Duration(*waitSecs) * time.Second):
			}
		}
		repaired, remaining, err := node.HealNow(ctx)
		if err != nil {
			return err
		}
		if *asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(map[string]any{
				"repaired":                repaired,
				"under_replicated_blocks": remaining,
				"status":                  node.Status(),
			})
		}
		st := node.Status()
		fmt.Printf("副本自愈完成: 在线同伴 %d 个 | 补齐 %d 块 | 仍不足副本 %d 块\n", st.OnlinePeers, repaired, remaining)
		return nil

	default:
		return fmt.Errorf("未知 autonomy 子命令: %s（支持 status | set | gen-id | heal）", sub)
	}
}

func applyLiveBasicAuth(req *http.Request, auth string) {
	if auth == "" {
		return
	}
	user, pass, ok := strings.Cut(auth, ":")
	if ok {
		req.SetBasicAuth(user, pass)
	}
}

func buildLiveEndpointURLChecked(listenAddr, apiPath string) (string, error) {
	base := strings.TrimRight(strings.TrimSpace(listenAddr), "/")
	if base == "" {
		return "", errors.New("empty listen address")
	}
	scheme := "http://"
	hostPort := base
	lower := strings.ToLower(base)
	if strings.HasPrefix(lower, "http://") {
		scheme = "http://"
		hostPort = base[len("http://"):]
	} else if strings.HasPrefix(lower, "https://") {
		scheme = "https://"
		hostPort = base[len("https://"):]
	}
	if strings.ContainsAny(hostPort, "/?#@") {
		return "", fmt.Errorf("invalid listen address %q", listenAddr)
	}
	if host, port, err := net.SplitHostPort(hostPort); err == nil {
		h := strings.Trim(strings.TrimSpace(host), "[]")
		if h == "" || h == "0.0.0.0" || h == "::" {
			hostPort = net.JoinHostPort("127.0.0.1", port)
		}
	}
	return scheme + hostPort + apiPath, nil
}

func buildLiveEndpointURL(listenAddr, apiPath string) string {
	if u, err := buildLiveEndpointURLChecked(listenAddr, apiPath); err == nil {
		return u
	}
	return "http://127.0.0.1:18080" + apiPath
}

func fetchLiveAutonomyStatus(listenAddr, auth string, explicit bool) (client.AutonomyStatus, bool, error) {
	_, isLoop, okTarget := isSafeLiveProbeTarget(listenAddr, explicit)
	if !okTarget {
		return client.AutonomyStatus{}, false, nil
	}
	u := buildLiveEndpointURL(listenAddr, "/_api/autonomy")
	req, err := http.NewRequest(http.MethodGet, u, nil)
	if err != nil {
		return client.AutonomyStatus{}, false, nil
	}
	if isLoop || explicit || strings.HasPrefix(strings.ToLower(u), "https://") {
		applyLiveBasicAuth(req, auth)
	}
	hc := newLiveProbeHTTPClient(1500*time.Millisecond, isLoop)
	resp, err := hc.Do(req)
	if err != nil {
		return client.AutonomyStatus{}, false, nil
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized {
		return client.AutonomyStatus{}, false, fmt.Errorf("常驻服务 (%s) 启用了 Basic Auth，请传 --auth user:pass 或设置 ARAN_AUTH", listenAddr)
	}
	if resp.StatusCode != http.StatusOK {
		return client.AutonomyStatus{}, false, nil
	}
	var st client.AutonomyStatus
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&st); err != nil {
		return client.AutonomyStatus{}, false, nil
	}
	return st, true, nil
}

func triggerLiveAutonomyHeal(listenAddr, auth string, explicit bool) (map[string]any, bool, error) {
	_, isLoop, okTarget := isSafeLiveProbeTarget(listenAddr, explicit)
	if !okTarget {
		return nil, false, nil
	}
	u := buildLiveEndpointURL(listenAddr, "/_api/autonomy/heal")
	req, err := http.NewRequest(http.MethodPost, u, nil)
	if err != nil {
		return nil, false, nil
	}
	req.Header.Set("Content-Type", "application/json")
	if isLoop || explicit || strings.HasPrefix(strings.ToLower(u), "https://") {
		applyLiveBasicAuth(req, auth)
	}
	hc := newLiveProbeHTTPClient(60*time.Second, isLoop)
	resp, err := hc.Do(req)
	if err != nil {
		return nil, false, nil
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized {
		return nil, false, fmt.Errorf("常驻服务 (%s) 启用了 Basic Auth，请传 --auth user:pass 或设置 ARAN_AUTH", listenAddr)
	}
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return nil, false, fmt.Errorf("常驻服务执行 heal 失败 (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var out map[string]any
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil {
		return nil, false, fmt.Errorf("解析常驻服务 heal 响应失败: %w", err)
	}
	return out, true, nil
}

func printAutonomyStatus(st client.AutonomyStatus, live bool) {
	source := "本地离线配置"
	if live {
		source = "常驻服务实时状态"
	}
	fmt.Printf("自治域与区域自治状态 (%s)\n", source)
	fmt.Printf("  自治域加速:     %v (复用局域网同伴缓存)\n", st.DomainAccelEnabled)
	fmt.Printf("  自治域协同:     %v (未上传块跨端立即可用, 异步上传=%v)\n", st.DomainCollabEnabled, st.CollabAsyncUpload)
	fmt.Printf("  纯区域自治:     %v (运行中=%v)\n", st.Enabled, st.Running)
	fmt.Printf("  分组识别方式:   %s\n", st.IdentityMode)
	if st.RegionID != "" {
		fmt.Printf("  区域自治 ID:    %s\n", st.RegionID)
	}
	fmt.Printf("  P2P 自治分组:   %s\n", st.Group)
	if st.PeerID != "" {
		fmt.Printf("  本机 Peer ID:   %s\n", st.PeerID)
	}
	fmt.Printf("  监听地址:       %s\n", st.ListenAddr)
	fmt.Printf("  块副本策略:     %d 副本 (严格模式=%v, 远端只读回退=%v)\n", st.Replicas, st.StrictReplicas, st.AllowRemoteFallback)
	if st.StoreDir != "" {
		fmt.Printf("  本地持久化块:   %d 块 (%.2f MiB) @ %s\n", st.LocalBlocks, float64(st.LocalBytes)/(1024*1024), st.StoreDir)
	}
	if live {
		fmt.Printf("  在线同伴节点:   %d 个 | 待补齐副本块: %d | 本机待传暂存块: %d (%.2f MiB)\n",
			st.OnlinePeers, st.UnderReplicatedBlocks, st.CollabStagedBlocks, float64(st.CollabStagedBytes)/(1024*1024))
		fmt.Printf("  加速与协同统计: 缓存加速命中 %d 块 (提供 %d) | 未上传块协同直取 %d 块 (提供 %d)\n",
			st.AccelHitsFromPeers, st.AccelServedToPeers, st.CollabHitsFromPeers, st.CollabServedToPeers)
		fmt.Printf("  自治复制统计:   复制出 %d 块 (%.2f MiB) | 从同伴拉取 %d 块 | 向同伴提供 %d 块\n",
			st.ReplicatedBlocks, float64(st.ReplicatedBytes)/(1024*1024), st.FetchedFromPeers, st.ServedToPeers)
		for _, p := range st.Peers {
			fmt.Printf("    - %s (%s) [%s] 块=%d 空间=%.2f MiB\n",
				p.PeerID, p.Endpoint, p.Source, p.Blocks, float64(p.Bytes)/(1024*1024))
		}
	}
	if st.LastError != "" {
		fmt.Printf("  最近错误:       %s\n", st.LastError)
	}
}

type flagUsageError struct {
	err error
}

func (e *flagUsageError) Error() string { return e.err.Error() }
func (e *flagUsageError) Unwrap() error { return e.err }

// parseInterspersedFlags allows flags to appear before OR after positional arguments
// (e.g. "aran-cli fetch ./demo.mp4.Aran --cdn ... -o ./demo.mp4" or "aran-cli download /a ./b --raw")
// while preserving standard "--" termination semantics, suppressing duplicate stderr error printing,
// and tagging parse errors so main() can exit with code 2.
func parseInterspersedFlags(fs *flag.FlagSet, args []string) error {
	var flagArgs, posArgs []string
	boolFlags := map[string]bool{
		"h":    true,
		"help": true,
	}
	knownFlags := map[string]bool{
		"h":    true,
		"help": true,
	}
	fs.VisitAll(func(f *flag.Flag) {
		knownFlags[f.Name] = true
		if bf, ok := f.Value.(interface{ IsBoolFlag() bool }); ok && bf.IsBoolFlag() {
			boolFlags[f.Name] = true
		}
	})
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			posArgs = append(posArgs, args[i+1:]...)
			break
		}
		if len(a) > 1 && a[0] == '-' {
			flagArgs = append(flagArgs, a)
			name := strings.TrimLeft(a, "-")
			if eq := strings.IndexByte(name, '='); eq >= 0 {
				continue
			}
			if !boolFlags[name] && i+1 < len(args) {
				next := args[i+1]
				// Do not swallow the next token if it is itself a registered flag (missing value error).
				if len(next) > 1 && next[0] == '-' {
					nextName := strings.TrimLeft(next, "-")
					if eq := strings.IndexByte(nextName, '='); eq >= 0 {
						nextName = nextName[:eq]
					}
					if knownFlags[nextName] {
						continue
					}
				}
				i++
				flagArgs = append(flagArgs, args[i])
			}
			continue
		}
		posArgs = append(posArgs, a)
	}
	reordered := append(flagArgs, "--")
	reordered = append(reordered, posArgs...)
	origOut := fs.Output()
	fs.SetOutput(io.Discard)
	err := fs.Parse(reordered)
	fs.SetOutput(origOut)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			if fs.Usage != nil {
				fs.Usage()
			}
			return flag.ErrHelp
		}
		return &flagUsageError{err: err}
	}
	return nil
}

func resolveSecretInput(directVal, filePath, envVar string, trimWhitespace bool) (string, error) {
	if trimWhitespace {
		if v := strings.TrimSpace(directVal); v != "" {
			return v, nil
		}
		if fp := strings.TrimSpace(filePath); fp != "" {
			raw, err := os.ReadFile(fp)
			if err != nil {
				return "", fmt.Errorf("读取密钥文件 %s 失败: %w", fp, err)
			}
			v := strings.TrimSpace(string(raw))
			if v == "" {
				return "", fmt.Errorf("密钥文件 %s 内容为空", fp)
			}
			return v, nil
		}
		if envVar != "" {
			if v := strings.TrimSpace(os.Getenv(envVar)); v != "" {
				return v, nil
			}
		}
		return "", nil
	}
	if directVal != "" {
		return directVal, nil
	}
	if fp := strings.TrimSpace(filePath); fp != "" {
		raw, err := os.ReadFile(fp)
		if err != nil {
			return "", fmt.Errorf("读取密钥文件 %s 失败: %w", fp, err)
		}
		v := strings.TrimRight(string(raw), "\r\n")
		if v == "" {
			return "", fmt.Errorf("密钥文件 %s 内容为空", fp)
		}
		return v, nil
	}
	if envVar != "" {
		if v := os.Getenv(envVar); v != "" {
			return v, nil
		}
	}
	return "", nil
}

func cmdFetch(args []string) error {
	fs := flag.NewFlagSet("fetch", flag.ContinueOnError)
	poolDir := fs.String("pool", "", "可选本地块池目录（用于离线解密；本地清单未传 --cdn 时自动探测同目录 meta/）")
	cdn := fs.String("cdn", "", "可选 CDN 块源地址（留空自动推导来源 /meta，默认 "+client.DefaultCDNEndpoint+"）")
	blockServer := fs.String("blockserver", "", "可选 BlockServer 地址（替代/优先于 CDN）")
	publicMeta := fs.Bool("public-meta", false, "BlockServer 使用公开 /meta/<hash> 路径")
	apiKey := fs.String("api-key", "", "可选 BlockServer API Key")
	outPath := fs.String("o", "", "本地输出路径（留空自动去掉 .Aran 后缀）")
	outLong := fs.String("output", "", "本地输出路径（同 -o）")
	key := fs.String("key", "", "可选解密密钥（也可设 ARAN_KEY）")
	password := fs.String("password", "", "可选 key_wrap 解密口令（也可设 ARAN_PASSWORD）")
	passwordFile := fs.String("password-file", "", "从文件读取 key_wrap 解密口令")
	kemPriv := fs.String("kem-private-key", "", "可选 ML-KEM 私钥种子 Base64（也可设 ARAN_KEM_PRIVATE_KEY）")
	kemPrivFile := fs.String("kem-private-key-file", "", "从文件读取 ML-KEM 私钥种子 Base64")
	raw := fs.Bool("raw", false, "仅下载原始 .Aran 清单，不解密")
	concurrency := fs.Int("concurrency", 0, "多线程并发下载块数 (1-32，默认 4)")
	concShort := fs.Int("j", 0, "多线程并发下载块数（同 --concurrency）")
	prefetch := fs.Int("prefetch", 0, "预读块数（兼容参数）")
	cacheDir := fs.String("cache-dir", "", "本地块缓存目录（传 - 禁用磁盘缓存）")
	quiet := fs.Bool("quiet", false, "静默输出进度")
	if err := parseInterspersedFlags(fs, args); err != nil {
		return err
	}

	if fs.NArg() < 1 {
		return errors.New("用法: aran-cli fetch|decrypt <url|aran://|file.Aran> [--pool <meta-dir>] [--cdn https://cdn.ivjn.cn/meta] [-o <output>]")
	}
	src := fs.Arg(0)
	cdnVal := strings.TrimSpace(*cdn)

	resolvedKey, err := resolveSecretInput(*key, "", "ARAN_KEY", false)
	if err != nil {
		return err
	}
	resolvedPass, err := resolveSecretInput(*password, *passwordFile, "ARAN_PASSWORD", false)
	if err != nil {
		return err
	}
	resolvedKEMPriv, err := resolveSecretInput(*kemPriv, *kemPrivFile, "ARAN_KEM_PRIVATE_KEY", true)
	if err != nil {
		return err
	}

	targetOut := *outPath
	if targetOut == "" {
		targetOut = *outLong
	}
	var prog io.Writer = os.Stderr
	if *quiet {
		prog = nil
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	workers := *concurrency
	if *concShort > 0 {
		workers = *concShort
	}
	res, err := client.FetchFromCDN(ctx, client.FetchOptions{
		Source:        src,
		OutputPath:    targetOut,
		PoolDir:       *poolDir,
		CDNEndpoint:   cdnVal,
		BlockServer:   *blockServer,
		PublicMeta:    *publicMeta,
		APIKey:        *apiKey,
		Key:           resolvedKey,
		Password:      resolvedPass,
		KEMPrivateKey: resolvedKEMPriv,
		Raw:           *raw,
		Concurrency:   workers,
		Prefetch:      *prefetch,
		CacheDir:      *cacheDir,
		Progress:      prog,
	})
	if err != nil {
		return err
	}
	fmt.Printf("已保存: %s (%s, %d 块, %s, 耗时 %s)\n",
		res.OutputPath, formatHumanBytes(res.Bytes), res.Blocks, res.Method, res.Duration.Round(time.Millisecond))
	return nil
}

func cmdLS(args []string) error {
	fs := flag.NewFlagSet("ls", flag.ContinueOnError)
	profilePath := fs.String("profile", "", "配置文件路径")
	vault := fs.String("vault", "", "仓库名（默认配置仓库）")
	rawBytes := fs.Bool("bytes", false, "以原始字节数显示文件大小")
	asJSON := fs.Bool("json", false, "以 JSON 格式输出")
	if err := parseInterspersedFlags(fs, args); err != nil {
		return err
	}

	remotePath := "/"
	if fs.NArg() >= 1 {
		remotePath = fs.Arg(0)
	}
	prof, err := loadProfileOrHint(*profilePath)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	usedVault, entries, err := client.ListVaultPath(ctx, prof, *vault, remotePath)
	if err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(entries)
	}
	fmt.Printf("[%s] %s (%d 项)\n", usedVault, remotePath, len(entries))
	for _, e := range entries {
		kind := "FILE"
		sizeStr := fmt.Sprintf("%10s", formatHumanBytes(e.SizeBytes))
		if *rawBytes {
			sizeStr = fmt.Sprintf("%10d B", e.SizeBytes)
		}
		if e.IsDir {
			kind = "DIR "
			sizeStr = "         -"
		}
		fmt.Printf("  %s  %s  %s  %s\n", kind, sizeStr, e.UpdatedAt.Local().Format("2006-01-02 15:04"), e.Path)
	}
	return nil
}

func cmdMkdir(args []string) error {
	fs := flag.NewFlagSet("mkdir", flag.ContinueOnError)
	profilePath := fs.String("profile", "", "配置文件路径")
	vault := fs.String("vault", "", "仓库名（默认配置仓库）")
	asJSON := fs.Bool("json", false, "以 JSON 格式输出")
	if err := parseInterspersedFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return errors.New("用法: aran-cli mkdir <remote-dir> [--vault ...] [--json]")
	}
	prof, err := loadProfileOrHint(*profilePath)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	usedVault, createdPath, err := client.MakeVaultDir(ctx, prof, *vault, fs.Arg(0))
	if err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{"vault": usedVault, "path": createdPath, "created": true})
	}
	fmt.Printf("已创建目录: [%s] %s\n", usedVault, createdPath)
	return nil
}

func cmdMV(args []string) error {
	fs := flag.NewFlagSet("mv", flag.ContinueOnError)
	profilePath := fs.String("profile", "", "配置文件路径")
	vault := fs.String("vault", "", "仓库名（默认配置仓库）")
	overwrite := fs.Bool("overwrite", false, "若目标已存在则覆盖")
	force := fs.Bool("f", false, "若目标已存在则覆盖（同 --overwrite）")
	asJSON := fs.Bool("json", false, "以 JSON 格式输出")
	if err := parseInterspersedFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() < 2 {
		return errors.New("用法: aran-cli mv <src-path> <dst-path> [--vault ...] [--overwrite|-f] [--json]")
	}
	prof, err := loadProfileOrHint(*profilePath)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	usedVault, srcPath, dstPath, err := client.MoveVaultNode(ctx, prof, *vault, fs.Arg(0), fs.Arg(1), *overwrite || *force)
	if err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{"vault": usedVault, "src": srcPath, "dst": dstPath, "moved": true})
	}
	fmt.Printf("已移动: [%s] %s -> %s\n", usedVault, srcPath, dstPath)
	return nil
}

func cmdRM(args []string) error {
	fs := flag.NewFlagSet("rm", flag.ContinueOnError)
	profilePath := fs.String("profile", "", "配置文件路径")
	vault := fs.String("vault", "", "仓库名（默认配置仓库）")
	recursive := fs.Bool("recursive", false, "递归删除非空目录")
	recShort := fs.Bool("r", false, "递归删除非空目录（同 --recursive）")
	asJSON := fs.Bool("json", false, "以 JSON 格式输出")
	if err := parseInterspersedFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return errors.New("用法: aran-cli rm <remote-path> [--vault ...] [-r|--recursive] [--json]")
	}
	prof, err := loadProfileOrHint(*profilePath)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	usedVault, deletedPath, err := client.DeleteVaultNode(ctx, prof, *vault, fs.Arg(0), *recursive || *recShort)
	if err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{"vault": usedVault, "path": deletedPath, "deleted": true})
	}
	fmt.Printf("已删除: [%s] %s\n", usedVault, deletedPath)
	return nil
}

func cmdUpload(args []string) error {
	fs := flag.NewFlagSet("upload", flag.ContinueOnError)
	profilePath := fs.String("profile", "", "配置文件路径")
	vault := fs.String("vault", "", "仓库名（默认配置仓库）")
	method := fs.String("method", "", "加密算法 (AES|AES-GCM|AES-GCM-DET|SM4|BLOWFISH|NONE，留空用仓库默认)")
	blockSizeStr := fs.String("block-size", "", "分块大小（如 1MB / 4MB，留空用仓库默认）")
	key := fs.String("key", "", "可选加密密钥（也可设 ARAN_KEY）")
	password := fs.String("password", "", "可选 key_wrap 保护口令（也可设 ARAN_PASSWORD）")
	passwordFile := fs.String("password-file", "", "从文件读取 key_wrap 保护口令")
	kemPub := fs.String("kem-public-key", "", "可选 ML-KEM 公钥 (Base64)，用后量子算法封装密钥（也可设 ARAN_KEM_PUBLIC_KEY）")
	kemPubFile := fs.String("kem-public-key-file", "", "从文件读取 ML-KEM 公钥 (Base64)")
	kemAlg := fs.String("kem", "", "可选 ML-KEM 参数集 (ml-kem-768 | ml-kem-1024)")
	raw := fs.Bool("raw", false, "直接上传已有 .Aran 清单文件（不重新加密）")
	pack := fs.Bool("pack", false, "打包合并目录内的零碎小文件与文件尾部至共享 4MB 块")
	strategy := fs.String("strategy", "hybrid", "零碎打包策略 (hybrid|ffd|stream)")
	recursive := fs.Bool("recursive", true, "配合 --pack 使用，是否递归扫描子目录")
	concurrency := fs.Int("concurrency", client.DefaultDownloadConcurrency, "并发加密上传块数 (1-16，默认 4)")
	concShort := fs.Int("j", 0, "并发加密上传块数（同 --concurrency）")
	asJSON := fs.Bool("json", false, "以 JSON 格式输出结果")
	quiet := fs.Bool("quiet", false, "静默输出进度")
	if err := parseInterspersedFlags(fs, args); err != nil {
		return err
	}

	if fs.NArg() < 1 {
		return errors.New("用法: aran-cli upload <local-file-or-dir> [remote-path] [--vault ...] [--pack]")
	}
	localFile := fs.Arg(0)
	remotePath := ""
	if fs.NArg() >= 2 {
		remotePath = fs.Arg(1)
	}
	if *pack {
		if *raw {
			return errors.New("--pack 不能与 --raw 同时使用")
		}
		if _, err := aran.NormalizePackStrategy(*strategy); err != nil {
			return err
		}
	}
	var blockSize int
	if strings.TrimSpace(*blockSizeStr) != "" {
		n, err := protocol.ParseByteSize(*blockSizeStr)
		if err != nil {
			return err
		}
		blockSize = int(n)
	}

	resolvedKey, err := resolveSecretInput(*key, "", "ARAN_KEY", false)
	if err != nil {
		return err
	}
	resolvedPass, err := resolveSecretInput(*password, *passwordFile, "ARAN_PASSWORD", false)
	if err != nil {
		return err
	}
	resolvedKEMPub, err := resolveSecretInput(*kemPub, *kemPubFile, "ARAN_KEM_PUBLIC_KEY", true)
	if err != nil {
		return err
	}

	prof, err := loadProfileOrHint(*profilePath)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	upWorkers := *concurrency
	if *concShort > 0 {
		upWorkers = *concShort
	}
	var prog io.Writer
	if !*quiet && !*asJSON {
		prog = os.Stderr
	}
	if *pack {
		res, err := client.UploadPackedDir(ctx, prof, client.PackVaultOptions{
			Vault:        *vault,
			LocalDir:     localFile,
			RemoteDir:    remotePath,
			Recursive:    *recursive,
			Method:       *method,
			BlockSize:    blockSize,
			Strategy:     *strategy,
			Concurrency:  upWorkers,
			Key:          resolvedKey,
			Password:     resolvedPass,
			KEMPublicKey: resolvedKEMPub,
			KEM:          *kemAlg,
			Progress:     prog,
		})
		if err != nil {
			return err
		}
		if *asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(res)
		}
		printPackSummary(res)
		return nil
	}

	res, err := client.UploadFile(ctx, prof, client.UploadOptions{
		Vault:        *vault,
		LocalPath:    localFile,
		RemotePath:   remotePath,
		Method:       *method,
		BlockSize:    blockSize,
		Key:          resolvedKey,
		Password:     resolvedPass,
		KEMPublicKey: resolvedKEMPub,
		KEM:          *kemAlg,
		Concurrency:  upWorkers,
		Raw:          *raw,
		Progress:     prog,
	})
	if err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(res)
	}
	fmt.Printf("上传完成: [%s] %s (%s, %d 块, %s, 耗时 %s)\n",
		res.Vault, res.RemotePath, formatHumanBytes(res.SizeBytes), res.Blocks, res.Method, res.Duration.Round(time.Millisecond))
	return nil
}

func cmdDownload(args []string) error {
	fs := flag.NewFlagSet("download", flag.ContinueOnError)
	profilePath := fs.String("profile", "", "配置文件路径")
	vault := fs.String("vault", "", "仓库名（默认配置仓库）")
	outPath := fs.String("o", "", "本地输出路径（也可作为第 2 个位置参数传入）")
	outLong := fs.String("output", "", "本地输出路径（同 -o）")
	key := fs.String("key", "", "可选解密密钥（也可设 ARAN_KEY）")
	password := fs.String("password", "", "可选 key_wrap 解密口令（也可设 ARAN_PASSWORD）")
	passwordFile := fs.String("password-file", "", "从文件读取 key_wrap 解密口令")
	kemPriv := fs.String("kem-private-key", "", "可选 ML-KEM 私钥种子 Base64（也可设 ARAN_KEM_PRIVATE_KEY）")
	kemPrivFile := fs.String("kem-private-key-file", "", "从文件读取 ML-KEM 私钥种子 Base64")
	raw := fs.Bool("raw", false, "仅下载原始 .Aran 清单，不解密")
	concurrency := fs.Int("concurrency", 0, "多线程并发下载块数 (1-32，默认 4)")
	concShort := fs.Int("j", 0, "多线程并发下载块数（同 --concurrency）")
	prefetch := fs.Int("prefetch", 0, "预读块数（兼容参数）")
	quiet := fs.Bool("quiet", false, "静默输出进度")
	if err := parseInterspersedFlags(fs, args); err != nil {
		return err
	}

	if fs.NArg() < 1 {
		return errors.New("用法: aran-cli download <remote-path> [local-file] [--vault ...]")
	}
	remotePath := fs.Arg(0)
	targetOut := strings.TrimSpace(*outPath)
	if targetOut == "" {
		targetOut = strings.TrimSpace(*outLong)
	}
	if targetOut == "" && fs.NArg() >= 2 {
		targetOut = fs.Arg(1)
	}
	resolvedKey, err := resolveSecretInput(*key, "", "ARAN_KEY", false)
	if err != nil {
		return err
	}
	resolvedPass, err := resolveSecretInput(*password, *passwordFile, "ARAN_PASSWORD", false)
	if err != nil {
		return err
	}
	resolvedKEMPriv, err := resolveSecretInput(*kemPriv, *kemPrivFile, "ARAN_KEM_PRIVATE_KEY", true)
	if err != nil {
		return err
	}

	var prog io.Writer = os.Stderr
	if *quiet {
		prog = nil
	}

	prof, err := loadProfileOrHint(*profilePath)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	dlWorkers := *concurrency
	if *concShort > 0 {
		dlWorkers = *concShort
	}
	res, err := client.DownloadFile(ctx, prof, client.DownloadOptions{
		Vault:         *vault,
		RemotePath:    remotePath,
		OutputPath:    targetOut,
		Key:           resolvedKey,
		Password:      resolvedPass,
		KEMPrivateKey: resolvedKEMPriv,
		Raw:           *raw,
		Concurrency:   dlWorkers,
		Prefetch:      *prefetch,
		Progress:      prog,
	})
	if err != nil {
		return err
	}
	fmt.Printf("下载完成: %s (%s, %d 块, %s, 耗时 %s)\n",
		res.OutputPath, formatHumanBytes(res.Bytes), res.Blocks, res.Method, res.Duration.Round(time.Millisecond))
	return nil
}

func writeKeyFile(path string, data []byte, perm os.FileMode, force bool) error {
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		dirPerm := os.FileMode(0o755)
		if perm == 0o600 {
			dirPerm = 0o700
		}
		if err := os.MkdirAll(dir, dirPerm); err != nil {
			return fmt.Errorf("创建目录失败: %w", err)
		}
	}
	if !force {
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
		if err != nil {
			if errors.Is(err, os.ErrExist) {
				return fmt.Errorf("密钥文件已存在: %s（如需覆盖请显式传入 --force）", path)
			}
			return err
		}
		_, writeErr := f.Write(data)
		var syncErr error
		if writeErr == nil {
			syncErr = f.Sync()
		}
		closeErr := f.Close()
		if writeErr != nil {
			_ = os.Remove(path)
			return writeErr
		}
		if syncErr != nil {
			_ = os.Remove(path)
			return syncErr
		}
		if closeErr != nil {
			_ = os.Remove(path)
			return closeErr
		}
		return nil
	}
	return client.WriteFileAtomicPerm(path, data, perm)
}

func cmdKeygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	kemAlg := fs.String("kem", "ml-kem-768", "ML-KEM 参数集 (ml-kem-768 | ml-kem-1024)")
	outPub := fs.String("out-pub", "", "保存公钥 (Base64) 的文件路径")
	outPriv := fs.String("out-priv", "", "保存私钥种子 (Base64, 权限 0600) 的文件路径")
	asJSON := fs.Bool("json", false, "以 JSON 格式输出")
	force := fs.Bool("force", false, "允许覆盖已存在的公钥/私钥文件")
	if err := parseInterspersedFlags(fs, args); err != nil {
		return err
	}

	alg := strings.ToLower(strings.TrimSpace(*kemAlg))
	if alg == "" {
		alg = "ml-kem-768"
	}
	ek, dkSeed, err := aran.GenerateMLKEMKeypair(alg)
	if err != nil {
		return fmt.Errorf("生成 ML-KEM 密钥对失败: %w", err)
	}
	pubB64 := base64.StdEncoding.EncodeToString(ek)
	privB64 := base64.StdEncoding.EncodeToString(dkSeed)

	if pubPath := strings.TrimSpace(*outPub); pubPath != "" {
		if err := writeKeyFile(pubPath, []byte(pubB64+"\n"), 0o644, *force); err != nil {
			return fmt.Errorf("写入公钥文件失败: %w", err)
		}
	}
	privSavedPath := strings.TrimSpace(*outPriv)
	if privSavedPath != "" {
		if err := writeKeyFile(privSavedPath, []byte(privB64+"\n"), 0o600, *force); err != nil {
			return fmt.Errorf("写入私钥文件失败: %w", err)
		}
	}

	if *asJSON {
		out := map[string]any{
			"kem":        alg,
			"public_key": pubB64,
		}
		if strings.TrimSpace(*outPub) != "" {
			out["public_key_file"] = strings.TrimSpace(*outPub)
		}
		if privSavedPath != "" {
			out["private_key_file"] = privSavedPath
		} else {
			out["private_key"] = privB64
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(out)
	}

	fmt.Printf("算法: %s\n", alg)
	if strings.TrimSpace(*outPub) != "" {
		fmt.Printf("公钥已保存: %s\n", strings.TrimSpace(*outPub))
	} else {
		fmt.Printf("公钥 (Base64): %s\n", pubB64)
	}
	if privSavedPath != "" {
		fmt.Printf("私钥已保存 (0600): %s\n", privSavedPath)
	} else {
		fmt.Printf("私钥种子 (Base64, 请妥善离线保存): %s\n", privB64)
	}
	return nil
}

func cmdEncrypt(args []string) error {
	fs := flag.NewFlagSet("encrypt", flag.ContinueOnError)
	outPath := fs.String("o", "", "输出 .Aran 清单路径（默认 <input>.Aran）")
	outLong := fs.String("output", "", "输出 .Aran 清单路径（同 -o）")
	poolDir := fs.String("pool", "", "本地块池输出目录（默认 <清单目录>/meta）")
	method := fs.String("method", "AES-GCM-DET", "加密算法 (AES-GCM-DET|AES-GCM|AES|SM4|BLOWFISH|NONE)")
	blockSizeStr := fs.String("block-size", "4MB", "分块大小（如 64KB / 1MB / 4MB）")
	key := fs.String("key", "", "可选块加密密钥（也可设 ARAN_KEY）")
	embedKey := fs.Bool("embed-key", false, "在清单 key 字段中嵌入明文密钥（仅适用于公开测试内容）")
	password := fs.String("password", "", "可选 key_wrap 保护口令（也可设 ARAN_PASSWORD）")
	passwordFile := fs.String("password-file", "", "从文件读取 key_wrap 保护口令")
	kemPub := fs.String("kem-public-key", "", "可选 ML-KEM 公钥 (Base64)（也可设 ARAN_KEM_PUBLIC_KEY）")
	kemPubFile := fs.String("kem-public-key-file", "", "从文件读取 ML-KEM 公钥 (Base64)")
	kemAlg := fs.String("kem", "ml-kem-768", "ML-KEM 参数集 (ml-kem-768 | ml-kem-1024)")
	if err := parseInterspersedFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return errors.New("用法: aran-cli encrypt <local-file> [-o <output.Aran>] [--pool <meta-dir>]")
	}

	targetOut := strings.TrimSpace(*outPath)
	if targetOut == "" {
		targetOut = strings.TrimSpace(*outLong)
	}
	var blockSize int
	if strings.TrimSpace(*blockSizeStr) != "" {
		n, err := protocol.ParseByteSize(*blockSizeStr)
		if err != nil {
			return err
		}
		blockSize = int(n)
	}

	resolvedKey, err := resolveSecretInput(*key, "", "ARAN_KEY", false)
	if err != nil {
		return err
	}
	resolvedPass, err := resolveSecretInput(*password, *passwordFile, "ARAN_PASSWORD", false)
	if err != nil {
		return err
	}
	resolvedKEMPub, err := resolveSecretInput(*kemPub, *kemPubFile, "ARAN_KEM_PUBLIC_KEY", true)
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	res, err := client.EncryptLocalFile(ctx, client.LocalEncryptOptions{
		InputPath:    fs.Arg(0),
		OutputPath:   targetOut,
		PoolDir:      *poolDir,
		Method:       *method,
		BlockSize:    blockSize,
		Key:          resolvedKey,
		EmbedKey:     *embedKey,
		Password:     resolvedPass,
		KEMPublicKey: resolvedKEMPub,
		KEM:          *kemAlg,
	})
	if err != nil {
		return err
	}
	fmt.Printf("离线加密完成: %s\n  块池目录: %s\n  大小: %s (%d bytes) | %d 块 (%d 唯一) | 算法: %s | 耗时 %s\n",
		res.OutputPath, res.PoolDir, formatHumanBytes(res.SizeBytes), res.SizeBytes, res.Blocks, res.UniqueBlocks, res.Method, res.Duration.Round(time.Millisecond))
	return nil
}

func cmdInspect(args []string) error {
	fs := flag.NewFlagSet("inspect", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "以 JSON 格式输出")
	if err := parseInterspersedFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return errors.New("用法: aran-cli inspect <manifest-file-or-url> [--json]")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	info, err := client.InspectManifest(ctx, fs.Arg(0))
	if err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(info)
	}
	fmt.Printf("清单来源: %s\n", info.Source)
	fmt.Printf("加密算法: %s | 密钥模式: %s\n", info.Method, info.KeyMode)
	fmt.Printf("明文大小: %s (%d bytes) | 分块大小: %s\n", formatHumanBytes(info.Size), info.Size, formatHumanBytes(int64(info.BlockSize)))
	fmt.Printf("块总数:   %d (唯一块: %d, 去重率: %.1f%%)\n", info.BlockCount, info.UniqueBlocks, info.DedupRatio*100)
	if info.Packed {
		fmt.Printf("拼块切片: %d 段子块切片 | 尾部偏移: %d bytes (末尾分片 %d bytes)\n",
			info.PackedEntries, info.TailOffset, info.TailDataBytes)
	}
	if info.PBKDF2Iter > 0 {
		fmt.Printf("PBKDF2:   %d iterations\n", info.PBKDF2Iter)
	}
	return nil
}

func cmdVerify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	poolDir := fs.String("pool", "", "块池目录（默认 <清单目录>/meta）")
	if err := parseInterspersedFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return errors.New("用法: aran-cli verify <manifest-file> [--pool <meta-dir>]")
	}
	res, err := client.VerifyLocalManifest(fs.Arg(0), *poolDir)
	if err != nil {
		return err
	}
	if !res.OK {
		return fmt.Errorf("校验失败 (%s): 验证通过 %d/%d 唯一块，缺失 %d 块 %v，损坏 %d 块 %v",
			res.PoolDir, res.VerifiedBlocks, res.UniqueBlocks, len(res.MissingBlocks), res.MissingBlocks, len(res.CorruptBlocks), res.CorruptBlocks)
	}
	fmt.Printf("校验通过: %s (%d/%d 唯一块，共 %d 个清单条目，SHA-1 全部匹配)\n",
		res.ManifestPath, res.VerifiedBlocks, res.UniqueBlocks, res.TotalBlocks)
	return nil
}

func cmdWarm(args []string) error {
	fs := flag.NewFlagSet("warm", flag.ContinueOnError)
	profilePath := fs.String("profile", "", "配置文件路径")
	vault := fs.String("vault", "", "仓库名（默认配置仓库）")
	recursive := fs.Bool("recursive", true, "目录是否递归包含子目录")
	mode := fs.String("mode", client.WarmModeLocal, "预热模式 (local=本地缓存 | cdn=仅边缘HEAD | both=两者)")
	concurrency := fs.Int("concurrency", 4, "并发预热块工作协程数 (1-16，默认 4)")
	concShort := fs.Int("j", 0, "并发预热块工作协程数（同 --concurrency）")
	cdn := fs.String("cdn", "", "可选 CDN 基址（离线/URL 模式自动推导 /meta 或默认 "+client.DefaultCDNEndpoint+"）")
	blockServer := fs.String("blockserver", "", "可选 BlockServer 地址")
	publicMeta := fs.Bool("public-meta", false, "BlockServer 使用公开 /meta/<hash> 路径")
	apiKey := fs.String("api-key", "", "可选 BlockServer API Key")
	cacheDir := fs.String("cache-dir", "", "本地缓存目录（传 - 禁用磁盘缓存）")
	cacheDisk := fs.String("cache-disk", "", "本地磁盘缓存上限（如 4GB 或 80%）")
	cacheMem := fs.String("cache-mem", "", "本地内存缓存上限（如 128MB）")
	quiet := fs.Bool("quiet", false, "静默输出进度")
	asJSON := fs.Bool("json", false, "以 JSON 格式输出结果")
	if err := parseInterspersedFlags(fs, args); err != nil {
		return err
	}

	normMode, err := client.NormalizeWarmMode(*mode)
	if err != nil {
		return err
	}
	if strings.TrimSpace(*cacheMem) != "" {
		if _, err := protocol.ParseByteSize(*cacheMem); err != nil {
			return fmt.Errorf("无效的 --cache-mem %q: %w", *cacheMem, err)
		}
	}
	if strings.TrimSpace(*cacheDisk) != "" {
		if _, _, err := protocol.ParseDiskCacheLimit(*cacheDisk); err != nil {
			return fmt.Errorf("无效的 --cache-disk %q: %w", *cacheDisk, err)
		}
	}

	var vaultSet, cdnSet, bsSet bool
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "vault":
			vaultSet = true
		case "cdn":
			cdnSet = true
		case "blockserver":
			bsSet = true
		}
	})

	target := ""
	if fs.NArg() >= 1 {
		target = fs.Arg(0)
	} else if vaultSet {
		target = "/"
	} else {
		return errors.New("用法: aran-cli warm <remote-path|local-file-or-dir|url|aran://> [--vault ...] [--recursive=true] [--mode local|cdn|both]")
	}

	var prog io.Writer
	if !*quiet && !*asJSON {
		prog = os.Stderr
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	useStandalone := false
	if !vaultSet {
		if client.IsAranURL(target) || strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://") || cdnSet || bsSet {
			useStandalone = true
		} else if target != "/" {
			if fi, statErr := os.Stat(target); statErr == nil {
				if !strings.HasPrefix(target, "/") || protocol.HasAranSuffix(target) {
					useStandalone = true
				} else if fi.IsDir() {
					if _, pErr := client.LoadProfile(*profilePath); pErr != nil {
						useStandalone = true
					}
				}
			}
		}
	}

	warmWorkers := *concurrency
	if *concShort > 0 {
		warmWorkers = *concShort
	}

	var res *client.WarmResult
	if useStandalone {
		res, err = client.WarmSource(ctx, client.WarmSourceOptions{
			Source:      target,
			Recursive:   *recursive,
			Mode:        normMode,
			CDNEndpoint: *cdn,
			BlockServer: *blockServer,
			PublicMeta:  *publicMeta,
			APIKey:      *apiKey,
			CacheDir:    *cacheDir,
			CacheDisk:   *cacheDisk,
			CacheMem:    *cacheMem,
			Concurrency: warmWorkers,
			Progress:    prog,
		})
	} else {
		prof, pErr := loadProfileOrHint(*profilePath)
		if pErr != nil {
			return fmt.Errorf("%w（若需离线预热外部 URL/目录请传 --cdn 或本地相对路径）", pErr)
		}
		res, err = client.WarmVault(ctx, prof, client.WarmVaultOptions{
			Vault:       *vault,
			Path:        target,
			Recursive:   *recursive,
			Mode:        normMode,
			Concurrency: warmWorkers,
			Progress:    prog,
		})
	}
	if err != nil {
		return err
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if eErr := enc.Encode(res); eErr != nil {
			return eErr
		}
	} else {
		vaultLabel := ""
		if res.Vault != "" {
			vaultLabel = fmt.Sprintf(" [%s]", res.Vault)
		}
		fmt.Printf("预热完成%s: %s (模式 %s, 耗时 %s)\n",
			vaultLabel, res.Target, res.Mode, res.Duration.Round(time.Millisecond))
		fmt.Printf("  扫描: %d 目录 / %d 文件 (失败 %d) | 清单条目: %d (去重唯一块: %d)\n",
			res.DirsScanned, res.FilesTotal, res.FilesFailed, res.TotalEntries, res.UniqueBlocks)
		fmt.Printf("  块统计: 本地命中 %d (%.2f MB) | 新拉取 %d (%.2f MB) | HEAD %d | 失败 %d\n",
			res.BlocksCached, float64(res.BytesCached)/(1024*1024),
			res.BlocksFetched, float64(res.BytesFetched)/(1024*1024),
			res.BlocksHeaded, res.BlocksFailed)
	}

	if res.BlocksFailed > 0 || res.FilesFailed > 0 {
		return fmt.Errorf("预热部分失败: %d 个文件错误, %d 个块失败", res.FilesFailed, res.BlocksFailed)
	}
	return nil
}

func hasNonRootLocalAncestor(p string) bool {
	if p == "" {
		return false
	}
	if _, err := os.Stat(p); err == nil {
		return true
	}
	cur := filepath.Clean(p)
	vol := filepath.VolumeName(cur)
	root := vol + string(filepath.Separator)
	for {
		parent := filepath.Dir(cur)
		if parent == cur || parent == root || parent == "." {
			return false
		}
		if _, err := os.Stat(parent); err == nil {
			return true
		}
		cur = parent
	}
}

func printPackSummary(res *client.PackResult) {
	if res == nil {
		return
	}
	scope := res.OutputDir
	if res.Vault != "" {
		scope = fmt.Sprintf("[%s] %s", res.Vault, res.OutputDir)
	}
	fmt.Printf("打包完成: %s (策略 %s, %s, 块大小 %d bytes, 耗时 %s)\n",
		scope, res.Strategy, res.Method, res.BlockSize, res.Duration.Round(time.Millisecond))
	fmt.Printf("  文件: %d 个 (空文件 %d) | 整块: %d | 合并碎片: %d -> %d 个合并块\n",
		res.FilesTotal, res.EmptyFiles, res.FullBlocks, res.PackFragments, res.PackBlocks)
	fmt.Printf("  去重块数: %d -> %d (节省 %d 块, 约 %.2f MB)\n",
		res.UnpackedBlocksEst, res.ActualUnique, res.BlocksSaved, float64(res.BytesSavedEst)/(1024*1024))
}

func printCompactSummary(res *client.CompactResult) {
	if res == nil {
		return
	}
	scope := res.Target
	if res.Vault != "" {
		scope = fmt.Sprintf("[%s] %s", res.Vault, res.Target)
	}
	modeLabel := "碎片整理完成"
	if res.DryRun {
		modeLabel = "碎片整理模拟 (dry-run)"
	}
	fmt.Printf("%s: %s (策略 %s, 利用率阈值 %.0f%%, 耗时 %s)\n",
		modeLabel, scope, res.Strategy, res.Threshold*100, res.Duration.Round(time.Millisecond))
	fmt.Printf("  扫描文件: %d | 符合条件: %d | 已整理: %d | 跳过: %d | 失败: %d\n",
		res.FilesScanned, res.FilesEligible, res.FilesCompacted, res.FilesSkipped, res.FilesFailed)
	fmt.Printf("  块替换: %d -> %d (节省 %d 块, 约 %.2f MB)\n",
		res.OldBlocksReplaced, res.NewPackBlocks, res.BlocksSaved, float64(res.BytesSavedEst)/(1024*1024))
	if res.PrunedBlocks > 0 {
		fmt.Printf("  清理旧块: %d 个 (%.2f MB)\n",
			res.PrunedBlocks, float64(res.PrunedBytes)/(1024*1024))
	}
}

func cmdPack(args []string) error {
	fs := flag.NewFlagSet("pack", flag.ContinueOnError)
	profilePath := fs.String("profile", "", "配置文件路径")
	vault := fs.String("vault", "", "仓库名（指定时或目标为远端路径则打包上传至 Vault）")
	outDir := fs.String("o", "", "输出目录（离线目录或 Vault 远端目录）")
	outLong := fs.String("output", "", "输出目录（同 -o）")
	poolDir := fs.String("pool", "", "本地块池目录（仅离线模式，默认 <out-dir>/meta）")
	recursive := fs.Bool("recursive", true, "是否递归扫描子目录")
	method := fs.String("method", "", "加密算法 (AES-GCM-DET|AES-GCM|AES|SM4|NONE，离线默认 AES-GCM-DET)")
	blockSizeStr := fs.String("block-size", "", "分块大小（如 4MB / 1MB）")
	strategy := fs.String("strategy", "hybrid", "零碎文件合并策略 (hybrid|ffd|stream)")
	concurrency := fs.Int("concurrency", 0, "并发加密块数（默认 CPU 核数）")
	concShort := fs.Int("j", 0, "并发加密块数（同 --concurrency）")
	key := fs.String("key", "", "可选加密密钥（也可设 ARAN_KEY）")
	embedKey := fs.Bool("embed-key", false, "将加密密钥直接写入 .Aran 清单（仅离线模式）")
	password := fs.String("password", "", "可选 key_wrap 保护口令（也可设 ARAN_PASSWORD）")
	passwordFile := fs.String("password-file", "", "从文件读取 key_wrap 保护口令")
	kemPub := fs.String("kem-public-key", "", "可选 ML-KEM 公钥 (Base64)（也可设 ARAN_KEM_PUBLIC_KEY）")
	kemPubFile := fs.String("kem-public-key-file", "", "从文件读取 ML-KEM 公钥 (Base64)")
	kemAlg := fs.String("kem", "", "可选 ML-KEM 参数集 (ml-kem-768 | ml-kem-1024)")
	asJSON := fs.Bool("json", false, "以 JSON 格式输出结果")
	quiet := fs.Bool("quiet", false, "静默输出进度")
	if err := parseInterspersedFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return errors.New("用法: aran-cli pack <local-dir-or-file> [out-dir|remote-dir] [--pool <meta-dir>] [--vault ...] [--strategy hybrid|ffd|stream] [--json]")
	}

	inputPath := fs.Arg(0)
	dst := strings.TrimSpace(*outDir)
	if dst == "" {
		dst = strings.TrimSpace(*outLong)
	}
	if dst == "" && fs.NArg() >= 2 {
		dst = strings.TrimSpace(fs.Arg(1))
	}
	packWorkers := *concurrency
	if *concShort > 0 {
		packWorkers = *concShort
	}

	if _, err := aran.NormalizePackStrategy(*strategy); err != nil {
		return err
	}
	var blockSize int
	if strings.TrimSpace(*blockSizeStr) != "" {
		n, err := protocol.ParseByteSize(*blockSizeStr)
		if err != nil {
			return err
		}
		blockSize = int(n)
	}

	resolvedKey, err := resolveSecretInput(*key, "", "ARAN_KEY", false)
	if err != nil {
		return err
	}
	resolvedPass, err := resolveSecretInput(*password, *passwordFile, "ARAN_PASSWORD", false)
	if err != nil {
		return err
	}
	resolvedKEMPub, err := resolveSecretInput(*kemPub, *kemPubFile, "ARAN_KEM_PUBLIC_KEY", true)
	if err != nil {
		return err
	}

	useVault := strings.TrimSpace(*vault) != ""
	var cachedProf *client.Profile
	if !useVault && strings.TrimSpace(*poolDir) == "" && !*embedKey && strings.HasPrefix(dst, "/") && !hasNonRootLocalAncestor(dst) {
		if prof, pErr := client.LoadProfile(*profilePath); pErr == nil {
			cachedProf = prof
			useVault = true
		}
	}

	var prog io.Writer
	if !*quiet && !*asJSON {
		prog = os.Stderr
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	var res *client.PackResult
	if useVault {
		if *embedKey {
			return errors.New("--embed-key 仅支持离线本地打包")
		}
		if strings.TrimSpace(*poolDir) != "" {
			return errors.New("--pool 仅支持离线本地打包")
		}
		prof := cachedProf
		if prof == nil {
			var pErr error
			prof, pErr = loadProfileOrHint(*profilePath)
			if pErr != nil {
				return pErr
			}
		}
		res, err = client.UploadPackedDir(ctx, prof, client.PackVaultOptions{
			Vault:        *vault,
			LocalDir:     inputPath,
			RemoteDir:    dst,
			Recursive:    *recursive,
			Method:       *method,
			BlockSize:    blockSize,
			Strategy:     *strategy,
			Concurrency:  packWorkers,
			Key:          resolvedKey,
			Password:     resolvedPass,
			KEMPublicKey: resolvedKEMPub,
			KEM:          *kemAlg,
			Progress:     prog,
		})
	} else {
		res, err = client.PackLocalDir(ctx, client.PackOptions{
			InputDir:     inputPath,
			OutputDir:    dst,
			PoolDir:      *poolDir,
			Recursive:    *recursive,
			Method:       *method,
			BlockSize:    blockSize,
			Strategy:     *strategy,
			Concurrency:  packWorkers,
			Key:          resolvedKey,
			EmbedKey:     *embedKey,
			Password:     resolvedPass,
			KEMPublicKey: resolvedKEMPub,
			KEM:          *kemAlg,
			Progress:     prog,
		})
	}
	if err != nil {
		return err
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(res)
	}
	printPackSummary(res)
	return nil
}

func cmdCompact(args []string) error {
	fs := flag.NewFlagSet("compact", flag.ContinueOnError)
	profilePath := fs.String("profile", "", "配置文件路径")
	vault := fs.String("vault", "", "仓库名（指定时或目标为远端路径则整理 Vault 目录）")
	poolDir := fs.String("pool", "", "本地块池目录（仅离线模式，默认 <target>/meta）")
	recursive := fs.Bool("recursive", true, "是否递归扫描子目录")
	strategy := fs.String("strategy", "hybrid", "合并策略 (hybrid|ffd|stream)")
	threshold := fs.Float64("threshold", 0.75, "块利用率阈值 (0, 1]，低于此比例才触发合并")
	dryRun := fs.Bool("dry-run", false, "仅计算整理方案并估算可节省块数，不修改文件或清单")
	prune := fs.Bool("prune-unreferenced", false, "仅离线模式：无跳过/失败文件时删除被替换的未引用本地旧块")
	concurrency := fs.Int("concurrency", 0, "并发数（默认 CPU 核数）")
	concShort := fs.Int("j", 0, "并发数（同 --concurrency）")
	key := fs.String("key", "", "可选解密密钥（也可设 ARAN_KEY）")
	password := fs.String("password", "", "可选 key_wrap 解密口令（也可设 ARAN_PASSWORD）")
	passwordFile := fs.String("password-file", "", "从文件读取 key_wrap 解密口令")
	kemPriv := fs.String("kem-private-key", "", "可选 ML-KEM 私钥种子 Base64（也可设 ARAN_KEM_PRIVATE_KEY）")
	kemPrivFile := fs.String("kem-private-key-file", "", "从文件读取 ML-KEM 私钥种子 Base64")
	asJSON := fs.Bool("json", false, "以 JSON 格式输出结果")
	quiet := fs.Bool("quiet", false, "静默输出进度")
	if err := parseInterspersedFlags(fs, args); err != nil {
		return err
	}

	target := ""
	if fs.NArg() >= 1 {
		target = strings.TrimSpace(fs.Arg(0))
	} else if strings.TrimSpace(*vault) != "" {
		target = "/"
	} else {
		return errors.New("用法: aran-cli compact <target-dir|remote-dir> [--pool <meta-dir>] [--vault ...] [--dry-run] [--json]")
	}

	if _, err := aran.NormalizePackStrategy(*strategy); err != nil {
		return err
	}
	if *threshold <= 0 || *threshold > 1 {
		return fmt.Errorf("threshold 必须在 (0, 1] 范围内，当前为 %.4f", *threshold)
	}

	resolvedKey, err := resolveSecretInput(*key, "", "ARAN_KEY", false)
	if err != nil {
		return err
	}
	resolvedPass, err := resolveSecretInput(*password, *passwordFile, "ARAN_PASSWORD", false)
	if err != nil {
		return err
	}
	resolvedKEMPriv, err := resolveSecretInput(*kemPriv, *kemPrivFile, "ARAN_KEM_PRIVATE_KEY", true)
	if err != nil {
		return err
	}

	useVault := strings.TrimSpace(*vault) != ""
	var cachedProf *client.Profile
	if !useVault && strings.TrimSpace(*poolDir) == "" && !*prune {
		if _, stErr := os.Stat(target); errors.Is(stErr, os.ErrNotExist) && strings.HasPrefix(target, "/") {
			if prof, pErr := client.LoadProfile(*profilePath); pErr == nil {
				cachedProf = prof
				useVault = true
			}
		}
	}

	var prog io.Writer
	if !*quiet && !*asJSON {
		prog = os.Stderr
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	compactWorkers := *concurrency
	if *concShort > 0 {
		compactWorkers = *concShort
	}
	opts := client.CompactOptions{
		Target:            target,
		PoolDir:           *poolDir,
		Vault:             *vault,
		Recursive:         *recursive,
		Strategy:          *strategy,
		Threshold:         *threshold,
		DryRun:            *dryRun,
		PruneUnreferenced: *prune,
		Concurrency:       compactWorkers,
		Key:               resolvedKey,
		Password:          resolvedPass,
		KEMPrivateKey:     resolvedKEMPriv,
		Progress:          prog,
	}

	var res *client.CompactResult
	if useVault {
		if strings.TrimSpace(*poolDir) != "" || *prune {
			return errors.New("--pool / --prune-unreferenced 仅支持离线本地块池目录")
		}
		prof := cachedProf
		if prof == nil {
			var pErr error
			prof, pErr = loadProfileOrHint(*profilePath)
			if pErr != nil {
				return pErr
			}
		}
		res, err = client.CompactVault(ctx, prof, opts)
	} else {
		res, err = client.CompactLocalDir(ctx, opts)
	}
	if err != nil {
		return err
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(res); err != nil {
			return err
		}
		if res.FilesFailed > 0 {
			return fmt.Errorf("碎片整理部分失败: %d 个文件出错", res.FilesFailed)
		}
		return nil
	}
	printCompactSummary(res)
	if res.FilesFailed > 0 {
		return fmt.Errorf("碎片整理部分失败: %d 个文件出错", res.FilesFailed)
	}
	return nil
}

func cmdUnpack(args []string) error {
	fs := flag.NewFlagSet("unpack", flag.ContinueOnError)
	profilePath := fs.String("profile", "", "配置文件路径")
	vault := fs.String("vault", "", "仓库名（指定时或来源为远端路径则解包 Vault 文件）")
	outPath := fs.String("o", "", "输出 .Aran 文件路径（离线）或 Vault 目标路径（远端）")
	outLong := fs.String("output", "", "输出 .Aran 文件路径或 Vault 目标路径（同 -o）")
	poolDir := fs.String("pool", "", "源本地块池目录（仅离线模式，默认 <manifest-dir>/meta）")
	outPoolDir := fs.String("out-pool", "", "可选独立目标块池目录（仅离线模式，默认复用 --pool）")
	key := fs.String("key", "", "源清单解密密钥（也可设 ARAN_KEY）")
	password := fs.String("password", "", "源清单 key_wrap 口令（也可设 ARAN_PASSWORD）")
	passwordFile := fs.String("password-file", "", "从文件读取源清单 key_wrap 口令")
	kemPriv := fs.String("kem-private-key", "", "源清单 ML-KEM 私钥种子 Base64（也可设 ARAN_KEM_PRIVATE_KEY）")
	kemPrivFile := fs.String("kem-private-key-file", "", "从文件读取源清单 ML-KEM 私钥种子 Base64")
	newMethod := fs.String("new-method", "", "可选重加密算法 (AES-GCM-DET|AES-GCM|AES|SM4|NONE)")
	newBlockSizeStr := fs.String("new-block-size", "", "可选重加密分块大小（如 4MB）")
	newKey := fs.String("new-key", "", "可选新块加密密钥")
	newEmbedKey := fs.Bool("new-embed-key", false, "将新密钥写入输出 .Aran 清单（仅离线模式）")
	newPassword := fs.String("new-password", "", "可选新 key_wrap 保护口令")
	newPasswordFile := fs.String("new-password-file", "", "从文件读取新 key_wrap 保护口令")
	newKEMPub := fs.String("new-kem-public-key", "", "可选新 ML-KEM 公钥 (Base64)")
	newKEMPubFile := fs.String("new-kem-public-key-file", "", "从文件读取新 ML-KEM 公钥 (Base64)")
	newKEM := fs.String("new-kem", "", "可选新 ML-KEM 参数集 (ml-kem-768 | ml-kem-1024)")
	asJSON := fs.Bool("json", false, "以 JSON 格式输出结果")
	if err := parseInterspersedFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return errors.New("用法: aran-cli unpack <source.Aran|remote-file> [-o <out.Aran>] [--pool <meta-dir>] [--vault ...] [--json]")
	}
	src := strings.TrimSpace(fs.Arg(0))
	dst := strings.TrimSpace(*outPath)
	if dst == "" {
		dst = strings.TrimSpace(*outLong)
	}
	if dst == "" && fs.NArg() >= 2 {
		dst = strings.TrimSpace(fs.Arg(1))
	}

	var newBS int
	if strings.TrimSpace(*newBlockSizeStr) != "" {
		n, err := protocol.ParseByteSize(*newBlockSizeStr)
		if err != nil {
			return err
		}
		newBS = int(n)
	}

	resolvedKey, err := resolveSecretInput(*key, "", "ARAN_KEY", false)
	if err != nil {
		return err
	}
	resolvedPass, err := resolveSecretInput(*password, *passwordFile, "ARAN_PASSWORD", false)
	if err != nil {
		return err
	}
	resolvedKEMPriv, err := resolveSecretInput(*kemPriv, *kemPrivFile, "ARAN_KEM_PRIVATE_KEY", true)
	if err != nil {
		return err
	}
	resolvedNewPass, err := resolveSecretInput(*newPassword, *newPasswordFile, "", false)
	if err != nil {
		return err
	}
	resolvedNewKEMPub, err := resolveSecretInput(*newKEMPub, *newKEMPubFile, "", true)
	if err != nil {
		return err
	}

	var prof *client.Profile
	if strings.TrimSpace(*vault) != "" {
		var pErr error
		prof, pErr = loadProfileOrHint(*profilePath)
		if pErr != nil {
			return pErr
		}
	} else if strings.TrimSpace(*poolDir) == "" && strings.TrimSpace(*outPoolDir) == "" && !*newEmbedKey {
		if _, stErr := os.Stat(src); errors.Is(stErr, os.ErrNotExist) && strings.HasPrefix(src, "/") {
			prof, _ = client.LoadProfile(*profilePath)
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	res, err := client.UnpackManifest(ctx, prof, client.UnpackOptions{
		Source:          src,
		OutputPath:      dst,
		PoolDir:         *poolDir,
		OutPoolDir:      *outPoolDir,
		Vault:           *vault,
		Key:             resolvedKey,
		Password:        resolvedPass,
		KEMPrivateKey:   resolvedKEMPriv,
		NewMethod:       *newMethod,
		NewBlockSize:    newBS,
		NewKey:          *newKey,
		NewEmbedKey:     *newEmbedKey,
		NewPassword:     resolvedNewPass,
		NewKEMPublicKey: resolvedNewKEMPub,
		NewKEM:          *newKEM,
	})
	if err != nil {
		return err
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(res)
	}
	targetDesc := res.OutputPath
	if res.Vault != "" {
		targetDesc = fmt.Sprintf("[%s] %s", res.Vault, res.OutputPath)
	}
	fmt.Printf("解包完成: %s -> %s (%s, 块大小 %d bytes, %d 独立块, 耗时 %s)\n",
		res.Source, targetDesc, res.Method, res.BlockSize, res.Blocks, res.Duration.Round(time.Millisecond))
	return nil
}

func cmdDebug(args []string) error {
	const usage = `用法: aran-cli debug <status | set | test> [选项]

子命令:
  status   查看当前 Debug 日志与 Sentry 上报状态（默认全部关闭）
  set      修改并保存本机 Debug / Sentry 配置（运行 'aran-cli debug set --help' 查看所有选项）
  test     触发一次诊断测试（仅在对应开关开启时写入 Debug 日志与上报 Sentry）`
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, usage)
		return errors.New("缺少 debug 子命令（支持 status | set | test）")
	}
	if isHelpArg(args[0]) {
		fmt.Println(usage)
		return nil
	}
	sub := args[0]
	rest := args[1:]

	switch sub {
	case "status":
		fs := flag.NewFlagSet("debug status", flag.ContinueOnError)
		profilePath := fs.String("profile", "", "配置文件路径")
		asJSON := fs.Bool("json", false, "以 JSON 格式输出")
		if err := parseInterspersedFlags(fs, rest); err != nil {
			return err
		}
		cfg, cfgPath, err := client.LoadDebugConfig(*profilePath)
		if err != nil {
			return err
		}
		eff := client.ApplyDebugEnvOverrides(cfg)
		if cliDebugOverride != nil {
			eff.Enabled = *cliDebugOverride
		}
		if cliLogFileOverride != "" {
			if cliLogFileOverride == "-" {
				eff.LogFile = ""
			} else {
				eff.LogFile = cliLogFileOverride
			}
		}
		st := client.DiagnosticsStatus{
			ConfigPath:        cfgPath,
			DebugEnabled:      eff.Enabled,
			LogFile:           eff.LogFile,
			SentryEnabled:     eff.SentryEnabled,
			SentryActive:      eff.SentryEnabled && strings.TrimSpace(eff.SentryDSN) != "",
			HasSentryDSN:      strings.TrimSpace(eff.SentryDSN) != "",
			SentryDSNMasked:   client.MaskSentryDSN(eff.SentryDSN),
			SentryEnvironment: eff.SentryEnvironment,
			SentrySampleRate:  eff.SentrySampleRate,
			Release:           "aran-cli@" + version,
		}
		if *asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(st)
		}
		fmt.Printf("调试与 Sentry 状态:\n")
		fmt.Printf("  配置文件:     %s\n", st.ConfigPath)
		fmt.Printf("  Debug 日志:   %v\n", st.DebugEnabled)
		if st.LogFile != "" {
			fmt.Printf("  日志文件:     %s\n", st.LogFile)
		}
		fmt.Printf("  Sentry 开关:  %v (生效中=%v)\n", st.SentryEnabled, st.SentryActive)
		if st.HasSentryDSN {
			fmt.Printf("  Sentry DSN:   %s\n", st.SentryDSNMasked)
		} else {
			fmt.Printf("  Sentry DSN:   未配置\n")
		}
		fmt.Printf("  环境 / 采样:  %s / %.2f (Release: %s)\n", st.SentryEnvironment, st.SentrySampleRate, st.Release)
		return nil

	case "set":
		fs := flag.NewFlagSet("debug set", flag.ContinueOnError)
		profilePath := fs.String("profile", "", "配置文件路径")
		enabledStr := fs.String("enabled", "", "是否开启 Debug 日志 (true|false)")
		logFile := fs.String("log-file", "", "可选 Debug 日志文件路径（传 '-' 清空，仅在 enabled=true 时写入）")
		sentryStr := fs.String("sentry", "", "是否开启 Sentry 错误捕获上报 (true|false，默认关闭)")
		sentryDSN := fs.String("sentry-dsn", "", "可选自定义 Sentry DSN（默认已预置 sentry.ivjn.us；传 '-' 清空，传 'default' 恢复默认）")
		sentryDSNFile := fs.String("sentry-dsn-file", "", "从文件读取 Sentry DSN")
		sentryEnv := fs.String("sentry-env", "", "Sentry 环境名（默认 production）")
		sampleRate := fs.Float64("sentry-sample-rate", -1, "Sentry 采样率 (0.01-1.0，默认 1.0)")
		asJSON := fs.Bool("json", false, "以 JSON 格式输出")
		if err := parseInterspersedFlags(fs, rest); err != nil {
			return err
		}

		cfg, _, err := client.LoadDebugConfig(*profilePath)
		if err != nil {
			return err
		}
		changed := false
		if *enabledStr != "" {
			v, err := parseBoolFlag("enabled", *enabledStr)
			if err != nil {
				return err
			}
			cfg.Enabled = v
			changed = true
		}
		if *logFile != "" {
			if *logFile == "-" {
				cfg.LogFile = ""
			} else {
				cfg.LogFile = strings.TrimSpace(*logFile)
			}
			changed = true
		}
		if *sentryStr != "" {
			v, err := parseBoolFlag("sentry", *sentryStr)
			if err != nil {
				return err
			}
			cfg.SentryEnabled = v
			changed = true
		}
		if *sentryDSN == "-" {
			cfg.SentryDSN = ""
			changed = true
		} else if strings.EqualFold(strings.TrimSpace(*sentryDSN), "default") {
			cfg.SentryDSN = client.DefaultSentryDSN
			changed = true
		} else if strings.TrimSpace(*sentryDSN) != "" || strings.TrimSpace(*sentryDSNFile) != "" {
			resolvedDSN, err := resolveSecretInput(*sentryDSN, *sentryDSNFile, "", true)
			if err != nil {
				return err
			}
			if err := client.ValidateSentryDSN(resolvedDSN); err != nil {
				return err
			}
			cfg.SentryDSN = resolvedDSN
			changed = true
		}
		if strings.TrimSpace(*sentryEnv) != "" {
			cfg.SentryEnvironment = strings.TrimSpace(*sentryEnv)
			changed = true
		}
		if *sampleRate >= 0 {
			if *sampleRate <= 0 || *sampleRate > 1 {
				return fmt.Errorf("--sentry-sample-rate 必须在 (0, 1] 范围内，当前为 %.4f", *sampleRate)
			}
			cfg.SentrySampleRate = *sampleRate
			changed = true
		}
		if !changed {
			return errors.New("未指定任何修改项，请传入 --enabled / --log-file / --sentry / --sentry-dsn 等参数")
		}
		cfg.Normalize()

		cfgPath, err := client.SaveDebugConfig(*profilePath, cfg)
		if err != nil {
			return fmt.Errorf("保存调试配置失败: %w", err)
		}
		if err := client.InitDiagnostics(cfg, "aran-cli@"+version, cfgPath); err != nil {
			return fmt.Errorf("配置已保存，但初始化失败: %w", err)
		}
		st := client.CurrentDiagnosticsStatus()
		if *asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(st)
		}
		fmt.Printf("已保存调试与 Sentry 配置 (%s):\n", st.ConfigPath)
		fmt.Printf("  Debug 日志:  %v", st.DebugEnabled)
		if st.LogFile != "" {
			fmt.Printf(" (文件: %s)", st.LogFile)
		}
		fmt.Println()
		fmt.Printf("  Sentry 上报: %v (生效中=%v", st.SentryEnabled, st.SentryActive)
		if st.HasSentryDSN {
			fmt.Printf(", DSN=%s", st.SentryDSNMasked)
		}
		fmt.Printf(", 环境=%s, 采样=%.2f)\n", st.SentryEnvironment, st.SentrySampleRate)
		if st.SentryEnabled && !st.HasSentryDSN {
			fmt.Println("提示: 已开启 Sentry 开关，但尚未配置 --sentry-dsn，配置后才会实际捕获并上报。")
		}
		return nil

	case "test":
		fs := flag.NewFlagSet("debug test", flag.ContinueOnError)
		profilePath := fs.String("profile", "", "配置文件路径")
		message := fs.String("message", "aran-cli diagnostics test event", "测试事件消息内容")
		asJSON := fs.Bool("json", false, "以 JSON 格式输出")
		if err := parseInterspersedFlags(fs, rest); err != nil {
			return err
		}
		cfg, cfgPath, err := client.LoadDebugConfig(*profilePath)
		if err != nil {
			return err
		}
		eff := client.ApplyDebugEnvOverrides(cfg)
		if cliDebugOverride != nil {
			eff.Enabled = *cliDebugOverride
		}
		if cliLogFileOverride != "" {
			if cliLogFileOverride == "-" {
				eff.LogFile = ""
			} else {
				eff.LogFile = cliLogFileOverride
			}
		}
		if err := client.InitDiagnostics(eff, "aran-cli@"+version, cfgPath); err != nil {
			return err
		}

		debugLogged := client.IsDebugEnabled()
		if debugLogged {
			client.Debugf("diagnostics", "test event: %s", *message)
		}
		eventID := ""
		flushed := true
		if client.IsSentryActive() {
			eventID = client.CaptureMessage("info", "diagnostics", *message, map[string]string{"source": "cli_test"})
			flushed = client.FlushDiagnostics(2 * time.Second)
		}
		res := map[string]any{
			"debug_logged": debugLogged,
			"sentry_sent":  eventID != "",
			"event_id":     eventID,
			"flushed":      flushed,
			"status":       client.CurrentDiagnosticsStatus(),
		}
		if *asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(res)
		}
		if debugLogged {
			fmt.Println("Debug 日志: 已输出测试日志")
		} else {
			fmt.Println("Debug 日志: 未开启（已跳过，可运行 'aran-cli debug set --enabled true' 开启）")
		}
		if eventID != "" {
			fmt.Printf("Sentry 上报: 已捕获并发送 (event_id=%s, flushed=%v)\n", eventID, flushed)
		} else {
			fmt.Println("Sentry 上报: 未开启或未配置 DSN（已跳过，可运行 'aran-cli debug set --sentry true --sentry-dsn <DSN>' 开启）")
		}
		return nil

	default:
		return fmt.Errorf("未知 debug 子命令: %s（支持 status | set | test）", sub)
	}
}

package client

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/getsentry/sentry-go"
)

// DefaultSentryDSN is the preconfigured public ingest DSN for the official aran-cli Sentry project.
// Sentry capture remains strictly disabled until SentryEnabled is explicitly turned on.
const DefaultSentryDSN = "https://ae14abaf69bb0211450cef569a511469@sentry.ivjn.us/12"

// DebugConfig controls local debug logging and opt-in Sentry error reporting.
// Both debug logging and Sentry capture are strictly OFF by default and only
// activate when explicitly enabled in configuration (or via CLI flags / env vars).
type DebugConfig struct {
	Enabled           bool    `json:"enabled"`
	LogFile           string  `json:"log_file,omitempty"`
	SentryEnabled     bool    `json:"sentry_enabled"`
	SentryDSN         string  `json:"sentry_dsn"`
	SentryEnvironment string  `json:"sentry_environment,omitempty"`
	SentrySampleRate  float64 `json:"sentry_sample_rate,omitempty"`
}

// DiagnosticsStatus is the redacted runtime view exposed to CLI status and Web UI.
type DiagnosticsStatus struct {
	ConfigPath        string  `json:"config_path,omitempty"`
	DebugEnabled      bool    `json:"debug_enabled"`
	LogFile           string  `json:"log_file,omitempty"`
	SentryEnabled     bool    `json:"sentry_enabled"`
	SentryActive      bool    `json:"sentry_active"`
	HasSentryDSN      bool    `json:"has_sentry_dsn"`
	SentryDSNMasked   string  `json:"sentry_dsn_masked,omitempty"`
	SentryEnvironment string  `json:"sentry_environment"`
	SentrySampleRate  float64 `json:"sentry_sample_rate"`
	Release           string  `json:"release,omitempty"`
	LastError         string  `json:"last_error,omitempty"`
}

// DefaultDebugConfig returns safe opt-in defaults (debug log & Sentry capture both disabled,
// with DefaultSentryDSN preconfigured so enabling Sentry works immediately).
func DefaultDebugConfig() DebugConfig {
	return DebugConfig{
		Enabled:           false,
		SentryEnabled:     false,
		SentryDSN:         DefaultSentryDSN,
		SentryEnvironment: "production",
		SentrySampleRate:  1.0,
	}
}

// Normalize validates and clamps DebugConfig fields.
func (c *DebugConfig) Normalize() {
	if c == nil {
		return
	}
	c.LogFile = strings.TrimSpace(c.LogFile)
	if c.LogFile == "-" {
		c.LogFile = ""
	}
	c.SentryDSN = strings.TrimSpace(c.SentryDSN)
	if c.SentryDSN == "-" {
		c.SentryDSN = ""
	}
	c.SentryEnvironment = strings.TrimSpace(c.SentryEnvironment)
	if c.SentryEnvironment == "" {
		c.SentryEnvironment = "production"
	}
	if c.SentrySampleRate <= 0 {
		c.SentrySampleRate = 1.0
	}
	if c.SentrySampleRate > 1.0 {
		c.SentrySampleRate = 1.0
	}
}

// DiagnosticsConfigPath returns the local diagnostics config file path.
// When profilePath is provided, diagnostics.json is stored alongside that profile for isolation.
func DiagnosticsConfigPath(profilePath string) (string, error) {
	if p := strings.TrimSpace(profilePath); p != "" {
		return filepath.Join(filepath.Dir(p), "diagnostics.json"), nil
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "aran-client", "diagnostics.json"), nil
}

// LoadDebugConfig loads diagnostics.json; returns defaults (all disabled) if the file does not exist.
func LoadDebugConfig(profilePath string) (DebugConfig, string, error) {
	p, err := DiagnosticsConfigPath(profilePath)
	if err != nil {
		return DefaultDebugConfig(), "", err
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return DefaultDebugConfig(), p, nil
		}
		return DefaultDebugConfig(), p, err
	}
	cfg := DefaultDebugConfig()
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return DefaultDebugConfig(), p, fmt.Errorf("parse diagnostics config %s: %w", p, err)
	}
	cfg.Normalize()
	return cfg, p, nil
}

// SaveDebugConfig atomically persists diagnostics.json with 0600 permissions.
func SaveDebugConfig(profilePath string, cfg DebugConfig) (string, error) {
	cfg.Normalize()
	p, err := DiagnosticsConfigPath(profilePath)
	if err != nil {
		return "", err
	}
	dir := filepath.Dir(p)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return "", err
	}
	f, err := os.CreateTemp(dir, filepath.Base(p)+".*.tmp")
	if err != nil {
		return "", err
	}
	tmp := f.Name()
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return "", err
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return "", err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return "", err
	}
	if err := os.Rename(tmp, p); err != nil {
		_ = os.Remove(p)
		if err2 := os.Rename(tmp, p); err2 != nil {
			_ = os.Remove(tmp)
			return "", err2
		}
	}
	return p, nil
}

func parseEnvBool(raw string) (bool, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1", "true", "t", "yes", "y", "on":
		return true, true
	case "0", "false", "f", "no", "n", "off":
		return false, true
	default:
		if v, err := strconv.ParseBool(strings.TrimSpace(raw)); err == nil {
			return v, true
		}
		return false, false
	}
}

// ApplyDebugEnvOverrides layers optional environment variables on top of a loaded DebugConfig.
// Note: ARAN_SENTRY_DSN alone does NOT turn on SentryEnabled unless ARAN_SENTRY_ENABLED or config enables it.
func ApplyDebugEnvOverrides(cfg DebugConfig) DebugConfig {
	if raw := os.Getenv("ARAN_DEBUG"); raw != "" {
		if v, ok := parseEnvBool(raw); ok {
			cfg.Enabled = v
		}
	}
	if raw := strings.TrimSpace(os.Getenv("ARAN_DEBUG_LOG_FILE")); raw != "" {
		if raw == "-" {
			cfg.LogFile = ""
		} else {
			cfg.LogFile = raw
		}
	}
	if raw := os.Getenv("ARAN_SENTRY_ENABLED"); raw != "" {
		if v, ok := parseEnvBool(raw); ok {
			cfg.SentryEnabled = v
		}
	}
	if raw := strings.TrimSpace(os.Getenv("ARAN_SENTRY_DSN")); raw != "" {
		cfg.SentryDSN = raw
	}
	if raw := strings.TrimSpace(os.Getenv("ARAN_SENTRY_ENV")); raw != "" {
		cfg.SentryEnvironment = raw
	}
	if raw := strings.TrimSpace(os.Getenv("ARAN_SENTRY_SAMPLE_RATE")); raw != "" {
		if f, err := strconv.ParseFloat(raw, 64); err == nil && f > 0 && f <= 1 {
			cfg.SentrySampleRate = f
		}
	}
	cfg.Normalize()
	return cfg
}

// MaskSentryDSN redacts the public key/secret in a Sentry DSN for display.
func MaskSentryDSN(dsn string) string {
	s := strings.TrimSpace(dsn)
	if s == "" {
		return ""
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "***"
	}
	if u.User != nil {
		return fmt.Sprintf("%s://***@%s%s", u.Scheme, u.Host, u.Path)
	}
	return u.String()
}

var (
	secretBearerRe = regexp.MustCompile(`(?i)(bearer|basic)\s+[A-Za-z0-9._~+/=-]{6,}`)
	secretTokenRe  = regexp.MustCompile(`ms_live_[A-Za-z0-9_-]+`)
	secretKVRe     = regexp.MustCompile(`(?i)\b(password|pass|token|api[_-]?key|secret|kem[_-]?private[_-]?key|authorization)\s*([=:])\s*([^\s,;&"']+)`)
)

func scrubDiagnosticText(s string) string {
	if s == "" {
		return s
	}
	s = secretBearerRe.ReplaceAllString(s, "$1 [REDACTED]")
	s = secretTokenRe.ReplaceAllString(s, "ms_live_[REDACTED]")
	s = secretKVRe.ReplaceAllString(s, "$1$2[REDACTED]")
	return s
}

func scrubSentryEvent(event *sentry.Event, _ *sentry.EventHint) *sentry.Event {
	if event == nil {
		return nil
	}
	event.Message = scrubDiagnosticText(event.Message)
	for i := range event.Exception {
		event.Exception[i].Value = scrubDiagnosticText(event.Exception[i].Value)
	}
	for i := range event.Breadcrumbs {
		event.Breadcrumbs[i].Message = scrubDiagnosticText(event.Breadcrumbs[i].Message)
	}
	for k, v := range event.Tags {
		lk := strings.ToLower(k)
		if strings.Contains(lk, "token") || strings.Contains(lk, "secret") || strings.Contains(lk, "password") || strings.Contains(lk, "key") {
			event.Tags[k] = "[REDACTED]"
		} else {
			event.Tags[k] = scrubDiagnosticText(v)
		}
	}
	if event.Request != nil {
		for k := range event.Request.Headers {
			lk := strings.ToLower(k)
			if lk == "authorization" || lk == "cookie" || strings.Contains(lk, "token") || strings.Contains(lk, "key") || strings.Contains(lk, "password") {
				event.Request.Headers[k] = "[REDACTED]"
			}
		}
		event.Request.QueryString = scrubDiagnosticText(event.Request.QueryString)
	}
	return event
}

type diagnosticsState struct {
	mu           sync.RWMutex
	cfg          DebugConfig
	configPath   string
	release      string
	lastErr      string
	logFile      *os.File
	logger       *log.Logger
	stderrWriter io.Writer
	transport    sentry.Transport // optional test hook

	debugEnabled atomic.Bool
	sentryActive atomic.Bool
}

var diag = &diagnosticsState{
	cfg:          DefaultDebugConfig(),
	stderrWriter: os.Stderr,
}

// InitDiagnostics configures global debug logging and opt-in Sentry reporting.
// Safe to call repeatedly (e.g., when hot-updating settings from Web UI).
func InitDiagnostics(cfg DebugConfig, release, configPath string) error {
	cfg.Normalize()

	diag.mu.Lock()
	defer diag.mu.Unlock()

	if diag.logFile != nil {
		_ = diag.logFile.Close()
		diag.logFile = nil
	}
	diag.logger = nil
	diag.lastErr = ""
	diag.cfg = cfg
	if strings.TrimSpace(release) != "" {
		diag.release = strings.TrimSpace(release)
	}
	if strings.TrimSpace(configPath) != "" {
		diag.configPath = strings.TrimSpace(configPath)
	}

	var initErrs []string

	// 1. Debug logger: strictly only active when cfg.Enabled == true
	if cfg.Enabled {
		out := diag.stderrWriter
		if out == nil {
			out = os.Stderr
		}
		if cfg.LogFile != "" {
			if dir := filepath.Dir(cfg.LogFile); dir != "" && dir != "." {
				if mkErr := os.MkdirAll(dir, 0o700); mkErr != nil {
					initErrs = append(initErrs, fmt.Sprintf("创建调试日志目录失败: %v", mkErr))
				}
			}
			f, openErr := os.OpenFile(cfg.LogFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
			if openErr != nil {
				initErrs = append(initErrs, fmt.Sprintf("打开调试日志文件 %s 失败: %v", cfg.LogFile, openErr))
			} else {
				diag.logFile = f
				out = io.MultiWriter(out, f)
			}
		}
		diag.logger = log.New(out, "", log.LstdFlags|log.Lmicroseconds)
		diag.debugEnabled.Store(true)
	} else {
		diag.debugEnabled.Store(false)
	}

	// 2. Sentry client: strictly only active when cfg.SentryEnabled == true && cfg.SentryDSN != ""
	if cfg.SentryEnabled && cfg.SentryDSN != "" {
		rel := diag.release
		if rel == "" {
			rel = "aran-cli"
		}
		opts := sentry.ClientOptions{
			Dsn:              cfg.SentryDSN,
			Release:          rel,
			Environment:      cfg.SentryEnvironment,
			SampleRate:       cfg.SentrySampleRate,
			AttachStacktrace: true,
			BeforeSend:       scrubSentryEvent,
			Transport:        diag.transport,
		}
		if err := sentry.Init(opts); err != nil {
			diag.sentryActive.Store(false)
			initErrs = append(initErrs, fmt.Sprintf("初始化 Sentry 失败: %v", err))
		} else {
			diag.sentryActive.Store(true)
		}
	} else {
		if diag.sentryActive.Load() {
			sentry.Flush(500 * time.Millisecond)
		}
		_ = sentry.Init(sentry.ClientOptions{Dsn: ""})
		diag.sentryActive.Store(false)
	}

	if len(initErrs) > 0 {
		diag.lastErr = strings.Join(initErrs, "; ")
		return errors.New(diag.lastErr)
	}
	return nil
}

// CurrentDebugConfig returns a copy of the active DebugConfig.
func CurrentDebugConfig() DebugConfig {
	diag.mu.RLock()
	defer diag.mu.RUnlock()
	return diag.cfg
}

// CurrentDiagnosticsStatus returns the redacted diagnostics status for CLI / Web UI.
func CurrentDiagnosticsStatus() DiagnosticsStatus {
	diag.mu.RLock()
	defer diag.mu.RUnlock()
	return DiagnosticsStatus{
		ConfigPath:        diag.configPath,
		DebugEnabled:      diag.debugEnabled.Load(),
		LogFile:           diag.cfg.LogFile,
		SentryEnabled:     diag.cfg.SentryEnabled,
		SentryActive:      diag.sentryActive.Load(),
		HasSentryDSN:      strings.TrimSpace(diag.cfg.SentryDSN) != "",
		SentryDSNMasked:   MaskSentryDSN(diag.cfg.SentryDSN),
		SentryEnvironment: diag.cfg.SentryEnvironment,
		SentrySampleRate:  diag.cfg.SentrySampleRate,
		Release:           diag.release,
		LastError:         diag.lastErr,
	}
}

// IsDebugEnabled reports whether debug logging is currently enabled.
func IsDebugEnabled() bool {
	return diag.debugEnabled.Load()
}

// IsSentryActive reports whether Sentry capture is currently enabled and initialized.
func IsSentryActive() bool {
	return diag.sentryActive.Load()
}

// Debugf writes a debug log line ONLY when debug mode is enabled.
// When Sentry is also active, it attaches the sanitized message as a breadcrumb.
func Debugf(component, format string, args ...any) {
	if !diag.debugEnabled.Load() {
		return
	}
	msg := scrubDiagnosticText(fmt.Sprintf(format, args...))
	comp := strings.TrimSpace(component)
	if comp == "" {
		comp = "app"
	}

	diag.mu.RLock()
	l := diag.logger
	diag.mu.RUnlock()
	if l != nil {
		l.Printf("[DEBUG][%s] %s", comp, msg)
	}
	if diag.sentryActive.Load() {
		sentry.AddBreadcrumb(&sentry.Breadcrumb{
			Category:  comp,
			Message:   msg,
			Level:     sentry.LevelDebug,
			Timestamp: time.Now().UTC(),
		})
	}
}

// CaptureError logs the error when debug mode is enabled and captures it to Sentry
// ONLY when Sentry is enabled and initialized. Returns the Sentry event ID if captured.
func CaptureError(err error, component string, tags map[string]string) string {
	if err == nil {
		return ""
	}
	comp := strings.TrimSpace(component)
	if comp == "" {
		comp = "app"
	}
	if diag.debugEnabled.Load() {
		Debugf(comp, "error: %v", err)
	}
	if !diag.sentryActive.Load() {
		return ""
	}
	var eventID string
	sentry.WithScope(func(scope *sentry.Scope) {
		scope.SetTag("component", comp)
		scope.SetTag("os", runtime.GOOS)
		scope.SetTag("arch", runtime.GOARCH)
		for k, v := range tags {
			scope.SetTag(k, scrubDiagnosticText(v))
		}
		if id := sentry.CaptureException(err); id != nil {
			eventID = string(*id)
		}
	})
	return eventID
}

// CaptureMessage logs when debug mode is enabled and sends a Sentry message event
// ONLY when Sentry is enabled and initialized. Returns the Sentry event ID if captured.
func CaptureMessage(level, component, msg string, tags map[string]string) string {
	comp := strings.TrimSpace(component)
	if comp == "" {
		comp = "app"
	}
	clean := scrubDiagnosticText(msg)
	if diag.debugEnabled.Load() {
		Debugf(comp, "[%s] %s", level, clean)
	}
	if !diag.sentryActive.Load() {
		return ""
	}
	sLevel := sentry.LevelInfo
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "debug":
		sLevel = sentry.LevelDebug
	case "warn", "warning":
		sLevel = sentry.LevelWarning
	case "error":
		sLevel = sentry.LevelError
	case "fatal":
		sLevel = sentry.LevelFatal
	}
	var eventID string
	sentry.WithScope(func(scope *sentry.Scope) {
		scope.SetLevel(sLevel)
		scope.SetTag("component", comp)
		scope.SetTag("os", runtime.GOOS)
		scope.SetTag("arch", runtime.GOARCH)
		for k, v := range tags {
			scope.SetTag(k, scrubDiagnosticText(v))
		}
		if id := sentry.CaptureMessage(clean); id != nil {
			eventID = string(*id)
		}
	})
	return eventID
}

// CapturePanic logs the panic + stack trace if debug is enabled and reports to Sentry
// ONLY if Sentry is active, then flushes buffered events.
func CapturePanic(recovered any, component string, tags map[string]string) string {
	if recovered == nil {
		return ""
	}
	comp := strings.TrimSpace(component)
	if comp == "" {
		comp = "app"
	}
	if diag.debugEnabled.Load() {
		Debugf(comp, "PANIC: %v\n%s", recovered, string(debug.Stack()))
	}
	if !diag.sentryActive.Load() {
		return ""
	}
	var eventID string
	sentry.WithScope(func(scope *sentry.Scope) {
		scope.SetLevel(sentry.LevelFatal)
		scope.SetTag("component", comp)
		scope.SetTag("os", runtime.GOOS)
		scope.SetTag("arch", runtime.GOARCH)
		for k, v := range tags {
			scope.SetTag(k, scrubDiagnosticText(v))
		}
		if id := sentry.CurrentHub().Recover(recovered); id != nil {
			eventID = string(*id)
		}
	})
	sentry.Flush(2 * time.Second)
	return eventID
}

// FlushDiagnostics flushes any pending Sentry events (no-op if Sentry is inactive).
func FlushDiagnostics(timeout time.Duration) bool {
	if !diag.sentryActive.Load() {
		return true
	}
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	return sentry.Flush(timeout)
}

// CloseDiagnostics flushes Sentry (if active) and closes any open debug log file.
func CloseDiagnostics() {
	if diag.sentryActive.Load() {
		sentry.Flush(2 * time.Second)
	}
	diag.mu.Lock()
	defer diag.mu.Unlock()
	if diag.logFile != nil {
		_ = diag.logFile.Close()
		diag.logFile = nil
	}
}

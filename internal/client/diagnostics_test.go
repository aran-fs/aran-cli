package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/getsentry/sentry-go"
)

type recordingSentryTransport struct {
	mu     sync.Mutex
	events []*sentry.Event
}

func (r *recordingSentryTransport) Configure(_ sentry.ClientOptions) {}
func (r *recordingSentryTransport) SendEvent(event *sentry.Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, event)
}
func (r *recordingSentryTransport) Flush(_ time.Duration) bool               { return true }
func (r *recordingSentryTransport) FlushWithContext(_ context.Context) bool { return true }
func (r *recordingSentryTransport) Close()                                  {}
func (r *recordingSentryTransport) Events() []*sentry.Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]*sentry.Event, len(r.events))
	copy(out, r.events)
	return out
}

func withTestDiagnostics(t *testing.T) (*bytes.Buffer, *recordingSentryTransport) {
	t.Helper()
	var buf bytes.Buffer
	tr := &recordingSentryTransport{}

	diag.mu.Lock()
	origWriter := diag.stderrWriter
	origTransport := diag.transport
	diag.stderrWriter = &buf
	diag.transport = tr
	diag.mu.Unlock()

	t.Cleanup(func() {
		_ = InitDiagnostics(DefaultDebugConfig(), "aran-cli@test", "")
		CloseDiagnostics()
		diag.mu.Lock()
		diag.stderrWriter = origWriter
		diag.transport = origTransport
		diag.mu.Unlock()
	})
	return &buf, tr
}

func TestDiagnosticsDisabledByDefaultNeverLogsOrCaptures(t *testing.T) {
	buf, tr := withTestDiagnostics(t)

	// Default config: debug and Sentry capture disabled even though DefaultSentryDSN is preconfigured
	defCfg := DefaultDebugConfig()
	if defCfg.Enabled || defCfg.SentryEnabled || defCfg.SentryDSN != DefaultSentryDSN {
		t.Fatalf("unexpected default debug config: %+v", defCfg)
	}
	if err := InitDiagnostics(defCfg, "aran-cli@test", ""); err != nil {
		t.Fatalf("InitDiagnostics default: %v", err)
	}
	if IsDebugEnabled() || IsSentryActive() {
		t.Fatalf("expected debug and sentry disabled by default")
	}

	Debugf("test", "should not appear")
	if id := CaptureError(errors.New("boom"), "test", nil); id != "" {
		t.Fatalf("expected empty event id when sentry disabled, got %q", id)
	}
	if id := CaptureMessage("error", "test", "hello", nil); id != "" {
		t.Fatalf("expected empty event id when sentry disabled, got %q", id)
	}
	if buf.Len() != 0 {
		t.Fatalf("expected zero debug output when disabled, got %q", buf.String())
	}
	if len(tr.Events()) != 0 {
		t.Fatalf("expected zero sentry events when disabled, got %d", len(tr.Events()))
	}

	// DSN present but SentryEnabled=false must STILL not capture!
	dsnOnly := DefaultDebugConfig()
	dsnOnly.SentryDSN = "https://public@example.ingest.sentry.io/12345"
	dsnOnly.SentryEnabled = false
	if err := InitDiagnostics(dsnOnly, "aran-cli@test", ""); err != nil {
		t.Fatalf("InitDiagnostics dsn-only: %v", err)
	}
	if IsSentryActive() {
		t.Fatalf("sentry must not activate when SentryEnabled=false even if DSN is set")
	}
	if id := CaptureError(errors.New("still-off"), "test", nil); id != "" {
		t.Fatalf("expected no capture when SentryEnabled=false, got %q", id)
	}
	if len(tr.Events()) != 0 {
		t.Fatalf("expected zero sentry events when SentryEnabled=false, got %d", len(tr.Events()))
	}
}

func TestDiagnosticsEnabledLogsScrubsAndCapturesToSentry(t *testing.T) {
	buf, tr := withTestDiagnostics(t)
	tmp := t.TempDir()
	logPath := filepath.Join(tmp, "debug.log")

	cfg := DebugConfig{
		Enabled:           true,
		LogFile:           logPath,
		SentryEnabled:     true,
		SentryDSN:         "https://abcdef123456@o12345.ingest.sentry.io/999",
		SentryEnvironment: "staging",
		SentrySampleRate:  1.0,
	}
	if err := InitDiagnostics(cfg, "aran-cli@0.7.1", filepath.Join(tmp, "diagnostics.json")); err != nil {
		t.Fatalf("InitDiagnostics enabled: %v", err)
	}
	if !IsDebugEnabled() || !IsSentryActive() {
		t.Fatalf("expected both debug and sentry active")
	}

	// Debugf writes to stderr + log file and scrubs secrets
	Debugf("api", "auth failed Authorization: Bearer supersecrettoken123 token=ms_live_abc123 password=mysecret")
	if !strings.Contains(buf.String(), "[DEBUG][api]") {
		t.Fatalf("expected debug log in stderr buffer, got %q", buf.String())
	}
	if strings.Contains(buf.String(), "supersecrettoken123") || strings.Contains(buf.String(), "ms_live_abc123") || strings.Contains(buf.String(), "mysecret") {
		t.Fatalf("debug log leaked secret: %q", buf.String())
	}

	// CaptureError sends scrubbed event to Sentry transport
	evID := CaptureError(errors.New("upload failed password=topsecret ms_live_xyz999"), "transfer", map[string]string{
		"command": "upload",
		"token":   "should-be-redacted",
	})
	if evID == "" {
		t.Fatalf("expected non-empty Sentry event id")
	}
	FlushDiagnostics(time.Second)

	events := tr.Events()
	if len(events) != 1 {
		t.Fatalf("expected 1 sentry event, got %d", len(events))
	}
	ev := events[0]
	if ev.Release != "aran-cli@0.7.1" || ev.Environment != "staging" {
		t.Fatalf("unexpected release/env: %q / %q", ev.Release, ev.Environment)
	}
	if ev.Tags["token"] != "[REDACTED]" {
		t.Fatalf("expected token tag redacted, got %q", ev.Tags["token"])
	}
	for _, ex := range ev.Exception {
		if strings.Contains(ex.Value, "topsecret") || strings.Contains(ex.Value, "ms_live_xyz999") {
			t.Fatalf("sentry exception leaked secret: %q", ex.Value)
		}
	}

	// Close flushes and lets us read log file cleanly
	CloseDiagnostics()
	rawLog, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read debug log file: %v", err)
	}
	if !strings.Contains(string(rawLog), "[DEBUG][api]") {
		t.Fatalf("expected debug log written to file, got %q", string(rawLog))
	}

	// Turning Sentry back off stops further captures immediately
	cfg.SentryEnabled = false
	cfg.Enabled = false
	if err := InitDiagnostics(cfg, "aran-cli@0.7.1", ""); err != nil {
		t.Fatalf("InitDiagnostics disable: %v", err)
	}
	if IsDebugEnabled() || IsSentryActive() {
		t.Fatalf("expected debug & sentry deactivated")
	}
	if id := CaptureMessage("error", "test", "after-off", nil); id != "" {
		t.Fatalf("expected empty event id after disabling sentry, got %q", id)
	}
	if len(tr.Events()) != 1 {
		t.Fatalf("expected no additional sentry events after disabling, got %d", len(tr.Events()))
	}
}

func TestDiagnosticsPersistenceAndEnvOverrides(t *testing.T) {
	tmp := t.TempDir()
	profPath := filepath.Join(tmp, "profile.json")

	// Missing file returns disabled defaults with DefaultSentryDSN preconfigured
	cfg, cfgPath, err := LoadDebugConfig(profPath)
	if err != nil {
		t.Fatalf("LoadDebugConfig missing: %v", err)
	}
	if cfg.Enabled || cfg.SentryEnabled || cfg.SentryDSN != DefaultSentryDSN || cfgPath != filepath.Join(tmp, "diagnostics.json") {
		t.Fatalf("unexpected default loaded config: %+v path=%q", cfg, cfgPath)
	}

	// Enabling SentryEnabled on default config activates Sentry immediately using DefaultSentryDSN
	defOn := DefaultDebugConfig()
	defOn.SentryEnabled = true
	_, tr := withTestDiagnostics(t)
	if err := InitDiagnostics(defOn, "aran-cli@test", ""); err != nil {
		t.Fatalf("InitDiagnostics default DSN enabled: %v", err)
	}
	if !IsSentryActive() || IsDebugEnabled() {
		t.Fatalf("expected sentry active & debug still disabled: debug=%v sentry=%v", IsDebugEnabled(), IsSentryActive())
	}
	if id := CaptureMessage("info", "test", "default-dsn-check", nil); id == "" || len(tr.Events()) != 1 {
		t.Fatalf("expected 1 event sent with default DSN, id=%q events=%d", id, len(tr.Events()))
	}
	_ = InitDiagnostics(DefaultDebugConfig(), "aran-cli@test", "")

	// Save & reload
	cfg.Enabled = true
	cfg.SentryDSN = "https://pub@o1.ingest.sentry.io/42"
	cfg.SentryEnabled = false
	if _, err := SaveDebugConfig(profPath, cfg); err != nil {
		t.Fatalf("SaveDebugConfig: %v", err)
	}
	reloaded, _, err := LoadDebugConfig(profPath)
	if err != nil {
		t.Fatalf("LoadDebugConfig reload: %v", err)
	}
	if !reloaded.Enabled || reloaded.SentryEnabled || reloaded.SentryDSN != cfg.SentryDSN {
		t.Fatalf("reloaded mismatch: %+v", reloaded)
	}

	// Env override: ARAN_SENTRY_DSN alone does NOT flip SentryEnabled
	t.Setenv("ARAN_SENTRY_DSN", "https://envkey@o2.ingest.sentry.io/77")
	ov := ApplyDebugEnvOverrides(DefaultDebugConfig())
	if ov.SentryEnabled {
		t.Fatalf("ARAN_SENTRY_DSN alone must not enable SentryEnabled")
	}
	if MaskSentryDSN(ov.SentryDSN) != "https://***@o2.ingest.sentry.io/77" {
		t.Fatalf("unexpected masked DSN: %q", MaskSentryDSN(ov.SentryDSN))
	}

	// ARAN_DEBUG + ARAN_SENTRY_ENABLED activate both
	t.Setenv("ARAN_DEBUG", "1")
	t.Setenv("ARAN_SENTRY_ENABLED", "true")
	ov2 := ApplyDebugEnvOverrides(DefaultDebugConfig())
	if !ov2.Enabled || !ov2.SentryEnabled {
		t.Fatalf("expected env overrides to enable debug and sentry: %+v", ov2)
	}
}

func TestManagerDebugAPIRedactsDSNAndTestsLive(t *testing.T) {
	_, tr := withTestDiagnostics(t)
	tmp := t.TempDir()
	mgr := NewManager(LocalServerOptions{
		ProfilePath: filepath.Join(tmp, "profile.json"),
	}, "127.0.0.1:18080")
	defer mgr.Shutdown()

	// PUT /_api/debug to enable debug + sentry
	body := `{"enabled":true,"sentry_enabled":true,"sentry_dsn":"https://secretkey999@o77.ingest.sentry.io/55","sentry_environment":"dev"}`
	req := httptest.NewRequest(http.MethodPut, "http://127.0.0.1:18080/_api/debug", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	mgr.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT /_api/debug expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "secretkey999") {
		t.Fatalf("PUT /_api/debug leaked raw Sentry DSN: %s", rec.Body.String())
	}
	var st DiagnosticsStatus
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	if !st.DebugEnabled || !st.SentryActive || !st.HasSentryDSN || st.SentryDSNMasked != "https://***@o77.ingest.sentry.io/55" {
		t.Fatalf("unexpected /_api/debug status: %+v", st)
	}

	// POST /_api/debug/test sends 1 Sentry event
	testReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:18080/_api/debug/test", strings.NewReader(`{"message":"hello-sentry"}`))
	testReq.Header.Set("Content-Type", "application/json")
	testRec := httptest.NewRecorder()
	mgr.Handler().ServeHTTP(testRec, testReq)
	if testRec.Code != http.StatusOK {
		t.Fatalf("POST /_api/debug/test expected 200, got %d: %s", testRec.Code, testRec.Body.String())
	}
	var testOut map[string]any
	if err := json.Unmarshal(testRec.Body.Bytes(), &testOut); err != nil {
		t.Fatal(err)
	}
	if testOut["debug_logged"] != true || testOut["sentry_sent"] != true {
		t.Fatalf("expected debug_logged=true & sentry_sent=true, got %+v", testOut)
	}
	if len(tr.Events()) != 1 {
		t.Fatalf("expected 1 sentry test event, got %d", len(tr.Events()))
	}
}

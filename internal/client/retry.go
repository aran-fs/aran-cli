package client

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/aran-fs/aran-core/aran"
)

const (
	defaultHTTPMaxAttempts   = 3
	defaultHTTPRetryBaseWait = 250 * time.Millisecond
	maxHTTPRetryWait         = 3 * time.Second
	maxBlockTransferBytes    = aran.MaxBlockBytes + (1 << 20) // 65 MiB safety cap (64 MiB max block + cipher overhead)
)

// newResilientHTTPTransport builds an HTTP transport with bounded dial/TLS/header timeouts
// and environment proxy support so stalled sockets fail fast and can be retried cleanly.
func newResilientHTTPTransport() *http.Transport {
	return &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   15 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          64,
		MaxIdleConnsPerHost:   32,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
}

type httpStatusError struct {
	StatusCode int
	RetryAfter time.Duration
	Message    string
	Wrapped    error
}

func (e *httpStatusError) Error() string {
	if e.Wrapped != nil {
		if e.Message != "" {
			return fmt.Sprintf("%s: %s", e.Wrapped.Error(), e.Message)
		}
		return e.Wrapped.Error()
	}
	if e.Message != "" {
		return fmt.Sprintf("HTTP %d: %s", e.StatusCode, e.Message)
	}
	return fmt.Sprintf("HTTP %d", e.StatusCode)
}

func (e *httpStatusError) Unwrap() error {
	return e.Wrapped
}

func parseRetryAfter(val string) time.Duration {
	s := strings.TrimSpace(val)
	if s == "" {
		return 0
	}
	if secs, err := strconv.Atoi(s); err == nil {
		if secs <= 0 {
			return 0
		}
		d := time.Duration(secs) * time.Second
		if d > maxHTTPRetryWait {
			return maxHTTPRetryWait
		}
		return d
	}
	if t, err := http.ParseTime(s); err == nil {
		d := time.Until(t)
		if d <= 0 {
			return 0
		}
		if d > maxHTTPRetryWait {
			return maxHTTPRetryWait
		}
		return d
	}
	return 0
}

func isRetryableHTTPStatus(code int) bool {
	if code >= 500 && code <= 599 {
		return true
	}
	switch code {
	case http.StatusRequestTimeout, http.StatusTooEarly, http.StatusTooManyRequests:
		return true
	default:
		return false
	}
}

type redactedError struct {
	msg   string
	cause error
}

func (e *redactedError) Error() string { return e.msg }
func (e *redactedError) Unwrap() error { return e.cause }

// redactURLError scrubs credentials/query tokens from any *url.Error in err
// while preserving the error unwrap chain for errors.Is / errors.As.
func redactURLError(err error) error {
	if err == nil {
		return nil
	}
	if direct, ok := err.(*url.Error); ok {
		if direct.URL == "" {
			return err
		}
		cp := *direct
		cp.URL = redactSourceURL(direct.URL)
		return &cp
	}
	var ue *url.Error
	if errors.As(err, &ue) && ue != nil && ue.URL != "" {
		cp := *ue
		cp.URL = redactSourceURL(ue.URL)
		return &redactedError{
			msg:   strings.ReplaceAll(err.Error(), ue.URL, cp.URL),
			cause: &cp,
		}
	}
	return err
}

// isRetryableErr classifies whether a failed HTTP/block transfer attempt should be retried.
// Parent context cancellation/expiration and permanent TLS/URL errors are never retried.
func isRetryableErr(ctx context.Context, err error) bool {
	if err == nil {
		return false
	}
	if ctx != nil && ctx.Err() != nil {
		return false
	}
	if errors.Is(err, aran.ErrBlockIntegrity) {
		return true
	}
	var se *httpStatusError
	if errors.As(err, &se) {
		return isRetryableHTTPStatus(se.StatusCode)
	}
	if errors.Is(err, ErrNotFound) || errors.Is(err, ErrUnauthorized) || errors.Is(err, ErrConflict) {
		return false
	}
	if errors.Is(err, context.Canceled) {
		return false
	}
	// Unwrap *url.Error first: *url.Error implements net.Error, so checking net.Error
	// directly would mistakenly match permanent TLS/scheme/redirect errors.
	checkErr := err
	var ue *url.Error
	if errors.As(err, &ue) && ue != nil && ue.Err != nil {
		checkErr = ue.Err
	}
	// Never retry TLS certificate/protocol validation failures.
	var unknownAuth x509.UnknownAuthorityError
	var hostErr x509.HostnameError
	var certInvalid x509.CertificateInvalidError
	var recHdrErr tls.RecordHeaderError
	if errors.As(checkErr, &unknownAuth) || errors.As(checkErr, &hostErr) ||
		errors.As(checkErr, &certInvalid) || errors.As(checkErr, &recHdrErr) {
		return false
	}
	// If the per-request client timeout fired while the parent ctx is still alive, retry.
	if errors.Is(checkErr, context.DeadlineExceeded) {
		return true
	}
	if errors.Is(checkErr, io.EOF) || errors.Is(checkErr, io.ErrUnexpectedEOF) {
		return true
	}
	var ne net.Error
	if errors.As(checkErr, &ne) && ne.Timeout() {
		return true
	}
	var opErr *net.OpError
	if errors.As(checkErr, &opErr) {
		return true
	}
	var dnsErr *net.DNSError
	if errors.As(checkErr, &dnsErr) {
		return true
	}
	msg := strings.ToLower(checkErr.Error())
	for _, pat := range []string{
		"connection reset",
		"broken pipe",
		"unexpected eof",
		"server closed idle connection",
		"client connection lost",
		"tls handshake timeout",
		"truncated body",
		"stream error:",
		"use of closed network connection",
	} {
		if strings.Contains(msg, pat) {
			return true
		}
	}
	return false
}

// readBoundedBody reads an HTTP response body up to maxBytes and detects truncated transfers
// whenever Content-Length is known.
func readBoundedBody(r io.Reader, contentLength int64, maxBytes int64) ([]byte, error) {
	if maxBytes <= 0 {
		maxBytes = maxBlockTransferBytes
	}
	if contentLength > maxBytes {
		return nil, fmt.Errorf("response body size %d exceeds maximum limit of %d bytes", contentLength, maxBytes)
	}
	data, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("response body exceeds maximum limit of %d bytes", maxBytes)
	}
	if contentLength >= 0 && int64(len(data)) != contentLength {
		return nil, fmt.Errorf("truncated body: got %d of %d bytes: %w", len(data), contentLength, io.ErrUnexpectedEOF)
	}
	return data, nil
}

func retryBackoff(failedAttempt int, base time.Duration, err error) time.Duration {
	if base <= 0 {
		base = defaultHTTPRetryBaseWait
	}
	if failedAttempt < 1 {
		failedAttempt = 1
	}
	d := base
	if d > maxHTTPRetryWait {
		d = maxHTTPRetryWait
	}
	for i := 1; i < failedAttempt; i++ {
		if d >= maxHTTPRetryWait/3 {
			d = maxHTTPRetryWait
			break
		}
		d *= 3
	}
	// Apply +/-20% jitter so concurrent workers do not synchronize retries.
	if d >= 5*time.Millisecond {
		jitterRange := int64(d) / 5
		if jitterRange > 0 {
			d = d - time.Duration(jitterRange) + time.Duration(rand.Int64N(jitterRange*2+1))
		}
	}
	var se *httpStatusError
	if errors.As(err, &se) && se.RetryAfter > d {
		d = se.RetryAfter
		if d > maxHTTPRetryWait {
			d = maxHTTPRetryWait
		}
	}
	return d
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func shortHash(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	return h
}

func verifyBlockIntegrity(expectedHash string, data []byte) error {
	got := aran.BlockHash(data)
	if got != expectedHash {
		return fmt.Errorf("expected %s got %s (%d bytes): %w", shortHash(expectedHash), shortHash(got), len(data), aran.ErrBlockIntegrity)
	}
	return nil
}

// doHTTPGetWithRetry performs an idempotent HTTP GET with bounded exponential backoff retries
// for transient network/5xx/429/truncation errors.
func doHTTPGetWithRetry(
	ctx context.Context,
	httpClient *http.Client,
	reqURL string,
	maxBytes int64,
	maxAttempts int,
	baseDelay time.Duration,
	label string,
) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 60 * time.Second, Transport: newResilientHTTPTransport()}
		defer httpClient.CloseIdleConnections()
	}
	if maxAttempts <= 0 {
		maxAttempts = defaultHTTPMaxAttempts
	}
	if baseDelay <= 0 {
		baseDelay = defaultHTTPRetryBaseWait
	}
	redacted := redactSourceURL(reqURL)
	var lastErr error
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if attempt > 1 {
			wait := retryBackoff(attempt-1, baseDelay, lastErr)
			if err := sleepWithContext(ctx, wait); err != nil {
				return nil, err
			}
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
		if err != nil {
			return nil, redactURLError(err)
		}
		resp, err := httpClient.Do(req)
		if err != nil {
			lastErr = redactURLError(err)
		} else {
			if resp.StatusCode != http.StatusOK {
				snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
				_ = resp.Body.Close()
				lastErr = &httpStatusError{
					StatusCode: resp.StatusCode,
					RetryAfter: parseRetryAfter(resp.Header.Get("Retry-After")),
					Message:    strings.TrimSpace(string(snippet)),
				}
			} else {
				data, readErr := readBoundedBody(resp.Body, resp.ContentLength, maxBytes)
				_ = resp.Body.Close()
				if readErr == nil {
					if attempt > 1 {
						log.Printf("[aran-client] %s %s recovered on attempt %d/%d", label, redacted, attempt, maxAttempts)
						Debugf("http", "%s %s recovered on attempt %d/%d", label, redacted, attempt, maxAttempts)
					}
					return data, nil
				}
				lastErr = readErr
			}
		}
		if !isRetryableErr(ctx, lastErr) || attempt == maxAttempts {
			break
		}
		log.Printf("[aran-client] %s %s failed (attempt %d/%d): %v; retrying", label, redacted, attempt, maxAttempts, lastErr)
		Debugf("http", "%s %s failed (attempt %d/%d): %v; retrying", label, redacted, attempt, maxAttempts, lastErr)
	}
	return nil, redactURLError(lastErr)
}

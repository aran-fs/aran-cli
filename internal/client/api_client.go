package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

var (
	ErrNotFound     = errors.New("not found")
	ErrUnauthorized = errors.New("unauthorized")
	ErrConflict     = errors.New("already exists")
)

// TreeNode represents a directory or .Aran file returned by MetaServer /tree.
type TreeNode struct {
	Name           string          `json:"name"`
	AranName       string          `json:"aran_name,omitempty"`
	Path           string          `json:"path"`
	AranPath       string          `json:"aran_path,omitempty"`
	IsDir          bool            `json:"is_dir"`
	SizeBytes      int64           `json:"size_bytes"`
	ManifestBytes  int             `json:"manifest_bytes,omitempty"`
	ContentType    string          `json:"content_type,omitempty"`
	ETag           string          `json:"etag,omitempty"`
	BlockCount     int             `json:"block_count,omitempty"`
	BlockSize      int             `json:"block_size,omitempty"`
	CipherMethod   string          `json:"cipher_method,omitempty"`
	HasEmbeddedKey bool            `json:"has_embedded_key,omitempty"`
	HasKeyWrap     bool            `json:"has_key_wrap,omitempty"`
	Manifest       json.RawMessage `json:"manifest,omitempty"`
	UpdatedAt      time.Time       `json:"updated_at"`
}

// APIClient talks to a remote Aran MetaServer over HTTPS/HTTP.
type APIClient struct {
	BaseURL           string
	Token             string
	tokenMu           sync.RWMutex
	HTTPClient        *http.Client
	defaultHTTPClient *http.Client
	blockHTTPClient   *http.Client
	maxGetAttempts    int
	retryBaseDelay    time.Duration
}

// safeAPIRedirectPolicy prevents credential/body leaks on redirects:
// - never redirects non-GET/HEAD requests (blocks 307/308 login/write body replay)
// - never downgrades HTTPS -> HTTP
// - never follows redirects across different hosts
func safeAPIRedirectPolicy(req *http.Request, via []*http.Request) error {
	if len(via) == 0 {
		return nil
	}
	if len(via) >= 5 {
		return errors.New("stopped after 5 redirects")
	}
	prev := via[len(via)-1]
	if prev.Method != http.MethodGet && prev.Method != http.MethodHead {
		return http.ErrUseLastResponse
	}
	if strings.EqualFold(prev.URL.Scheme, "https") && !strings.EqualFold(req.URL.Scheme, "https") {
		return errors.New("refused insecure HTTPS->HTTP redirect")
	}
	if !strings.EqualFold(prev.URL.Host, req.URL.Host) {
		return errors.New("refused cross-host API redirect")
	}
	return nil
}

func validateVaultSegment(vault string) error {
	v := strings.TrimSpace(vault)
	if v == "" || v == "." || v == ".." || strings.ContainsAny(v, `/\`+"\x00") {
		return fmt.Errorf("invalid vault identifier %q", vault)
	}
	return nil
}

func validateBlockHashSegment(hash string) error {
	h := strings.TrimSpace(hash)
	if !blockHex40Re.MatchString(h) {
		return fmt.Errorf("invalid block hash %q", hash)
	}
	return nil
}

func NewAPIClient(baseURL, token string) *APIClient {
	tr := newResilientHTTPTransport()
	httpCli := &http.Client{
		Timeout:       60 * time.Second,
		Transport:     tr,
		CheckRedirect: safeAPIRedirectPolicy,
	}
	return &APIClient{
		BaseURL:           strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		Token:             strings.TrimSpace(token),
		HTTPClient:        httpCli,
		defaultHTTPClient: httpCli,
		blockHTTPClient: &http.Client{
			Timeout:       30 * time.Minute,
			Transport:     tr,
			CheckRedirect: safeAPIRedirectPolicy,
		},
		maxGetAttempts: defaultHTTPMaxAttempts,
		retryBaseDelay: defaultHTTPRetryBaseWait,
	}
}

func (c *APIClient) getToken() string {
	c.tokenMu.RLock()
	t := c.Token
	c.tokenMu.RUnlock()
	return t
}

func (c *APIClient) setToken(t string) {
	c.tokenMu.Lock()
	c.Token = strings.TrimSpace(t)
	c.tokenMu.Unlock()
}

func (c *APIClient) blockClient() *http.Client {
	// If the caller replaced c.HTTPClient (e.g. custom TLS CA or test client),
	// honor their transport/redirect policy rather than silently bypassing it.
	if c.HTTPClient != nil && c.HTTPClient != c.defaultHTTPClient {
		if c.HTTPClient.Timeout > 0 && c.HTTPClient.Timeout < 30*time.Minute {
			cp := *c.HTTPClient
			cp.Timeout = 30 * time.Minute
			return &cp
		}
		return c.HTTPClient
	}
	if c.blockHTTPClient != nil {
		return c.blockHTTPClient
	}
	return c.HTTPClient
}

func (c *APIClient) getAttempts() int {
	if c.maxGetAttempts > 0 {
		return c.maxGetAttempts
	}
	return defaultHTTPMaxAttempts
}

func (c *APIClient) retryDelay() time.Duration {
	if c.retryBaseDelay > 0 {
		return c.retryBaseDelay
	}
	return defaultHTTPRetryBaseWait
}

func (c *APIClient) doJSON(ctx context.Context, method, path string, reqBody any, dst any) error {
	var rawReq []byte
	if reqBody != nil {
		var err error
		rawReq, err = json.Marshal(reqBody)
		if err != nil {
			return err
		}
	}
	maxAttempts := 1
	if method == http.MethodGet {
		maxAttempts = c.getAttempts()
	}
	baseDelay := c.retryDelay()
	var lastErr error

	for attempt := 1; attempt <= maxAttempts; attempt++ {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if attempt > 1 {
			if err := sleepWithContext(ctx, retryBackoff(attempt-1, baseDelay, lastErr)); err != nil {
				return err
			}
		}
		var bodyReader io.Reader
		if rawReq != nil {
			bodyReader = bytes.NewReader(rawReq)
		}
		req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, bodyReader)
		if err != nil {
			return err
		}
		if rawReq != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if tok := c.getToken(); tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		start := time.Now()
		resp, err := c.HTTPClient.Do(req)
		if err != nil {
			safeErr := redactURLError(err)
			Debugf("api", "%s %s failed (%s, attempt %d/%d): %v", method, path, time.Since(start).Round(time.Millisecond), attempt, maxAttempts, safeErr)
			lastErr = safeErr
		} else {
			Debugf("api", "%s %s -> HTTP %d (%s, attempt %d/%d)", method, path, resp.StatusCode, time.Since(start).Round(time.Millisecond), attempt, maxAttempts)
			if resp.StatusCode >= 300 {
				snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
				_ = resp.Body.Close()
				lastErr = mapHTTPErrWithHeader(resp.StatusCode, snippet, resp.Header)
			} else {
				raw, readErr := readBoundedBody(resp.Body, resp.ContentLength, maxManifestBytes)
				_ = resp.Body.Close()
				if readErr != nil {
					lastErr = readErr
				} else {
					if attempt > 1 {
						log.Printf("[aran-client] API %s %s recovered on attempt %d/%d", method, path, attempt, maxAttempts)
					}
					if dst != nil && len(raw) > 0 {
						return json.Unmarshal(raw, dst)
					}
					return nil
				}
			}
		}
		if attempt == maxAttempts || !isRetryableErr(ctx, lastErr) {
			break
		}
		log.Printf("[aran-client] API %s %s failed (attempt %d/%d): %v; retrying", method, path, attempt, maxAttempts, lastErr)
	}
	return lastErr
}

func mapHTTPErr(code int, body []byte) error {
	return mapHTTPErrWithHeader(code, body, nil)
}

func mapHTTPErrWithHeader(code int, body []byte, hdr http.Header) error {
	var e struct {
		Error string `json:"error"`
	}
	msg := strings.TrimSpace(string(body))
	if json.Unmarshal(body, &e) == nil && e.Error != "" {
		msg = e.Error
	}
	var ra time.Duration
	if hdr != nil {
		ra = parseRetryAfter(hdr.Get("Retry-After"))
	}
	var wrapped error
	switch code {
	case http.StatusNotFound:
		wrapped = ErrNotFound
	case http.StatusUnauthorized, http.StatusForbidden:
		wrapped = ErrUnauthorized
	case http.StatusConflict:
		wrapped = ErrConflict
	}
	return &httpStatusError{
		StatusCode: code,
		RetryAfter: ra,
		Message:    msg,
		Wrapped:    wrapped,
	}
}

type LoginResponse struct {
	Token  string        `json:"token"`
	Bundle *ConfigBundle `json:"bundle"`
}

func (c *APIClient) Login(ctx context.Context, email, password, deviceName string) (*LoginResponse, error) {
	var out LoginResponse
	err := c.doJSON(ctx, http.MethodPost, "/v1/client/login", map[string]any{
		"email":       email,
		"password":    password,
		"device_name": deviceName,
	}, &out)
	if err != nil {
		return nil, err
	}
	c.setToken(out.Token)
	return &out, nil
}

func (c *APIClient) PullConfig(ctx context.Context, includeSecrets bool) (*ConfigBundle, error) {
	q := "/v1/client/config"
	if includeSecrets {
		q += "?include_secrets=true"
	}
	var out ConfigBundle
	if err := c.doJSON(ctx, http.MethodGet, q, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *APIClient) PushConfig(ctx context.Context, patch map[string]any) (json.RawMessage, error) {
	var out json.RawMessage
	if err := c.doJSON(ctx, http.MethodPut, "/v1/client/config", patch, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (c *APIClient) ListTree(ctx context.Context, vault, dirPath string, includeManifest bool) ([]TreeNode, error) {
	if err := validateVaultSegment(vault); err != nil {
		return nil, err
	}
	u := fmt.Sprintf("/v1/vaults/%s/tree?path=%s", url.PathEscape(vault), url.QueryEscape(dirPath))
	if includeManifest {
		u += "&include_manifest=true"
	}
	var out struct {
		Entries []TreeNode `json:"entries"`
	}
	if err := c.doJSON(ctx, http.MethodGet, u, nil, &out); err != nil {
		return nil, err
	}
	return out.Entries, nil
}

func (c *APIClient) GetManifest(ctx context.Context, vault, filePath string) ([]byte, error) {
	if err := validateVaultSegment(vault); err != nil {
		return nil, err
	}
	u := fmt.Sprintf("%s/v1/vaults/%s/manifests?path=%s", c.BaseURL, url.PathEscape(vault), url.QueryEscape(filePath))
	maxAttempts := c.getAttempts()
	baseDelay := c.retryDelay()
	var lastErr error

	for attempt := 1; attempt <= maxAttempts; attempt++ {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if attempt > 1 {
			if err := sleepWithContext(ctx, retryBackoff(attempt-1, baseDelay, lastErr)); err != nil {
				return nil, err
			}
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return nil, redactURLError(err)
		}
		if tok := c.getToken(); tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		start := time.Now()
		resp, err := c.HTTPClient.Do(req)
		if err != nil {
			safeErr := redactURLError(err)
			Debugf("api", "GET manifest %s (%s) failed (attempt %d/%d): %v", filePath, vault, attempt, maxAttempts, safeErr)
			lastErr = safeErr
		} else {
			Debugf("api", "GET manifest %s (%s) -> HTTP %d (%s, attempt %d/%d)", filePath, vault, resp.StatusCode, time.Since(start).Round(time.Millisecond), attempt, maxAttempts)
			if resp.StatusCode >= 300 {
				snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
				_ = resp.Body.Close()
				lastErr = mapHTTPErrWithHeader(resp.StatusCode, snippet, resp.Header)
			} else {
				raw, readErr := readBoundedBody(resp.Body, resp.ContentLength, maxManifestBytes)
				_ = resp.Body.Close()
				if readErr == nil {
					if attempt > 1 {
						log.Printf("[aran-client] GET manifest %s (%s) recovered on attempt %d/%d", filePath, vault, attempt, maxAttempts)
					}
					return raw, nil
				}
				lastErr = readErr
			}
		}
		if attempt == maxAttempts || !isRetryableErr(ctx, lastErr) {
			break
		}
		log.Printf("[aran-client] GET manifest %s (%s) failed (attempt %d/%d): %v; retrying", filePath, vault, attempt, maxAttempts, lastErr)
	}
	return nil, lastErr
}

func (c *APIClient) PutManifest(ctx context.Context, vault, filePath string, manifestJSON []byte) (*TreeNode, error) {
	return c.PutManifestIfMatch(ctx, vault, filePath, manifestJSON, "")
}

func (c *APIClient) PutManifestIfMatch(ctx context.Context, vault, filePath string, manifestJSON []byte, ifMatch string) (*TreeNode, error) {
	if err := validateVaultSegment(vault); err != nil {
		return nil, err
	}
	u := fmt.Sprintf("%s/v1/vaults/%s/manifests?path=%s", c.BaseURL, url.PathEscape(vault), url.QueryEscape(filePath))
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, u, bytes.NewReader(manifestJSON))
	if err != nil {
		return nil, redactURLError(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if strings.TrimSpace(ifMatch) != "" {
		req.Header.Set("If-Match", strings.TrimSpace(ifMatch))
	}
	if tok := c.getToken(); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	start := time.Now()
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		safeErr := redactURLError(err)
		Debugf("api", "PUT manifest %s (%s) failed: %v", filePath, vault, safeErr)
		return nil, safeErr
	}
	defer resp.Body.Close()
	Debugf("api", "PUT manifest %s (%s) -> HTTP %d (%s)", filePath, vault, resp.StatusCode, time.Since(start).Round(time.Millisecond))
	if resp.StatusCode >= 300 {
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, mapHTTPErrWithHeader(resp.StatusCode, snippet, resp.Header)
	}
	raw, err := readBoundedBody(resp.Body, resp.ContentLength, maxManifestBytes)
	if err != nil {
		return nil, err
	}
	var out TreeNode
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, &out); err != nil {
			return nil, fmt.Errorf("decode put manifest response: %w", err)
		}
	}
	return &out, nil
}

func (c *APIClient) Mkdir(ctx context.Context, vault, dirPath string) error {
	if err := validateVaultSegment(vault); err != nil {
		return err
	}
	u := fmt.Sprintf("/v1/vaults/%s/mkdir", url.PathEscape(vault))
	return c.doJSON(ctx, http.MethodPost, u, map[string]any{"path": dirPath}, nil)
}

func (c *APIClient) MoveNode(ctx context.Context, vault, src, dst string, overwrite bool) error {
	if err := validateVaultSegment(vault); err != nil {
		return err
	}
	u := fmt.Sprintf("/v1/vaults/%s/move", url.PathEscape(vault))
	return c.doJSON(ctx, http.MethodPost, u, map[string]any{
		"src":       src,
		"dst":       dst,
		"overwrite": overwrite,
	}, nil)
}

func (c *APIClient) DeleteNode(ctx context.Context, vault, targetPath string, recursive bool) error {
	if err := validateVaultSegment(vault); err != nil {
		return err
	}
	u := fmt.Sprintf("/v1/vaults/%s/nodes?path=%s&recursive=%v", url.PathEscape(vault), url.QueryEscape(targetPath), recursive)
	return c.doJSON(ctx, http.MethodDelete, u, nil, nil)
}

// --- Block Proxy Fallback ---

func (c *APIClient) FetchBlockProxy(ctx context.Context, vault, hash string) ([]byte, error) {
	if err := validateBlockHashSegment(hash); err != nil {
		return nil, err
	}
	u := fmt.Sprintf("%s/v1/client/blocks/%s", c.BaseURL, url.PathEscape(strings.ToUpper(hash)))
	if vault != "" {
		u += "?vault=" + url.QueryEscape(vault)
	}
	maxAttempts := c.getAttempts()
	baseDelay := c.retryDelay()
	bc := c.blockClient()
	var lastErr error
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if attempt > 1 {
			if err := sleepWithContext(ctx, retryBackoff(attempt-1, baseDelay, lastErr)); err != nil {
				return nil, err
			}
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return nil, redactURLError(err)
		}
		if tok := c.getToken(); tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		resp, err := bc.Do(req)
		if err != nil {
			lastErr = redactURLError(err)
		} else {
			if resp.StatusCode != http.StatusOK {
				snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
				_ = resp.Body.Close()
				lastErr = mapHTTPErrWithHeader(resp.StatusCode, snippet, resp.Header)
			} else {
				data, readErr := readBoundedBody(resp.Body, resp.ContentLength, maxBlockTransferBytes)
				_ = resp.Body.Close()
				if readErr == nil {
					return data, nil
				}
				lastErr = readErr
			}
		}
		if attempt == maxAttempts || !isRetryableErr(ctx, lastErr) {
			break
		}
	}
	return nil, lastErr
}

func (c *APIClient) CheckBlocksProxy(ctx context.Context, vault string, hashes []string) (map[string]bool, error) {
	var out struct {
		Owned []string `json:"owned"`
	}
	if err := c.doJSON(ctx, http.MethodPost, "/v1/client/blocks/check", map[string]any{
		"vault":  vault,
		"hashes": hashes,
	}, &out); err != nil {
		return nil, err
	}
	res := make(map[string]bool, len(out.Owned))
	for _, h := range out.Owned {
		res[strings.ToUpper(h)] = true
	}
	return res, nil
}

func (c *APIClient) UploadBlockProxy(ctx context.Context, vault string, ciphertext []byte) (string, error) {
	u := fmt.Sprintf("%s/v1/client/blocks", c.BaseURL)
	if vault != "" {
		u += "?vault=" + url.QueryEscape(vault)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, u, bytes.NewReader(ciphertext))
	if err != nil {
		return "", redactURLError(err)
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	if tok := c.getToken(); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := c.blockClient().Do(req)
	if err != nil {
		return "", redactURLError(err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return "", err
	}
	if resp.StatusCode >= 300 {
		return "", mapHTTPErrWithHeader(resp.StatusCode, raw, resp.Header)
	}
	var out struct {
		Hash string `json:"hash"`
	}
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, &out); err != nil {
			return "", fmt.Errorf("decode upload block response: %w", err)
		}
	}
	return out.Hash, nil
}

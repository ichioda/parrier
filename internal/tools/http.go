package tools

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/components/tool/utils"

	"github.com/enetx/g"
	"github.com/enetx/surf"

	"parrier/internal/policy"
	"parrier/internal/proxy"
	"parrier/internal/sandbox"
)

// HTTPRequestInput is the http_request schema.
type HTTPRequestInput struct {
	Method      string            `json:"method,omitempty" jsonschema:"description=HTTP method (default GET)"`
	URL         string            `json:"url" jsonschema:"description=Absolute http(s) URL"`
	Headers     map[string]string `json:"headers,omitempty" jsonschema:"description=Request headers"`
	Body        string            `json:"body,omitempty" jsonschema:"description=Request body"`
	TimeoutSecs int               `json:"timeout_secs,omitempty" jsonschema:"description=Per-request timeout in seconds"`
	ProxyID     string            `json:"proxy_id,omitempty" jsonschema:"description=Tested proxy id returned by get_fresh_proxy; optional"`
}

// newPolicyHTTPClient builds the Chrome-fingerprinted (surf) HTTP client with
// target-ban enforcement on every redirect. Shared by http_request and the
// identity_replay/compare_identities tools so the ban check and TLS
// fingerprint stay identical across both call paths.
func newPolicyHTTPClient(checker *policy.Checker, cfg HTTPConfig) (*http.Client, error) {
	// Surf (github.com/enetx/surf) underneath: a Chrome TLS/HTTP2 fingerprint
	// (JA3/JA4 + ordered headers) so edge WAFs stop blocking the plain Go
	// stdlib handshake. The client is exported to net/http shape, so the
	// redirect audit and every limit below stay exactly as they were.
	b := surf.NewClient().Builder().Impersonate().Chrome()
	if p := strings.TrimSpace(cfg.ProxyURL); p != "" {
		b = b.Proxy(g.NewString(p))
	}
	built := b.Build()
	if built.Err() != nil {
		return nil, fmt.Errorf("http client: %w", built.Err())
	}
	client := built.Unwrap().Std()
	configure := func(client *http.Client) {
		client.Timeout = 30 * time.Second
		client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return fmt.Errorf("too many redirects")
			}
			if checker != nil {
				if v := checker.CheckURL(req.URL.String()); v.Banned && !v.Exempt {
					return fmt.Errorf("redirect targets a restricted host or domain")
				}
			}
			return nil
		}
	}
	configure(client)
	if cfg.Pool != nil {
		for _, e := range cfg.Pool.Entries() {
			if pooled, err := cfg.Pool.Client(e.ID); err == nil {
				configure(pooled)
			}
		}
	}
	return client, nil
}

// NewPolicyHTTPClient exports newPolicyHTTPClient for callers outside this
// package (internal/agent's validate_finding) that need the exact same
// target-ban/redirect policy as http_request.
func NewPolicyHTTPClient(checker *policy.Checker, cfg HTTPConfig) (*http.Client, error) {
	return newPolicyHTTPClient(checker, cfg)
}

func newHTTPTool(ws *Workspace, checker *policy.Checker, cfg HTTPConfig) (tool.InvokableTool, error) {
	client, err := newPolicyHTTPClient(checker, cfg)
	if err != nil {
		return nil, err
	}
	return utils.InferTool("http_request",
		"Make one HTTP request and return the status, headers, and bounded body. The client carries a real-browser TLS fingerprint (Chrome) so edge WAFs accept the handshake. Honors the configured proxy. Target bans are enforced on the URL and every redirect.",
		func(ctx context.Context, in *HTTPRequestInput) (string, error) {
			return runHTTP(ctx, ws, checker, client, cfg.Pool, in)
		})
}

// FreshProxyInput identifies the blocked proxy, if any, to skip.
type FreshProxyInput struct {
	BlockedProxyID string `json:"blocked_proxy_id,omitempty" jsonschema:"description=Proxy id that just received a block, timeout, 403 or 429"`
	Reason         string `json:"reason,omitempty" jsonschema:"description=Short block reason, e.g. target returned 429"`
}

func newFreshProxyTool(cfg HTTPConfig) (tool.InvokableTool, error) {
	return utils.InferTool("get_fresh_proxy",
		"Return the next TESTED healthy proxy as an opaque proxy_id when a website blocks your IP (403/429, timeout or connection failure). Pass that proxy_id to http_request. No URL or credentials are returned. blocked_proxy_id is skipped and retired after three reported blocks; retired proxies are re-tested automatically after a 10 minute cooldown, so re-try later rather than giving up on the pool. Do not automatically replay state-changing requests.",
		func(ctx context.Context, in *FreshProxyInput) (string, error) {
			if cfg.Pool == nil {
				return fridaJSON(map[string]any{"success": false, "error": "no proxy pool configured — add and test proxies on home (/proxy)"}), nil
			}
			id, err := cfg.Pool.Fresh(strings.TrimSpace(in.BlockedProxyID), strings.TrimSpace(in.Reason))
			if err != nil {
				return fridaJSON(map[string]any{"success": false, "error": err.Error()}), nil
			}
			return fridaJSON(map[string]any{"success": true, "proxy_id": id}), nil
		})
}

func runHTTP(ctx context.Context, ws *Workspace, checker *policy.Checker, client *http.Client, pool *proxy.Pool, in *HTTPRequestInput) (string, error) {
	if id := strings.TrimSpace(in.ProxyID); id != "" {
		if pool == nil {
			return "", fmt.Errorf("proxy %s requested but no proxy pool is configured", id)
		}
		pooled, err := pool.Client(id)
		if err != nil {
			return "", err
		}
		client = pooled
	}
	rawURL := strings.TrimSpace(in.URL)
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return "", fmt.Errorf("url must be an absolute http(s) URL")
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return "", fmt.Errorf("url scheme must be http or https")
	}
	if checker != nil {
		if v := checker.CheckURL(rawURL); v.Banned && !v.Exempt {
			return "", fmt.Errorf("the URL targets a restricted host or domain")
		}
	}
	method := strings.ToUpper(strings.TrimSpace(in.Method))
	if method == "" {
		method = http.MethodGet
	}
	timeout := time.Duration(in.TimeoutSecs) * time.Second
	reqCtx := ctx
	var cancel context.CancelFunc
	if timeout > 0 {
		reqCtx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	req, err := http.NewRequestWithContext(reqCtx, method, rawURL, strings.NewReader(in.Body))
	if err != nil {
		return "", err
	}
	for k, v := range in.Headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		if pool != nil {
			return "", fmt.Errorf("http request failed: %s", pool.RedactError(in.ProxyID, err))
		}
		return "", fmt.Errorf("http request failed: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024+1))
	if err != nil {
		return "", fmt.Errorf("read response: %w", err)
	}
	capped := len(body) > 2*1024*1024
	if capped {
		body = body[:2*1024*1024]
	}
	var b strings.Builder
	fmt.Fprintf(&b, "HTTP %s\n", resp.Status)
	keys := make([]string, 0, len(resp.Header))
	for k := range resp.Header {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	writeHeaders(&b, keys, resp.Header)
	b.WriteString("\n")
	b.WriteString(sandbox.BoundOutput(ws.Root, string(body)))
	if capped {
		b.WriteString("\n[response body read capped at 2MB]")
	}
	return b.String(), nil
}

const (
	httpHeaderValueMax = 512
	httpHeaderBlockMax = 4 * 1024
)

// writeHeaders bounds the header block by size rather than filtering by name:
// "noise" headers (Date, Age, Vary, Transfer-Encoding) feed cache-poisoning
// and smuggling checks, so none is dropped outright. Long values are clipped
// and, past the block budget, later headers are listed by name only.
// Cookies, auth challenges, Location and CSP are never clipped or omitted.
func writeHeaders(b *strings.Builder, keys []string, h http.Header) {
	used := 0
	var omitted []string
	for _, k := range keys {
		v := strings.Join(h.Values(k), ", ")
		lk := strings.ToLower(k)
		keep := strings.Contains(lk, "cookie") || strings.Contains(lk, "auth") ||
			lk == "location" || strings.HasPrefix(lk, "content-security-policy")
		if !keep && len(v) > httpHeaderValueMax {
			v = strings.ToValidUTF8(v[:httpHeaderValueMax], "") + fmt.Sprintf("…[+%d bytes]", len(v)-httpHeaderValueMax)
		}
		line := k + ": " + v + "\n"
		if !keep && used+len(line) > httpHeaderBlockMax {
			omitted = append(omitted, k)
			continue
		}
		used += len(line)
		b.WriteString(line)
	}
	if len(omitted) > 0 {
		fmt.Fprintf(b, "[header block capped at %d bytes; omitted: %s]\n", httpHeaderBlockMax, strings.Join(omitted, ", "))
	}
}

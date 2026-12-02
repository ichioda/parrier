package tools

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/components/tool/utils"
	"golang.org/x/net/html"

	"parrier/internal/policy"
)

// Package recon tools: deterministic surface discovery (crawl, JS/secret
// scraping, OpenAPI, GraphQL introspection) so agents stop guessing endpoints.
// These are read-only recon, not exploit logic: the policy.Checker target
// ban is enforced on every request and every redirect, via the same
// newPolicyHTTPClient the http_request tool uses, and recon_graphql — the
// only POST among the four — is classified L1 in the approval matrix.

const (
	reconRequestTimeout = 20 * time.Second

	reconCrawlDefaultPages = 10
	reconCrawlMaxPages     = 50
	reconCrawlDefaultDepth = 1
	reconCrawlMaxDepth     = 3
	reconCrawlPageMaxBytes = 2 * 1024 * 1024
	reconCrawlBudget       = 30 * time.Second

	reconJSMaxBytes = 4 * 1024 * 1024

	reconOpenAPIMaxBytes = 5 * 1024 * 1024

	reconGraphQLMaxBytes = 2 * 1024 * 1024
	reconGraphQLQuery    = `{__schema{types{name kind fields{name args{name type{name kind ofType{name kind}}}}}}}`
)

// newReconTools builds recon_crawl/recon_js/recon_openapi/recon_graphql. They
// share one policy-wrapped HTTP client with http_request (newPolicyHTTPClient):
// target bans and the redirect audit are identical by construction, not by
// convention duplicated in a second TLS/redirect stack.
func newReconTools(checker *policy.Checker, cfg HTTPConfig) ([]tool.InvokableTool, error) {
	client, err := newPolicyHTTPClient(checker, cfg)
	if err != nil {
		return nil, err
	}
	crawlTool, err := newReconCrawlTool(checker, client)
	if err != nil {
		return nil, err
	}
	jsTool, err := newReconJSTool(checker, client)
	if err != nil {
		return nil, err
	}
	openapiTool, err := newReconOpenAPITool(checker, client)
	if err != nil {
		return nil, err
	}
	graphqlTool, err := newReconGraphQLTool(checker, client)
	if err != nil {
		return nil, err
	}
	return []tool.InvokableTool{crawlTool, jsTool, openapiTool, graphqlTool}, nil
}

func reconJSON(v any) string {
	data, _ := json.MarshalIndent(v, "", "  ")
	return string(data)
}

// reconDo is the shared safe-GET/POST: URL validation, the target-ban check
// (so a banned host is refused with zero network traffic), a per-request
// timeout, and a size-limited body read. Redirects are re-checked by the
// client's own CheckRedirect (newPolicyHTTPClient) — not duplicated here.
func reconDo(ctx context.Context, checker *policy.Checker, client *http.Client, method, rawURL string, body io.Reader, contentType string, maxBytes int64) (status int, finalURL *url.URL, respBody []byte, truncated bool, err error) {
	rawURL = strings.TrimSpace(rawURL)
	parsed, perr := url.Parse(rawURL)
	if perr != nil || parsed.Scheme == "" || parsed.Host == "" {
		return 0, nil, nil, false, fmt.Errorf("url must be an absolute http(s) URL")
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return 0, nil, nil, false, fmt.Errorf("url scheme must be http or https")
	}
	if checker != nil {
		if v := checker.CheckURL(rawURL); v.Banned && !v.Exempt {
			return 0, nil, nil, false, fmt.Errorf("the URL targets a restricted host or domain")
		}
	}
	reqCtx, cancel := context.WithTimeout(ctx, reconRequestTimeout)
	defer cancel()
	req, rerr := http.NewRequestWithContext(reqCtx, method, rawURL, body)
	if rerr != nil {
		return 0, nil, nil, false, rerr
	}
	req.Header.Set("User-Agent", browserUserAgent)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, derr := client.Do(req)
	if derr != nil {
		return 0, nil, nil, false, fmt.Errorf("request failed: %w", derr)
	}
	defer resp.Body.Close()
	data, rderr := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if rderr != nil {
		return 0, nil, nil, false, fmt.Errorf("read response: %w", rderr)
	}
	trunc := int64(len(data)) > maxBytes
	if trunc {
		data = data[:maxBytes]
	}
	final := parsed
	if resp.Request != nil && resp.Request.URL != nil {
		final = resp.Request.URL
	}
	return resp.StatusCode, final, data, trunc, nil
}

func sameOrigin(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	return strings.EqualFold(a.Scheme, b.Scheme) &&
		strings.EqualFold(a.Hostname(), b.Hostname()) &&
		effectivePort(a) == effectivePort(b)
}

func effectivePort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	if strings.EqualFold(u.Scheme, "https") {
		return "443"
	}
	return "80"
}

func dedupeStrings(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

// ---- recon_crawl ----------------------------------------------------------

type ReconCrawlInput struct {
	URL      string `json:"url" jsonschema:"description=Absolute http(s) start URL"`
	MaxPages int    `json:"max_pages,omitempty" jsonschema:"description=Max pages to visit, same-origin GET only (default 10, max 50)"`
	MaxDepth int    `json:"max_depth,omitempty" jsonschema:"description=Max link depth from the start URL (default 1, max 3)"`
}

type reconPage struct {
	URL    string `json:"url"`
	Status int    `json:"status,omitempty"`
	Depth  int    `json:"depth"`
	Error  string `json:"error,omitempty"`
}

type reconEndpoint struct {
	Method string   `json:"method"`
	Path   string   `json:"path"`
	Params []string `json:"params,omitempty"`
}

type reconForm struct {
	Method string   `json:"method"`
	Action string   `json:"action"`
	Params []string `json:"params,omitempty"`
}

func newReconCrawlTool(checker *policy.Checker, client *http.Client) (tool.InvokableTool, error) {
	return utils.InferTool("recon_crawl",
		"Crawl same-origin pages from a start URL with plain GET requests (no JS execution). Parses href/src/action/form/script out of the HTML, resolves relative URLs, and returns deduped pages/endpoints/scripts/forms/links as JSON. Target-ban policy is enforced on every request and redirect; a redirect that lands off-origin stops that branch. Capped by pages, depth, response size and time. This discovers surface — it is not a vulnerability scanner.",
		func(ctx context.Context, in *ReconCrawlInput) (string, error) {
			return runReconCrawl(ctx, checker, client, in)
		})
}

func runReconCrawl(ctx context.Context, checker *policy.Checker, client *http.Client, in *ReconCrawlInput) (string, error) {
	rawURL := strings.TrimSpace(in.URL)
	if rawURL == "" {
		return "", fmt.Errorf("url is required")
	}
	maxPages := in.MaxPages
	if maxPages <= 0 {
		maxPages = reconCrawlDefaultPages
	}
	if maxPages > reconCrawlMaxPages {
		maxPages = reconCrawlMaxPages
	}
	maxDepth := in.MaxDepth
	if maxDepth <= 0 {
		maxDepth = reconCrawlDefaultDepth
	}
	if maxDepth > reconCrawlMaxDepth {
		maxDepth = reconCrawlMaxDepth
	}
	// Refuse a banned start host with zero requests, same as every other
	// recon tool and http_request.
	if checker != nil {
		if v := checker.CheckURL(rawURL); v.Banned && !v.Exempt {
			return "", fmt.Errorf("the URL targets a restricted host or domain")
		}
	}

	ctx, cancel := context.WithTimeout(ctx, reconCrawlBudget)
	defer cancel()

	type queued struct {
		url   string
		depth int
	}
	queue := []queued{{rawURL, 0}}
	visited := map[string]bool{}
	var origin *url.URL
	var pages []reconPage
	endpoints := map[string]reconEndpoint{}
	var scripts, links []string
	scriptsSeen, linksSeen := map[string]bool{}, map[string]bool{}
	var forms []reconForm
	timeCapped := false

	for len(queue) > 0 && len(pages) < maxPages {
		if ctx.Err() != nil {
			timeCapped = true
			break
		}
		cur := queue[0]
		queue = queue[1:]
		if visited[cur.url] {
			continue
		}
		visited[cur.url] = true

		status, finalURL, body, _, err := reconDo(ctx, checker, client, http.MethodGet, cur.url, nil, "", reconCrawlPageMaxBytes)
		if err != nil {
			pages = append(pages, reconPage{URL: cur.url, Depth: cur.depth, Error: err.Error()})
			continue
		}
		if origin == nil {
			origin = finalURL
		} else if !sameOrigin(origin, finalURL) {
			pages = append(pages, reconPage{URL: finalURL.String(), Status: status, Depth: cur.depth, Error: "off-origin after redirect; not followed"})
			continue
		}
		pages = append(pages, reconPage{URL: finalURL.String(), Status: status, Depth: cur.depth})
		addEndpoint(endpoints, http.MethodGet, finalURL.String(), nil)

		if status < 200 || status >= 300 {
			continue
		}
		pageLinks, pageScripts, pageForms := parseCrawlPage(body, finalURL)
		for _, s := range pageScripts {
			if !scriptsSeen[s] {
				scriptsSeen[s] = true
				scripts = append(scripts, s)
			}
		}
		for _, f := range pageForms {
			addEndpoint(endpoints, f.Method, f.Action, f.Params)
			forms = append(forms, f)
		}
		for _, l := range pageLinks {
			lu, perr := url.Parse(l)
			if perr != nil || !sameOrigin(origin, lu) {
				continue // cross-origin links are reported nowhere: this tool never fetches off-origin
			}
			if !linksSeen[l] {
				linksSeen[l] = true
				links = append(links, l)
			}
			addEndpoint(endpoints, http.MethodGet, l, nil)
			if cur.depth+1 <= maxDepth && !visited[l] {
				queue = append(queue, queued{l, cur.depth + 1})
			}
		}
	}

	endpointList := make([]reconEndpoint, 0, len(endpoints))
	for _, e := range endpoints {
		endpointList = append(endpointList, e)
	}
	sort.Slice(endpointList, func(i, j int) bool {
		if endpointList[i].Method != endpointList[j].Method {
			return endpointList[i].Method < endpointList[j].Method
		}
		return endpointList[i].Path < endpointList[j].Path
	})
	sort.Strings(scripts)
	sort.Strings(links)

	return reconJSON(map[string]any{
		"success":       true,
		"start_url":     rawURL,
		"pages_visited": len(pages),
		"pages":         pages,
		"endpoints":     endpointList,
		"scripts":       scripts,
		"forms":         forms,
		"links":         links,
		"page_cap":      maxPages,
		"depth_cap":     maxDepth,
		"capped":        len(pages) >= maxPages || timeCapped,
		"note":          "GET-only, same-origin, no JS execution; static href/src/action/form/script extraction only — heuristic, not exhaustive. This maps surface; it does not replace active testing.",
	}), nil
}

// addEndpoint records one (method, path, params) tuple, folding query-string
// param names into the caller-supplied extras (form fields) and deduping by
// the normalized key so the same endpoint hit from a link and a form is one
// entry.
func addEndpoint(set map[string]reconEndpoint, method, rawURL string, extra []string) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return
	}
	method = strings.ToUpper(strings.TrimSpace(method))
	if method == "" {
		method = http.MethodGet
	}
	params := append([]string{}, extra...)
	for k := range u.Query() {
		params = append(params, k)
	}
	params = dedupeStrings(params)
	sort.Strings(params)
	path := u.Path
	if path == "" {
		path = "/"
	}
	key := method + " " + path + "?" + strings.Join(params, ",")
	if _, ok := set[key]; ok {
		return
	}
	set[key] = reconEndpoint{Method: method, Path: path, Params: params}
}

// parseCrawlPage extracts href (a, link), src (script, img, iframe) and
// form action/fields from HTML, resolving every reference against base.
// Malformed HTML is parsed best-effort by golang.org/x/net/html (already an
// indirect dependency of this module) rather than a hand-rolled regex walk.
func parseCrawlPage(body []byte, base *url.URL) (links, scripts []string, forms []reconForm) {
	doc, err := html.Parse(bytes.NewReader(body))
	if err != nil {
		return nil, nil, nil
	}
	var walk func(n *html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode {
			switch strings.ToLower(n.Data) {
			case "a", "link":
				if href, ok := htmlAttr(n, "href"); ok {
					if abs := resolveURL(base, href); abs != "" {
						links = append(links, abs)
					}
				}
			case "script":
				if src, ok := htmlAttr(n, "src"); ok {
					if abs := resolveURL(base, src); abs != "" {
						scripts = append(scripts, abs)
					}
				}
			case "img", "iframe":
				if src, ok := htmlAttr(n, "src"); ok {
					if abs := resolveURL(base, src); abs != "" {
						links = append(links, abs)
					}
				}
			case "form":
				method, _ := htmlAttr(n, "method")
				method = strings.ToUpper(strings.TrimSpace(method))
				if method == "" {
					method = http.MethodGet
				}
				action := base.String()
				if raw, ok := htmlAttr(n, "action"); ok {
					if abs := resolveURL(base, raw); abs != "" {
						action = abs
					}
				}
				var params []string
				var collect func(*html.Node)
				collect = func(fn *html.Node) {
					if fn.Type == html.ElementNode {
						switch strings.ToLower(fn.Data) {
						case "input", "select", "textarea":
							if name, ok := htmlAttr(fn, "name"); ok && name != "" {
								params = append(params, name)
							}
						}
					}
					for c := fn.FirstChild; c != nil; c = c.NextSibling {
						collect(c)
					}
				}
				collect(n)
				forms = append(forms, reconForm{Method: method, Action: action, Params: dedupeStrings(params)})
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(doc)
	return dedupeStrings(links), dedupeStrings(scripts), forms
}

func htmlAttr(n *html.Node, key string) (string, bool) {
	for _, a := range n.Attr {
		if strings.EqualFold(a.Key, key) {
			return a.Val, true
		}
	}
	return "", false
}

// resolveURL resolves a possibly-relative reference against base, dropping
// non-fetchable schemes (javascript:, mailto:, tel:, data:) and fragments.
func resolveURL(base *url.URL, ref string) string {
	ref = strings.TrimSpace(ref)
	if ref == "" || strings.HasPrefix(ref, "#") {
		return ""
	}
	lower := strings.ToLower(ref)
	for _, bad := range []string{"javascript:", "mailto:", "tel:", "data:"} {
		if strings.HasPrefix(lower, bad) {
			return ""
		}
	}
	u, err := base.Parse(ref)
	if err != nil {
		return ""
	}
	u.Fragment = ""
	return u.String()
}

// ---- recon_js ---------------------------------------------------------

type ReconJSInput struct {
	URL string `json:"url" jsonschema:"description=Absolute http(s) URL of a JS or HTML resource to inspect"`
}

type reconSecret struct {
	Type    string `json:"type"`
	Masked  string `json:"masked_value"`
	Context string `json:"context"`
}

func newReconJSTool(checker *policy.Checker, client *http.Client) (tool.InvokableTool, error) {
	return utils.InferTool("recon_js",
		"Fetch one same-origin JS or HTML URL (GET) and heuristically extract candidate API endpoint strings (\"/api/...\", fetch/axios/XHR calls) and secret-shaped assignments (AWS keys, bearer tokens, generic api keys) with masked values and short context. Regex-based and heuristic, not a JS parser: expect false positives/negatives. Never returns a full secret value. Target-ban policy applies.",
		func(ctx context.Context, in *ReconJSInput) (string, error) {
			return runReconJS(ctx, checker, client, in)
		})
}

func runReconJS(ctx context.Context, checker *policy.Checker, client *http.Client, in *ReconJSInput) (string, error) {
	rawURL := strings.TrimSpace(in.URL)
	if rawURL == "" {
		return "", fmt.Errorf("url is required")
	}
	status, finalURL, body, truncated, err := reconDo(ctx, checker, client, http.MethodGet, rawURL, nil, "", reconJSMaxBytes)
	if err != nil {
		return "", err
	}
	text := string(body)
	return reconJSON(map[string]any{
		"success":           status >= 200 && status < 300,
		"status":            status,
		"url":               finalURL.String(),
		"endpoints":         extractJSEndpoints(text),
		"secret_candidates": extractSecrets(text),
		"truncated":         truncated,
		"note":              "heuristic regex extraction over static text; does not execute JS",
	}), nil
}

var (
	reconAPIPathRe = regexp.MustCompile(`["'\x60](/(?:api|v[0-9]+|graphql|rest)(?:/[A-Za-z0-9_\-{}.]+)*)["'\x60]`)
	reconFetchRe   = regexp.MustCompile(`(?i)\bfetch\(\s*["'\x60]([^"'\x60]+)["'\x60]`)
	reconAxiosRe   = regexp.MustCompile(`(?i)\baxios(?:\.\w+)?\(\s*\{?\s*(?:url\s*:\s*)?["'\x60]([^"'\x60]+)["'\x60]`)
	reconXHRRe     = regexp.MustCompile(`(?i)\.open\(\s*["'\x60][A-Za-z]+["'\x60]\s*,\s*["'\x60]([^"'\x60]+)["'\x60]`)
)

func extractJSEndpoints(text string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			return
		}
		seen[s] = true
		out = append(out, s)
	}
	for _, m := range reconAPIPathRe.FindAllStringSubmatch(text, -1) {
		add(m[1])
	}
	for _, m := range reconFetchRe.FindAllStringSubmatch(text, -1) {
		add(m[1])
	}
	for _, m := range reconAxiosRe.FindAllStringSubmatch(text, -1) {
		add(m[1])
	}
	for _, m := range reconXHRRe.FindAllStringSubmatch(text, -1) {
		add(m[1])
	}
	sort.Strings(out)
	if len(out) > 200 {
		out = out[:200]
	}
	return out
}

// reconSecretPatterns are heuristic, regex-only secret shapes. group is the
// submatch index holding the secret value (0 = the whole match).
var reconSecretPatterns = []struct {
	name  string
	re    *regexp.Regexp
	group int
}{
	{"aws_access_key_id", regexp.MustCompile(`AKIA[0-9A-Z]{16}`), 0},
	{"aws_secret_access_key", regexp.MustCompile(`(?i)aws_secret_access_key["']?\s*[:=]\s*["']([A-Za-z0-9/+=]{40})["']`), 1},
	{"bearer_token", regexp.MustCompile(`(?i)\bbearer\s+([A-Za-z0-9\-_.=]{20,})`), 1},
	{"generic_api_key", regexp.MustCompile(`(?i)(?:api[_-]?key|secret|token|password|passwd)["']?\s*[:=]\s*["']([A-Za-z0-9\-_.]{12,})["']`), 1},
}

// extractSecrets never puts a full secret value into the output: only the
// masked form, and the context snippet has every occurrence of the real
// value replaced by the masked form before it is returned.
func extractSecrets(text string) []reconSecret {
	seen := map[string]bool{}
	var out []reconSecret
	for _, pat := range reconSecretPatterns {
		for _, m := range pat.re.FindAllStringSubmatchIndex(text, -1) {
			valStart, valEnd := m[0], m[1]
			if pat.group > 0 && 2*pat.group+1 < len(m) && m[2*pat.group] >= 0 {
				valStart, valEnd = m[2*pat.group], m[2*pat.group+1]
			}
			if valStart < 0 || valEnd < 0 {
				continue
			}
			value := text[valStart:valEnd]
			dedupeKey := pat.name + "|" + value
			if seen[dedupeKey] {
				continue
			}
			seen[dedupeKey] = true
			masked := maskSecret(value)
			ctxStart := m[0] - 20
			if ctxStart < 0 {
				ctxStart = 0
			}
			ctxEnd := m[1] + 10
			if ctxEnd > len(text) {
				ctxEnd = len(text)
			}
			// Mask every secret-shaped value in the snippet, not just the one
			// that triggered this row: a neighboring token/assignment in the
			// same 30-character window must not leak either.
			ctxText := redactSecretValues(text[ctxStart:ctxEnd])
			out = append(out, reconSecret{Type: pat.name, Masked: masked, Context: sanitizeSnippet(ctxText)})
			if len(out) >= 50 {
				return out
			}
		}
	}
	return out
}

// redactSecretValues replaces every secret-shaped span in s with its masked
// form. Overlapping spans are merged before replacement so a 40-char token
// matched by two patterns cannot be partially reconstructed.
func redactSecretValues(s string) string {
	type span struct{ start, end int }
	var spans []span
	for _, pat := range reconSecretPatterns {
		for _, m := range pat.re.FindAllStringSubmatchIndex(s, -1) {
			start, end := m[0], m[1]
			if pat.group > 0 && 2*pat.group+1 < len(m) && m[2*pat.group] >= 0 {
				start, end = m[2*pat.group], m[2*pat.group+1]
			}
			if start >= 0 && end > start {
				spans = append(spans, span{start, end})
			}
		}
	}
	if len(spans) == 0 {
		return s
	}
	sort.Slice(spans, func(i, j int) bool { return spans[i].start < spans[j].start })
	merged := spans[:0]
	for _, sp := range spans {
		if len(merged) == 0 || sp.start > merged[len(merged)-1].end {
			merged = append(merged, sp)
			continue
		}
		if sp.end > merged[len(merged)-1].end {
			merged[len(merged)-1].end = sp.end
		}
	}
	for i := len(merged) - 1; i >= 0; i-- {
		sp := merged[i]
		s = s[:sp.start] + maskSecret(s[sp.start:sp.end]) + s[sp.end:]
	}
	return s
}

func maskSecret(v string) string {
	if len(v) <= 8 {
		return strings.Repeat("*", len(v))
	}
	return v[:4] + "…" + v[len(v)-4:]
}

func sanitizeSnippet(s string) string {
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == '\t' {
			return ' '
		}
		return r
	}, s)
	return strings.TrimSpace(s)
}

// ---- recon_openapi ------------------------------------------------------

type ReconOpenAPIInput struct {
	URL string `json:"url" jsonschema:"description=Absolute http(s) URL of an OpenAPI/Swagger JSON document, or a base URL to probe well-known paths on"`
}

func newReconOpenAPITool(checker *policy.Checker, client *http.Client) (tool.InvokableTool, error) {
	return utils.InferTool("recon_openapi",
		"Fetch and parse an OpenAPI/Swagger document. Tries the given URL first, then /openapi.json, /swagger.json and /v3/api-docs on the same host. Returns title/version, server URLs, paths with methods and parameters (name/in/required), and security schemes. Same-origin and target-ban policy apply to every candidate.",
		func(ctx context.Context, in *ReconOpenAPIInput) (string, error) {
			return runReconOpenAPI(ctx, checker, client, in)
		})
}

func runReconOpenAPI(ctx context.Context, checker *policy.Checker, client *http.Client, in *ReconOpenAPIInput) (string, error) {
	rawURL := strings.TrimSpace(in.URL)
	if rawURL == "" {
		return "", fmt.Errorf("url is required")
	}
	base, err := url.Parse(rawURL)
	if err != nil || base.Scheme == "" || base.Host == "" {
		return "", fmt.Errorf("url must be an absolute http(s) URL")
	}
	candidates := []string{rawURL}
	for _, p := range []string{"/openapi.json", "/swagger.json", "/v3/api-docs"} {
		c := base.Scheme + "://" + base.Host + p
		if c != rawURL {
			candidates = append(candidates, c)
		}
	}

	var tried []string
	for _, cand := range candidates {
		status, finalURL, body, _, derr := reconDo(ctx, checker, client, http.MethodGet, cand, nil, "", reconOpenAPIMaxBytes)
		if derr != nil {
			if cand == rawURL {
				// The caller's own URL is banned/invalid: the fallback
				// candidates share its host, so retrying would repeat the
				// same refusal four times over. Fail once, loudly.
				return "", derr
			}
			tried = append(tried, cand+" (error: "+derr.Error()+")")
			continue
		}
		tried = append(tried, fmt.Sprintf("%s (HTTP %d)", cand, status))
		if status < 200 || status >= 300 {
			continue
		}
		var doc map[string]any
		if err := json.Unmarshal(body, &doc); err != nil || !isOpenAPIDoc(doc) {
			continue
		}
		info, _ := doc["info"].(map[string]any)
		title, _ := info["title"].(string)
		version, _ := info["version"].(string)
		return reconJSON(map[string]any{
			"success":          true,
			"source_url":       finalURL.String(),
			"title":            title,
			"version":          version,
			"servers":          parseOAServers(doc),
			"paths":            parseOpenAPIPaths(doc),
			"security_schemes": parseOASecuritySchemes(doc),
			"tried":            tried,
		}), nil
	}
	return reconJSON(map[string]any{
		"success": false,
		"error":   "no OpenAPI/Swagger document found at the given URL or well-known fallback paths",
		"tried":   tried,
	}), nil
}

func isOpenAPIDoc(doc map[string]any) bool {
	if doc == nil {
		return false
	}
	_, hasPaths := doc["paths"]
	_, hasSwagger := doc["swagger"]
	_, hasOpenAPI := doc["openapi"]
	return hasPaths || hasSwagger || hasOpenAPI
}

var openAPIMethods = []string{"get", "post", "put", "delete", "patch", "options", "head", "trace"}

func parseOpenAPIPaths(doc map[string]any) []map[string]any {
	pathsRaw, _ := doc["paths"].(map[string]any)
	keys := make([]string, 0, len(pathsRaw))
	for k := range pathsRaw {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []map[string]any
	for _, p := range keys {
		item, _ := pathsRaw[p].(map[string]any)
		if item == nil {
			continue
		}
		pathLevelParams := extractOAParams(item["parameters"])
		var opMethods []map[string]any
		for _, m := range openAPIMethods {
			op, ok := item[m].(map[string]any)
			if !ok {
				continue
			}
			params := append(append([]map[string]any{}, pathLevelParams...), extractOAParams(op["parameters"])...)
			opMethods = append(opMethods, map[string]any{"method": strings.ToUpper(m), "parameters": dedupeOAParams(params)})
		}
		if len(opMethods) == 0 {
			continue
		}
		out = append(out, map[string]any{"path": p, "methods": opMethods})
	}
	return out
}

func extractOAParams(raw any) []map[string]any {
	items, _ := raw.([]any)
	var out []map[string]any
	for _, it := range items {
		m, _ := it.(map[string]any)
		if m == nil {
			continue
		}
		name, _ := m["name"].(string)
		if name == "" {
			continue
		}
		in, _ := m["in"].(string)
		required, _ := m["required"].(bool)
		out = append(out, map[string]any{"name": name, "in": in, "required": required})
	}
	return out
}

func dedupeOAParams(in []map[string]any) []map[string]any {
	seen := map[string]bool{}
	var out []map[string]any
	for _, p := range in {
		key := fmt.Sprint(p["in"]) + "|" + fmt.Sprint(p["name"])
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, p)
	}
	return out
}

func parseOAServers(doc map[string]any) []string {
	if raw, ok := doc["servers"].([]any); ok {
		var out []string
		for _, s := range raw {
			m, _ := s.(map[string]any)
			if u, _ := m["url"].(string); u != "" {
				out = append(out, u)
			}
		}
		return out
	}
	// Swagger 2.0: host + basePath + schemes.
	host, _ := doc["host"].(string)
	if host == "" {
		return nil
	}
	basePath, _ := doc["basePath"].(string)
	var schemes []string
	if raw, ok := doc["schemes"].([]any); ok {
		for _, s := range raw {
			if str, ok := s.(string); ok {
				schemes = append(schemes, str)
			}
		}
	}
	if len(schemes) == 0 {
		schemes = []string{"https"}
	}
	var out []string
	for _, sch := range schemes {
		out = append(out, sch+"://"+host+basePath)
	}
	return out
}

func parseOASecuritySchemes(doc map[string]any) map[string]string {
	out := map[string]string{}
	var raw map[string]any
	if comp, ok := doc["components"].(map[string]any); ok {
		raw, _ = comp["securitySchemes"].(map[string]any)
	}
	if raw == nil {
		raw, _ = doc["securityDefinitions"].(map[string]any)
	}
	for name, v := range raw {
		m, _ := v.(map[string]any)
		typ, _ := m["type"].(string)
		out[name] = typ
	}
	return out
}

// ---- recon_graphql ------------------------------------------------------

type ReconGraphQLInput struct {
	URL string `json:"url" jsonschema:"description=Absolute http(s) GraphQL endpoint URL"`
}

func newReconGraphQLTool(checker *policy.Checker, client *http.Client) (tool.InvokableTool, error) {
	return utils.InferTool("recon_graphql",
		"POST a standard __schema introspection query to a candidate GraphQL endpoint and summarize the types/fields/args it reports. The only recon tool that writes a request (POST); classified L1 in the approval matrix. Target-ban and same-origin policy apply. Many production endpoints disable introspection — a failure here does not mean the endpoint is not GraphQL.",
		func(ctx context.Context, in *ReconGraphQLInput) (string, error) {
			return runReconGraphQL(ctx, checker, client, in)
		})
}

func runReconGraphQL(ctx context.Context, checker *policy.Checker, client *http.Client, in *ReconGraphQLInput) (string, error) {
	rawURL := strings.TrimSpace(in.URL)
	if rawURL == "" {
		return "", fmt.Errorf("url is required")
	}
	payload, _ := json.Marshal(map[string]string{"query": reconGraphQLQuery})
	status, finalURL, body, truncated, err := reconDo(ctx, checker, client, http.MethodPost, rawURL, bytes.NewReader(payload), "application/json", reconGraphQLMaxBytes)
	if err != nil {
		return "", err
	}
	var decoded struct {
		Data   map[string]any   `json:"data"`
		Errors []map[string]any `json:"errors"`
	}
	if err := json.Unmarshal(body, &decoded); err != nil {
		return reconJSON(map[string]any{
			"success": false,
			"status":  status,
			"url":     finalURL.String(),
			"error":   "response was not valid JSON (introspection likely disabled, or this is not a GraphQL endpoint)",
		}), nil
	}
	return reconJSON(map[string]any{
		"success":   status >= 200 && status < 300 && len(decoded.Errors) == 0,
		"status":    status,
		"url":       finalURL.String(),
		"schema":    summarizeGraphQLSchema(decoded.Data),
		"errors":    decoded.Errors,
		"truncated": truncated,
		"note":      "standard introspection query only; does not fuzz or bypass a disabled-introspection endpoint",
	}), nil
}

func summarizeGraphQLSchema(data map[string]any) map[string]any {
	schema, _ := data["__schema"].(map[string]any)
	typesRaw, _ := schema["types"].([]any)
	var types []map[string]any
	for _, t := range typesRaw {
		m, _ := t.(map[string]any)
		name, _ := m["name"].(string)
		if name == "" || strings.HasPrefix(name, "__") {
			continue // introspection meta-types, not the schema's own types
		}
		kind, _ := m["kind"].(string)
		fieldsRaw, _ := m["fields"].([]any)
		var fields []map[string]any
		for _, f := range fieldsRaw {
			fm, _ := f.(map[string]any)
			fname, _ := fm["name"].(string)
			var argNames []string
			if argsRaw, ok := fm["args"].([]any); ok {
				for _, a := range argsRaw {
					am, _ := a.(map[string]any)
					if an, _ := am["name"].(string); an != "" {
						argNames = append(argNames, an)
					}
				}
			}
			fields = append(fields, map[string]any{"name": fname, "args": argNames})
		}
		types = append(types, map[string]any{"name": name, "kind": kind, "field_count": len(fields), "fields": fields})
	}
	return map[string]any{"type_count": len(types), "types": types}
}

package tools

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/components/tool/utils"

	"parrier/internal/policy"
)

// Package probe: the first-class active-testing playbooks (probe_sqli,
// probe_xss, probe_idor). These are deterministic, bounded, detection-only
// helpers that gather evidence (status/length/hash/signature/reflection) for
// the model to interpret — they are NOT autonomous exploiters: no stacked
// queries, no time-based blind techniques, no destructive SQL, no payload
// chaining, no bypass logic. Every request goes through the same
// policy.Checker target-ban enforced on http_request/recon/identity tools,
// shares the one newPolicyHTTPClient per run, and never follows a redirect
// (so a same-origin probe cannot silently wander off-origin).
//
// False-positive risk (by design, documented rather than engineered away):
// the boolean indicator fires on ANY status/length/hash delta between a
// payload response and the baseline — a WAF, rate limiter, cache, or a page
// with embedded timestamps/nonces can produce that delta with no SQL
// injection present. The error indicator is a regex match on well-known DB
// error strings, which a page that merely mentions "mysql" in prose could
// also trigger. Treat both as leads requiring manual confirmation, not as
// findings.

const (
	probeTotalBudget      = 20 * time.Second
	probeMaxResponseBytes = 1 * 1024 * 1024 // 1 MiB per response

	probeSQLiMaxRequests = 8
	probeXSSMaxRequests  = 4

	probeSnippetContext = 120 // chars of context kept around a match
)

var sqliPayloads = []string{
	`'`,
	`"`,
	`1' OR '1'='1`,
	`1 AND 1=1`,
	`1 AND 1=2`,
}

var xssPayloads = []string{
	`<script>alert(1)</script>`,
	`"><svg/onload=alert(1)>`,
	`javascript:alert(1)`,
}

// sqliSignatures are heuristic, well-known DB error fingerprints. A hit is a
// strong indicator but not proof: a page that merely discusses "mysql" in
// prose can also match. group is always 0 (whole match is the evidence).
var sqliSignatures = []struct {
	name string
	re   *regexp.Regexp
}{
	{"mysql", regexp.MustCompile(`(?i)you have an error in your sql syntax|warning:\s*mysql_|mysqli_sql_exception|supplied argument is not a valid mysql`)},
	{"postgres", regexp.MustCompile(`(?i)pg_query\(\)|pg::syntaxerror|org\.postgresql\.util\.psqlexception|postgresql.*syntax error`)},
	{"mssql", regexp.MustCompile(`(?i)unclosed quotation mark after the character string|microsoft sql server|system\.data\.sqlclient\.sqlexception|mssql_query\(\)`)},
	{"oracle", regexp.MustCompile(`(?i)ora-\d{5}|oracle error`)},
	{"sqlite", regexp.MustCompile(`(?i)sqlite_error|sqlite3\.operationalerror|near ".*": syntax error`)},
}

// newProbeTools builds probe_sqli/probe_xss (always, same deps as
// http_request/recon) and probe_idor (only when the run has an
// IdentityStore, same gate as identity_add/compare_identities).
func newProbeTools(checker *policy.Checker, cfg HTTPConfig, identities *IdentityStore) ([]tool.InvokableTool, error) {
	client, err := newPolicyHTTPClient(checker, cfg)
	if err != nil {
		return nil, err
	}
	noRedirect := noRedirectClient(client)
	sqliTool, err := newProbeSQLiTool(checker, noRedirect)
	if err != nil {
		return nil, err
	}
	xssTool, err := newProbeXSSTool(checker, noRedirect)
	if err != nil {
		return nil, err
	}
	ssrfTool, err := newProbeSSRFTool(checker, noRedirect)
	if err != nil {
		return nil, err
	}
	uploadTool, err := newProbeUploadTool(checker, noRedirect)
	if err != nil {
		return nil, err
	}
	jwtTool, err := newProbeJWTTool(checker, noRedirect)
	if err != nil {
		return nil, err
	}
	graphqlTool, err := newProbeGraphQLTool(checker, noRedirect)
	if err != nil {
		return nil, err
	}
	raceTool, err := newProbeRaceTool(checker, noRedirect)
	if err != nil {
		return nil, err
	}
	businessLogicTool, err := newProbeBusinessLogicTool()
	if err != nil {
		return nil, err
	}
	out := []tool.InvokableTool{sqliTool, xssTool, ssrfTool, uploadTool, jwtTool, graphqlTool, raceTool, businessLogicTool}
	if identities != nil {
		idorTool, err := newProbeIDORTool(identities, checker, noRedirect)
		if err != nil {
			return nil, err
		}
		out = append(out, idorTool)
	}
	return out, nil
}

// noRedirectClient shares the base client's Transport (TLS fingerprint,
// proxy) but never follows a redirect: the first 3xx response is returned
// as-is. This is how "no off-origin redirect" is enforced for the probes —
// not by inspecting the Location header, but by never leaving the requested
// URL in the first place.
func noRedirectClient(base *http.Client) *http.Client {
	return &http.Client{
		Transport: base.Transport,
		Timeout:   base.Timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func probeJSON(v any) string {
	data, _ := json.MarshalIndent(v, "", "  ")
	return string(data)
}

// probeDo is the shared bounded request for the active-testing playbooks:
// URL validation, target-ban check (zero network for a banned host),
// explicit headers, and a size-limited body read. Redirects are never
// followed (the caller passes a noRedirectClient).
func probeDo(ctx context.Context, checker *policy.Checker, client *http.Client, method, rawURL string, headers map[string]string, body, contentType string, maxBytes int64) (status int, respBody []byte, truncated bool, err error) {
	rawURL = strings.TrimSpace(rawURL)
	parsed, perr := url.Parse(rawURL)
	if perr != nil || parsed.Scheme == "" || parsed.Host == "" {
		return 0, nil, false, fmt.Errorf("url must be an absolute http(s) URL")
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return 0, nil, false, fmt.Errorf("url scheme must be http or https")
	}
	if checker != nil {
		if v := checker.CheckURL(rawURL); v.Banned && !v.Exempt {
			return 0, nil, false, fmt.Errorf("the URL targets a restricted host or domain")
		}
	}
	method = strings.ToUpper(strings.TrimSpace(method))
	if method == "" {
		method = http.MethodGet
	}
	var bodyReader io.Reader
	if body != "" {
		bodyReader = strings.NewReader(body)
	}
	req, rerr := http.NewRequestWithContext(ctx, method, rawURL, bodyReader)
	if rerr != nil {
		return 0, nil, false, rerr
	}
	req.Header.Set("User-Agent", browserUserAgent)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, derr := client.Do(req)
	if derr != nil {
		return 0, nil, false, fmt.Errorf("request failed: %w", derr)
	}
	defer resp.Body.Close()
	data, rderr := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if rderr != nil {
		return 0, nil, false, fmt.Errorf("read response: %w", rderr)
	}
	trunc := int64(len(data)) > maxBytes
	if trunc {
		data = data[:maxBytes]
	}
	return resp.StatusCode, data, trunc, nil
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// withParam returns a copy of rawURL/body with param set to value: for GET,
// the URL's query string; for a write method, the form-encoded body. The
// method/URL/body otherwise stay exactly as given — this is how a payload
// request mirrors the baseline except for the one parameter under test.
func withParam(method, rawURL, body, param, value string) (effURL, effBody, contentType string, err error) {
	method = strings.ToUpper(strings.TrimSpace(method))
	if method == "" || method == http.MethodGet || method == http.MethodHead {
		u, perr := url.Parse(rawURL)
		if perr != nil {
			return "", "", "", perr
		}
		q := u.Query()
		q.Set(param, value)
		u.RawQuery = q.Encode()
		return u.String(), "", "", nil
	}
	vals, perr := url.ParseQuery(body)
	if perr != nil {
		vals = url.Values{}
	}
	vals.Set(param, value)
	return rawURL, vals.Encode(), "application/x-www-form-urlencoded", nil
}

// ---- probe_sqli -----------------------------------------------------------

type ProbeSQLiInput struct {
	URL         string            `json:"url" jsonschema:"description=Absolute http(s) URL of the authorized endpoint to test"`
	Method      string            `json:"method,omitempty" jsonschema:"description=HTTP method (default GET); any non-GET method sends the payload as a form-encoded body"`
	Param       string            `json:"param" jsonschema:"description=Name of the query parameter (GET) or form field (POST) to inject"`
	Body        string            `json:"body,omitempty" jsonschema:"description=Baseline form-encoded body for non-GET requests (other fields preserved; param is overridden per payload)"`
	Headers     map[string]string `json:"headers,omitempty" jsonschema:"description=Extra request headers (e.g. auth) applied to baseline and every payload request"`
	MaxRequests int               `json:"max_requests,omitempty" jsonschema:"description=Cap on payload requests sent, default and hard max 8"`
}

type probeSQLiResult struct {
	Payload   string `json:"payload"`
	Status    int    `json:"status"`
	Length    int    `json:"length"`
	SHA256    string `json:"sha256"`
	Indicator string `json:"indicator"` // error|boolean|none
	Signature string `json:"signature,omitempty"`
	Evidence  string `json:"evidence,omitempty"`
	Error     string `json:"error,omitempty"`
}

func newProbeSQLiTool(checker *policy.Checker, client *http.Client) (tool.InvokableTool, error) {
	return utils.InferTool("probe_sqli",
		"Detection-only SQL injection probe: sends a baseline request, then a small fixed payload list (', \", 1' OR '1'='1, 1 AND 1=1, 1 AND 1=2 — no stacked queries, no time-based blind, no destructive SQL) at one query/form parameter and returns status/length/sha256 per payload plus an indicator (error: matched a known DB error signature; boolean: status/length/hash differs from baseline; none). Same-origin, target-ban checked before every request, capped at 8 payload requests / 20s total / 1 MiB per response, never follows a redirect. This is evidence for you to interpret, not a finding: a boolean indicator can be a WAF/cache/nonce artifact, not injection — confirm manually before recording a finding.",
		func(ctx context.Context, in *ProbeSQLiInput) (string, error) {
			return runProbeSQLi(ctx, checker, client, in)
		})
}

func runProbeSQLi(ctx context.Context, checker *policy.Checker, client *http.Client, in *ProbeSQLiInput) (string, error) {
	rawURL := strings.TrimSpace(in.URL)
	param := strings.TrimSpace(in.Param)
	if rawURL == "" {
		return "", fmt.Errorf("url is required")
	}
	if param == "" {
		return "", fmt.Errorf("param is required")
	}
	method := strings.ToUpper(strings.TrimSpace(in.Method))
	if method == "" {
		method = http.MethodGet
	}
	// Refuse a banned host with zero requests before spending any of the budget.
	if checker != nil {
		if v := checker.CheckURL(rawURL); v.Banned && !v.Exempt {
			return "", fmt.Errorf("the URL targets a restricted host or domain")
		}
	}
	baseContentType := ""
	baseBody := in.Body
	if method != http.MethodGet && method != http.MethodHead && baseBody != "" {
		baseContentType = "application/x-www-form-urlencoded"
	}

	n := len(sqliPayloads)
	if in.MaxRequests > 0 && in.MaxRequests < n {
		n = in.MaxRequests
	}
	if n > probeSQLiMaxRequests {
		n = probeSQLiMaxRequests
	}

	ctx, cancel := context.WithTimeout(ctx, probeTotalBudget)
	defer cancel()

	baseStatus, baseBodyBytes, _, err := probeDo(ctx, checker, client, method, rawURL, in.Headers, baseBody, baseContentType, probeMaxResponseBytes)
	if err != nil {
		return "", fmt.Errorf("baseline request: %w", err)
	}
	baseHash := sha256Hex(baseBodyBytes)
	baseLen := len(baseBodyBytes)
	baseText := strings.ToValidUTF8(string(baseBodyBytes), "")

	results := make([]probeSQLiResult, 0, n)
	overall := "none"
	for i := 0; i < n; i++ {
		payload := sqliPayloads[i]
		effURL, effBody, effCT, perr := withParam(method, rawURL, baseBody, param, payload)
		if perr != nil {
			results = append(results, probeSQLiResult{Payload: payload, Error: perr.Error()})
			continue
		}
		status, bodyBytes, _, derr := probeDo(ctx, checker, client, method, effURL, in.Headers, effBody, effCT, probeMaxResponseBytes)
		if derr != nil {
			results = append(results, probeSQLiResult{Payload: payload, Error: derr.Error()})
			continue
		}
		text := strings.ToValidUTF8(string(bodyBytes), "")
		res := probeSQLiResult{
			Payload:   payload,
			Status:    status,
			Length:    len(bodyBytes),
			SHA256:    sha256Hex(bodyBytes),
			Indicator: "none",
		}
		if sig, snippet, ok := matchSQLSignature(text); ok {
			res.Indicator = "error"
			res.Signature = sig
			res.Evidence = snippet
			overall = "error"
		} else if status != baseStatus || len(bodyBytes) != baseLen || res.SHA256 != baseHash {
			res.Indicator = "boolean"
			res.Evidence = sanitizeSnippet(diffEvidence(baseText, text))
			if overall == "none" {
				overall = "boolean"
			}
		}
		results = append(results, res)
	}

	return probeJSON(map[string]any{
		"success": true,
		"url":     rawURL,
		"method":  method,
		"param":   param,
		"baseline": map[string]any{
			"status": baseStatus,
			"length": baseLen,
			"sha256": baseHash,
		},
		"results":      results,
		"indicator":    overall,
		"max_requests": n,
		"note":         "detection-only: fixed non-destructive payload list, no stacked/time-based queries. boolean indicator fires on any status/length/hash delta from baseline and is a lead, not a finding — confirm manually (WAF/cache/nonce can produce the same delta).",
	}), nil
}

// matchSQLSignature returns the first matching DB-error signature name and a
// truncated, newline-flattened evidence snippet around the match.
func matchSQLSignature(text string) (name, snippet string, ok bool) {
	for _, sig := range sqliSignatures {
		if loc := sig.re.FindStringIndex(text); loc != nil {
			start := loc[0] - probeSnippetContext
			if start < 0 {
				start = 0
			}
			end := loc[1] + probeSnippetContext
			if end > len(text) {
				end = len(text)
			}
			return sig.name, sanitizeSnippet(text[start:end]), true
		}
	}
	return "", "", false
}

// diffEvidence returns a short before/after snippet (lengths only, to avoid
// dumping two full bodies into tool output) describing the boolean delta.
func diffEvidence(baseline, candidate string) string {
	return fmt.Sprintf("baseline_len=%d candidate_len=%d", len(baseline), len(candidate))
}

// ---- probe_xss --------------------------------------------------------

type ProbeXSSInput struct {
	URL     string            `json:"url" jsonschema:"description=Absolute http(s) URL of the authorized endpoint to test"`
	Method  string            `json:"method,omitempty" jsonschema:"description=HTTP method (default GET); any non-GET method sends the payload as a form-encoded body"`
	Param   string            `json:"param" jsonschema:"description=Name of the query parameter (GET) or form field (POST) to inject"`
	Body    string            `json:"body,omitempty" jsonschema:"description=Baseline form-encoded body for non-GET requests (other fields preserved; param is overridden per payload)"`
	Headers map[string]string `json:"headers,omitempty" jsonschema:"description=Extra request headers applied to baseline and every payload request"`
}

type probeXSSResult struct {
	Payload   string `json:"payload"`
	Status    int    `json:"status"`
	Length    int    `json:"length"`
	SHA256    string `json:"sha256"`
	Indicator string `json:"indicator"` // reflected|none
	Context   string `json:"context,omitempty"`
	Error     string `json:"error,omitempty"`
}

func newProbeXSSTool(checker *policy.Checker, client *http.Client) (tool.InvokableTool, error) {
	return utils.InferTool("probe_xss",
		"Detection-only reflected-XSS probe: sends a baseline request, then three fixed payloads (<script>alert(1)</script>, \"><svg/onload=alert(1)>, javascript:alert(1)) at one query/form parameter and checks whether the RAW payload substring comes back unescaped in the response body. Returns status/length/sha256 and an indicator (reflected|none) with a truncated surrounding-context snippet. Same-origin, target-ban checked before every request, capped at 4 payload requests, never follows a redirect. Reflection is evidence of a likely sink, not proof of an exploitable XSS (CSP, output context, and browser parsing still matter) — confirm manually before recording a finding.",
		func(ctx context.Context, in *ProbeXSSInput) (string, error) {
			return runProbeXSS(ctx, checker, client, in)
		})
}

func runProbeXSS(ctx context.Context, checker *policy.Checker, client *http.Client, in *ProbeXSSInput) (string, error) {
	rawURL := strings.TrimSpace(in.URL)
	param := strings.TrimSpace(in.Param)
	if rawURL == "" {
		return "", fmt.Errorf("url is required")
	}
	if param == "" {
		return "", fmt.Errorf("param is required")
	}
	method := strings.ToUpper(strings.TrimSpace(in.Method))
	if method == "" {
		method = http.MethodGet
	}
	if checker != nil {
		if v := checker.CheckURL(rawURL); v.Banned && !v.Exempt {
			return "", fmt.Errorf("the URL targets a restricted host or domain")
		}
	}
	baseContentType := ""
	baseBody := in.Body
	if method != http.MethodGet && method != http.MethodHead && baseBody != "" {
		baseContentType = "application/x-www-form-urlencoded"
	}

	n := len(xssPayloads)
	if n > probeXSSMaxRequests {
		n = probeXSSMaxRequests
	}

	ctx, cancel := context.WithTimeout(ctx, probeTotalBudget)
	defer cancel()

	baseStatus, baseBodyBytes, _, err := probeDo(ctx, checker, client, method, rawURL, in.Headers, baseBody, baseContentType, probeMaxResponseBytes)
	if err != nil {
		return "", fmt.Errorf("baseline request: %w", err)
	}
	_ = baseStatus

	results := make([]probeXSSResult, 0, n)
	overall := "none"
	for i := 0; i < n; i++ {
		payload := xssPayloads[i]
		effURL, effBody, effCT, perr := withParam(method, rawURL, baseBody, param, payload)
		if perr != nil {
			results = append(results, probeXSSResult{Payload: payload, Error: perr.Error()})
			continue
		}
		status, bodyBytes, _, derr := probeDo(ctx, checker, client, method, effURL, in.Headers, effBody, effCT, probeMaxResponseBytes)
		if derr != nil {
			results = append(results, probeXSSResult{Payload: payload, Error: derr.Error()})
			continue
		}
		text := strings.ToValidUTF8(string(bodyBytes), "")
		res := probeXSSResult{
			Payload:   payload,
			Status:    status,
			Length:    len(bodyBytes),
			SHA256:    sha256Hex(bodyBytes),
			Indicator: "none",
		}
		if idx := strings.Index(text, payload); idx >= 0 {
			res.Indicator = "reflected"
			start := idx - probeSnippetContext
			if start < 0 {
				start = 0
			}
			end := idx + len(payload) + probeSnippetContext
			if end > len(text) {
				end = len(text)
			}
			res.Context = sanitizeSnippet(text[start:end])
			overall = "reflected"
		}
		results = append(results, res)
	}

	return probeJSON(map[string]any{
		"success":      true,
		"url":          rawURL,
		"method":       method,
		"param":        param,
		"baseline":     map[string]any{"status": baseStatus, "length": len(baseBodyBytes), "sha256": sha256Hex(baseBodyBytes)},
		"results":      results,
		"indicator":    overall,
		"max_requests": n,
		"note":         "detection-only: raw-substring reflection check against a fixed payload list. Reflected means the payload came back unescaped, not that it executes — confirm sink/CSP/context manually.",
	}), nil
}

// ---- probe_idor ---------------------------------------------------------

type ProbeIDORInput struct {
	URL        string            `json:"url" jsonschema:"description=Absolute http(s) URL of the authorized endpoint to test"`
	Method     string            `json:"method,omitempty" jsonschema:"description=HTTP method (default GET)"`
	Identities []string          `json:"identities" jsonschema:"description=Two or more identity names from identity_list to replay the same request as"`
	Body       string            `json:"body,omitempty" jsonschema:"description=Request body"`
	Headers    map[string]string `json:"headers,omitempty" jsonschema:"description=Extra headers; override each identity's stored headers/cookies/token on conflict"`
}

type probeIDORResult struct {
	Identity string `json:"identity"`
	Status   int    `json:"status"`
	Length   int    `json:"length"`
	SHA256   string `json:"sha256"`
	Error    string `json:"error,omitempty"`
}

func newProbeIDORTool(store *IdentityStore, checker *policy.Checker, client *http.Client) (tool.InvokableTool, error) {
	return utils.InferTool("probe_idor",
		"Detection-only authorization/IDOR probe: replays the same request as each named stored identity (reusing identity_replay/compare_identities credential-merge semantics) and returns a per-identity status/length/sha256 table plus the list of identities whose response differs from the first successful one. No automatic finding and no exploit chaining — a difference means 'worth manual confirmation', not 'confirmed IDOR'. An unknown identity name is rejected with an error. Target-ban checked before every request.",
		func(ctx context.Context, in *ProbeIDORInput) (string, error) {
			return runProbeIDOR(ctx, store, checker, client, in)
		})
}

func runProbeIDOR(ctx context.Context, store *IdentityStore, checker *policy.Checker, client *http.Client, in *ProbeIDORInput) (string, error) {
	if len(in.Identities) < 2 {
		return "", fmt.Errorf("identities needs at least two names to compare")
	}
	rawURL := strings.TrimSpace(in.URL)
	if rawURL == "" {
		return "", fmt.Errorf("url is required")
	}
	// Resolve every identity up front: an unknown name is rejected outright
	// rather than silently skipped or sent as an anonymous request.
	ids := make([]Identity, 0, len(in.Identities))
	for _, name := range in.Identities {
		id, ok := store.Get(name)
		if !ok {
			return "", fmt.Errorf("no identity named %q (see identity_list)", name)
		}
		ids = append(ids, id)
	}
	if checker != nil {
		if v := checker.CheckURL(rawURL); v.Banned && !v.Exempt {
			return "", fmt.Errorf("the URL targets a restricted host or domain")
		}
	}

	ctx, cancel := context.WithTimeout(ctx, probeTotalBudget)
	defer cancel()

	results := make([]identityReplayResult, 0, len(ids))
	for _, id := range ids {
		results = append(results, replayOnce(ctx, client, checker, id, in.Method, rawURL, in.Headers, in.Body))
	}

	var baseline *identityReplayResult
	for i := range results {
		if results[i].Err == "" {
			baseline = &results[i]
			break
		}
	}
	rows := make([]probeIDORResult, 0, len(results))
	var differs []string
	for _, r := range results {
		if r.Err != "" {
			rows = append(rows, probeIDORResult{Identity: r.Identity, Error: r.Err})
			continue
		}
		rows = append(rows, probeIDORResult{Identity: r.Identity, Status: r.StatusCode, Length: r.Length, SHA256: r.SHA256})
		if baseline != nil && r.Identity != baseline.Identity &&
			(r.StatusCode != baseline.StatusCode || r.SHA256 != baseline.SHA256 || r.Length != baseline.Length) {
			differs = append(differs, r.Identity)
		}
	}

	return probeJSON(map[string]any{
		"success":           true,
		"url":               rawURL,
		"method":            strings.ToUpper(strings.TrimSpace(in.Method)),
		"baseline_identity": baselineName(baseline),
		"results":           rows,
		"differs":           differs,
		"note":              "no automatic finding: a status/length/hash difference across identities is a lead for manual authorization/IDOR confirmation, not a confirmed vulnerability.",
	}), nil
}

func baselineName(r *identityReplayResult) string {
	if r == nil {
		return ""
	}
	return r.Identity
}

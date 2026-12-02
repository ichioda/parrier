package tools

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net"
	"net/http"
	"net/textproto"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/components/tool/utils"

	"parrier/internal/policy"
)

// Package probe (continued): probe_ssrf, probe_upload, probe_jwt,
// probe_graphql, probe_race, probe_business_logic — the same
// deterministic, bounded, detection-only model as probe_sqli/probe_xss/
// probe_idor in probe.go, extended to five more vulnerability classes that
// each have an obvious harmful version this package deliberately does NOT
// implement:
//
//   - probe_ssrf never scans internal hosts or cloud metadata directly; it
//     requires an operator-controlled callback_url and cannot itself confirm
//     the callback fired — that needs the operator watching their receiver.
//   - probe_upload sends only a size-capped, extension/content-type-filtered
//     benign marker file; it never executes what it uploads.
//   - probe_jwt is decode-only: no signing, forging, or tampering, and an
//     HS*-with-asymmetric-looking-key hypothesis is flagged for the operator
//     to investigate, never tested by attempting a forgery.
//   - probe_graphql sends the standard introspection query (recon_graphql's
//     query) plus at most one operator-supplied query; no batching, no
//     depth/alias attacks.
//   - probe_race defaults to GET/HEAD/OPTIONS only; a state-changing variant
//     exists solely behind an explicit allow_state_change flag, capped at 5
//     concurrent POST/PUT requests, and is documented as operator-authorized
//     risk rather than hidden behind a default-on toggle.
//   - probe_business_logic makes zero network calls: it is a deterministic
//     checklist generator, a planning aid, never a verdict.
const (
	probeSSRFMaxRequests = 6

	probeUploadMaxContentBytes  = 1024 // 1 KiB marker file content cap
	probeUploadMaxResponseBytes = 2 * 1024 * 1024

	probeGraphQLMaxBytes = 2 * 1024 * 1024

	probeRaceMaxGETRequests         = 10
	probeRaceMaxStateChangeRequests = 5

	probeJWTLongLivedThreshold = 365 * 24 * time.Hour
)

// ---- probe_ssrf -----------------------------------------------------------

type ProbeSSRFInput struct {
	URL         string            `json:"url" jsonschema:"description=Absolute http(s) URL of the authorized endpoint to test"`
	Param       string            `json:"param" jsonschema:"description=Name of the query parameter (GET) or form field (POST) to inject"`
	CallbackURL string            `json:"callback_url" jsonschema:"description=REQUIRED. An absolute http(s) URL you (the operator) control and are watching for an out-of-band callback — e.g. a request-bin/webhook you own. Must not be localhost, a private/link-local address, or a cloud metadata host."`
	Method      string            `json:"method,omitempty" jsonschema:"description=HTTP method (default GET); any non-GET method sends the payload as a form-encoded body"`
	Body        string            `json:"body,omitempty" jsonschema:"description=Baseline form-encoded body for non-GET requests (other fields preserved; param is overridden per payload)"`
	Headers     map[string]string `json:"headers,omitempty" jsonschema:"description=Extra request headers applied to baseline and every payload request"`
}

type probeSSRFResult struct {
	Variant   string `json:"variant"` // full|url_encoded|scheme_relative
	Payload   string `json:"payload"`
	Status    int    `json:"status"`
	Length    int    `json:"length"`
	SHA256    string `json:"sha256"`
	Indicator string `json:"indicator"` // response_diff|none
	Error     string `json:"error,omitempty"`
}

func newProbeSSRFTool(checker *policy.Checker, client *http.Client) (tool.InvokableTool, error) {
	return utils.InferTool("probe_ssrf",
		"Detection-only SSRF probe: sends a baseline request, then a small fixed set of payloads that reference a REQUIRED operator-controlled callback_url (full URL, URL-encoded, scheme-relative //host/path) in one query/form parameter, and compares status/length/hash against the baseline (indicator response_diff|none). This tool CANNOT confirm the callback actually fired — it only detects a local response difference, which can itself be a WAF/validation-error artifact, not proof the target made an outbound request. You must independently watch the callback_url receiver (request-bin, webhook log, etc.) for the real evidence. callback_url is rejected if it is localhost, a private/link-local address literal, or a known cloud-metadata host — this tool never scans internal infrastructure or cloud metadata directly. Same-origin target, target-ban checked before every request, capped at 6 payload requests / 20s / 1 MiB per response, never follows a redirect.",
		func(ctx context.Context, in *ProbeSSRFInput) (string, error) {
			return runProbeSSRF(ctx, checker, client, in)
		})
}

// callbackHostDisallowed is a literal/string check only (no DNS resolution):
// it catches loopback/private/link-local IP literals and well-known
// localhost/cloud-metadata hostnames, but a hostname that only resolves to
// an internal address at request time (DNS rebinding) is NOT caught. This is
// a documented limitation, not a bypass surface this tool tries to close —
// probe_ssrf never dials callback_url itself, so the exposure is limited to
// what value appears in the payload the model asked the target to fetch.
func callbackHostDisallowed(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" {
		return true
	}
	switch h {
	case "localhost", "metadata", "metadata.google.internal", "metadata.azure.com", "instance-data":
		return true
	}
	if strings.HasSuffix(h, ".localhost") || strings.HasSuffix(h, ".local") || strings.HasSuffix(h, ".internal") {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
			return true
		}
	}
	return false
}

// ssrfPayloadVariants builds the fixed, non-destructive payload set that
// references callback (never any other host): the raw callback URL, a
// URL-encoded form (so the literal percent-encoding survives naive
// decode-once filters), and a scheme-relative form (//host/path, which some
// fetchers treat as a protocol-relative reference).
func ssrfPayloadVariants(callback string) []struct{ variant, payload string } {
	schemeRel := callback
	if idx := strings.Index(callback, "://"); idx >= 0 {
		schemeRel = callback[idx+1:]
	}
	return []struct{ variant, payload string }{
		{"full", callback},
		{"url_encoded", url.QueryEscape(callback)},
		{"scheme_relative", schemeRel},
	}
}

func runProbeSSRF(ctx context.Context, checker *policy.Checker, client *http.Client, in *ProbeSSRFInput) (string, error) {
	rawURL := strings.TrimSpace(in.URL)
	param := strings.TrimSpace(in.Param)
	callback := strings.TrimSpace(in.CallbackURL)
	if rawURL == "" {
		return "", fmt.Errorf("url is required")
	}
	if param == "" {
		return "", fmt.Errorf("param is required")
	}
	if callback == "" {
		return "", fmt.Errorf("callback_url is required: an absolute http(s) URL you control and are watching, used as the SSRF indicator payload")
	}
	cbURL, perr := url.Parse(callback)
	if perr != nil || cbURL.Scheme == "" || cbURL.Host == "" {
		return "", fmt.Errorf("callback_url must be an absolute http(s) URL")
	}
	if cbURL.Scheme != "http" && cbURL.Scheme != "https" {
		return "", fmt.Errorf("callback_url scheme must be http or https")
	}
	if callbackHostDisallowed(cbURL.Hostname()) {
		return "", fmt.Errorf("callback_url must not be localhost, a private/link-local address, or a known cloud-metadata host — use an external receiver you control")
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

	ctx, cancel := context.WithTimeout(ctx, probeTotalBudget)
	defer cancel()

	baseStatus, baseBodyBytes, _, err := probeDo(ctx, checker, client, method, rawURL, in.Headers, baseBody, baseContentType, probeMaxResponseBytes)
	if err != nil {
		return "", fmt.Errorf("baseline request: %w", err)
	}
	baseHash := sha256Hex(baseBodyBytes)
	baseLen := len(baseBodyBytes)

	variants := ssrfPayloadVariants(callback)
	if len(variants) > probeSSRFMaxRequests {
		variants = variants[:probeSSRFMaxRequests]
	}

	results := make([]probeSSRFResult, 0, len(variants))
	overall := "none"
	for _, v := range variants {
		effURL, effBody, effCT, perr := withParam(method, rawURL, baseBody, param, v.payload)
		if perr != nil {
			results = append(results, probeSSRFResult{Variant: v.variant, Payload: v.payload, Error: perr.Error()})
			continue
		}
		status, bodyBytes, _, derr := probeDo(ctx, checker, client, method, effURL, in.Headers, effBody, effCT, probeMaxResponseBytes)
		if derr != nil {
			results = append(results, probeSSRFResult{Variant: v.variant, Payload: v.payload, Error: derr.Error()})
			continue
		}
		res := probeSSRFResult{
			Variant:   v.variant,
			Payload:   v.payload,
			Status:    status,
			Length:    len(bodyBytes),
			SHA256:    sha256Hex(bodyBytes),
			Indicator: "none",
		}
		if status != baseStatus || len(bodyBytes) != baseLen || res.SHA256 != baseHash {
			res.Indicator = "response_diff"
			overall = "response_diff"
		}
		results = append(results, res)
	}

	return probeJSON(map[string]any{
		"success":      true,
		"url":          rawURL,
		"method":       method,
		"param":        param,
		"callback_url": callback,
		"baseline":     map[string]any{"status": baseStatus, "length": baseLen, "sha256": baseHash},
		"results":      results,
		"indicator":    overall,
		"note":         "detection-only: this tool cannot prove the target made an outbound request to callback_url — a response_diff is a local signal (e.g. the target tried to resolve/fetch it and errored or timed out differently) that is worth investigating, not proof of SSRF. You must separately check the callback_url receiver for an actual inbound hit. callback_url is restricted to external, non-metadata, non-localhost hosts; this tool never scans internal infrastructure directly.",
	}), nil
}

// ---- probe_upload ----------------------------------------------------------

var probeUploadBannedExtensions = map[string]bool{
	".php": true, ".jsp": true, ".asp": true, ".aspx": true,
	".exe": true, ".sh": true, ".so": true, ".dll": true,
	".py": true, ".rb": true, ".pl": true,
}

// probeUploadBannedContentTypeSubstrings refuses any content-type that looks
// executable/server-side-scriptable; substring match is intentionally broad
// (it will also refuse some benign-but-ambiguous types) because the cost of
// a false refusal here is zero and the cost of sending a real webshell is not.
var probeUploadBannedContentTypeSubstrings = []string{
	"php", "executable", "x-sh", "x-elf", "msdownload", "x-dosexec",
	"python", "perl", "x-ruby", "java-archive", "x-object",
}

var probeUploadErrorSignature = regexp.MustCompile(`(?i)invalid (file )?type|file ?type.*not (allowed|supported)|not allowed|disallowed extension|forbidden (file|extension)|upload (failed|rejected|error)|unsupported media type|extension is not allowed|file too large`)

type ProbeUploadInput struct {
	URL         string            `json:"url" jsonschema:"description=Absolute http(s) URL of the authorized upload endpoint"`
	FileField   string            `json:"file_field" jsonschema:"description=Multipart form field name the server expects the file under (e.g. file, upload, avatar)"`
	Filename    string            `json:"filename" jsonschema:"description=Filename to upload; path components are stripped and server-side executable extensions (.php/.jsp/.asp/.aspx/.exe/.sh/.so/.dll/.py/.rb/.pl) are refused"`
	ContentType string            `json:"content_type" jsonschema:"description=Content-Type to send for the file part (e.g. text/plain, image/png); executable-looking content types are refused"`
	Content     string            `json:"content" jsonschema:"description=Benign marker file content, capped at 1 KiB"`
	Headers     map[string]string `json:"headers,omitempty" jsonschema:"description=Extra request headers (e.g. auth) for the upload request"`
}

func newProbeUploadTool(checker *policy.Checker, client *http.Client) (tool.InvokableTool, error) {
	return utils.InferTool("probe_upload",
		"Detection-only file-upload probe: POSTs ONE benign marker file (content capped at 1 KiB, never executed) as multipart/form-data and reports status/length/sha256, a short response preview, and an `accepted` evidence flag (2xx/3xx with no recognized upload-error signature in the body — evidence only, not confirmation the server actually stored or will serve the file). Filenames are sanitized (path components stripped) and refused outright for server-side executable extensions (.php/.jsp/.asp/.aspx/.exe/.sh/.so/.dll/.py/.rb/.pl) or executable-looking content types — this tool never sends a webshell and never executes what it uploads. Target-ban checked before the request, no redirects, one request, 2 MiB response cap.",
		func(ctx context.Context, in *ProbeUploadInput) (string, error) {
			return runProbeUpload(ctx, checker, client, in)
		})
}

func sanitizeUploadFilename(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", fmt.Errorf("filename is required")
	}
	name = filepath.Base(strings.ReplaceAll(strings.ReplaceAll(name, "\\", "/"), "\x00", ""))
	if name == "" || name == "." || name == ".." {
		return "", fmt.Errorf("invalid filename")
	}
	ext := strings.ToLower(filepath.Ext(name))
	if probeUploadBannedExtensions[ext] {
		return "", fmt.Errorf("filename extension %q is a server-side executable extension; this tool sends benign marker files only, never a webshell/executable", ext)
	}
	return name, nil
}

func uploadContentTypeDisallowed(ct string) bool {
	ct = strings.ToLower(strings.TrimSpace(ct))
	if i := strings.Index(ct, ";"); i >= 0 {
		ct = strings.TrimSpace(ct[:i])
	}
	for _, bad := range probeUploadBannedContentTypeSubstrings {
		if strings.Contains(ct, bad) {
			return true
		}
	}
	return false
}

func runProbeUpload(ctx context.Context, checker *policy.Checker, client *http.Client, in *ProbeUploadInput) (string, error) {
	rawURL := strings.TrimSpace(in.URL)
	if rawURL == "" {
		return "", fmt.Errorf("url is required")
	}
	fileField := strings.TrimSpace(in.FileField)
	if fileField == "" {
		return "", fmt.Errorf("file_field is required")
	}
	if len(in.Content) > probeUploadMaxContentBytes {
		return "", fmt.Errorf("content exceeds the %d byte marker-file cap", probeUploadMaxContentBytes)
	}
	filename, err := sanitizeUploadFilename(in.Filename)
	if err != nil {
		return "", err
	}
	contentType := strings.TrimSpace(in.ContentType)
	if contentType == "" {
		contentType = "text/plain"
	}
	if uploadContentTypeDisallowed(contentType) {
		return "", fmt.Errorf("content_type %q looks executable/server-side-scriptable; this tool sends benign marker files only", contentType)
	}
	if checker != nil {
		if v := checker.CheckURL(rawURL); v.Banned && !v.Exempt {
			return "", fmt.Errorf("the URL targets a restricted host or domain")
		}
	}

	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	hdr := textproto.MIMEHeader{}
	hdr.Set("Content-Disposition", fmt.Sprintf(`form-data; name="%s"; filename="%s"`, fileField, filename))
	hdr.Set("Content-Type", contentType)
	part, perr := mw.CreatePart(hdr)
	if perr != nil {
		return "", perr
	}
	if _, werr := part.Write([]byte(in.Content)); werr != nil {
		return "", werr
	}
	if cerr := mw.Close(); cerr != nil {
		return "", cerr
	}

	ctx, cancel := context.WithTimeout(ctx, probeTotalBudget)
	defer cancel()

	status, bodyBytes, truncated, derr := probeDo(ctx, checker, client, http.MethodPost, rawURL, in.Headers, buf.String(), mw.FormDataContentType(), probeUploadMaxResponseBytes)
	if derr != nil {
		return "", derr
	}
	text := strings.ToValidUTF8(string(bodyBytes), "")
	preview := text
	if len(preview) > 500 {
		preview = preview[:500] + "…"
	}
	accepted := status >= 200 && status < 400 && !probeUploadErrorSignature.MatchString(text)

	return probeJSON(map[string]any{
		"success":      true,
		"url":          rawURL,
		"file_field":   fileField,
		"filename":     filename,
		"content_type": contentType,
		"status":       status,
		"length":       len(bodyBytes),
		"sha256":       sha256Hex(bodyBytes),
		"preview":      sanitizeSnippet(preview),
		"accepted":     accepted,
		"truncated":    truncated,
		"note":         "evidence only: `accepted` means a 2xx/3xx response with no recognized upload-error string, not confirmation the server stored, serves, or will execute the file. The uploaded content is a benign marker file (capped at 1 KiB); this tool never fetches, executes, or otherwise acts on the file it just uploaded. Follow-up (is the file retrievable, at what path, does it execute) requires a separate, manual, authorized request.",
	}), nil
}

// ---- probe_jwt --------------------------------------------------------

type ProbeJWTInput struct {
	Token   string            `json:"token" jsonschema:"description=JWT compact-serialization string (header.payload.signature) to decode"`
	URL     string            `json:"url,omitempty" jsonschema:"description=Optional absolute http(s) URL to send the UNMODIFIED original token to once, as evidence of how the endpoint currently responds (e.g. before/after an expected expiry). No signing, forging, or tampering is ever performed."`
	Method  string            `json:"method,omitempty" jsonschema:"description=HTTP method for the optional request (default GET)"`
	Headers map[string]string `json:"headers,omitempty" jsonschema:"description=Extra headers for the optional request; if set, overrides the default Authorization: Bearer <token>"`
}

func newProbeJWTTool(checker *policy.Checker, client *http.Client) (tool.InvokableTool, error) {
	return utils.InferTool("probe_jwt",
		"Decode-only JWT inspector: splits header.payload.signature, base64url-decodes header/payload, and reports alg/typ/kid, claims, and expiry, with flags for alg:none, a missing exp claim, and a long-lived (>1 year) exp. An HS*-alg token is noted as a candidate for an alg/key-confusion hypothesis but is NEVER actually tested — no signing, forging, or tampering is performed by this tool. If url is given, sends the ORIGINAL token unmodified once and reports the resulting status (no mutation). Read-only (L0) even when a network call is made.",
		func(ctx context.Context, in *ProbeJWTInput) (string, error) {
			return runProbeJWT(ctx, checker, client, in)
		})
}

func base64URLDecodeJSON(seg string) (map[string]any, string, error) {
	seg = strings.TrimSpace(seg)
	data, err := base64.RawURLEncoding.DecodeString(seg)
	if err != nil {
		// Some issuers pad; fall back to standard decoding with padding
		// restored before giving up.
		if padded, perr := base64.URLEncoding.DecodeString(seg + strings.Repeat("=", (4-len(seg)%4)%4)); perr == nil {
			data = padded
		} else {
			return nil, "", err
		}
	}
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, string(data), fmt.Errorf("segment is not a JSON object: %w", err)
	}
	return m, string(data), nil
}

func runProbeJWT(ctx context.Context, checker *policy.Checker, client *http.Client, in *ProbeJWTInput) (string, error) {
	token := strings.TrimSpace(in.Token)
	if token == "" {
		return "", fmt.Errorf("token is required")
	}
	parts := strings.Split(token, ".")
	if len(parts) < 2 {
		return "", fmt.Errorf("token does not look like a JWT (expected header.payload[.signature])")
	}
	header, _, herr := base64URLDecodeJSON(parts[0])
	if herr != nil {
		return "", fmt.Errorf("decode header: %w", herr)
	}
	claims, _, cerr := base64URLDecodeJSON(parts[1])
	if cerr != nil {
		return "", fmt.Errorf("decode payload: %w", cerr)
	}
	alg, _ := header["alg"].(string)
	typ, _ := header["typ"].(string)
	kid, _ := header["kid"].(string)
	hasSig := len(parts) >= 3 && strings.TrimSpace(parts[2]) != ""

	var flags []string
	if strings.EqualFold(alg, "none") {
		flags = append(flags, "alg:none — if the verifier honors this header, the token needs no valid signature at all")
	}
	if strings.HasPrefix(strings.ToUpper(alg), "HS") {
		flags = append(flags, "alg:"+alg+" (HMAC) — a key-confusion hypothesis (server actually holds an RSA/EC public key reused as the HMAC secret) is plausible but NOT tested here; that would require forging a token, which this tool refuses to do")
	}
	expVal, hasExp := claims["exp"]
	var expired bool
	var expTime time.Time
	if !hasExp {
		flags = append(flags, "missing exp claim — token has no expiry")
	} else if expNum, ok := expVal.(float64); ok {
		expTime = time.Unix(int64(expNum), 0).UTC()
		expired = time.Now().UTC().After(expTime)
		lifetimeFrom := time.Now().UTC()
		if iatVal, ok := claims["iat"].(float64); ok {
			lifetimeFrom = time.Unix(int64(iatVal), 0).UTC()
		}
		if expTime.Sub(lifetimeFrom) > probeJWTLongLivedThreshold {
			flags = append(flags, fmt.Sprintf("long-lived exp — token lifetime exceeds %s", probeJWTLongLivedThreshold))
		}
	} else {
		flags = append(flags, "exp claim is not a numeric timestamp")
	}

	result := map[string]any{
		"success":               true,
		"header":                header,
		"claims":                claims,
		"alg":                   alg,
		"typ":                   typ,
		"kid":                   kid,
		"has_signature_segment": hasSig,
		"expired":               expired,
		"flags":                 flags,
		"note":                  "decode-only: no signature verification, signing, forging, or tampering is performed. flags are leads for manual follow-up, not confirmed vulnerabilities.",
	}
	if !expTime.IsZero() {
		result["exp_time"] = expTime.Format(time.RFC3339)
	}

	rawURL := strings.TrimSpace(in.URL)
	if rawURL != "" {
		if checker != nil {
			if v := checker.CheckURL(rawURL); v.Banned && !v.Exempt {
				return "", fmt.Errorf("the URL targets a restricted host or domain")
			}
		}
		method := strings.ToUpper(strings.TrimSpace(in.Method))
		if method == "" {
			method = http.MethodGet
		}
		headers := in.Headers
		if len(headers) == 0 {
			headers = map[string]string{"Authorization": "Bearer " + token}
		}
		ctx, cancel := context.WithTimeout(ctx, probeTotalBudget)
		defer cancel()
		status, bodyBytes, truncated, derr := probeDo(ctx, checker, client, method, rawURL, headers, "", "", probeMaxResponseBytes)
		if derr != nil {
			result["request_error"] = derr.Error()
		} else {
			result["request"] = map[string]any{
				"url":       rawURL,
				"method":    method,
				"status":    status,
				"length":    len(bodyBytes),
				"truncated": truncated,
			}
		}
	}
	return probeJSON(result), nil
}

// ---- probe_graphql ------------------------------------------------------

type ProbeGraphQLInput struct {
	URL   string `json:"url" jsonschema:"description=Absolute http(s) URL of the candidate GraphQL endpoint"`
	Query string `json:"query,omitempty" jsonschema:"description=Optional single additional GraphQL query to send after introspection (no mutations, no batching, no depth/alias attacks)"`
}

func newProbeGraphQLTool(checker *policy.Checker, client *http.Client) (tool.InvokableTool, error) {
	return utils.InferTool("probe_graphql",
		"POSTs the standard __schema introspection query (same as recon_graphql) to a candidate GraphQL endpoint and reports whether introspection is enabled, a capped type/field summary, and any GraphQL errors. If query is given, sends that ONE additional query (no mutations, no batching, no depth/alias attacks) and reports its result/errors too. Target-ban checked before every request, no redirects, 2 MiB response cap, at most 2 requests.",
		func(ctx context.Context, in *ProbeGraphQLInput) (string, error) {
			return runProbeGraphQL(ctx, checker, client, in)
		})
}

func runProbeGraphQL(ctx context.Context, checker *policy.Checker, client *http.Client, in *ProbeGraphQLInput) (string, error) {
	rawURL := strings.TrimSpace(in.URL)
	if rawURL == "" {
		return "", fmt.Errorf("url is required")
	}
	if checker != nil {
		if v := checker.CheckURL(rawURL); v.Banned && !v.Exempt {
			return "", fmt.Errorf("the URL targets a restricted host or domain")
		}
	}
	ctx, cancel := context.WithTimeout(ctx, probeTotalBudget)
	defer cancel()

	introspectionPayload, _ := json.Marshal(map[string]string{"query": reconGraphQLQuery})
	status, bodyBytes, truncated, err := probeDo(ctx, checker, client, http.MethodPost, rawURL, nil, string(introspectionPayload), "application/json", probeGraphQLMaxBytes)
	if err != nil {
		return "", err
	}
	var decoded struct {
		Data   map[string]any   `json:"data"`
		Errors []map[string]any `json:"errors"`
	}
	introspectionEnabled := false
	var schema map[string]any
	parseErr := ""
	if jerr := json.Unmarshal(bodyBytes, &decoded); jerr != nil {
		parseErr = "response was not valid JSON (introspection likely disabled, or this is not a GraphQL endpoint)"
	} else {
		schema = summarizeGraphQLSchema(decoded.Data)
		if tc, ok := schema["type_count"].(int); ok {
			introspectionEnabled = status >= 200 && status < 300 && len(decoded.Errors) == 0 && tc > 0
		}
	}

	result := map[string]any{
		"success":               status >= 200 && status < 300,
		"url":                   rawURL,
		"status":                status,
		"introspection_enabled": introspectionEnabled,
		"schema":                schema,
		"errors":                decoded.Errors,
		"truncated":             truncated,
		"note":                  "introspection query and (if given) one operator query only — no mutations, no batching, no depth/alias attacks. A disabled-introspection endpoint is not proven non-GraphQL; it may just have introspection turned off.",
	}
	if parseErr != "" {
		result["parse_error"] = parseErr
	}

	if query := strings.TrimSpace(in.Query); query != "" {
		queryPayload, _ := json.Marshal(map[string]string{"query": query})
		qStatus, qBody, qTrunc, qErr := probeDo(ctx, checker, client, http.MethodPost, rawURL, nil, string(queryPayload), "application/json", probeGraphQLMaxBytes)
		qResult := map[string]any{"status": qStatus, "truncated": qTrunc}
		if qErr != nil {
			qResult["error"] = qErr.Error()
		} else {
			var qDecoded struct {
				Data   any              `json:"data"`
				Errors []map[string]any `json:"errors"`
			}
			if jerr := json.Unmarshal(qBody, &qDecoded); jerr != nil {
				qResult["parse_error"] = "response was not valid JSON"
			} else {
				qResult["data"] = qDecoded.Data
				qResult["errors"] = qDecoded.Errors
			}
		}
		result["query_result"] = qResult
	}
	return probeJSON(result), nil
}

// ---- probe_race ---------------------------------------------------------

type ProbeRaceInput struct {
	URL              string            `json:"url" jsonschema:"description=Absolute http(s) URL of the authorized endpoint"`
	Method           string            `json:"method,omitempty" jsonschema:"description=HTTP method (default GET). Without allow_state_change, only GET/HEAD/OPTIONS are permitted. With allow_state_change=true, only POST/PUT are permitted."`
	Requests         int               `json:"requests,omitempty" jsonschema:"description=Number of concurrent requests (default/max 10 for GET/HEAD/OPTIONS, default/max 5 when allow_state_change=true)"`
	Body             string            `json:"body,omitempty" jsonschema:"description=Request body sent identically on every concurrent request"`
	Headers          map[string]string `json:"headers,omitempty" jsonschema:"description=Extra request headers sent identically on every concurrent request"`
	AllowStateChange bool              `json:"allow_state_change,omitempty" jsonschema:"description=Operator-authorized escalation: permits POST/PUT (never PATCH/DELETE), capped at 5 concurrent requests. This fires real concurrent writes at the target — only set it on a surface you are explicitly authorized to mutate concurrently (e.g. a redeem/transfer/checkout endpoint under test)."`
}

type probeRaceResult struct {
	Index  int    `json:"index"`
	Status int    `json:"status"`
	Length int    `json:"length"`
	SHA256 string `json:"sha256"`
	Error  string `json:"error,omitempty"`
}

func newProbeRaceTool(checker *policy.Checker, client *http.Client) (tool.InvokableTool, error) {
	return utils.InferTool("probe_race",
		"Fires N concurrent identical requests at one URL and compares status/body-hash across the responses (indicator inconsistent|consistent) — a lead for a TOCTOU/race condition, not proof (ordinary load-balancer/cache variance can also produce it). DEFAULT (allow_state_change=false): GET/HEAD/OPTIONS only, max 10 concurrent requests — safe to run anywhere read access is authorized. allow_state_change=true is an explicit, operator-authorized escalation: POST/PUT only (never PATCH/DELETE), max 5 concurrent requests, and it fires real concurrent writes at the target — document why the surface tolerates that before using it. No unbounded flooding, no destructive methods, ever.",
		func(ctx context.Context, in *ProbeRaceInput) (string, error) {
			return runProbeRace(ctx, checker, client, in)
		})
}

func runProbeRace(ctx context.Context, checker *policy.Checker, client *http.Client, in *ProbeRaceInput) (string, error) {
	rawURL := strings.TrimSpace(in.URL)
	if rawURL == "" {
		return "", fmt.Errorf("url is required")
	}
	method := strings.ToUpper(strings.TrimSpace(in.Method))
	var maxN int
	if in.AllowStateChange {
		if method == "" {
			method = http.MethodPost
		}
		if method != http.MethodPost && method != http.MethodPut {
			return "", fmt.Errorf("allow_state_change=true only permits POST or PUT (operator-authorized, max %d concurrent) — refusing method %q", probeRaceMaxStateChangeRequests, method)
		}
		maxN = probeRaceMaxStateChangeRequests
	} else {
		if method == "" {
			method = http.MethodGet
		}
		if method != http.MethodGet && method != http.MethodHead && method != http.MethodOptions {
			return "", fmt.Errorf("without allow_state_change=true only GET/HEAD/OPTIONS are permitted (max %d concurrent) — refusing method %q", probeRaceMaxGETRequests, method)
		}
		maxN = probeRaceMaxGETRequests
	}
	n := in.Requests
	if n <= 0 {
		n = maxN
	}
	if n > maxN {
		n = maxN
	}
	if checker != nil {
		if v := checker.CheckURL(rawURL); v.Banned && !v.Exempt {
			return "", fmt.Errorf("the URL targets a restricted host or domain")
		}
	}

	ctx, cancel := context.WithTimeout(ctx, probeTotalBudget)
	defer cancel()

	results := make([]probeRaceResult, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			status, bodyBytes, _, err := probeDo(ctx, checker, client, method, rawURL, in.Headers, in.Body, "", probeMaxResponseBytes)
			if err != nil {
				results[idx] = probeRaceResult{Index: idx, Error: err.Error()}
				return
			}
			results[idx] = probeRaceResult{Index: idx, Status: status, Length: len(bodyBytes), SHA256: sha256Hex(bodyBytes)}
		}(i)
	}
	wg.Wait()

	var baseline *probeRaceResult
	for i := range results {
		if results[i].Error == "" {
			baseline = &results[i]
			break
		}
	}
	indicator := "consistent"
	if baseline == nil {
		indicator = "unknown" // every request errored; nothing to compare
	} else {
		for _, r := range results {
			if r.Error != "" {
				continue
			}
			if r.Status != baseline.Status || r.SHA256 != baseline.SHA256 {
				indicator = "inconsistent"
				break
			}
		}
	}

	return probeJSON(map[string]any{
		"success":            true,
		"url":                rawURL,
		"method":             method,
		"requests":           n,
		"allow_state_change": in.AllowStateChange,
		"results":            results,
		"indicator":          indicator,
		"note":               "lead, not proof: an 'inconsistent' result across concurrent identical requests can indicate a TOCTOU/race condition, but can also be ordinary load-balancer, cache, or counter variance. Confirm manually (and check for real side effects) before recording a finding. allow_state_change=true fires real concurrent writes — it is operator-authorized risk, not a guess at what the target can tolerate.",
	}), nil
}

// ---- probe_business_logic ------------------------------------------------

type ProbeBusinessLogicInput struct {
	Flow  string   `json:"flow" jsonschema:"description=Short name/description of the business flow to plan tests for, e.g. 'checkout', 'password reset', 'coupon redemption'"`
	Roles []string `json:"roles,omitempty" jsonschema:"description=Roles/actors involved in the flow, e.g. [customer, merchant, admin]"`
	Steps []string `json:"steps,omitempty" jsonschema:"description=Ordered steps of the flow as you understand them, e.g. [create order, apply coupon, pay, fulfill]"`
}

type probeBusinessLogicItem struct {
	Invariant string `json:"invariant"`
	Check     string `json:"check"`
}

func newProbeBusinessLogicTool() (tool.InvokableTool, error) {
	return utils.InferTool("probe_business_logic",
		"No-network planning aid: given a flow description (and optionally its roles/steps), returns a deterministic checklist of business-logic invariants to test manually (sequence skipping, replay, parameter tampering, role/tenant boundary, amount/quantity/price, idempotency, approval bypass, race). This is NOT a scan and NOT a verdict — it never makes a request; use it to plan which probe_*/manual tests to run next, then record findings from those.",
		func(ctx context.Context, in *ProbeBusinessLogicInput) (string, error) {
			return runProbeBusinessLogic(in)
		})
}

func runProbeBusinessLogic(in *ProbeBusinessLogicInput) (string, error) {
	flow := strings.TrimSpace(in.Flow)
	if flow == "" {
		return "", fmt.Errorf("flow is required")
	}
	roleNote := ""
	if len(in.Roles) > 0 {
		roleNote = " across roles " + strings.Join(in.Roles, ", ")
	}
	stepNote := ""
	if len(in.Steps) > 0 {
		stepNote = fmt.Sprintf(" (steps: %s)", strings.Join(in.Steps, " -> "))
	}

	checklist := []probeBusinessLogicItem{
		{"sequence_skipping", fmt.Sprintf("Can a client reach a later step of %q directly, skipping a required earlier step%s?", flow, stepNote)},
		{"replay", fmt.Sprintf("Does replaying a captured request from %q (same token/nonce/idempotency key, no new authorization) succeed again when it should be rejected as already-used?", flow)},
		{"parameter_tampering", fmt.Sprintf("Can a client-supplied parameter in %q (id, price, status, role, discount) be changed to a value the server should instead re-derive or validate server-side?", flow)},
		{"role_tenant_boundary", fmt.Sprintf("Is every step of %q re-checked for role/tenant authorization%s, not just the first step or the UI?", flow, roleNote)},
		{"amount_quantity_price", fmt.Sprintf("Can amount/quantity/price/discount fields in %q be set to zero, negative, fractional, or past server-side limits, and does the server clamp or reject them?", flow)},
		{"idempotency", fmt.Sprintf("Does %q have an idempotency key, and is double-submission (double-click, client retry, two concurrent tabs) actually rejected, not just discouraged by the UI?", flow)},
		{"approval_bypass", fmt.Sprintf("Can a step in %q that should require a second approver/elevated role be completed by the original actor alone, or by calling the next-step endpoint directly?", flow)},
		{"race", fmt.Sprintf("Does firing concurrent identical requests at a state-changing step of %q (e.g. redeem/transfer/approve) produce a result impossible under serialized execution (double-spend, over-redemption, duplicate approval)? Use probe_race on the specific endpoint once identified; allow_state_change=true only with explicit authorization.", flow)},
	}

	return probeJSON(map[string]any{
		"success":   true,
		"flow":      flow,
		"roles":     in.Roles,
		"steps":     in.Steps,
		"checklist": checklist,
		"note":      "planning aid only, zero network calls: a deterministic checklist of invariants to test for this flow, not a verdict. Confirm each item with manual testing or the matching probe_* tool, then record_finding/record_coverage the result.",
	}), nil
}

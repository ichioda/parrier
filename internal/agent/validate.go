package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/components/tool/utils"

	"parrier/internal/policy"
	"parrier/internal/tools"
)

// validateFinding* bounds mirror http_request's (internal/tools/http.go):
// same body cap and the same single-request, no-extra-hop shape, just with a
// fixed timeout since this tool takes no timeout_secs argument.
const (
	validateBodyCap    = 2 * 1024 * 1024
	validatePreviewCap = 1000
	validateTimeout    = 20 * time.Second
)

// validateFindingArgs is validate_finding's payload.
type validateFindingArgs struct {
	FindingID       string            `json:"finding_id" jsonschema:"description=Existing finding id to validate (lead or confirmed), e.g. vuln-0001"`
	Method          string            `json:"method,omitempty" jsonschema:"description=HTTP method (default GET)"`
	URL             string            `json:"url" jsonschema:"description=Absolute http(s) URL to reproduce the finding's claim against"`
	Identity        string            `json:"identity,omitempty" jsonschema:"description=Stored identity name (see identity_list) whose headers/cookies/token are merged in; explicit headers below win"`
	ExpectStatus    *int              `json:"expect_status,omitempty" jsonschema:"description=Expected HTTP status code"`
	ExpectSubstring string            `json:"expect_substring,omitempty" jsonschema:"description=Substring expected in the response body"`
	Headers         map[string]string `json:"headers,omitempty" jsonschema:"description=Extra headers; override the identity's stored headers/cookies/token on conflict"`
	Body            string            `json:"body,omitempty" jsonschema:"description=Request body"`
}

// NewValidateFindingTool is the lead-only validate_finding tool: one
// deterministic HTTP request that reproduces a finding's claim independently
// of however it was discovered, through the same policy-wrapped client as
// http_request (target-ban + redirect policy, 2 MiB body cap), then records
// the transcript on the finding. It never confirms, rejects, or re-scores a
// finding — confirm_finding/record_impact/record_finding remain the only
// tools that change Status, ImpactStatus, or Severity.
func NewValidateFindingTool(lc *lifecycle, checker *policy.Checker, cfg tools.HTTPConfig, identities *tools.IdentityStore) (tool.InvokableTool, error) {
	client, err := tools.NewPolicyHTTPClient(checker, cfg)
	if err != nil {
		return nil, err
	}
	desc := "Lead-only. Reproduce a finding's claim with ONE deterministic HTTP request, independent of the discovery agent, through the same target-ban/redirect policy as http_request (2 MiB body cap, 20s timeout). Pass expect_status and/or expect_substring to get a real reproduced=true/false verdict against what you actually expect; with neither supplied, reproduced is always false and a note explains why — a bare 200 is not proof. Optional identity (see identity_list) merges stored headers/cookies/token; explicit headers here win. Records the transcript (method/url/status/length/sha256/expectations/result, never secrets) on the finding as validated_by/repro_transcript, but does not confirm, reject, or change severity/impact — confirm_finding/record_impact/record_finding still do that. Refused for an unknown finding id, a rejected finding, or a banned URL (no request is sent)."
	return utils.InferTool("validate_finding", desc,
		func(ctx context.Context, args *validateFindingArgs) (string, error) {
			return validateFinding(ctx, lc, checker, client, identities, *args)
		})
}

func validateFinding(ctx context.Context, lc *lifecycle, checker *policy.Checker, client *http.Client, identities *tools.IdentityStore, args validateFindingArgs) (string, error) {
	id := strings.TrimSpace(args.FindingID)
	if id == "" {
		return "", fmt.Errorf("finding_id is required")
	}
	f := lc.FindByID(id)
	if f == nil {
		return "", fmt.Errorf("unknown finding %q", id)
	}
	if f.EffectiveStatus() == "rejected" {
		return "", fmt.Errorf("finding %q is rejected; nothing to validate", id)
	}

	rawURL := strings.TrimSpace(args.URL)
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

	method := strings.ToUpper(strings.TrimSpace(args.Method))
	if method == "" {
		method = http.MethodGet
	}

	reqCtx, cancel := context.WithTimeout(ctx, validateTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, method, rawURL, strings.NewReader(args.Body))
	if err != nil {
		return "", err
	}

	if name := strings.TrimSpace(args.Identity); name != "" {
		if identities == nil {
			return "", fmt.Errorf("identity %q requested but no identity store is configured", name)
		}
		ident, ok := identities.Get(name)
		if !ok {
			return "", fmt.Errorf("no identity named %q (see identity_list)", name)
		}
		applyValidateIdentity(req, ident, args.Headers)
	} else {
		for k, v := range args.Headers {
			req.Header.Set(k, v)
		}
	}

	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("http request failed: %w", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, validateBodyCap+1))
	if err != nil {
		return "", fmt.Errorf("read response: %w", err)
	}
	capped := len(data) > validateBodyCap
	if capped {
		data = data[:validateBodyCap]
	}
	sum := sha256.Sum256(data)
	hash := hex.EncodeToString(sum[:])
	preview := strings.ToValidUTF8(string(data), "")
	if len(preview) > validatePreviewCap {
		preview = preview[:validatePreviewCap] + "…"
	}

	reproduced, note := evaluateReproduction(resp.StatusCode, string(data), args.ExpectStatus, args.ExpectSubstring)

	result := map[string]any{
		"finding_id":   id,
		"status":       resp.StatusCode,
		"status_text":  resp.Status,
		"content_type": resp.Header.Get("Content-Type"),
		"length":       len(data),
		"sha256":       hash,
		"body_preview": preview,
		"reproduced":   reproduced,
	}
	if capped {
		result["body_capped"] = true
	}
	if args.ExpectStatus != nil {
		result["expect_status"] = *args.ExpectStatus
	}
	if strings.TrimSpace(args.ExpectSubstring) != "" {
		result["expect_substring"] = args.ExpectSubstring
	}
	if note != "" {
		result["note"] = note
	}

	transcript := fmt.Sprintf(
		"validate_finding: %s %s -> %d (len=%d sha256=%s) expect_status=%s expect_substring=%s reproduced=%t",
		method, rawURL, resp.StatusCode, len(data), hash,
		expectStatusText(args.ExpectStatus), expectSubstringText(args.ExpectSubstring), reproduced,
	)
	if note != "" {
		transcript += " note=" + note
	}
	if err := lc.RecordValidation(id, "validator", transcript, reproduced); err != nil {
		return "", fmt.Errorf("validated but failed to record on the finding: %w", err)
	}

	out, err := json.Marshal(result)
	if err != nil {
		return "", err
	}
	return string(out), nil
}

func expectStatusText(v *int) string {
	if v == nil {
		return "-"
	}
	return strconv.Itoa(*v)
}

func expectSubstringText(s string) string {
	if s = strings.TrimSpace(s); s == "" {
		return "-"
	}
	return s
}

// evaluateReproduction decides reproduced=true only when every supplied
// expectation matches. With no expectation supplied at all it is always
// false, with a note explaining why: a bare status/body is not proof a
// finding's specific claim holds, only that something answered.
func evaluateReproduction(status int, body string, expectStatus *int, expectSubstring string) (bool, string) {
	expectSubstring = strings.TrimSpace(expectSubstring)
	if expectStatus == nil && expectSubstring == "" {
		return false, "no expectation supplied (expect_status/expect_substring); a bare response is not proof"
	}
	if expectStatus != nil && status != *expectStatus {
		return false, fmt.Sprintf("expected status %d, got %d", *expectStatus, status)
	}
	if expectSubstring != "" && !strings.Contains(body, expectSubstring) {
		return false, "expected substring not found in response body"
	}
	return true, ""
}

// applyValidateIdentity merges a stored identity's credentials onto req, then
// layers explicit headers on top so explicit args win. Same precedence as
// internal/tools/identity.go's applyIdentity, reimplemented locally: that
// function is unexported and identity.go is out of bounds for this slice.
func applyValidateIdentity(req *http.Request, id tools.Identity, explicit map[string]string) {
	if strings.TrimSpace(id.Token) != "" {
		req.Header.Set("Authorization", "Bearer "+id.Token)
	}
	for k, v := range id.Headers {
		req.Header.Set(k, v)
	}
	if len(id.Cookies) > 0 {
		names := make([]string, 0, len(id.Cookies))
		for k := range id.Cookies {
			names = append(names, k)
		}
		sort.Strings(names)
		parts := make([]string, 0, len(names))
		for _, k := range names {
			parts = append(parts, k+"="+id.Cookies[k])
		}
		req.Header.Set("Cookie", strings.Join(parts, "; "))
	}
	for k, v := range explicit {
		req.Header.Set(k, v)
	}
}

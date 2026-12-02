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
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/components/tool/utils"

	"parrier/internal/policy"
)

// Identity is one stored test identity: a role/tenant and the credentials
// (headers, cookies, bearer token) a replay attaches to reproduce "am I
// allowed to see this as THIS user" (authorization / IDOR / BOLA) checks.
type Identity struct {
	Name    string            `json:"name"`
	Role    string            `json:"role,omitempty"`
	Tenant  string            `json:"tenant,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
	Cookies map[string]string `json:"cookies,omitempty"`
	Token   string            `json:"token,omitempty"`
	Notes   string            `json:"notes,omitempty"`
}

// IdentitySummary is the no-secrets view returned by identity_list: name,
// role, tenant and operator notes only — never headers, cookies or token.
type IdentitySummary struct {
	Name, Role, Tenant, Notes string
}

// IdentityStore is a per-run, file-backed identity set. Safe for concurrent
// use; every mutation is persisted atomically to a 0600 JSON file.
type IdentityStore struct {
	path string
	mu   sync.Mutex
	byID map[string]Identity
}

// NewIdentityStore loads <path> if it exists (a missing file is an empty,
// writable store) and returns the mutexed store every tool call goes through.
func NewIdentityStore(path string) (*IdentityStore, error) {
	s := &IdentityStore{path: path, byID: map[string]Identity{}}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return s, nil
		}
		return nil, fmt.Errorf("read identity store %q: %w", path, err)
	}
	var list []Identity
	if err := json.Unmarshal(data, &list); err != nil {
		return nil, fmt.Errorf("identity store %q is corrupt: %w", path, err)
	}
	for _, id := range list {
		s.byID[id.Name] = id
	}
	return s, nil
}

// Add stores or replaces an identity by name and persists the store.
func (s *IdentityStore) Add(id Identity) error {
	name := strings.TrimSpace(id.Name)
	if name == "" {
		return fmt.Errorf("identity name is required")
	}
	id.Name = name
	s.mu.Lock()
	defer s.mu.Unlock()
	s.byID[name] = id
	return s.save()
}

// Get returns the full identity (including secrets) by name, for internal use
// by identity_replay/compare_identities only — never return this to a tool's
// string output verbatim.
func (s *IdentityStore) Get(name string) (Identity, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id, ok := s.byID[strings.TrimSpace(name)]
	return id, ok
}

// List returns redacted summaries sorted by name.
func (s *IdentityStore) List() []IdentitySummary {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]IdentitySummary, 0, len(s.byID))
	for _, id := range s.byID {
		out = append(out, IdentitySummary{Name: id.Name, Role: id.Role, Tenant: id.Tenant, Notes: id.Notes})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Snapshot returns every stored identity, secrets included. Callers must never
// forward this verbatim to a tool result, event, or log line.
func (s *IdentityStore) Snapshot() []Identity {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Identity, 0, len(s.byID))
	for _, id := range s.byID {
		out = append(out, id)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// save writes the store atomically (tmp file + rename) at 0600.
func (s *IdentityStore) save() error {
	list := make([]Identity, 0, len(s.byID))
	for _, id := range s.byID {
		list = append(list, id)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
	data, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(s.path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, s.path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// --- tools ---

type identityAddInput struct {
	Name    string            `json:"name" jsonschema:"description=Unique identity name, e.g. user-a, admin, tenant-b-viewer"`
	Role    string            `json:"role,omitempty" jsonschema:"description=Role label, e.g. admin, member, viewer"`
	Tenant  string            `json:"tenant,omitempty" jsonschema:"description=Tenant/org label, e.g. tenant-a"`
	Headers map[string]string `json:"headers,omitempty" jsonschema:"description=Headers to attach on replay (e.g. X-Tenant, custom session headers)"`
	Cookies map[string]string `json:"cookies,omitempty" jsonschema:"description=Cookies to attach on replay (name -> value)"`
	Token   string            `json:"token,omitempty" jsonschema:"description=Bearer token; sent as Authorization: Bearer <token> unless overridden by headers"`
	Notes   string            `json:"notes,omitempty" jsonschema:"description=Free-text notes (e.g. how this identity was obtained)"`
}

func newIdentityAddTool(store *IdentityStore) (tool.InvokableTool, error) {
	return utils.InferTool("identity_add",
		"Store a named test identity (role, tenant, headers, cookies, bearer token) for authorization/IDOR/BOLA testing with identity_replay and compare_identities. Secrets are persisted to the run's identity store but never echoed back by any tool.",
		func(ctx context.Context, in *identityAddInput) (string, error) {
			id := Identity{
				Name: in.Name, Role: in.Role, Tenant: in.Tenant,
				Headers: in.Headers, Cookies: in.Cookies, Token: in.Token, Notes: in.Notes,
			}
			if err := store.Add(id); err != nil {
				return "", err
			}
			return fmt.Sprintf("identity %q stored (role=%s tenant=%s)", id.Name, orDash(id.Role), orDash(id.Tenant)), nil
		})
}

type identityListInput struct{}

func newIdentityListTool(store *IdentityStore) (tool.InvokableTool, error) {
	return utils.InferTool("identity_list",
		"List stored test identities: name, role and tenant only. Headers, cookies and tokens are never returned.",
		func(ctx context.Context, in *identityListInput) (string, error) {
			sums := store.List()
			if len(sums) == 0 {
				return "(no identities stored; use identity_add)", nil
			}
			var b strings.Builder
			for _, s := range sums {
				fmt.Fprintf(&b, "%s role=%s tenant=%s notes=%s\n", s.Name, orDash(s.Role), orDash(s.Tenant), orDash(s.Notes))
			}
			return b.String(), nil
		})
}

func orDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

// identityReplayResult is one request's outcome, bounded and hash-comparable;
// never carries the identity's own secrets.
type identityReplayResult struct {
	Identity    string
	StatusCode  int
	Status      string
	ContentType string
	Length      int
	SHA256      string
	Preview     string
	Err         string
}

const (
	identityReplayBodyCap = 2 * 1024 * 1024
	identityPreviewCap    = 300
)

// applyIdentity merges a stored identity's credentials onto req, then layers
// explicit headers on top so explicit args win: identity.Token sets a default
// Authorization, identity.Headers/Cookies apply next, and explicit (caller
// -supplied) headers are set last and can override any of the above.
func applyIdentity(req *http.Request, id Identity, explicit map[string]string) {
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

// replayOnce performs one request as id and returns a bounded, secret-free
// result. checker is re-applied here (not just at the client's redirect hook)
// so a banned URL never dispatches at all.
func replayOnce(ctx context.Context, client *http.Client, checker *policy.Checker, id Identity, method, rawURL string, headers map[string]string, body string) identityReplayResult {
	res := identityReplayResult{Identity: id.Name}
	rawURL = strings.TrimSpace(rawURL)
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		res.Err = "url must be an absolute http(s) URL"
		return res
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		res.Err = "url scheme must be http or https"
		return res
	}
	if checker != nil {
		if v := checker.CheckURL(rawURL); v.Banned && !v.Exempt {
			res.Err = "the URL targets a restricted host or domain"
			return res
		}
	}
	method = strings.ToUpper(strings.TrimSpace(method))
	if method == "" {
		method = http.MethodGet
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, strings.NewReader(body))
	if err != nil {
		res.Err = err.Error()
		return res
	}
	applyIdentity(req, id, headers)
	resp, err := client.Do(req)
	if err != nil {
		res.Err = "request failed: " + err.Error()
		return res
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, identityReplayBodyCap+1))
	if err != nil {
		res.Err = "read response: " + err.Error()
		return res
	}
	capped := len(data) > identityReplayBodyCap
	if capped {
		data = data[:identityReplayBodyCap]
	}
	sum := sha256.Sum256(data)
	res.StatusCode = resp.StatusCode
	res.Status = resp.Status
	res.ContentType = resp.Header.Get("Content-Type")
	res.Length = len(data)
	res.SHA256 = hex.EncodeToString(sum[:])
	preview := strings.ToValidUTF8(string(data), "")
	if len(preview) > identityPreviewCap {
		preview = preview[:identityPreviewCap] + "…"
	}
	res.Preview = preview
	return res
}

func (r identityReplayResult) line() string {
	if r.Err != "" {
		return fmt.Sprintf("identity=%s ERROR: %s", r.Identity, r.Err)
	}
	return fmt.Sprintf("identity=%s status=%s content_type=%s length=%d sha256=%s\npreview: %s",
		r.Identity, r.Status, orDash(r.ContentType), r.Length, r.SHA256, r.Preview)
}

type identityReplayInput struct {
	Identity string            `json:"identity" jsonschema:"description=Identity name from identity_list"`
	Method   string            `json:"method,omitempty" jsonschema:"description=HTTP method (default GET)"`
	URL      string            `json:"url" jsonschema:"description=Absolute http(s) URL"`
	Headers  map[string]string `json:"headers,omitempty" jsonschema:"description=Extra headers; override the identity's stored headers/cookies/token on conflict"`
	Body     string            `json:"body,omitempty" jsonschema:"description=Request body"`
}

func newIdentityReplayTool(store *IdentityStore, checker *policy.Checker, cfg HTTPConfig) (tool.InvokableTool, error) {
	client, err := newPolicyHTTPClient(checker, cfg)
	if err != nil {
		return nil, err
	}
	return utils.InferTool("identity_replay",
		"Replay one HTTP request as a stored identity (its headers/cookies/token merged in; explicit headers here win) through the same checker/proxy as http_request. Returns status, content-type, body length, sha256 and a short preview — never the identity's secrets. Use with compare_identities to test authorization/IDOR/BOLA across roles and tenants.",
		func(ctx context.Context, in *identityReplayInput) (string, error) {
			id, ok := store.Get(in.Identity)
			if !ok {
				return "", fmt.Errorf("no identity named %q (see identity_list)", in.Identity)
			}
			res := replayOnce(ctx, client, checker, id, in.Method, in.URL, in.Headers, in.Body)
			if res.Err != "" {
				return "", fmt.Errorf("%s", res.Err)
			}
			return res.line(), nil
		})
}

type compareIdentitiesInput struct {
	Identities []string          `json:"identities" jsonschema:"description=Two or more identity names from identity_list to replay the same request as"`
	Method     string            `json:"method,omitempty" jsonschema:"description=HTTP method (default GET)"`
	URL        string            `json:"url" jsonschema:"description=Absolute http(s) URL"`
	Headers    map[string]string `json:"headers,omitempty" jsonschema:"description=Extra headers; override each identity's stored headers/cookies/token on conflict"`
	Body       string            `json:"body,omitempty" jsonschema:"description=Request body"`
}

func newCompareIdentitiesTool(store *IdentityStore, checker *policy.Checker, cfg HTTPConfig) (tool.InvokableTool, error) {
	client, err := newPolicyHTTPClient(checker, cfg)
	if err != nil {
		return nil, err
	}
	return utils.InferTool("compare_identities",
		"Replay the same HTTP request as each of several stored identities and diff the responses (status/length/hash) — the core authorization/IDOR/BOLA check: does a different role or tenant see a different result for the same request? The target ban checker is applied to the URL once up front; a banned URL makes no request at all.",
		func(ctx context.Context, in *compareIdentitiesInput) (string, error) {
			if len(in.Identities) < 2 {
				return "", fmt.Errorf("identities needs at least two names to compare")
			}
			if checker != nil {
				if v := checker.CheckURL(in.URL); v.Banned && !v.Exempt {
					return "", fmt.Errorf("the URL targets a restricted host or domain")
				}
			}
			results := make([]identityReplayResult, 0, len(in.Identities))
			for _, name := range in.Identities {
				id, ok := store.Get(name)
				if !ok {
					results = append(results, identityReplayResult{Identity: name, Err: fmt.Sprintf("no identity named %q (see identity_list)", name)})
					continue
				}
				results = append(results, replayOnce(ctx, client, checker, id, in.Method, in.URL, in.Headers, in.Body))
			}
			return renderCompareTable(results), nil
		})
}

// renderCompareTable formats the per-identity rows, flagging any status/body
// difference from the first successful result (the baseline).
func renderCompareTable(results []identityReplayResult) string {
	var baseline *identityReplayResult
	for i := range results {
		if results[i].Err == "" {
			baseline = &results[i]
			break
		}
	}
	var b strings.Builder
	b.WriteString("identity\tstatus\tlength\tsha256\tdiffers_from_first\n")
	for _, r := range results {
		if r.Err != "" {
			fmt.Fprintf(&b, "%s\tERROR\t-\t-\t%s\n", r.Identity, r.Err)
			continue
		}
		differs := baseline != nil && r.Identity != baseline.Identity &&
			(r.StatusCode != baseline.StatusCode || r.SHA256 != baseline.SHA256 || r.Length != baseline.Length)
		fmt.Fprintf(&b, "%s\t%d\t%d\t%s\t%t\n", r.Identity, r.StatusCode, r.Length, r.SHA256, differs)
	}
	b.WriteString("\npreviews:\n")
	for _, r := range results {
		if r.Err != "" {
			continue
		}
		fmt.Fprintf(&b, "- %s: %s\n", r.Identity, r.Preview)
	}
	return b.String()
}

func newIdentityTools(store *IdentityStore, checker *policy.Checker, cfg HTTPConfig) ([]tool.InvokableTool, error) {
	addTool, err := newIdentityAddTool(store)
	if err != nil {
		return nil, err
	}
	listTool, err := newIdentityListTool(store)
	if err != nil {
		return nil, err
	}
	replayTool, err := newIdentityReplayTool(store, checker, cfg)
	if err != nil {
		return nil, err
	}
	compareTool, err := newCompareIdentitiesTool(store, checker, cfg)
	if err != nil {
		return nil, err
	}
	return []tool.InvokableTool{addTool, listTool, replayTool, compareTool}, nil
}

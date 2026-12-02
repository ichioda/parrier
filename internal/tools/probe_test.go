package tools

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"parrier/internal/policy"
)

// ---- probe_sqli -----------------------------------------------------------

// sqliErrorServer echoes a MySQL syntax error whenever the "q" param
// contains a single quote; otherwise returns a clean page.
func sqliErrorServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		if strings.Contains(q, "'") {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("You have an error in your SQL syntax; check the manual"))
			return
		}
		_, _ = w.Write([]byte("<html>ok results for " + q + "</html>"))
	}))
}

// sqliBooleanServer returns a long "results" page for a truthy condition and
// a short "no results" page for a falsy one — the classic boolean-blind
// pattern — without ever emitting a DB error string.
func sqliBooleanServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		switch {
		case strings.Contains(q, "1=2"):
			_, _ = w.Write([]byte("<html>no results</html>"))
		default:
			_, _ = w.Write([]byte("<html>row1 row2 row3 results found for query</html>"))
		}
	}))
}

func sqliCleanServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<html>static page, same every time</html>"))
	}))
}

func TestProbeSQLiErrorIndicator(t *testing.T) {
	server := sqliErrorServer(t)
	defer server.Close()
	checker := policy.NewChecker(policy.DefaultRules())
	client, err := newPolicyHTTPClient(checker, HTTPConfig{})
	if err != nil {
		t.Fatal(err)
	}
	tl, err := newProbeSQLiTool(checker, noRedirectClient(client))
	if err != nil {
		t.Fatal(err)
	}
	out, err := tl.InvokableRun(context.Background(), mustJSON(t, map[string]any{
		"url": server.URL + "/?q=test", "param": "q",
	}))
	if err != nil {
		t.Fatalf("probe_sqli: %v", err)
	}
	var decoded struct {
		Indicator string `json:"indicator"`
		Results   []struct {
			Payload   string `json:"payload"`
			Indicator string `json:"indicator"`
			Signature string `json:"signature"`
			Evidence  string `json:"evidence"`
		} `json:"results"`
	}
	if err := json.Unmarshal([]byte(out), &decoded); err != nil {
		t.Fatalf("decode: %v\n%s", err, out)
	}
	if decoded.Indicator != "error" {
		t.Fatalf("overall indicator = %q, want error: %s", decoded.Indicator, out)
	}
	found := false
	for _, r := range decoded.Results {
		if r.Payload == `'` {
			found = true
			if r.Indicator != "error" || r.Signature != "mysql" {
				t.Errorf("single-quote payload result = %+v, want error/mysql", r)
			}
		}
	}
	if !found {
		t.Fatalf("missing single-quote payload result: %s", out)
	}
}

func TestProbeSQLiBooleanIndicator(t *testing.T) {
	server := sqliBooleanServer(t)
	defer server.Close()
	checker := policy.NewChecker(policy.DefaultRules())
	client, err := newPolicyHTTPClient(checker, HTTPConfig{})
	if err != nil {
		t.Fatal(err)
	}
	tl, err := newProbeSQLiTool(checker, noRedirectClient(client))
	if err != nil {
		t.Fatal(err)
	}
	out, err := tl.InvokableRun(context.Background(), mustJSON(t, map[string]any{
		"url": server.URL + "/?q=1", "param": "q",
	}))
	if err != nil {
		t.Fatalf("probe_sqli: %v", err)
	}
	var decoded struct {
		Indicator string `json:"indicator"`
		Results   []struct {
			Payload   string `json:"payload"`
			Indicator string `json:"indicator"`
		} `json:"results"`
	}
	if err := json.Unmarshal([]byte(out), &decoded); err != nil {
		t.Fatalf("decode: %v\n%s", err, out)
	}
	if decoded.Indicator != "boolean" {
		t.Fatalf("overall indicator = %q, want boolean: %s", decoded.Indicator, out)
	}
	var sawTrue, sawFalse bool
	for _, r := range decoded.Results {
		if r.Payload == "1 AND 1=1" {
			sawTrue = true
			if r.Indicator != "none" {
				t.Errorf("1 AND 1=1 indicator = %q, want none (matches baseline)", r.Indicator)
			}
		}
		if r.Payload == "1 AND 1=2" {
			sawFalse = true
			if r.Indicator != "boolean" {
				t.Errorf("1 AND 1=2 indicator = %q, want boolean (differs from baseline)", r.Indicator)
			}
		}
	}
	if !sawTrue || !sawFalse {
		t.Fatalf("missing AND 1=1 / AND 1=2 payload results: %s", out)
	}
}

func TestProbeSQLiCleanEndpointNoIndicator(t *testing.T) {
	server := sqliCleanServer(t)
	defer server.Close()
	checker := policy.NewChecker(policy.DefaultRules())
	client, err := newPolicyHTTPClient(checker, HTTPConfig{})
	if err != nil {
		t.Fatal(err)
	}
	tl, err := newProbeSQLiTool(checker, noRedirectClient(client))
	if err != nil {
		t.Fatal(err)
	}
	out, err := tl.InvokableRun(context.Background(), mustJSON(t, map[string]any{
		"url": server.URL + "/?q=test", "param": "q",
	}))
	if err != nil {
		t.Fatalf("probe_sqli: %v", err)
	}
	var decoded struct {
		Indicator string `json:"indicator"`
	}
	if err := json.Unmarshal([]byte(out), &decoded); err != nil {
		t.Fatalf("decode: %v\n%s", err, out)
	}
	if decoded.Indicator != "none" {
		t.Fatalf("overall indicator = %q, want none: %s", decoded.Indicator, out)
	}
}

func TestProbeSQLiBannedURLRefusedWithoutRequest(t *testing.T) {
	requested := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requested = true
	}))
	defer server.Close()
	checker := policy.NewChecker(policy.Rules{BannedDomains: []string{"agency.gov"}})
	client, err := newPolicyHTTPClient(checker, HTTPConfig{})
	if err != nil {
		t.Fatal(err)
	}
	tl, err := newProbeSQLiTool(checker, noRedirectClient(client))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tl.InvokableRun(context.Background(), mustJSON(t, map[string]any{
		"url": "https://agency.gov/?q=1", "param": "q",
	})); err == nil {
		t.Fatal("banned URL accepted")
	}
	if requested {
		t.Fatal("banned URL reached the network")
	}
	_ = server
}

func TestProbeSQLiMaxRequestsCap(t *testing.T) {
	var count int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count++
		_, _ = w.Write([]byte("ok"))
	}))
	defer server.Close()
	checker := policy.NewChecker(policy.DefaultRules())
	client, err := newPolicyHTTPClient(checker, HTTPConfig{})
	if err != nil {
		t.Fatal(err)
	}
	tl, err := newProbeSQLiTool(checker, noRedirectClient(client))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tl.InvokableRun(context.Background(), mustJSON(t, map[string]any{
		"url": server.URL + "/?q=1", "param": "q", "max_requests": 2,
	})); err != nil {
		t.Fatal(err)
	}
	// 1 baseline + 2 payload requests = 3.
	if count != 3 {
		t.Fatalf("request count = %d, want 3 (baseline + max_requests=2)", count)
	}
}

// ---- probe_xss --------------------------------------------------------

func xssReflectServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		_, _ = w.Write([]byte("<html><body>you searched for: " + q + "</body></html>"))
	}))
}

// xssEscapedServer simulates a sanitized endpoint: HTML metacharacters are
// entity-escaped and the javascript: scheme is stripped, so none of the
// three fixed probe payloads survives verbatim.
func xssEscapedServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		escaped := strings.ReplaceAll(q, "<", "&lt;")
		escaped = strings.ReplaceAll(escaped, ">", "&gt;")
		escaped = strings.ReplaceAll(escaped, "javascript:", "")
		_, _ = w.Write([]byte("<html><body>you searched for: " + escaped + "</body></html>"))
	}))
}

func TestProbeXSSReflectedIndicator(t *testing.T) {
	server := xssReflectServer(t)
	defer server.Close()
	checker := policy.NewChecker(policy.DefaultRules())
	client, err := newPolicyHTTPClient(checker, HTTPConfig{})
	if err != nil {
		t.Fatal(err)
	}
	tl, err := newProbeXSSTool(checker, noRedirectClient(client))
	if err != nil {
		t.Fatal(err)
	}
	out, err := tl.InvokableRun(context.Background(), mustJSON(t, map[string]any{
		"url": server.URL + "/?q=hi", "param": "q",
	}))
	if err != nil {
		t.Fatalf("probe_xss: %v", err)
	}
	var decoded struct {
		Indicator string `json:"indicator"`
		Results   []struct {
			Payload   string `json:"payload"`
			Indicator string `json:"indicator"`
			Context   string `json:"context"`
		} `json:"results"`
	}
	if err := json.Unmarshal([]byte(out), &decoded); err != nil {
		t.Fatalf("decode: %v\n%s", err, out)
	}
	if decoded.Indicator != "reflected" {
		t.Fatalf("overall indicator = %q, want reflected: %s", decoded.Indicator, out)
	}
	found := false
	for _, r := range decoded.Results {
		if r.Payload == `<script>alert(1)</script>` {
			found = true
			if r.Indicator != "reflected" {
				t.Errorf("script payload indicator = %q, want reflected", r.Indicator)
			}
			if !strings.Contains(r.Context, "alert(1)") {
				t.Errorf("context missing payload: %q", r.Context)
			}
		}
	}
	if !found {
		t.Fatalf("missing script payload result: %s", out)
	}
}

func TestProbeXSSEscapedNoIndicator(t *testing.T) {
	server := xssEscapedServer(t)
	defer server.Close()
	checker := policy.NewChecker(policy.DefaultRules())
	client, err := newPolicyHTTPClient(checker, HTTPConfig{})
	if err != nil {
		t.Fatal(err)
	}
	tl, err := newProbeXSSTool(checker, noRedirectClient(client))
	if err != nil {
		t.Fatal(err)
	}
	out, err := tl.InvokableRun(context.Background(), mustJSON(t, map[string]any{
		"url": server.URL + "/?q=hi", "param": "q",
	}))
	if err != nil {
		t.Fatalf("probe_xss: %v", err)
	}
	var decoded struct {
		Indicator string `json:"indicator"`
	}
	if err := json.Unmarshal([]byte(out), &decoded); err != nil {
		t.Fatalf("decode: %v\n%s", err, out)
	}
	if decoded.Indicator != "none" {
		t.Fatalf("overall indicator = %q, want none (payload escaped): %s", decoded.Indicator, out)
	}
}

func TestProbeXSSBannedURLRefusedWithoutRequest(t *testing.T) {
	requested := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requested = true
	}))
	defer server.Close()
	checker := policy.NewChecker(policy.Rules{BannedDomains: []string{"agency.gov"}})
	client, err := newPolicyHTTPClient(checker, HTTPConfig{})
	if err != nil {
		t.Fatal(err)
	}
	tl, err := newProbeXSSTool(checker, noRedirectClient(client))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tl.InvokableRun(context.Background(), mustJSON(t, map[string]any{
		"url": "https://agency.gov/?q=hi", "param": "q",
	})); err == nil {
		t.Fatal("banned URL accepted")
	}
	if requested {
		t.Fatal("banned URL reached the network")
	}
	_ = server
}

// ---- probe_idor ---------------------------------------------------------

func TestProbeIDORDiffersTable(t *testing.T) {
	server := tenantServer(t)
	defer server.Close()
	store := newTestIdentityStore(t)
	if err := store.Add(Identity{Name: "user-a", Tenant: "a", Headers: map[string]string{"X-Tenant": "a"}}); err != nil {
		t.Fatal(err)
	}
	if err := store.Add(Identity{Name: "user-b", Tenant: "b", Headers: map[string]string{"X-Tenant": "b"}}); err != nil {
		t.Fatal(err)
	}
	checker := policy.NewChecker(policy.DefaultRules())
	client, err := newPolicyHTTPClient(checker, HTTPConfig{})
	if err != nil {
		t.Fatal(err)
	}
	tl, err := newProbeIDORTool(store, checker, noRedirectClient(client))
	if err != nil {
		t.Fatal(err)
	}
	out, err := tl.InvokableRun(context.Background(), mustJSON(t, map[string]any{
		"identities": []string{"user-a", "user-b"}, "url": server.URL + "/object",
	}))
	if err != nil {
		t.Fatalf("probe_idor: %v", err)
	}
	var decoded struct {
		Results []struct {
			Identity string `json:"identity"`
			Status   int    `json:"status"`
			Length   int    `json:"length"`
			SHA256   string `json:"sha256"`
		} `json:"results"`
		Differs []string `json:"differs"`
	}
	if err := json.Unmarshal([]byte(out), &decoded); err != nil {
		t.Fatalf("decode: %v\n%s", err, out)
	}
	if len(decoded.Results) != 2 {
		t.Fatalf("results = %+v, want 2 rows", decoded.Results)
	}
	if len(decoded.Differs) != 1 || decoded.Differs[0] != "user-b" {
		t.Fatalf("differs = %v, want [user-b]", decoded.Differs)
	}
}

func TestProbeIDORMissingIdentityRejected(t *testing.T) {
	store := newTestIdentityStore(t)
	if err := store.Add(Identity{Name: "user-a"}); err != nil {
		t.Fatal(err)
	}
	checker := policy.NewChecker(policy.DefaultRules())
	client, err := newPolicyHTTPClient(checker, HTTPConfig{})
	if err != nil {
		t.Fatal(err)
	}
	tl, err := newProbeIDORTool(store, checker, noRedirectClient(client))
	if err != nil {
		t.Fatal(err)
	}
	_, err = tl.InvokableRun(context.Background(), mustJSON(t, map[string]any{
		"identities": []string{"user-a", "nobody"}, "url": "https://example.invalid/object",
	}))
	if err == nil || !strings.Contains(err.Error(), "no identity named") {
		t.Fatalf("expected missing-identity error, got %v", err)
	}
}

func TestProbeIDORBannedURLRefused(t *testing.T) {
	store := newTestIdentityStore(t)
	if err := store.Add(Identity{Name: "user-a"}); err != nil {
		t.Fatal(err)
	}
	if err := store.Add(Identity{Name: "user-b"}); err != nil {
		t.Fatal(err)
	}
	checker := policy.NewChecker(policy.Rules{BannedDomains: []string{"agency.gov"}})
	client, err := newPolicyHTTPClient(checker, HTTPConfig{})
	if err != nil {
		t.Fatal(err)
	}
	tl, err := newProbeIDORTool(store, checker, noRedirectClient(client))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tl.InvokableRun(context.Background(), mustJSON(t, map[string]any{
		"identities": []string{"user-a", "user-b"}, "url": "https://agency.gov/object",
	})); err == nil {
		t.Fatal("banned URL accepted")
	}
}

// ---- shared / wiring ----------------------------------------------------

func TestNewProbeToolsOmitsIDORWithoutIdentities(t *testing.T) {
	checker := policy.NewChecker(policy.DefaultRules())
	tools, err := newProbeTools(checker, HTTPConfig{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(tools) != 8 {
		t.Fatalf("got %d probe tools without identities, want 8 (sqli, xss, ssrf, upload, jwt, graphql, race, business_logic)", len(tools))
	}
	for _, tl := range tools {
		info, _ := tl.Info(context.Background())
		if info.Name == "probe_idor" {
			t.Fatal("probe_idor present without an IdentityStore configured")
		}
	}
}

func TestNewProbeToolsIncludesIDORWithIdentities(t *testing.T) {
	checker := policy.NewChecker(policy.DefaultRules())
	store := newTestIdentityStore(t)
	tools, err := newProbeTools(checker, HTTPConfig{}, store)
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, tl := range tools {
		info, _ := tl.Info(context.Background())
		names[info.Name] = true
	}
	for _, want := range []string{"probe_sqli", "probe_xss", "probe_idor"} {
		if !names[want] {
			t.Fatalf("missing tool %q among %v", want, names)
		}
	}
}

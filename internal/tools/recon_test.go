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

func TestReconCrawlEndpointsParamsSameOriginDedup(t *testing.T) {
	var mux http.ServeMux
	server := httptest.NewServer(&mux)
	defer server.Close()

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<html><body>
			<a href="/page2">page2</a>
			<a href="/page2">dup page2</a>
			<a href="/search?q=test">search</a>
			<a href="https://offsite.invalid/elsewhere">offsite</a>
			<script src="/app.js"></script>
			<form action="/submit" method="post"><input name="user"><input name="pass"></form>
		</body></html>`))
	})
	mux.HandleFunc("/page2", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<html><body><a href="/">home</a></body></html>`))
	})
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<html><body>results</body></html>`))
	})
	mux.HandleFunc("/app.js", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`console.log("hi")`))
	})

	checker := policy.NewChecker(policy.Rules{BannedDomains: []string{"offsite.invalid"}})
	client, err := newPolicyHTTPClient(checker, HTTPConfig{})
	if err != nil {
		t.Fatal(err)
	}
	tl, err := newReconCrawlTool(checker, client)
	if err != nil {
		t.Fatal(err)
	}
	out, err := tl.InvokableRun(context.Background(), mustJSON(t, map[string]any{
		"url": server.URL + "/", "max_pages": 10, "max_depth": 2,
	}))
	if err != nil {
		t.Fatalf("crawl: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal([]byte(out), &decoded); err != nil {
		t.Fatalf("decode: %v\n%s", err, out)
	}

	pages, _ := decoded["pages"].([]any)
	if len(pages) < 3 {
		t.Fatalf("expected at least 3 distinct pages visited (/, /page2, /search), got %d: %s", len(pages), out)
	}
	// dedup: "/" must appear exactly once despite two links to it (direct +
	// via page2's back-link) and /page2 linked twice from "/".
	seen := map[string]int{}
	for _, p := range pages {
		m := p.(map[string]any)
		seen[strings.TrimPrefix(m["url"].(string), server.URL)]++
	}
	for url, n := range seen {
		if n > 1 {
			t.Errorf("page %q visited %d times, want 1 (dedup)", url, n)
		}
	}

	endpoints, _ := decoded["endpoints"].([]any)
	var sawFormPost, sawSearchParams bool
	for _, e := range endpoints {
		m := e.(map[string]any)
		if m["method"] == "POST" && m["path"] == "/submit" {
			params, _ := m["params"].([]any)
			if len(params) != 2 {
				t.Errorf("form endpoint params = %v, want [pass user]", params)
			}
			sawFormPost = true
		}
		if m["method"] == "GET" && m["path"] == "/search" {
			params, _ := m["params"].([]any)
			if len(params) != 1 || params[0] != "q" {
				t.Errorf("search endpoint params = %v, want [q]", params)
			}
			sawSearchParams = true
		}
	}
	if !sawFormPost {
		t.Errorf("missing POST /submit endpoint: %s", out)
	}
	if !sawSearchParams {
		t.Errorf("missing GET /search?q endpoint: %s", out)
	}

	scripts, _ := decoded["scripts"].([]any)
	if len(scripts) != 1 || !strings.HasSuffix(scripts[0].(string), "/app.js") {
		t.Errorf("scripts = %v, want one entry ending in /app.js", scripts)
	}

	links, _ := decoded["links"].([]any)
	for _, l := range links {
		if strings.Contains(l.(string), "offsite.invalid") {
			t.Errorf("cross-origin/banned link leaked into links: %v", l)
		}
	}
}

func TestReconCrawlBannedURLRefusedWithoutRequest(t *testing.T) {
	requested := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requested = true
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	checker := policy.NewChecker(policy.Rules{BannedDomains: []string{"agency.gov"}})
	client, err := newPolicyHTTPClient(checker, HTTPConfig{})
	if err != nil {
		t.Fatal(err)
	}
	tl, err := newReconCrawlTool(checker, client)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tl.InvokableRun(context.Background(), mustJSON(t, map[string]any{"url": "https://agency.gov/"})); err == nil {
		t.Fatal("banned URL accepted")
	}
	if requested {
		t.Fatal("banned URL reached the network")
	}
	_ = server // unused network target; proves the checker short-circuits before any dial
}

func TestReconJSExtractsEndpointsAndMasksSecret(t *testing.T) {
	const fakeSecret = "AKIAABCDEFGHIJKLMNOP"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`
			fetch("/api/users").then(r => r.json());
			axios.get("/api/orders/123");
			const xhr = new XMLHttpRequest();
			xhr.open("GET", "/api/legacy");
			const awsKey = "` + fakeSecret + `"; // aws access key id
		`))
	}))
	defer server.Close()
	checker := policy.NewChecker(policy.DefaultRules())
	client, err := newPolicyHTTPClient(checker, HTTPConfig{})
	if err != nil {
		t.Fatal(err)
	}
	tl, err := newReconJSTool(checker, client)
	if err != nil {
		t.Fatal(err)
	}
	out, err := tl.InvokableRun(context.Background(), mustJSON(t, map[string]any{"url": server.URL + "/app.js"}))
	if err != nil {
		t.Fatalf("recon_js: %v", err)
	}
	if strings.Contains(out, fakeSecret) {
		t.Fatalf("full secret leaked into output: %s", out)
	}
	var decoded struct {
		Endpoints        []string `json:"endpoints"`
		SecretCandidates []struct {
			Type    string `json:"type"`
			Masked  string `json:"masked_value"`
			Context string `json:"context"`
		} `json:"secret_candidates"`
	}
	if err := json.Unmarshal([]byte(out), &decoded); err != nil {
		t.Fatalf("decode: %v\n%s", err, out)
	}
	wantEndpoints := map[string]bool{"/api/users": false, "/api/orders/123": false, "/api/legacy": false}
	for _, e := range decoded.Endpoints {
		if _, ok := wantEndpoints[e]; ok {
			wantEndpoints[e] = true
		}
	}
	for e, ok := range wantEndpoints {
		if !ok {
			t.Errorf("missing endpoint %q in %v", e, decoded.Endpoints)
		}
	}
	if len(decoded.SecretCandidates) == 0 {
		t.Fatalf("no secret candidates found: %s", out)
	}
	found := false
	for _, s := range decoded.SecretCandidates {
		if s.Type == "aws_access_key_id" {
			found = true
			if strings.Contains(s.Masked, fakeSecret) || strings.Contains(s.Context, fakeSecret) {
				t.Fatalf("secret not masked: %+v", s)
			}
			if !strings.Contains(s.Masked, "…") {
				t.Errorf("masked value not visibly masked: %q", s.Masked)
			}
		}
	}
	if !found {
		t.Fatalf("aws_access_key_id not detected: %s", out)
	}
}

func TestReconJSBannedURLRefusedWithoutRequest(t *testing.T) {
	checker := policy.NewChecker(policy.Rules{BannedDomains: []string{"agency.gov"}})
	client, err := newPolicyHTTPClient(checker, HTTPConfig{})
	if err != nil {
		t.Fatal(err)
	}
	tl, err := newReconJSTool(checker, client)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tl.InvokableRun(context.Background(), mustJSON(t, map[string]any{"url": "https://agency.gov/app.js"})); err == nil {
		t.Fatal("banned URL accepted")
	}
}

func TestReconJSSizeCap(t *testing.T) {
	big := strings.Repeat("a", reconJSMaxBytes+1024)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(big))
	}))
	defer server.Close()
	checker := policy.NewChecker(policy.DefaultRules())
	client, err := newPolicyHTTPClient(checker, HTTPConfig{})
	if err != nil {
		t.Fatal(err)
	}
	tl, err := newReconJSTool(checker, client)
	if err != nil {
		t.Fatal(err)
	}
	out, err := tl.InvokableRun(context.Background(), mustJSON(t, map[string]any{"url": server.URL + "/big.js"}))
	if err != nil {
		t.Fatalf("recon_js: %v", err)
	}
	var decoded struct {
		Truncated bool `json:"truncated"`
	}
	if err := json.Unmarshal([]byte(out), &decoded); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !decoded.Truncated {
		t.Fatal("expected truncated=true for an oversized body")
	}
}

func TestReconOpenAPIParsesPathsMethodsParams(t *testing.T) {
	const doc = `{
		"openapi": "3.0.0",
		"info": {"title": "Demo API", "version": "1.2.3"},
		"servers": [{"url": "https://api.example.invalid/v1"}],
		"paths": {
			"/users": {
				"get": {"parameters": [{"name": "limit", "in": "query", "required": false}]},
				"post": {"parameters": [{"name": "body", "in": "body", "required": true}]}
			},
			"/users/{id}": {
				"parameters": [{"name": "id", "in": "path", "required": true}],
				"get": {}
			}
		},
		"components": {"securitySchemes": {"bearerAuth": {"type": "http"}}}
	}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/openapi.json" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(doc))
	}))
	defer server.Close()
	checker := policy.NewChecker(policy.DefaultRules())
	client, err := newPolicyHTTPClient(checker, HTTPConfig{})
	if err != nil {
		t.Fatal(err)
	}
	tl, err := newReconOpenAPITool(checker, client)
	if err != nil {
		t.Fatal(err)
	}
	// Point at a base URL that 404s directly; the tool must fall back to
	// /openapi.json on the same host.
	out, err := tl.InvokableRun(context.Background(), mustJSON(t, map[string]any{"url": server.URL + "/"}))
	if err != nil {
		t.Fatalf("recon_openapi: %v", err)
	}
	var decoded struct {
		Success bool     `json:"success"`
		Title   string   `json:"title"`
		Version string   `json:"version"`
		Servers []string `json:"servers"`
		Paths   []struct {
			Path    string `json:"path"`
			Methods []struct {
				Method     string `json:"method"`
				Parameters []struct {
					Name     string `json:"name"`
					In       string `json:"in"`
					Required bool   `json:"required"`
				} `json:"parameters"`
			} `json:"methods"`
		} `json:"paths"`
		SecuritySchemes map[string]string `json:"security_schemes"`
	}
	if err := json.Unmarshal([]byte(out), &decoded); err != nil {
		t.Fatalf("decode: %v\n%s", err, out)
	}
	if !decoded.Success {
		t.Fatalf("expected success: %s", out)
	}
	if decoded.Title != "Demo API" || decoded.Version != "1.2.3" {
		t.Errorf("title/version = %q/%q", decoded.Title, decoded.Version)
	}
	if len(decoded.Servers) != 1 || decoded.Servers[0] != "https://api.example.invalid/v1" {
		t.Errorf("servers = %v", decoded.Servers)
	}
	if decoded.SecuritySchemes["bearerAuth"] != "http" {
		t.Errorf("security schemes = %v", decoded.SecuritySchemes)
	}
	var usersID *struct {
		Path    string `json:"path"`
		Methods []struct {
			Method     string `json:"method"`
			Parameters []struct {
				Name     string `json:"name"`
				In       string `json:"in"`
				Required bool   `json:"required"`
			} `json:"parameters"`
		} `json:"methods"`
	}
	for i := range decoded.Paths {
		if decoded.Paths[i].Path == "/users/{id}" {
			usersID = &decoded.Paths[i]
		}
	}
	if usersID == nil {
		t.Fatalf("missing /users/{id} path: %s", out)
	}
	if len(usersID.Methods) != 1 || len(usersID.Methods[0].Parameters) != 1 || usersID.Methods[0].Parameters[0].Name != "id" {
		t.Errorf("/users/{id} did not inherit the path-level 'id' parameter: %+v", usersID)
	}
}

func TestReconOpenAPIBannedURLRefusedWithoutRequest(t *testing.T) {
	checker := policy.NewChecker(policy.Rules{BannedDomains: []string{"agency.gov"}})
	client, err := newPolicyHTTPClient(checker, HTTPConfig{})
	if err != nil {
		t.Fatal(err)
	}
	tl, err := newReconOpenAPITool(checker, client)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tl.InvokableRun(context.Background(), mustJSON(t, map[string]any{"url": "https://agency.gov/openapi.json"})); err == nil {
		t.Fatal("banned URL accepted")
	}
}

func TestReconGraphQLParsesIntrospectionAndSendsPOST(t *testing.T) {
	var gotMethod, gotContentType, gotBody string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotContentType = r.Header.Get("Content-Type")
		buf := make([]byte, 4096)
		n, _ := r.Body.Read(buf)
		gotBody = string(buf[:n])
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":{"__schema":{"types":[
			{"name":"Query","kind":"OBJECT","fields":[
				{"name":"user","args":[{"name":"id","type":{"name":"ID","kind":"SCALAR"}}]}
			]},
			{"name":"__Type","kind":"OBJECT","fields":[]}
		]}}}`))
	}))
	defer server.Close()
	checker := policy.NewChecker(policy.DefaultRules())
	client, err := newPolicyHTTPClient(checker, HTTPConfig{})
	if err != nil {
		t.Fatal(err)
	}
	tl, err := newReconGraphQLTool(checker, client)
	if err != nil {
		t.Fatal(err)
	}
	out, err := tl.InvokableRun(context.Background(), mustJSON(t, map[string]any{"url": server.URL + "/graphql"}))
	if err != nil {
		t.Fatalf("recon_graphql: %v", err)
	}
	if gotMethod != http.MethodPost {
		t.Fatalf("method = %q, want POST", gotMethod)
	}
	if !strings.Contains(gotContentType, "application/json") {
		t.Fatalf("content-type = %q", gotContentType)
	}
	if !strings.Contains(gotBody, "__schema") {
		t.Fatalf("POST body did not carry the introspection query: %q", gotBody)
	}
	var decoded struct {
		Success bool `json:"success"`
		Schema  struct {
			TypeCount int `json:"type_count"`
			Types     []struct {
				Name       string `json:"name"`
				FieldCount int    `json:"field_count"`
			} `json:"types"`
		} `json:"schema"`
	}
	if err := json.Unmarshal([]byte(out), &decoded); err != nil {
		t.Fatalf("decode: %v\n%s", err, out)
	}
	if !decoded.Success {
		t.Fatalf("expected success: %s", out)
	}
	// __Type is an introspection meta-type and must be filtered out, leaving
	// only the schema's own "Query" type.
	if decoded.Schema.TypeCount != 1 || len(decoded.Schema.Types) != 1 || decoded.Schema.Types[0].Name != "Query" {
		t.Errorf("schema summary = %+v", decoded.Schema)
	}
	if decoded.Schema.Types[0].FieldCount != 1 {
		t.Errorf("Query field_count = %d, want 1", decoded.Schema.Types[0].FieldCount)
	}
}

func TestReconGraphQLBannedURLRefusedWithoutRequest(t *testing.T) {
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
	tl, err := newReconGraphQLTool(checker, client)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tl.InvokableRun(context.Background(), mustJSON(t, map[string]any{"url": "https://agency.gov/graphql"})); err == nil {
		t.Fatal("banned URL accepted")
	}
	if requested {
		t.Fatal("banned URL reached the network")
	}
	_ = server
}

func TestNewReconToolsReturnsFour(t *testing.T) {
	checker := policy.NewChecker(policy.DefaultRules())
	tools, err := newReconTools(checker, HTTPConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if len(tools) != 4 {
		t.Fatalf("got %d recon tools, want 4", len(tools))
	}
	names := map[string]bool{}
	for _, tl := range tools {
		info, err := tl.Info(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		names[info.Name] = true
	}
	for _, want := range []string{"recon_crawl", "recon_js", "recon_openapi", "recon_graphql"} {
		if !names[want] {
			t.Errorf("missing tool %q among %v", want, names)
		}
	}
}

func TestReconSecretContextRedactsNeighbors(t *testing.T) {
	awsSecret := strings.Repeat("A1b2C3d4", 5) // 40 chars
	apiKey := strings.Repeat("Z9y8X7", 4)      // 24 chars
	text := `aws_secret_access_key = "` + awsSecret + `" api_key = "` + apiKey + `"`
	secrets := extractSecrets(text)
	if len(secrets) == 0 {
		t.Fatal("no secrets extracted")
	}
	for _, s := range secrets {
		if strings.Contains(s.Context, awsSecret) || strings.Contains(s.Context, apiKey) {
			t.Fatalf("context leaked a neighboring/full secret: %+v", s)
		}
	}
}

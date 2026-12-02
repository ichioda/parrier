package caido

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// parityCaido is a fake Caido GraphQL endpoint for replay/scope/sitemap.
type parityCaido struct {
	rawRequest  atomic.Value // last decoded raw request
	startCalls  atomic.Int32
	lastScope   atomic.Value
	lastSitemap atomic.Value
	entryMode   string // "response", "error", "pending"
}

func newParityCaido(t *testing.T) (*parityCaido, *httptest.Server) {
	t.Helper()
	fake := &parityCaido{entryMode: "response"}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Query     string         `json:"query"`
			Variables map[string]any `json:"variables"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("decode: %v", err)
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		if strings.Contains(req.Query, "loginAsGuest") {
			_, _ = w.Write([]byte(`{"data":{"loginAsGuest":{"token":{"accessToken":"guest"}}}}`))
			return
		}
		if r.Header.Get("Authorization") != "Bearer guest" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch {
		case strings.Contains(req.Query, "currentProject"):
			_, _ = w.Write([]byte(`{"data":{"currentProject":{"project":{"id":"p1"}}}}`))
		case strings.Contains(req.Query, "request(id:"):
			_, _ = w.Write([]byte(`{"data":{"request":{"id":"r1","host":"example.com","port":80,"isTls":false,"path":"/api/v1/users?id=1","raw":"POST /api/v1/users?id=1 HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\nCookie: a=1\r\n\r\nhello","response":{"id":"s1"}}}}`))
		case strings.Contains(req.Query, "createReplaySession"):
			_, _ = w.Write([]byte(`{"data":{"createReplaySession":{"session":{"id":"sess-1"}}}}`))
		case strings.Contains(req.Query, "startReplayTask"):
			fake.startCalls.Add(1)
			input, _ := req.Variables["input"].(map[string]any)
			encoded, _ := input["raw"].(string)
			decoded, err := base64.StdEncoding.DecodeString(encoded)
			if err != nil {
				t.Errorf("replay raw is not base64: %v", err)
			}
			fake.rawRequest.Store(string(decoded))
			_, _ = w.Write([]byte(`{"data":{"startReplayTask":{"error":null,"task":{"id":"task-1","replayEntry":{"id":"entry-1"}}}}}`))
		case strings.Contains(req.Query, "replayEntry"):
			if !strings.Contains(req.Query, "request{") || strings.Contains(req.Query, "replayEntry(id:$id){ id error response") {
				t.Errorf("replay entry query must read request.response, got: %s", req.Query)
			}
			switch fake.entryMode {
			case "error":
				_, _ = w.Write([]byte(`{"data":{"replayEntry":{"id":"entry-1","error":"target refused connection"}}}`))
			case "pending":
				_, _ = w.Write([]byte(`{"data":{"replayEntry":{"id":"entry-1","error":"","request":{"id":"req-1","response":null}}}}`))
			default:
				raw := "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\n\r\n{\"ok\":true}"
				body, _ := json.Marshal(map[string]any{"data": map[string]any{"replayEntry": map[string]any{
					"id": "entry-1", "error": "",
					"request": map[string]any{"id": "req-1", "response": map[string]any{"id": "resp-1", "statusCode": 201, "length": 11, "raw": raw}},
				}}})
				_, _ = w.Write(body)
			}
		case strings.Contains(req.Query, "createScope"):
			input, _ := req.Variables["input"].(map[string]any)
			fake.lastScope.Store(input)
			if input["name"] == "broken[" {
				_, _ = w.Write([]byte(`{"data":{"createScope":{"error":{"__typename":"InvalidGlobTermsUserError","code":"INVALID_GLOB","terms":["broken["]},"scope":null}}}`))
				return
			}
			_, _ = w.Write([]byte(`{"data":{"createScope":{"error":null,"scope":{"id":"scope-1","name":"app","allowlist":["*.example.com"],"denylist":[],"indexed":false}}}}`))
		case strings.Contains(req.Query, "updateScope"):
			_, _ = w.Write([]byte(`{"data":{"updateScope":{"error":null,"scope":{"id":"scope-1","name":"app2","allowlist":[],"denylist":["*.png"],"indexed":true}}}}`))
		case strings.Contains(req.Query, "deleteScope"):
			_, _ = w.Write([]byte(`{"data":{"deleteScope":{"deletedId":"scope-1"}}}`))
		case strings.Contains(req.Query, "scopes {"):
			_, _ = w.Write([]byte(`{"data":{"scopes":[{"id":"scope-1","name":"app","allowlist":["*.example.com"],"denylist":[],"indexed":false},{"id":"scope-2","name":"other","allowlist":[],"denylist":["*.png"],"indexed":true}]}}`))
		case strings.Contains(req.Query, "scope(id:"):
			_, _ = w.Write([]byte(`{"data":{"scope":{"id":"scope-1","name":"app","allowlist":[],"denylist":[],"indexed":false}}}`))
		case strings.Contains(req.Query, "sitemapDescendantEntries"):
			fake.lastSitemap.Store(req.Variables)
			_, _ = w.Write([]byte(`{"data":{"sitemapDescendantEntries":{"edges":[{"node":{"id":"e2","kind":"REQUEST","label":"/admin","hasDescendants":false,"request":{"method":"GET","path":"/admin","response":{"statusCode":403}}}}],"count":{"value":1}}}}`))
		case strings.Contains(req.Query, "sitemapRootEntries"):
			fake.lastSitemap.Store(req.Variables)
			_, _ = w.Write([]byte(`{"data":{"sitemapRootEntries":{"edges":[
				{"node":{"id":"e1","kind":"DOMAIN","label":"example.com","hasDescendants":true,"metadata":{"isTls":true,"port":443},"request":null}},
				{"node":{"id":"e2","kind":"DIRECTORY","label":"/api","hasDescendants":true,"request":{"method":"GET","path":"/api","response":{"statusCode":200}}}},
				{"node":{"id":"e3","kind":"REQUEST","label":"/","hasDescendants":false,"request":{"method":"GET","path":"/","response":{"statusCode":200}}}}
			],"count":{"value":3}}}}`))
		case strings.Contains(req.Query, "sitemapEntry("):
			_, _ = w.Write([]byte(`{"data":{"sitemapEntry":{"id":"e1","kind":"DOMAIN","label":"example.com","hasDescendants":true,"metadata":{"isTls":false,"port":8080},"request":{"method":"GET","path":"/","response":{"statusCode":200,"length":12,"roundtripTime":9}},"requests":{"edges":[{"node":{"method":"GET","path":"/a","response":{"statusCode":200,"length":3}}},{"node":{"method":"POST","path":"/b","response":{"statusCode":401,"length":0}}}],"count":{"value":7}}}}}`))
		default:
			t.Errorf("unexpected query: %s", req.Query)
			http.Error(w, "bad query", http.StatusBadRequest)
		}
	}))
	return fake, server
}

func TestRepeatRequestAppliesModificationsAndParsesResponse(t *testing.T) {
	fake, server := newParityCaido(t)
	defer server.Close()
	client, err := New(Config{URL: server.URL, ReplayTimeout: 2 * time.Second, ReplayPoll: 2 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	body := `{"x":1}`
	var checked string
	result, err := client.RepeatRequest(context.Background(), "r1", Modifications{
		URL:     "http://example.com/api/v2/users?id=9",
		Params:  map[string]string{"role": "admin"},
		Headers: map[string]string{"X-Test": "1", "Content-Length": "999"},
		Body:    &body,
		Cookies: map[string]string{"a": "2", "b": "3"},
	}, func(url string) error {
		checked = url
		return nil
	}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != "DONE" || result.SessionID != "sess-1" || result.Response == nil || result.Response.StatusCode != 201 {
		t.Fatalf("result=%+v", result)
	}
	if result.Response.Headers["Content-Type"] != "application/json" || result.Response.Body != `{"ok":true}` {
		t.Fatalf("response=%+v", result.Response)
	}
	if checked != "http://example.com/api/v2/users?id=9&role=admin" {
		t.Fatalf("checked=%q", checked)
	}
	raw, _ := fake.rawRequest.Load().(string)
	if !strings.HasPrefix(raw, "POST /api/v2/users?id=9&role=admin HTTP/1.1\r\n") {
		t.Fatalf("raw=%q", raw)
	}
	if strings.Contains(raw, "Content-Length: 999") || !strings.Contains(raw, "Content-Length: 7") {
		t.Fatalf("framing headers not recomputed: %q", raw)
	}
	if !strings.Contains(raw, "Cookie: a=2; b=3") || !strings.Contains(raw, "X-Test: 1") {
		t.Fatalf("modifications missing: %q", raw)
	}
}

func TestRepeatRequestRefusesRestrictedDestinationBeforeDispatch(t *testing.T) {
	fake, server := newParityCaido(t)
	defer server.Close()
	client, _ := New(Config{URL: server.URL})
	_, err := client.RepeatRequest(context.Background(), "r1", Modifications{URL: "https://agency.gov/admin"}, func(url string) error {
		return errTestBanned
	}, 0)
	if err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("err=%v", err)
	}
	if fake.startCalls.Load() != 0 {
		t.Fatal("replay dispatched despite a banned destination")
	}
}

func TestRepeatRequestHonestTaskErrorAndTimeout(t *testing.T) {
	fake, server := newParityCaido(t)
	defer server.Close()
	fake.entryMode = "error"
	client, _ := New(Config{URL: server.URL})
	result, err := client.RepeatRequest(context.Background(), "r1", Modifications{}, nil, time.Second)
	if err != nil || result.Status != "ERROR" || !strings.Contains(result.Error, "refused connection") {
		t.Fatalf("result=%+v err=%v", result, err)
	}

	fake.entryMode = "pending"
	client, _ = New(Config{URL: server.URL, ReplayTimeout: 30 * time.Millisecond, ReplayPoll: 5 * time.Millisecond})
	result, err = client.RepeatRequest(context.Background(), "r1", Modifications{}, nil, 30*time.Millisecond)
	if err != nil || result.Status != "ERROR" || !strings.Contains(result.Error, "did not complete") {
		t.Fatalf("timeout result=%+v err=%v", result, err)
	}

	// A canceled context is a real error, not a fake response.
	fake.entryMode = "pending"
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := client.RepeatRequest(ctx, "r1", Modifications{}, nil, time.Second); err == nil {
		t.Fatal("canceled replay reported success")
	}
}

type testError string

func (e testError) Error() string { return string(e) }

const errTestBanned = testError("target is restricted")

func TestScopeRulesCRUDAndErrors(t *testing.T) {
	fake, server := newParityCaido(t)
	defer server.Close()
	client, _ := New(Config{URL: server.URL})
	ctx := context.Background()

	payload, err := client.ScopeRules(ctx, "create", []string{"*.example.com"}, nil, "", "app")
	if err != nil {
		t.Fatal(err)
	}
	scope, ok := payload["scope"].(Scope)
	if !ok || scope.ID != "scope-1" || len(scope.Allowlist) != 1 {
		t.Fatalf("payload=%+v", payload)
	}
	input, _ := fake.lastScope.Load().(map[string]any)
	if denylist, ok := input["denylist"].([]any); !ok || len(denylist) != 0 {
		t.Fatalf("empty denylist was not sent as []: %+v", input)
	}

	payload, err = client.ScopeRules(ctx, "list", nil, nil, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if scopes, _ := payload["scopes"].([]Scope); len(scopes) != 2 || scopes[1].Denylist[0] != "*.png" {
		t.Fatalf("scopes=%+v", payload)
	}
	payload, err = client.ScopeRules(ctx, "get", nil, nil, "scope-1", "")
	if err != nil || payload["scope"].(Scope).Name != "app" {
		t.Fatalf("get=%+v err=%v", payload, err)
	}
	payload, err = client.ScopeRules(ctx, "update", nil, []string{"*.png"}, "scope-1", "app2")
	if err != nil || payload["scope"].(Scope).Name != "app2" {
		t.Fatalf("update=%+v err=%v", payload, err)
	}
	payload, err = client.ScopeRules(ctx, "delete", nil, nil, "scope-1", "")
	if err != nil || payload["deleted"] != "scope-1" {
		t.Fatalf("delete=%+v err=%v", payload, err)
	}
	if _, err := client.ScopeRules(ctx, "create", nil, nil, "", "broken["); err == nil || !strings.Contains(err.Error(), "InvalidGlobTerms") || !strings.Contains(err.Error(), "broken[") {
		t.Fatalf("glob error=%v", err)
	}
	if _, err := client.ScopeRules(ctx, "frobnicate", nil, nil, "", ""); err == nil {
		t.Fatal("unknown action accepted")
	}
	if _, err := client.ScopeRules(ctx, "get", nil, nil, "", ""); err == nil {
		t.Fatal("get without scope id accepted")
	}
}

func TestSitemapRootsSubtreeAndEntry(t *testing.T) {
	fake, server := newParityCaido(t)
	defer server.Close()
	client, _ := New(Config{URL: server.URL})
	ctx := context.Background()

	page, err := client.ListSitemap(ctx, "scope-1", "", "", 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Entries) != 3 || !page.Entries[0].HasDescendants || page.Entries[0].Metadata["is_tls"] != true || page.TotalCount != 3 || page.HasMore {
		t.Fatalf("page=%+v", page)
	}
	if page.Entries[1].Request == nil || page.Entries[1].Request.StatusCode != 200 {
		t.Fatalf("root request summary missing: %+v", page.Entries[1])
	}
	vars, _ := fake.lastSitemap.Load().(map[string]any)
	if vars["scopeId"] != "scope-1" {
		t.Fatalf("scope var=%+v", vars)
	}

	paged, err := client.ListSitemap(ctx, "", "", "", 2, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(paged.Entries) != 1 || paged.HasMore || paged.TotalPages != 2 || paged.Entries[0].ID != "e3" {
		t.Fatalf("paged=%+v", paged)
	}

	descendants, err := client.ListSitemap(ctx, "", "e1", "all", 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(descendants.Entries) != 1 || descendants.Entries[0].Request.StatusCode != 403 {
		t.Fatalf("descendants=%+v", descendants)
	}
	vars, _ = fake.lastSitemap.Load().(map[string]any)
	if vars["depth"] != "ALL" || vars["parentId"] != "e1" {
		t.Fatalf("descendant vars=%+v", vars)
	}

	entry, err := client.ViewSitemapEntry(ctx, "e1")
	if err != nil {
		t.Fatal(err)
	}
	if entry.Metadata["port"] != 8080 || entry.Request == nil || entry.Request.Length != 12 {
		t.Fatalf("entry=%+v", entry)
	}
	if entry.Related == nil || len(entry.Related.Requests) != 2 || entry.Related.TotalCount != 7 {
		t.Fatalf("related=%+v", entry.Related)
	}
	if _, err := client.ViewSitemapEntry(ctx, ""); err == nil {
		t.Fatal("empty entry id accepted")
	}
}

func TestRawRequestHelpers(t *testing.T) {
	req, err := ParseRawRequest("GET /a?b=1 HTTP/1.1\r\nHost: h.test\r\nX: y\r\n\r\nbody")
	if err != nil || req.Method != "GET" || req.Path != "/a?b=1" || req.Headers["X"] != "y" || req.Body != "body" {
		t.Fatalf("req=%+v err=%v", req, err)
	}
	if _, err := ParseRawRequest("nonsense"); err == nil {
		t.Fatal("malformed request accepted")
	}
	conn, raw, err := BuildRawRequest("post", "https://h.test:8443/x", map[string]string{"Transfer-Encoding": "chunked", "Content-Length": "1"}, "abc")
	if err != nil {
		t.Fatal(err)
	}
	if conn.Host != "h.test" || conn.Port != 8443 || !conn.IsTLS {
		t.Fatalf("conn=%+v", conn)
	}
	text := string(raw)
	if !strings.HasPrefix(text, "POST /x HTTP/1.1\r\n") || strings.Contains(text, "Transfer-Encoding") || strings.Contains(text, "Content-Length: 1\r\n") || !strings.Contains(text, "Content-Length: 3\r\n") {
		t.Fatalf("raw=%q", text)
	}
	if _, _, err := BuildRawRequest("GET", "ftp://h/x", nil, ""); err == nil {
		t.Fatal("non-http replay URL accepted")
	}
	if resp := ParseRawResponse([]byte("HTTP/1.1 500 Oops\r\nA: b\r\n\r\nboom")); resp == nil || resp.StatusCode != 500 || resp.Body != "boom" || resp.Headers["A"] != "b" {
		t.Fatalf("resp=%+v", resp)
	}
	if resp := ParseRawResponse([]byte("garbage")); resp != nil {
		t.Fatalf("garbage parsed: %+v", resp)
	}
	long := "HTTP/1.1 200 OK\r\n\r\n" + strings.Repeat("x", 9000)
	if resp := ParseRawResponse([]byte(long)); resp == nil || !resp.BodyTruncated || len(resp.Body) != 8192 {
		t.Fatalf("truncation missing: %+v", resp)
	}
}

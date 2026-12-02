package caido

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func fakeCaido(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/graphql" {
			http.NotFound(w, r)
			return
		}
		var req struct {
			Query     string         `json:"query"`
			Variables map[string]any `json:"variables"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("decode: %v", err)
		}
		if strings.Contains(req.Query, "loginAsGuest") {
			_, _ = w.Write([]byte(`{"data":{"loginAsGuest":{"token":{"accessToken":"guest-token"}}}}`))
			return
		}
		if r.Header.Get("Authorization") != "Bearer guest-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch {
		case strings.Contains(req.Query, "currentProject"):
			_, _ = w.Write([]byte(`{"data":{"currentProject":{"project":{"id":"p1"}}}}`))
		case strings.Contains(req.Query, "requests("):
			if req.Variables["filter"].(map[string]any)["code"] != "resp.code.eq:200" {
				t.Errorf("filter=%v", req.Variables["filter"])
			}
			_, _ = w.Write([]byte(`{"data":{"requests":{"edges":[{"cursor":"c1","node":{"id":"r1","host":"example.com","port":443,"method":"GET","path":"/","isTls":true,"createdAt":"2026-01-01T00:00:00Z","response":{"id":"s1","statusCode":200,"length":12}}}],"pageInfo":{"hasNextPage":false,"hasPreviousPage":false,"startCursor":"c1","endCursor":"c1"}}}}`))
		case strings.Contains(req.Query, "request(id:"):
			_, _ = w.Write([]byte(`{"data":{"request":{"id":"r1","raw":"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n","response":{"id":"s1","raw":"HTTP/1.1 200 OK\r\n\r\nhello"}}}}`))
		default:
			t.Errorf("unexpected query: %s", req.Query)
			http.Error(w, "bad query", http.StatusBadRequest)
		}
	}))
}

func TestClientLoginListViewAndErrors(t *testing.T) {
	server := fakeCaido(t)
	defer server.Close()
	client, err := New(Config{URL: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Status(context.Background()); err != nil {
		t.Fatal(err)
	}
	page, err := client.ListRequests(context.Background(), "resp.code.eq:200", 50, "", "status_code", "desc", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Entries) != 1 || page.Entries[0].ID != "r1" || page.Entries[0].Response == nil || page.Entries[0].Response.StatusCode != 200 {
		t.Fatalf("page=%+v", page)
	}
	raw, err := client.ViewRequest(context.Background(), "r1", "response")
	if err != nil || raw != "HTTP/1.1 200 OK\r\n\r\nhello" {
		t.Fatalf("raw=%q err=%v", raw, err)
	}
	if _, err := client.ViewRequest(context.Background(), "r1", "cookies"); err == nil {
		t.Fatal("bad part accepted")
	}
}

func TestClientHonestUnavailableAndGraphQLError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"data":{"loginAsGuest":{"token":{"accessToken":"t"}}}}`))
	}))
	url := server.URL
	server.Close()
	client, _ := New(Config{URL: url})
	if _, err := client.Status(context.Background()); err == nil || !strings.Contains(err.Error(), "unreachable") {
		t.Fatalf("unreachable error=%v", err)
	}

	errorServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "graphql") {
			_, _ = w.Write([]byte(`{"errors":[{"message":"HTTPQL parse error"}]}`))
		}
	}))
	defer errorServer.Close()
	client, _ = New(Config{URL: errorServer.URL, Token: "x"})
	if _, err := client.ListRequests(context.Background(), "bad", 10, "", "", "", ""); err == nil || !strings.Contains(err.Error(), "HTTPQL") {
		t.Fatalf("graphql error=%v", err)
	}
}

func TestPageTextAndSearchHits(t *testing.T) {
	content := "one\ntwo three\nfour"
	page := PageText(content, 2, 1)
	if page["content"] != "two three" || page["has_more"] != true {
		t.Fatalf("page=%+v", page)
	}
	hits, err := SearchHits(content, "t.o", 5)
	if err != nil || len(hits) != 1 || hits[0]["match"] != "two" {
		t.Fatalf("hits=%+v err=%v", hits, err)
	}
}

func TestListRequestsOmitsEmptyCursor(t *testing.T) {
	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req struct {
			Variables map[string]any `json:"variables"`
		}
		_ = json.Unmarshal(body, &req)
		got = req.Variables
		_, _ = w.Write([]byte(`{"data":{"requests":{"edges":[],"pageInfo":{"hasNextPage":false,"endCursor":"","startCursor":""}}}}`))
	}))
	defer srv.Close()
	c, err0 := New(Config{URL: srv.URL, Token: "test-token"})
	if err0 != nil {
		t.Fatal(err0)
	}
	if _, err := c.ListRequests(context.Background(), "", 10, "", "", "", ""); err != nil {
		t.Fatal(err)
	}
	if _, present := got["after"]; present {
		t.Fatalf("empty after must be absent from variables, got %v", got["after"])
	}
}

// liveCaido is a fake that mirrors the real Caido 0.5x behavior that broke the
// proxy tools in production: a guest login
// selects no project, every project-scoped query then answers the generic
// "Operation error", Timestamp fields serialize as epoch milliseconds, Blob
// fields (raw) serialize as base64, and the startReplayTask error union has
// no "code" field.
type liveCaido struct {
	mu       sync.Mutex
	selected bool
	created  bool
}

func newLiveCaido(t *testing.T) (*liveCaido, *httptest.Server) {
	t.Helper()
	fake := &liveCaido{}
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
		write := func(s string) { _, _ = w.Write([]byte(s)) }
		if strings.Contains(req.Query, "loginAsGuest") {
			write(`{"data":{"loginAsGuest":{"token":{"accessToken":"guest"}}}}`)
			return
		}
		if r.Header.Get("Authorization") != "Bearer guest" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch {
		case strings.Contains(req.Query, "currentProject"):
			fake.mu.Lock()
			selected := fake.selected
			fake.mu.Unlock()
			if selected {
				write(`{"data":{"currentProject":{"project":{"id":"p-1"}}}}`)
			} else {
				write(`{"data":{"currentProject":null}}`)
			}
		case strings.Contains(req.Query, "projects {"):
			fake.mu.Lock()
			created := fake.created
			fake.mu.Unlock()
			if created {
				write(`{"data":{"projects":[{"id":"p-1"}]}}`)
			} else {
				write(`{"data":{"projects":[]}}`)
			}
		case strings.Contains(req.Query, "createProject"):
			input, _ := req.Variables["input"].(map[string]any)
			if input["temporary"] != true {
				// Live Caido: guests may only create temporary projects.
				write(`{"data":{"createProject":{"project":null,"error":{"__typename":"PermissionDeniedUserError"}}}}`)
				return
			}
			fake.mu.Lock()
			fake.created = true
			fake.mu.Unlock()
			write(`{"data":{"createProject":{"project":{"id":"p-1"},"error":null}}}`)
		case strings.Contains(req.Query, "selectProject"):
			fake.mu.Lock()
			fake.selected = true
			fake.mu.Unlock()
			write(`{"data":{"selectProject":{"error":null}}}`)
		case strings.Contains(req.Query, "requests("):
			if !fake.projectReady(t) {
				write(`{"data":null,"errors":[{"message":"Operation error"}]}`)
				return
			}
			write(`{"data":{"requests":{"edges":[{"cursor":"c1","node":{"id":"2","host":"example.com","port":80,"method":"GET","path":"/","query":"","isTls":false,"createdAt":1793593084469,"response":{"id":"2","statusCode":200,"roundtripTime":204,"length":1256}}}],"pageInfo":{"hasNextPage":false,"hasPreviousPage":false,"startCursor":"c1","endCursor":"c1"}}}}`)
		case strings.Contains(req.Query, "request(id:"):
			if !fake.projectReady(t) {
				write(`{"data":null,"errors":[{"message":"Operation error"}]}`)
				return
			}
			raw := base64.StdEncoding.EncodeToString([]byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"))
			resp := base64.StdEncoding.EncodeToString([]byte("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\nhello"))
			write(`{"data":{"request":{"id":"2","host":"example.com","port":80,"isTls":false,"path":"/","raw":"` + raw + `","response":{"id":"2","raw":"` + resp + `"}}}}`)
		case strings.Contains(req.Query, "createReplaySession"):
			write(`{"data":{"createReplaySession":{"session":{"id":"sess-1"}}}}`)
		case strings.Contains(req.Query, "startReplayTask"):
			// Live Caido rejects the old "error{__typename code}" selection:
			// the error union has no "code" field.
			if strings.Contains(req.Query, "error{__typename code}") {
				write(`{"errors":[{"message":"Unknown field \"code\" on type \"StartReplayTaskError\"."}]}`)
				return
			}
			write(`{"data":{"startReplayTask":{"error":null,"task":{"id":"task-1","replayEntry":{"id":"entry-1"}}}}}`)
		case strings.Contains(req.Query, "replayEntry"):
			raw := base64.StdEncoding.EncodeToString([]byte("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\nreplayed"))
			write(`{"data":{"replayEntry":{"id":"entry-1","error":"","request":{"id":"3","response":{"id":"4","statusCode":200,"length":8,"raw":"` + raw + `"}}}}}`)
		default:
			t.Errorf("unexpected query: %s", req.Query)
			http.Error(w, "bad query", http.StatusBadRequest)
		}
	}))
	return fake, server
}

func (f *liveCaido) projectReady(t *testing.T) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.selected {
		t.Log("project-scoped query reached a projectless session")
	}
	return f.selected
}

// TestGuestSessionBootstrapsProjectAndDecodesScalars reproduces the production
// failure ("Caido GraphQL error: Operation error" on list/view/repeat): the
// guest session had no project, and the wire shapes (Timestamp ms, base64
// Blob, code-less error union) did not survive decoding. Against the live
// shapes the fixed client bootstraps a temporary project itself and every
// proxy tool succeeds. Reverting any part of the fix fails this test with the
// original error or a decode failure.
func TestGuestSessionBootstrapsProjectAndDecodesScalars(t *testing.T) {
	_, server := newLiveCaido(t)
	defer server.Close()
	client, err := New(Config{URL: server.URL, ReplayTimeout: 2 * time.Second, ReplayPoll: 2 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	page, err := client.ListRequests(ctx, "", 10, "", "", "", "")
	if err != nil {
		t.Fatalf("list against a projectless guest instance failed (the production bug): %v", err)
	}
	if len(page.Entries) != 1 || page.Entries[0].CreatedAt != "2026-11-02T04:18:04Z" {
		t.Fatalf("createdAt not decoded from epoch ms: %+v", page.Entries)
	}

	raw, err := client.ViewRequest(ctx, "2", "response")
	if err != nil || raw != "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\nhello" {
		t.Fatalf("raw=%q err=%v (Blob base64 not decoded)", raw, err)
	}
	if raw, err := client.ViewRequest(ctx, "2", "request"); err != nil || raw != "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n" {
		t.Fatalf("request raw=%q err=%v", raw, err)
	}

	result, err := client.RepeatRequest(ctx, "2", Modifications{}, nil, time.Second)
	if err != nil {
		t.Fatalf("repeat failed: %v", err)
	}
	if result.Status != "DONE" || result.Response == nil || result.Response.Body != "replayed" || result.Response.Headers["Content-Type"] != "text/html" {
		t.Fatalf("replay result=%+v (base64 response not decoded)", result)
	}
}

func TestHostAllowlistHint(t *testing.T) {
	for url, want := range map[string]bool{
		"http://host.docker.internal:8080": true,
		"http://127.0.0.1:48080":           false,
		"http://localhost:8080":            false,
		"http://[::1]:8080":                false,
		"::bad":                            false,
	} {
		got := HostAllowlistHint(url)
		if (got != "") != want {
			t.Errorf("%s: got %q, want hint=%v", url, got, want)
		}
	}
	if got := HostAllowlistHint("http://host.docker.internal:8080"); !strings.Contains(got, "--ui-domain host.docker.internal") {
		t.Errorf("hint must name the flag: %q", got)
	}
}

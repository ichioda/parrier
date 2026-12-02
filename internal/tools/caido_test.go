package tools

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCaidoToolsUnavailableAndFakeServer(t *testing.T) {
	if tools, err := newCaidoTools(CaidoConfig{}); err != nil || len(tools) != 0 {
		t.Fatalf("unconfigured tools=%v err=%v", tools, err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Query string `json:"query"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if strings.Contains(req.Query, "loginAsGuest") {
			_, _ = w.Write([]byte(`{"data":{"loginAsGuest":{"token":{"accessToken":"t"}}}}`))
			return
		}
		if r.Header.Get("Authorization") != "Bearer t" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if strings.Contains(req.Query, "requests(") {
			_, _ = w.Write([]byte(`{"data":{"requests":{"edges":[{"cursor":"c","node":{"id":"r1","method":"GET","path":"/","response":{"statusCode":200}}}],"pageInfo":{"hasNextPage":false}}}}`))
			return
		}
		_, _ = w.Write([]byte(`{"data":{"request":{"id":"r1","raw":"GET / HTTP/1.1"}}}`))
	}))
	defer server.Close()
	tools, err := newCaidoTools(CaidoConfig{URL: server.URL, BoundDir: t.TempDir()})
	if err != nil || len(tools) != 7 {
		t.Fatalf("tools=%v err=%v", tools, err)
	}
	var listTool, viewTool = -1, -1
	for i, candidate := range tools {
		info, err := candidate.Info(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		switch info.Name {
		case "proxy_list_requests":
			listTool = i
		case "proxy_view_request":
			viewTool = i
		}
	}
	if listTool < 0 || viewTool < 0 {
		t.Fatalf("proxy tools missing")
	}
	out, err := tools[listTool].InvokableRun(context.Background(), `{"filter":"resp.code.eq:200"}`)
	if err != nil || !strings.Contains(out, `"id":"r1"`) {
		t.Fatalf("list out=%q err=%v", out, err)
	}
	out, err = tools[viewTool].InvokableRun(context.Background(), `{"id":"r1","search_pattern":"GET"}`)
	if err != nil || !strings.Contains(out, `"match":"GET"`) {
		t.Fatalf("view out=%q err=%v", out, err)
	}
}

func TestCaidoParityToolsReplayScopeSitemapAndBans(t *testing.T) {
	var started int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Query     string         `json:"query"`
			Variables map[string]any `json:"variables"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		switch {
		case strings.Contains(req.Query, "loginAsGuest"):
			_, _ = w.Write([]byte(`{"data":{"loginAsGuest":{"token":{"accessToken":"t"}}}}`))
		case strings.Contains(req.Query, "request(id:"):
			_, _ = w.Write([]byte(`{"data":{"request":{"id":"r1","host":"example.com","port":80,"isTls":false,"path":"/","raw":"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"}}}`))
		case strings.Contains(req.Query, "createReplaySession"):
			_, _ = w.Write([]byte(`{"data":{"createReplaySession":{"session":{"id":"sess"}}}}`))
		case strings.Contains(req.Query, "startReplayTask"):
			started++
			_, _ = w.Write([]byte(`{"data":{"startReplayTask":{"error":null,"task":{"id":"t","replayEntry":{"id":"e"}}}}}`))
		case strings.Contains(req.Query, "replayEntry"):
			_, _ = w.Write([]byte(`{"data":{"replayEntry":{"id":"e","error":"","request":{"id":"r","response":{"id":"x","statusCode":200,"raw":"HTTP/1.1 200 OK\r\n\r\nhi"}}}}}`))
		case strings.Contains(req.Query, "scopes {"):
			_, _ = w.Write([]byte(`{"data":{"scopes":[{"id":"s1","name":"n","allowlist":[],"denylist":[]}]}}`))
		case strings.Contains(req.Query, "sitemapRootEntries"):
			_, _ = w.Write([]byte(`{"data":{"sitemapRootEntries":{"edges":[{"node":{"id":"e1","kind":"DOMAIN","label":"example.com","hasDescendants":true}}],"count":{"value":1}}}}`))
		case strings.Contains(req.Query, "sitemapEntry("):
			_, _ = w.Write([]byte(`{"data":{"sitemapEntry":{"id":"e1","kind":"DOMAIN","label":"example.com","hasDescendants":false,"requests":{"edges":[],"count":{"value":0}}}}}`))
		default:
			http.Error(w, "bad query", http.StatusBadRequest)
		}
	}))
	defer server.Close()
	ban := func(url string) error {
		if strings.Contains(url, "agency.gov") {
			return errBannedTarget
		}
		return nil
	}
	toolset, err := newCaidoTools(CaidoConfig{URL: server.URL, BoundDir: t.TempDir(), Check: ban})
	if err != nil {
		t.Fatal(err)
	}
	if len(toolset) != 7 {
		t.Fatalf("tool count=%d", len(toolset))
	}
	byName := map[string]int{}
	for i, candidate := range toolset {
		info, err := candidate.Info(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		byName[info.Name] = i
	}
	for _, name := range []string{"proxy_status", "proxy_list_requests", "proxy_view_request", "proxy_repeat_request", "proxy_scope_rules", "proxy_list_sitemap", "proxy_view_sitemap_entry"} {
		if _, ok := byName[name]; !ok {
			t.Fatalf("missing tool %s (%v)", name, byName)
		}
	}
	out, err := toolset[byName["proxy_repeat_request"]].InvokableRun(context.Background(), `{"request_id":"r1","modifications":{"headers":{"X-A":"1"}}}`)
	if err != nil || !strings.Contains(out, `"status":"DONE"`) || !strings.Contains(out, `"status_code":200`) {
		t.Fatalf("repeat out=%q err=%v", out, err)
	}
	out, err = toolset[byName["proxy_repeat_request"]].InvokableRun(context.Background(), `{"request_id":"r1","modifications":{"url":"https://agency.gov/x"}}`)
	if err == nil || !strings.Contains(err.Error(), "restricted") {
		t.Fatalf("banned replay err=%v", err)
	}
	if started != 1 {
		t.Fatalf("banned replay reached Caido: started=%d", started)
	}
	out, err = toolset[byName["proxy_scope_rules"]].InvokableRun(context.Background(), `{"action":"list"}`)
	if err != nil || !strings.Contains(out, `"success":true`) || !strings.Contains(out, `"id":"s1"`) {
		t.Fatalf("scope out=%q err=%v", out, err)
	}
	out, err = toolset[byName["proxy_list_sitemap"]].InvokableRun(context.Background(), `{"page":1}`)
	if err != nil || !strings.Contains(out, `"entry"`) && !strings.Contains(out, `"id":"e1"`) {
		t.Fatalf("sitemap out=%q err=%v", out, err)
	}
	out, err = toolset[byName["proxy_view_sitemap_entry"]].InvokableRun(context.Background(), `{"entry_id":"e1"}`)
	if err != nil || !strings.Contains(out, `"total_count":0`) {
		t.Fatalf("sitemap entry out=%q err=%v", out, err)
	}
}

type bannedTargetError struct{}

func (bannedTargetError) Error() string { return "target is restricted" }

var errBannedTarget = bannedTargetError{}

package tools

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"parrier/internal/policy"
)

func bannedSearchChecker(t *testing.T) *policy.Checker {
	t.Helper()
	rules, err := policy.LoadRules(func(key string) string {
		if key == "PARRIER_TARGET_BANS" {
			return `{"domains":["agency.test"]}`
		}
		return ""
	})
	if err != nil {
		t.Fatal(err)
	}
	return policy.NewChecker(rules)
}

func TestWebSearchConfiguredBraveBoundsAndBans(t *testing.T) {
	var gotQuery, gotCount, gotAuth string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotQuery = r.URL.Query().Get("q")
		gotCount = r.URL.Query().Get("count")
		gotAuth = r.Header.Get("X-Subscription-Token")
		if r.URL.Path != "/res/v1/web/search" {
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		_, _ = w.Write([]byte(`{"web":{"results":[
			{"title":"Allowed one","url":"https://docs.example.com/a","description":"  a   useful\n snippet "},
			{"title":"Banned","url":"https://agency.test/internal","description":"should be filtered"},
			{"title":"Allowed two","url":"https://blog.example.org/b","description":"` + strings.Repeat("x", 700) + `"},
			{"title":"Duplicate","url":"https://docs.example.com/a","description":"dup"},
			{"title":"Bad scheme","url":"javascript:alert(1)","description":"nope"}
		]}}`))
	}))
	defer server.Close()

	tool, err := newWebSearchTool(SearchConfig{
		Provider: "brave", APIKey: "brave-key", BaseURL: server.URL + "/res/v1/web/search",
		MaxResults: 5, Checker: bannedSearchChecker(t), BoundDir: t.TempDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	out, err := tool.InvokableRun(context.Background(), `{"query":"infra docs","count":4}`)
	if err != nil {
		t.Fatal(err)
	}
	if gotQuery != "infra docs" || gotCount != "4" || gotAuth != "brave-key" {
		t.Fatalf("request query=%q count=%q auth=%q", gotQuery, gotCount, gotAuth)
	}
	var payload struct {
		Success        bool           `json:"success"`
		Provider       string         `json:"provider"`
		Results        []searchResult `json:"results"`
		ExcludedBanned int            `json:"excluded_banned"`
	}
	if err := json.Unmarshal([]byte(out), &payload); err != nil {
		t.Fatalf("payload=%s err=%v", out, err)
	}
	if !payload.Success || payload.Provider != "brave" || len(payload.Results) != 2 || payload.ExcludedBanned != 1 {
		t.Fatalf("payload=%+v", payload)
	}
	if payload.Results[0].URL != "https://docs.example.com/a" || strings.Contains(payload.Results[0].Description, "\n") || !strings.Contains(payload.Results[0].Description, "a useful snippet") {
		t.Fatalf("first result=%+v", payload.Results[0])
	}
	if len([]rune(payload.Results[1].Description)) > maxSearchDescChars+1 {
		t.Fatalf("description not clipped: %d", len(payload.Results[1].Description))
	}
	if strings.Contains(out, "agency.test") {
		t.Fatalf("banned result leaked: %s", out)
	}
}

func TestWebSearchHonestUnconfiguredAndErrors(t *testing.T) {
	tool, err := newWebSearchTool(SearchConfig{Provider: "brave"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tool.InvokableRun(context.Background(), `{"query":"x"}`); err == nil || !strings.Contains(err.Error(), "PARRIER_SEARCH_API_KEY") {
		t.Fatalf("unconfigured error=%v", err)
	}
	if _, err := tool.InvokableRun(context.Background(), `{"query":""}`); err == nil || !strings.Contains(err.Error(), "query is required") {
		t.Fatalf("empty query error=%v", err)
	}

	unsupported, err := newWebSearchTool(SearchConfig{Provider: "exa", APIKey: "k"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := unsupported.InvokableRun(context.Background(), `{"query":"x"}`); err == nil || !strings.Contains(err.Error(), "unsupported") {
		t.Fatalf("unsupported provider error=%v", err)
	}

	failing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "subscription invalid", http.StatusUnauthorized)
	}))
	defer failing.Close()
	tool, _ = newWebSearchTool(SearchConfig{Provider: "brave", APIKey: "k", BaseURL: failing.URL})
	if _, err := tool.InvokableRun(context.Background(), `{"query":"x"}`); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("http error=%v", err)
	}

	malformed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("not json"))
	}))
	defer malformed.Close()
	tool, _ = newWebSearchTool(SearchConfig{Provider: "brave", APIKey: "k", BaseURL: malformed.URL})
	if _, err := tool.InvokableRun(context.Background(), `{"query":"x"}`); err == nil || !strings.Contains(err.Error(), "malformed") {
		t.Fatalf("malformed error=%v", err)
	}

	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(300 * time.Millisecond)
		_, _ = w.Write([]byte(`{"web":{"results":[]}}`))
	}))
	defer slow.Close()
	tool, _ = newWebSearchTool(SearchConfig{Provider: "brave", APIKey: "k", BaseURL: slow.URL, Timeout: 40 * time.Millisecond})
	if _, err := tool.InvokableRun(context.Background(), `{"query":"x"}`); err == nil {
		t.Fatal("timed-out search reported success")
	}
}

func TestWebSearchDuckDuckGoKeylessDefault(t *testing.T) {
	var gotPath, gotQuery, gotUA string
	page := `<!DOCTYPE html><html><body><div class="serp__results">
<div class="result results_links results_links_deep web-result">
  <div class="links_main links_deep result__body">
    <h2 class="result__title"><a rel="nofollow" class="result__a" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fdocs.example.com%2Fa%3Fx%3D1&amp;rut=1">Allowed &amp; one</a></h2>
    <a class="result__snippet" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fdocs.example.com%2Fa">  a   useful
      snippet </a>
  </div>
</div>
<div class="result results_links results_links_deep web-result">
  <div class="links_main links_deep result__body">
    <h2 class="result__title"><a rel="nofollow" class="result__a" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fagency.test%2Finternal&amp;rut=2">Banned</a></h2>
    <a class="result__snippet" href="#">should be filtered</a>
  </div>
</div>
<div class="result results_links results_links_deep web-result">
  <div class="links_main links_deep result__body">
    <h2 class="result__title"><a rel="nofollow" class="result__a" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fblog.example.org%2Fb&amp;rut=3">Allowed two</a></h2>
    <a class="result__snippet" href="#">` + strings.Repeat("y", 700) + `</a>
  </div>
</div>
<div class="result results_links results_links_deep web-result">
  <div class="links_main links_deep result__body">
    <h2 class="result__title"><a rel="nofollow" class="result__a" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fdocs.example.com%2Fa%3Fx%3D1&amp;rut=4">Duplicate</a></h2>
    <a class="result__snippet" href="#">dup</a>
  </div>
</div>
</div></body></html>`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotQuery = r.URL.Query().Get("q")
		gotUA = r.Header.Get("User-Agent")
		_, _ = w.Write([]byte(page))
	}))
	defer server.Close()

	webTool, err := newWebSearchTool(SearchConfig{
		BaseURL: server.URL + "/html/", MaxResults: 5,
		Checker: bannedSearchChecker(t), BoundDir: t.TempDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	out, err := webTool.InvokableRun(context.Background(), `{"query":"infra docs","count":4}`)
	if err != nil {
		t.Fatal(err)
	}
	if gotPath != "/html/" || gotQuery != "infra docs" || gotUA == "" {
		t.Fatalf("request path=%q query=%q ua=%q", gotPath, gotQuery, gotUA)
	}
	var payload struct {
		Success        bool           `json:"success"`
		Provider       string         `json:"provider"`
		Results        []searchResult `json:"results"`
		ExcludedBanned int            `json:"excluded_banned"`
	}
	if err := json.Unmarshal([]byte(out), &payload); err != nil {
		t.Fatalf("payload=%s err=%v", out, err)
	}
	if !payload.Success || payload.Provider != "duckduckgo" || len(payload.Results) != 2 || payload.ExcludedBanned != 1 {
		t.Fatalf("payload=%+v", payload)
	}
	if payload.Results[0].URL != "https://docs.example.com/a?x=1" || payload.Results[0].Title != "Allowed & one" ||
		!strings.Contains(payload.Results[0].Description, "a useful snippet") || strings.Contains(payload.Results[0].Description, "\n") {
		t.Fatalf("first result=%+v", payload.Results[0])
	}
	if len([]rune(payload.Results[1].Description)) > maxSearchDescChars+1 {
		t.Fatalf("description not clipped: %d", len(payload.Results[1].Description))
	}
	if strings.Contains(out, "agency.test") {
		t.Fatalf("banned result leaked: %s", out)
	}
}

func TestWebSearchDuckDuckGoHonestErrors(t *testing.T) {
	captcha := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<html><body><div class="anomaly-modal__title">Unfortunately, bots use DuckDuckGo too.</div></body></html>`))
	}))
	defer captcha.Close()
	webTool, _ := newWebSearchTool(SearchConfig{BaseURL: captcha.URL})
	if _, err := webTool.InvokableRun(context.Background(), `{"query":"x"}`); err == nil || !strings.Contains(err.Error(), "CAPTCHA") {
		t.Fatalf("captcha error=%v", err)
	}

	limited := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "slow down", http.StatusTooManyRequests)
	}))
	defer limited.Close()
	webTool, _ = newWebSearchTool(SearchConfig{BaseURL: limited.URL})
	if _, err := webTool.InvokableRun(context.Background(), `{"query":"x"}`); err == nil || !strings.Contains(err.Error(), "429") {
		t.Fatalf("rate limit error=%v", err)
	}

	malformed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<html><body><p>nothing recognizable</p></body></html>`))
	}))
	defer malformed.Close()
	webTool, _ = newWebSearchTool(SearchConfig{BaseURL: malformed.URL})
	if _, err := webTool.InvokableRun(context.Background(), `{"query":"x"}`); err == nil || !strings.Contains(err.Error(), "malformed") {
		t.Fatalf("malformed error=%v", err)
	}

	empty := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<html><body><div class="no-results">No results.</div></body></html>`))
	}))
	defer empty.Close()
	webTool, _ = newWebSearchTool(SearchConfig{BaseURL: empty.URL})
	out, err := webTool.InvokableRun(context.Background(), `{"query":"x"}`)
	if err != nil {
		t.Fatalf("empty results error=%v", err)
	}
	if !strings.Contains(out, `"count":0`) {
		t.Fatalf("empty results payload=%s", out)
	}
}

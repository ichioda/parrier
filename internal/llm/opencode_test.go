package llm

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cloudwego/eino/schema"
)

// headerRecorder captures the routing headers of every request a fake
// provider receives.
type headerRecorder struct {
	mu       sync.Mutex
	sessions []string
	agents   []string
}

func (h *headerRecorder) record(r *http.Request) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.sessions = append(h.sessions, r.Header.Get(openCodeSessionHeader))
	h.agents = append(h.agents, r.Header.Get("User-Agent"))
}

func (h *headerRecorder) snapshot() ([]string, []string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.sessions...), append([]string(nil), h.agents...)
}

// rewriteTransport sends the request to the local test server while keeping
// the original URL, so the OpenCode host check sees the production host.
type rewriteTransport struct {
	host string
	base http.RoundTripper
}

func (t rewriteTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	clone := req.Clone(req.Context())
	clone.URL.Scheme = "http"
	clone.URL.Host = t.host
	base := t.base
	if base == nil {
		base = http.DefaultTransport
	}
	return base.RoundTrip(clone)
}

// fakeProvider is a local server answering chat completions and /models while
// recording what the transport layer added.
func fakeProvider(t *testing.T, rec *headerRecorder) (string, *http.Client) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.record(r)
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "/models") {
			_, _ = io.WriteString(w, `{"data":[{"id":"kimi-k3"}]}`)
			return
		}
		_, _ = io.WriteString(w, `{"id":"x","object":"chat.completion","created":1,"model":"m",`+
			`"choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}]}`)
	}))
	t.Cleanup(srv.Close)
	target := strings.TrimPrefix(srv.URL, "http://")
	return srv.URL, &http.Client{Timeout: 10 * time.Second, Transport: rewriteTransport{host: target}}
}

func TestOpenCodeHeadersAreHostScoped(t *testing.T) {
	if h := openCodeHeaders("https://api.deepseek.com/v1", "run-1", "parrier/1"); h != nil {
		t.Fatalf("non-OpenCode provider got headers: %v", h)
	}
	for _, base := range []string{
		"https://opencode.ai/zen/go/v1",
		"https://opencode.ai/zen/v1",
		"https://opencode.ai/inference/go",
	} {
		h := openCodeHeaders(base, "run-1", "parrier/1")
		if h[openCodeSessionHeader] != "run-1" || h["User-Agent"] != "parrier/1" {
			t.Fatalf("%s headers = %v", base, h)
		}
	}
}

func TestOpenCodeSessionPrefersExplicit(t *testing.T) {
	if got := openCodeSession("operator-pinned", "run-name"); got != "operator-pinned" {
		t.Fatalf("explicit override ignored: %s", got)
	}
	if got := openCodeSession("", "run-name"); got != "run-name" {
		t.Fatalf("fallback = %q, want the run name", got)
	}
	if got := openCodeSession("", ""); got != "" {
		t.Fatalf("empty session = %q", got)
	}
}

// TestChatRequestsCarryOpenCodeSession: every completion request to the
// OpenCode host carries the same stable session id and the client user agent.
func TestChatRequestsCarryOpenCodeSession(t *testing.T) {
	rec := &headerRecorder{}
	_, client := fakeProvider(t, rec)
	client.Transport = providerTransport(client.Transport, "https://opencode.ai/zen/go/v1",
		openCodeSession("run-abc", "model"), "parrier/9.9.9", nil)

	resolved := Resolved{
		Provider: "opencode-go", Model: "kimi-k3",
		BaseURL: "https://opencode.ai/zen/go/v1", Protocol: ProtocolOpenAI,
		APIKey: "key", Timeout: 10 * time.Second,
	}
	m, err := openaiModelForTest(resolved, client)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if _, err := m.Generate(context.Background(), []*schema.Message{schema.UserMessage("hi")}); err != nil {
			t.Fatalf("generate %d: %v", i, err)
		}
	}
	sessions, agents := rec.snapshot()
	if len(sessions) != 2 {
		t.Fatalf("requests=%d, want 2", len(sessions))
	}
	for i, s := range sessions {
		if s != "run-abc" {
			t.Fatalf("request %d session=%q, want run-abc", i, s)
		}
	}
	if agents[0] != "parrier/9.9.9" {
		t.Fatalf("user agent=%q", agents[0])
	}
}

// TestChatRequestsOmitSessionOnOtherProviders: the same transport against a
// non-OpenCode base sends no session header at all.
func TestChatRequestsOmitSessionOnOtherProviders(t *testing.T) {
	rec := &headerRecorder{}
	_, client := fakeProvider(t, rec)
	client.Transport = providerTransport(client.Transport, "https://api.deepseek.com/v1",
		openCodeSession("run-abc", "model"), "parrier/9.9.9", nil)

	resolved := Resolved{
		Provider: "deepseek", Model: "deepseek-chat",
		BaseURL: "https://api.deepseek.com/v1", Protocol: ProtocolOpenAI,
		APIKey: "key", Timeout: 10 * time.Second,
	}
	m, err := openaiModelForTest(resolved, client)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Generate(context.Background(), []*schema.Message{schema.UserMessage("hi")}); err != nil {
		t.Fatal(err)
	}
	sessions, _ := rec.snapshot()
	if len(sessions) != 1 || sessions[0] != "" {
		t.Fatalf("non-OpenCode provider got a session header: %v", sessions)
	}
}

// TestOperatorHeaderWins covers the layering contract: the OpenCode transport
// sits under the operator's explicit headers, so an explicit
// x-opencode-session survives and the injected user agent still goes out.
func TestOperatorHeaderWins(t *testing.T) {
	rec := &headerRecorder{}
	_, client := fakeProvider(t, rec)
	extra := map[string]string{openCodeSessionHeader: "operator-pinned", "X-Extra": "1"}
	client.Transport = providerTransport(client.Transport, "https://opencode.ai/zen/go/v1",
		"run-abc", "parrier/1", extra)

	req, err := http.NewRequest(http.MethodGet, "https://opencode.ai/zen/go/v1/models", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if rec.sessions[0] != "operator-pinned" {
		t.Fatalf("operator session overwritten: %q", rec.sessions[0])
	}
	if rec.agents[0] != "parrier/1" {
		t.Fatalf("injected UA missing: %q", rec.agents[0])
	}
}

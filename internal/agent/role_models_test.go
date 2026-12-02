package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/cloudwego/eino/schema"

	"parrier/internal/config"
	"parrier/internal/events"
	"parrier/internal/llm"
)

func TestRoleModelConfiguredForEveryRole(t *testing.T) {
	assignments := config.RoleModels{
		"recon":    {Model: "recon-x"},
		"exploit":  {Model: "exploit-x"},
		"validate": {Model: "validate-x"},
		"report":   {Model: "report-x"},
		"cleanup":  {Model: "cleanup-x"},
		"reviewer": {Model: "reviewer-x"},
	}
	settings := config.Settings{Model: "lead-x", WorkerModel: "worker-x", RoleModels: assignments}
	for role, want := range assignments {
		if got := configuredWorkerModelFor(settings, role); got != want.Model {
			t.Fatalf("%s model=%q want %q", role, got, want.Model)
		}
	}
	// A role with no override still follows the worker/lead fallback chain.
	if got := configuredWorkerModelFor(settings, "other"); got != "worker-x" {
		t.Fatalf("worker fallback=%q", got)
	}
}

func TestRoleModelUsesIndependentProviderProtocol(t *testing.T) {
	type seenRequest struct{ model, auth, anthropicKey string }
	seen := map[string]seenRequest{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		model, _ := body["model"].(string)
		seen[r.URL.Path] = seenRequest{model: model, auth: r.Header.Get("Authorization"), anthropicKey: r.Header.Get("x-api-key")}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/messages":
			_, _ = w.Write([]byte(`{"id":"msg_1","type":"message","role":"assistant","model":"recon-x","content":[{"type":"text","text":"ok"}],"stop_reason":"end_turn","usage":{"input_tokens":1,"output_tokens":1}}`))
		case "/chat/completions":
			_, _ = w.Write([]byte(`{"id":"chatcmpl-1","object":"chat.completion","created":1,"model":"exploit-x","choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}`))
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
		}
	}))
	defer server.Close()

	lead := &fakeModel{}
	settings := config.Settings{
		Model: "lead-x", APIKey: "lead-key", APIKeySet: true,
		APIBase: "http://lead.invalid", Protocol: "openai",
		RoleModels: config.RoleModels{
			"recon":   {Model: "recon-x", BaseURL: server.URL, Protocol: "anthropic", APIKey: "recon-key"},
			"exploit": {Model: "exploit-x", BaseURL: server.URL, Protocol: "openai", APIKey: "exploit-key"},
		},
	}
	for _, role := range []string{"recon", "exploit"} {
		m, ref, err := resolveWorkerModel(context.Background(), settings, lead, role, "run-1")
		if err != nil {
			t.Fatal(err)
		}
		if ref != role+"-x" {
			t.Fatalf("%s ref=%q", role, ref)
		}
		if _, err := m.Generate(context.Background(), []*schema.Message{schema.UserMessage("hi")}); err != nil {
			t.Fatalf("%s generate: %v", role, err)
		}
	}
	if got := seen["/v1/messages"]; got.model != "recon-x" || got.anthropicKey != "recon-key" {
		t.Fatalf("recon request=%+v", got)
	}
	if got := seen["/chat/completions"]; got.model != "exploit-x" || got.auth != "Bearer exploit-key" {
		t.Fatalf("exploit request=%+v", got)
	}
	if len(seen) != 2 {
		t.Fatalf("lead provider received role traffic: %+v", seen)
	}
}

func TestRoleModelPricingCannotFallBackToLead(t *testing.T) {
	var out strings.Builder
	opts := testOptions(t, &out, "https://example.com")
	opts.Settings.Model = "lead-x"
	opts.Settings.APIBase = "http://127.0.0.1"
	opts.Settings.BudgetUSD = 5
	rate := func(v float64) *float64 { return &v }
	opts.Settings.PriceInputPerMTok = rate(1)
	opts.Settings.PriceCachedInputPerMTok = rate(0.1)
	opts.Settings.PriceOutputPerMTok = rate(2)
	opts.Settings.RoleModels = config.RoleModels{
		"recon": {Model: "recon-x", BaseURL: "http://127.0.0.1"}, // prices unknown
	}
	res, err := RunHeadless(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if res.Reason != "config_error" || !strings.Contains(out.String(), "recon") || !strings.Contains(out.String(), "pricing is unknown or incomplete") {
		t.Fatalf("unpriced role inherited the lead's rates: result=%+v output=%s", res, out.String())
	}
}

func TestRoleModelLeadKeepsBaseModel(t *testing.T) {
	lead := &fakeModel{}
	m, ref, err := resolveWorkerModel(context.Background(), config.Settings{Model: "lead-x"}, lead, "lead", "run-1")
	if err != nil {
		t.Fatal(err)
	}
	if m != lead || ref != "lead-x" {
		t.Fatalf("lead route model=%T ref=%q", m, ref)
	}
}

func TestRoleModelPricingDistinguishesSameModelID(t *testing.T) {
	ptr := func(v float64) *float64 { return &v }
	pricing := llm.PricingTable{Models: map[string]llm.Price{
		"recon":   {Input: ptr(1), CachedInput: ptr(0), Output: ptr(0)},
		"exploit": {Input: ptr(10), CachedInput: ptr(0), Output: ptr(0)},
	}}
	m := newMeter(time.Now(), 0, pricing, func(*events.Event) {})
	m.begin("recon", "recon", "same-model", time.Now(), "recon")
	m.begin("exploit", "exploit", "same-model", time.Now(), "exploit")
	m.record("recon", "", &schema.TokenUsage{PromptTokens: 100})
	m.record("exploit", "", &schema.TokenUsage{PromptTokens: 100})
	costs := map[string]float64{}
	for _, a := range m.usage().Agents {
		costs[a.AgentID] = a.Cost
	}
	if costs["recon"] != 0.0001 || costs["exploit"] != 0.001 {
		t.Fatalf("same model ID collapsed provider prices: %+v", costs)
	}
}

package llm

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/cloudwego/eino/schema"
)

// capture serves one canned reply per protocol and records the request body.
func capture(t *testing.T, anthropicWire bool) (*httptest.Server, *map[string]any) {
	t.Helper()
	got := map[string]any{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		got = map[string]any{}
		_ = json.Unmarshal(body, &got)
		w.Header().Set("Content-Type", "application/json")
		if anthropicWire {
			_, _ = w.Write([]byte(`{"id":"m","type":"message","role":"assistant","model":"x",
				"content":[{"type":"text","text":"ok"}],"stop_reason":"end_turn","stop_sequence":null,
				"usage":{"input_tokens":1,"output_tokens":1}}`))
			return
		}
		_, _ = w.Write([]byte(`{"id":"c","object":"chat.completion","created":1,"model":"x",
			"choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],
			"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}`))
	}))
	t.Cleanup(srv.Close)
	return srv, &got
}

func send(t *testing.T, cfg Config) {
	t.Helper()
	cm, _, err := NewChatModel(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cm.Generate(context.Background(), []*schema.Message{schema.UserMessage("hi")}); err != nil {
		t.Fatal(err)
	}
}

// The effort level reaches the wire: OpenAI-compatible requests carry
// reasoning_effort (absent on auto), Anthropic requests carry a thinking block
// with the level's budget and a max_tokens above it (absent on none).
func TestReasoningEffortOnTheWire(t *testing.T) {
	srv, body := capture(t, false)
	for effort, want := range map[string]any{"": nil, "none": "low", "low": "low", "high": "high", "max": "high"} {
		send(t, Config{Model: "gpt-x", APIBase: srv.URL, Protocol: "openai", APIKey: "k", ReasoningEffort: effort})
		if got := (*body)["reasoning_effort"]; got != want {
			t.Fatalf("openai effort %q: reasoning_effort=%v, want %v", effort, got, want)
		}
	}

	asrv, abody := capture(t, true)
	for effort, budget := range map[string]float64{"none": 0, "low": 1024, "medium": 4096, "high": 16000, "max": 32000} {
		send(t, Config{Model: "claude-x", APIBase: asrv.URL, Protocol: "anthropic", APIKey: "k", ReasoningEffort: effort})
		thinking, _ := (*abody)["thinking"].(map[string]any)
		if budget == 0 {
			if thinking != nil && thinking["type"] == "enabled" {
				t.Fatalf("effort none still sent thinking: %v", thinking)
			}
			continue
		}
		if thinking["type"] != "enabled" || thinking["budget_tokens"] != budget {
			t.Fatalf("anthropic effort %q: thinking=%v, want enabled budget %v", effort, thinking, budget)
		}
		if mt, _ := (*abody)["max_tokens"].(float64); mt <= budget {
			t.Fatalf("anthropic effort %q: max_tokens=%v must exceed budget %v", effort, mt, budget)
		}
	}
}

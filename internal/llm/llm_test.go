package llm

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cloudwego/eino-ext/components/model/openai"
	"github.com/cloudwego/eino/components/model"
	"github.com/cloudwego/eino/components/tool/utils"
	"github.com/cloudwego/eino/schema"
)

func TestResolveProviderPrefixes(t *testing.T) {
	cases := []struct {
		cfg      Config
		provider string
		model    string
		base     string
	}{
		{Config{Model: "deepseek/deepseek-chat", APIKey: "k"}, "deepseek", "deepseek-chat", "https://api.deepseek.com/v1"},
		{Config{Model: "openai/gpt-4o-mini", APIKey: "k"}, "openai", "gpt-4o-mini", "https://api.openai.com/v1"},
		{Config{Model: "gpt-4o-mini", APIKey: "k"}, "openai", "gpt-4o-mini", "https://api.openai.com/v1"},
		{Config{Model: "qwen/qwen3-32b", APIBase: "http://gateway/v1", APIKey: "k"}, "", "qwen/qwen3-32b", "http://gateway/v1"},
		{Config{Model: "deepseek/deepseek-chat", APIBase: "https://proxy/v1", APIKey: "k"}, "deepseek", "deepseek-chat", "https://proxy/v1"},
	}
	for _, tc := range cases {
		got, err := Resolve(tc.cfg)
		if err != nil {
			t.Fatalf("%+v: %v", tc.cfg, err)
		}
		if got.Provider != tc.provider || got.Model != tc.model || got.BaseURL != tc.base {
			t.Errorf("%+v => %+v", tc.cfg, got)
		}
	}
}

func TestResolveErrors(t *testing.T) {
	if _, err := Resolve(Config{}); !errors.Is(err, ErrNoModel) {
		t.Fatalf("want ErrNoModel, got %v", err)
	}
	if _, err := Resolve(Config{Model: "openai/gpt-4o"}); err == nil {
		t.Fatal("want missing-key error for remote provider")
	}
	if _, err := Resolve(Config{Model: "local-model", APIBase: "http://127.0.0.1:11434/v1"}); err != nil {
		t.Fatalf("keyless loopback should be allowed: %v", err)
	}
}

func TestRequestConstructionAgainstOpenAICompatibleServer(t *testing.T) {
	var gotPath, gotAuth, gotModel, gotHeader string
	var gotBody map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		gotHeader = r.Header.Get("X-Parrier-Test")
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &gotBody)
		gotModel, _ = gotBody["model"].(string)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"id":"chatcmpl-1","object":"chat.completion","created":1,"model":"deepseek-chat",
			"choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],
			"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15,
				"prompt_tokens_details":{"cached_tokens":4}}
		}`))
	}))
	defer server.Close()

	base, resolved, err := NewChatModel(context.Background(), Config{
		Model:        "deepseek/deepseek-chat",
		APIKey:       "secret",
		APIBase:      server.URL,
		ExtraHeaders: map[string]string{"X-Parrier-Test": "yes"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if resolved.Model != "deepseek-chat" {
		t.Fatalf("resolved=%+v", resolved)
	}

	params, err := utils.GoStruct2ParamsOneOf[struct {
		Command string `json:"command" jsonschema:"description=Command to run"`
	}]()
	if err != nil {
		t.Fatal(err)
	}
	toolInfo := &schema.ToolInfo{Name: "exec_command", Desc: "run a command", ParamsOneOf: params}

	out, err := base.Generate(context.Background(),
		[]*schema.Message{schema.SystemMessage("sys"), schema.UserMessage("hello")},
		model.WithTools([]*schema.ToolInfo{toolInfo}),
	)
	if err != nil {
		t.Fatal(err)
	}
	if out.Content != "ok" {
		t.Fatalf("content=%q", out.Content)
	}
	if gotPath != "/chat/completions" {
		t.Fatalf("path=%q", gotPath)
	}
	if gotAuth != "Bearer secret" || gotHeader != "yes" {
		t.Fatalf("auth=%q header=%q", gotAuth, gotHeader)
	}
	if gotModel != "deepseek-chat" || !strings.Contains(gotModel, "deepseek") {
		t.Fatalf("model=%q", gotModel)
	}
	if msgs, _ := gotBody["messages"].([]any); len(msgs) != 2 {
		t.Fatalf("messages=%v", gotBody["messages"])
	}
	if tools, _ := gotBody["tools"].([]any); len(tools) != 1 {
		t.Fatalf("tools=%v", gotBody["tools"])
	}
	if out.ResponseMeta == nil || out.ResponseMeta.Usage == nil {
		t.Fatal("usage missing")
	}
	if out.ResponseMeta.Usage.PromptTokenDetails.CachedTokens != 4 {
		t.Fatalf("usage=%+v", out.ResponseMeta.Usage)
	}
}

func TestResolveMoonshotAndZhipuPrefixes(t *testing.T) {
	cases := []struct {
		model, provider, base string
	}{
		{"moonshot/kimi-k2-0905-preview", "moonshot", "https://api.moonshot.ai/v1"},
		{"kimi/kimi-k2-0905-preview", "kimi", "https://api.moonshot.ai/v1"},
		{"zhipu/glm-4.6", "zhipu", "https://open.bigmodel.cn/api/paas/v4"},
		{"glm/glm-4.6", "glm", "https://open.bigmodel.cn/api/paas/v4"},
	}
	for _, tc := range cases {
		got, err := Resolve(Config{Model: tc.model, APIKey: "k"})
		if err != nil {
			t.Fatalf("%s: %v", tc.model, err)
		}
		if got.Provider != tc.provider || got.BaseURL != tc.base {
			t.Errorf("%s => provider %q base %q", tc.model, got.Provider, got.BaseURL)
		}
		if got.Protocol != ProtocolOpenAI {
			t.Errorf("%s => protocol %q, want openai", tc.model, got.Protocol)
		}
	}
}

// TestProtocolResolution pins the auto-detect table and the explicit override,
// including the /v1 strip the Anthropic SDK requires.
func TestProtocolResolution(t *testing.T) {
	cases := []struct {
		name     string
		cfg      Config
		protocol Protocol
		base     string
	}{
		{"anthropic host", Config{Model: "claude-x", APIBase: "https://api.anthropic.com"}, ProtocolAnthropic, "https://api.anthropic.com"},
		{"anthropic host with v1", Config{Model: "claude-x", APIBase: "https://api.anthropic.com/v1/"}, ProtocolAnthropic, "https://api.anthropic.com"},
		{"kimi coding plan", Config{Model: "kimi-k2", APIBase: "https://api.moonshot.ai/anthropic"}, ProtocolAnthropic, "https://api.moonshot.ai/anthropic"},
		{"glm coding plan", Config{Model: "glm-4.6", APIBase: "https://open.bigmodel.cn/api/anthropic"}, ProtocolAnthropic, "https://open.bigmodel.cn/api/anthropic"},
		{"kimi openai host", Config{Model: "kimi-k2", APIBase: "https://api.moonshot.ai/v1"}, ProtocolOpenAI, "https://api.moonshot.ai/v1"},
		{"glm openai host", Config{Model: "glm-4.6", APIBase: "https://open.bigmodel.cn/api/paas/v4"}, ProtocolOpenAI, "https://open.bigmodel.cn/api/paas/v4"},
		{"explicit anthropic wins and strips v1", Config{Model: "gateway/model", APIBase: "http://gateway/v1", Protocol: "ANTHROPIC"}, ProtocolAnthropic, "http://gateway"},
		{"explicit openai wins", Config{Model: "claude-x", APIBase: "https://api.anthropic.com", Protocol: "openai"}, ProtocolOpenAI, "https://api.anthropic.com"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := tc.cfg
			cfg.APIKey = "k"
			got, err := Resolve(cfg)
			if err != nil {
				t.Fatalf("%+v: %v", cfg, err)
			}
			if got.Protocol != tc.protocol || got.BaseURL != tc.base {
				t.Fatalf("protocol=%q base=%q, want %q %q", got.Protocol, got.BaseURL, tc.protocol, tc.base)
			}
		})
	}
}

// Anthropic prompt caching is opt-in on the wire: the request must carry
// cache_control breakpoints, and cache_read_input_tokens must survive as the
// engine's CachedTokens. Otherwise every Anthropic run reports a zero hit.
func TestAnthropicCacheBreakpointsAndUsage(t *testing.T) {
	var gotBody map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/messages" {
			t.Fatalf("path=%q", r.URL.Path)
		}
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &gotBody)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"id":"msg_1","type":"message","role":"assistant","model":"claude-x",
			"content":[{"type":"text","text":"ok"}],
			"stop_reason":"end_turn","stop_sequence":null,
			"usage":{"input_tokens":10,"cache_creation_input_tokens":20,
				"cache_read_input_tokens":30,"output_tokens":5}
		}`))
	}))
	defer server.Close()

	base, _, err := NewChatModel(context.Background(), Config{
		Model: "claude-x", APIBase: server.URL, Protocol: "anthropic", APIKey: "secret",
	})
	if err != nil {
		t.Fatal(err)
	}
	params, err := utils.GoStruct2ParamsOneOf[struct {
		Command string `json:"command" jsonschema:"description=Command to run"`
	}]()
	if err != nil {
		t.Fatal(err)
	}
	toolInfo := &schema.ToolInfo{Name: "exec_command", Desc: "run a command", ParamsOneOf: params}
	out, err := base.Generate(context.Background(),
		[]*schema.Message{schema.SystemMessage("sys"), schema.UserMessage("hello")},
		model.WithTools([]*schema.ToolInfo{toolInfo}),
	)
	if err != nil {
		t.Fatal(err)
	}
	cached := func(v any) bool {
		m, _ := v.(map[string]any)
		_, ok := m["cache_control"]
		return ok
	}
	system, _ := gotBody["system"].([]any)
	if len(system) == 0 || !cached(system[len(system)-1]) {
		t.Fatalf("system cache breakpoint missing: %v", gotBody["system"])
	}
	messages, _ := gotBody["messages"].([]any)
	lastMessage, _ := messages[len(messages)-1].(map[string]any)
	content, _ := lastMessage["content"].([]any)
	if len(content) == 0 || !cached(content[len(content)-1]) {
		t.Fatalf("message cache breakpoint missing: %v", lastMessage)
	}
	tools, _ := gotBody["tools"].([]any)
	if len(tools) == 0 || !cached(tools[len(tools)-1]) {
		t.Fatalf("tool cache breakpoint missing: %v", gotBody["tools"])
	}
	usage := out.ResponseMeta.Usage
	if usage.PromptTokens != 60 || usage.PromptTokenDetails.CachedTokens != 30 ||
		usage.PromptTokenDetails.CacheWriteTokens != 20 || usage.CompletionTokens != 5 {
		t.Fatalf("anthropic usage was not preserved: %+v", usage)
	}
}

// DashScope needs enable_thinking in extra_body; its reasoning_content comes
// back through the normal OpenAI adapter as schema.ReasoningContent.
func TestDashScopeThinkingFieldsAndResponse(t *testing.T) {
	for _, host := range []string{
		"https://dashscope.aliyuncs.com/compatible-mode/v1",
		"https://dashscope-intl.aliyuncs.com/compatible-mode/v1",
		"https://cn-hongkong.dashscope.aliyuncs.com/compatible-mode/v1",
		"https://workspace.ap-southeast-1.maas.aliyuncs.com/compatible-mode/v1",
	} {
		if got := dashscopeThinkingFields(host); got["enable_thinking"] != true {
			t.Fatalf("%s did not enable thinking: %v", host, got)
		}
	}
	if got := dashscopeThinkingFields("https://integrate.api.nvidia.com/v1"); got != nil {
		t.Fatalf("DashScope-only field leaked to NVIDIA: %v", got)
	}

	var gotBody map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &gotBody)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"id":"chatcmpl-qwen","object":"chat.completion","created":1,"model":"qwen-plus",
			"choices":[{"index":0,"message":{"role":"assistant","content":"answer","reasoning_content":"think first"},"finish_reason":"stop"}],
			"usage":{"prompt_tokens":1,"completion_tokens":2,"total_tokens":3}
		}`))
	}))
	defer server.Close()

	cm, err := openai.NewChatModel(context.Background(), &openai.ChatModelConfig{
		APIKey: "secret", BaseURL: server.URL, Model: "qwen-plus",
		ExtraFields: dashscopeThinkingFields("https://dashscope.aliyuncs.com/compatible-mode/v1"),
	})
	if err != nil {
		t.Fatal(err)
	}
	out, err := cm.Generate(context.Background(), []*schema.Message{schema.UserMessage("hello")})
	if err != nil {
		t.Fatal(err)
	}
	if gotBody["enable_thinking"] != true {
		t.Fatalf("enable_thinking missing from request: %v", gotBody)
	}
	if out.ReasoningContent != "think first" || out.Content != "answer" {
		t.Fatalf("reasoning was not preserved: %+v", out)
	}
}

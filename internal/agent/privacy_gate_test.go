package agent

import (
	"strings"
	"testing"

	"github.com/cloudwego/eino/schema"

	"parrier/internal/llm"
	"parrier/internal/privacy"
)

// maskMessages must rewrite only text: the Anthropic thinking signature and
// cache breakpoint live in Extra and break replay/caching when dropped.
func TestMaskMessagesPreservesExtra(t *testing.T) {
	v := privacy.NewVault()
	tok := v.Register("hunter2-secret", "credential")
	in := &schema.Message{
		Role:             schema.Assistant,
		Content:          "login with hunter2-secret",
		ReasoningContent: "thinking",
		ToolCalls:        []schema.ToolCall{{ID: "c1"}},
		ResponseMeta:     &schema.ResponseMeta{FinishReason: "tool_use"},
		Extra:            map[string]any{"_eino_claude_thinking_signature": "sig"},
	}
	in = llm.CacheBreakpoint(in)

	out := maskMessages([]*schema.Message{in}, v)[0]
	if strings.Contains(out.Content, "hunter2-secret") || !strings.Contains(out.Content, tok) {
		t.Fatalf("content not masked: %q", out.Content)
	}
	if out.Extra["_eino_claude_thinking_signature"] != "sig" || out.Extra["_eino_claude_breakpoint"] != true {
		t.Fatalf("Extra dropped: %#v", out.Extra)
	}
	if out.ResponseMeta != in.ResponseMeta || len(out.ToolCalls) != 1 || out.ReasoningContent != "thinking" {
		t.Fatalf("fields dropped: %#v", out)
	}
	out.Extra["x"] = 1
	if _, ok := in.Extra["x"]; ok {
		t.Fatal("Extra aliased to the original")
	}
}

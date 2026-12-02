package agent

import (
	"context"
	"testing"

	"github.com/cloudwego/eino/schema"
)

// TestPatchToolCallsAnswersDanglingToolCall covers the worker follow-up bug:
// agent_finish is ReturnDirectly, so its assistant tool call is persisted
// without any tool result. Replaying that history must not hand the model a
// dangling tool_use (Anthropic and OpenAI reject it with a 400). The
// patchtoolcalls middleware must insert an answering tool message before the
// model call.
func TestPatchToolCallsAnswersDanglingToolCall(t *testing.T) {
	fake := &fakeModel{replies: []*schema.Message{schema.AssistantMessage("done", nil)}}
	agent, err := NewChatAgent(context.Background(), BuildConfig{
		Name: "worker", Instruction: "x", Model: fake, MaxIterations: 5,
		ReturnDirectly: map[string]bool{"agent_finish": true},
	})
	if err != nil {
		t.Fatal(err)
	}

	history := []*schema.Message{
		schema.UserMessage("first task"),
		schema.AssistantMessage("", []schema.ToolCall{toolCall("c1", "agent_finish")}),
		schema.AssistantMessage("finished earlier", nil),
	}
	if _, err := ExecuteWithHistory(context.Background(), agent, history, "follow-up", nil); err != nil {
		t.Fatal(err)
	}

	fake.mu.Lock()
	defer fake.mu.Unlock()
	if len(fake.inputs) == 0 {
		t.Fatal("model was never called")
	}
	for _, m := range fake.inputs[0] {
		if m.Role == schema.Tool && m.ToolCallID == "c1" {
			return
		}
	}
	t.Fatalf("model input has no tool message answering call c1; dangling tool_use would be rejected by the provider. input roles: %v", roles(fake.inputs[0]))
}

func roles(msgs []*schema.Message) []schema.RoleType {
	out := make([]schema.RoleType, 0, len(msgs))
	for _, m := range msgs {
		out = append(out, m.Role)
	}
	return out
}

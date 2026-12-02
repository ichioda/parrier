package agent

import (
	"context"
	"testing"

	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/schema"
)

// probeTool runs onRun when invoked, so a test can act while a tool call of the
// lead turn is executing.
type probeTool struct {
	onRun func()
}

func (p probeTool) Info(context.Context) (*schema.ToolInfo, error) {
	return &schema.ToolInfo{
		Name: "probe",
		Desc: "test probe tool",
		ParamsOneOf: schema.NewParamsOneOfByParams(map[string]*schema.ParameterInfo{
			"x": {Type: schema.String, Desc: "unused", Required: false},
		}),
	}, nil
}

func (p probeTool) InvokableRun(context.Context, string, ...tool.Option) (string, error) {
	p.onRun()
	return "probed", nil
}

// indexWhere returns the first index whose message satisfies pred, or -1.
func indexWhere(msgs []*schema.Message, pred func(*schema.Message) bool) int {
	for i, m := range msgs {
		if m != nil && pred(m) {
			return i
		}
	}
	return -1
}

// A steer that preempts a turn after its tool calls ran must not erase that
// turn from the lead history: the next model call has to see the original
// query, the assistant tool call, the tool result, then the steer.
func TestLeadLoopPreemptKeepsTurnInHistory(t *testing.T) {
	ctx := context.Background()
	var lead *LeadLoop
	var steered bool
	probe := probeTool{onRun: func() {
		steered = true
		lead.PushWithPreempt(OperatorItem{ID: newItemID(), Kind: KindSteer, Agent: "lead", Text: "STEER focus on payments"})
	}}
	fake := &fakeModel{replies: []*schema.Message{
		schema.AssistantMessage("", []schema.ToolCall{{ID: "p1", Type: "function",
			Function: schema.FunctionCall{Name: "probe", Arguments: `{"x":"1"}`}}}),
		schema.AssistantMessage("steer handled", nil),
	}}
	var err error
	lead, err = NewLeadLoop(LeadDeps{
		RunName: "run-preempt", Query: "assess the target", Model: fake, Instruction: "do the scan",
		Tools: []tool.InvokableTool{probe}, Store: leadStore(t), MaxTurns: 12,
		StopOnTurnComplete: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := lead.Run(ctx); err != nil {
		t.Fatalf("run: %v", err)
	}
	if !steered {
		t.Fatal("probe tool never ran")
	}
	if len(fake.inputs) < 2 {
		t.Fatalf("expected a second model call, got %d", len(fake.inputs))
	}
	second := fake.inputs[1]

	query := indexWhere(second, func(m *schema.Message) bool {
		return m.Role == schema.User && containsContent([]*schema.Message{m}, "assess the target")
	})
	call := indexWhere(second, func(m *schema.Message) bool {
		return m.Role == schema.Assistant && len(m.ToolCalls) == 1 && m.ToolCalls[0].ID == "p1"
	})
	result := indexWhere(second, func(m *schema.Message) bool {
		return m.Role == schema.Tool && m.ToolCallID == "p1"
	})
	steer := indexWhere(second, func(m *schema.Message) bool {
		return m.Role == schema.User && containsContent([]*schema.Message{m}, "STEER focus on payments")
	})
	if query < 0 || call < 0 || result < 0 || steer < 0 {
		t.Fatalf("second model input missing turn history (query=%d call=%d result=%d steer=%d): %s",
			query, call, result, steer, dumpMessages(second))
	}
	if !(query < call && call < result && result < steer) {
		t.Fatalf("second model input out of order (query=%d call=%d result=%d steer=%d): %s",
			query, call, result, steer, dumpMessages(second))
	}
}

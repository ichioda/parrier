package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/cloudwego/eino/adk"
	"github.com/cloudwego/eino/components/model"
	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/compose"
	"github.com/cloudwego/eino/schema"
)

// singleTurnWorker builds a WorkerAgent whose gate short-circuits after one
// model call (lifecycle always finished), so a scripted fakeModel reply is the
// whole run. tools is the inner tool set (may be empty).
func singleTurnWorker(t *testing.T, name, role string, m model.BaseModel[*schema.Message], state *workerState, tools []tool.InvokableTool) *WorkerAgent {
	t.Helper()
	ctx := context.Background()
	gate := newGateModel(m, nil, nil)
	if state == nil {
		state = &workerState{}
		gate.lifecycle = &lifecycle{finished: true}
	} else {
		gate.lifecycle = state
	}
	inner, err := NewChatAgent(ctx, BuildConfig{
		Name: name, Description: "worker " + role, Instruction: "do the task", Model: gate, Tools: tools, MaxIterations: 6,
		ReturnDirectly: map[string]bool{"agent_finish": true},
	})
	if err != nil {
		t.Fatal(err)
	}
	inbox := &steerInbox{}
	gate.SetInbox(inbox)
	return NewWorkerAgent(ctx, name, "worker "+role, role, "", inner, gate, state, inbox)
}

func drainWorker(w *WorkerAgent, in *adk.AgentInput) []*adk.AgentEvent {
	iter := w.Run(context.Background(), in)
	var out []*adk.AgentEvent
	for {
		ev, ok := iter.Next()
		if !ok {
			break
		}
		out = append(out, ev)
	}
	return out
}

func TestWorkerAgentCarriesHistoryAcrossRuns(t *testing.T) {
	fake := &fakeModel{replies: []*schema.Message{
		schema.AssistantMessage("first-reply", nil),
		schema.AssistantMessage("second-reply", nil),
	}}
	w := singleTurnWorker(t, "recon", "recon", fake, nil, nil)

	drainWorker(w, &adk.AgentInput{Messages: []*schema.Message{schema.UserMessage("find the task marker")}})
	// First model call must have seen the task.
	first := fake.inputs[0]
	if !containsContent(first, "find the task marker") {
		t.Fatalf("first run did not see task: %s", dumpMessages(first))
	}
	if len(w.History()) == 0 {
		t.Fatal("history not refreshed after first run")
	}

	drainWorker(w, &adk.AgentInput{Messages: []*schema.Message{schema.UserMessage("continue")}})
	// Second model call must carry the prior assistant turn.
	last := fake.lastInput()
	if !containsContent(last, "first-reply") {
		t.Fatalf("second run did not carry prior assistant text: %s", dumpMessages(last))
	}
	// And no carried system message was duplicated into the input body.
	systems := 0
	for _, m := range last {
		if m.Role == schema.System {
			systems++
		}
	}
	if systems > 1 {
		t.Fatalf("duplicated system message: %d", systems)
	}
}

func TestWorkerAgentSyntheticCompletion(t *testing.T) {
	state := &workerState{}
	finish, err := newAgentFinishTool(state, "exploit", "exploit", nil)
	if err != nil {
		t.Fatal(err)
	}
	fake := &fakeModel{replies: []*schema.Message{
		schema.AssistantMessage("", []schema.ToolCall{{
			ID: "c1", Type: "function",
			Function: schema.FunctionCall{Name: "agent_finish", Arguments: `{"summary":"did the exploit"}`},
		}}),
	}}
	w := singleTurnWorker(t, "exploit", "exploit", fake, state, []tool.InvokableTool{finish})

	events := drainWorker(w, &adk.AgentInput{Messages: []*schema.Message{schema.UserMessage("go")}})
	if len(events) == 0 {
		t.Fatal("no events")
	}
	last := events[len(events)-1]
	if last.Output == nil || last.Output.MessageOutput == nil || last.Output.MessageOutput.Message == nil {
		t.Fatalf("last event has no message: %+v", last)
	}
	var c WorkerCompletion
	if err := json.Unmarshal([]byte(last.Output.MessageOutput.Message.Content), &c); err != nil {
		t.Fatalf("last event is not a WorkerCompletion JSON: %q (%v)", last.Output.MessageOutput.Message.Content, err)
	}
	if c.Name != "exploit" || c.Role != "exploit" || c.Status != "completed" || c.Summary != "did the exploit" {
		t.Fatalf("completion=%+v", c)
	}
}

func TestWorkerAgentAsTool(t *testing.T) {
	state := &workerState{}
	finish, err := newAgentFinishTool(state, "validate", "validate", nil)
	if err != nil {
		t.Fatal(err)
	}
	fake := &fakeModel{replies: []*schema.Message{
		schema.AssistantMessage("", []schema.ToolCall{{
			ID: "c1", Type: "function",
			Function: schema.FunctionCall{Name: "agent_finish", Arguments: `{"summary":"validated the fix"}`},
		}}),
	}}
	w := singleTurnWorker(t, "validate", "validate", fake, state, []tool.InvokableTool{finish})

	at := adk.NewAgentTool(context.Background(), w)
	inv, ok := at.(tool.InvokableTool)
	if !ok {
		t.Fatal("agent tool is not invokable")
	}
	info, err := inv.Info(context.Background())
	if err != nil || info.Name != "validate" {
		t.Fatalf("tool info=%+v err=%v", info, err)
	}
	out, err := inv.InvokableRun(context.Background(), `{"request":"run validation"}`)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "validated the fix") {
		t.Fatalf("tool result did not carry completion: %q", out)
	}
	if len(w.History()) == 0 {
		t.Fatal("history not preserved after agent-tool run")
	}
}

func TestWorkerAgentDrainsSteerInbox(t *testing.T) {
	fake := &fakeModel{replies: []*schema.Message{schema.AssistantMessage("done", nil)}}
	w := singleTurnWorker(t, "recon", "recon", fake, nil, nil)
	w.Inbox().Push("focus on the payment flow")
	drainWorker(w, &adk.AgentInput{Messages: []*schema.Message{schema.UserMessage("go")}})
	first := fake.inputs[0]
	if !containsContent(first, "[OPERATOR STEER] focus on the payment flow") {
		t.Fatalf("steer not injected into the model request: %s", dumpMessages(first))
	}
}

func TestWorkerAgentFollowUpAfterFinishResetsState(t *testing.T) {
	state := &workerState{}
	finish, err := newAgentFinishTool(state, "exploit", "exploit", nil)
	if err != nil {
		t.Fatal(err)
	}
	fake := &fakeModel{replies: []*schema.Message{
		schema.AssistantMessage("", []schema.ToolCall{{
			ID: "c1", Type: "function",
			Function: schema.FunctionCall{Name: "agent_finish", Arguments: `{"summary":"first pass done"}`},
		}}),
		schema.AssistantMessage("", []schema.ToolCall{{
			ID: "c2", Type: "function",
			Function: schema.FunctionCall{Name: "agent_finish", Arguments: `{"summary":"second pass done"}`},
		}}),
	}}
	w := singleTurnWorker(t, "exploit", "exploit", fake, state, []tool.InvokableTool{finish})

	events := drainWorker(w, &adk.AgentInput{Messages: []*schema.Message{schema.UserMessage("go")}})
	last := events[len(events)-1]
	if last.Output == nil || last.Output.MessageOutput == nil || last.Output.MessageOutput.Message == nil ||
		!strings.Contains(last.Output.MessageOutput.Message.Content, "first pass done") {
		t.Fatalf("first run did not end with completion: %+v", last)
	}

	// A follow-up must run the model again, not repost the stale completion.
	events = drainWorker(w, &adk.AgentInput{Messages: []*schema.Message{schema.UserMessage("continue")}})
	if len(fake.inputs) != 2 {
		t.Fatalf("model calls=%d want 2 (follow-up must call the model)", len(fake.inputs))
	}
	last = events[len(events)-1]
	if last.Output == nil || last.Output.MessageOutput == nil || last.Output.MessageOutput.Message == nil ||
		!strings.Contains(last.Output.MessageOutput.Message.Content, "second pass done") {
		t.Fatalf("follow-up did not produce the new completion: %+v", last)
	}
	// Both completions stay in the carried transcript.
	if !containsContent(w.History(), "first pass done") || !containsContent(w.History(), "second pass done") {
		t.Fatal("follow-up history lost a completion")
	}
}

// haltTool interrupts the inner run so WorkerAgent must forward the interrupt
// event instead of swallowing it.
type haltTool struct{}

func (haltTool) Info(context.Context) (*schema.ToolInfo, error) {
	return &schema.ToolInfo{Name: "halt", Desc: "halt for approval"}, nil
}

func (haltTool) InvokableRun(ctx context.Context, _ string, _ ...tool.Option) (string, error) {
	return "", compose.NewInterruptAndRerunErr("needs approval")
}

func TestWorkerAgentForwardsInterrupt(t *testing.T) {
	state := &workerState{}
	fake := &fakeModel{replies: []*schema.Message{
		schema.AssistantMessage("", []schema.ToolCall{{
			ID: "c1", Type: "function",
			Function: schema.FunctionCall{Name: "halt", Arguments: `{}`},
		}}),
	}}
	// lifecycle stays unfinished so the gate does not short-circuit the tool call.
	w := singleTurnWorker(t, "recon", "recon", fake, state, []tool.InvokableTool{haltTool{}})

	events := drainWorker(w, &adk.AgentInput{Messages: []*schema.Message{schema.UserMessage("go")}})
	sawInterrupt := false
	for _, ev := range events {
		if ev != nil && ev.Action != nil && ev.Action.Interrupted != nil {
			sawInterrupt = true
		}
	}
	if !sawInterrupt {
		t.Fatalf("interrupt event not forwarded; events=%d", len(events))
	}
	// A worker that interrupted never finished, so no synthetic completion is appended.
	if state.Finished() {
		t.Fatal("state should not be finished on interrupt")
	}
	last := events[len(events)-1]
	if last.Action == nil || last.Action.Interrupted == nil {
		t.Fatalf("interrupt must be the last event, got %+v", last)
	}
}

func containsContent(msgs []*schema.Message, substr string) bool {
	for _, m := range msgs {
		if m != nil && strings.Contains(m.Content, substr) {
			return true
		}
	}
	return false
}

func TestReinvokedWorkerSeesSteerOnce(t *testing.T) {
	fake := &fakeModel{replies: []*schema.Message{
		schema.AssistantMessage("r1", nil), schema.AssistantMessage("r2", nil), schema.AssistantMessage("r3", nil),
	}}
	w := singleTurnWorker(t, "recon", "recon", fake, nil, nil)
	w.Inbox().Push("focus on the payment flow")
	drainWorker(w, &adk.AgentInput{Messages: []*schema.Message{schema.UserMessage("go")}})
	for _, p := range []string{"again", "and again"} {
		drainWorker(w, &adk.AgentInput{Messages: []*schema.Message{schema.UserMessage(p)}})
	}
	last := fake.inputs[len(fake.inputs)-1]
	n := 0
	for _, m := range last {
		n += strings.Count(m.Content, "focus on the payment flow")
	}
	if n != 1 {
		t.Fatalf("steer appears %d times, want 1: %s", n, dumpMessages(last))
	}
}

// An interrupted run resumes from the inner agent's checkpoint, which never
// held gate-injected text: the gate must keep carrying the delivered steer.
func TestInterruptedWorkerKeepsCarriedSteer(t *testing.T) {
	state := &workerState{}
	fake := &fakeModel{replies: []*schema.Message{
		schema.AssistantMessage("", []schema.ToolCall{{ID: "c1", Type: "function",
			Function: schema.FunctionCall{Name: "halt", Arguments: `{}`}}}),
	}}
	w := singleTurnWorker(t, "recon", "recon", fake, state, []tool.InvokableTool{haltTool{}})
	w.Inbox().Push("focus on the payment flow")
	drainWorker(w, &adk.AgentInput{Messages: []*schema.Message{schema.UserMessage("go")}})
	if len(w.gate.carried) != 1 {
		t.Fatalf("carried = %d after an interrupt, want 1", len(w.gate.carried))
	}
}

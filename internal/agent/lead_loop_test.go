package agent

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/schema"

	"parrier/internal/events"
)

// eventSink captures emitted events for assertions.
type eventSink struct {
	mu     sync.Mutex
	events []*events.Event
}

func (s *eventSink) emit(ev *events.Event) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, ev)
}

func (s *eventSink) firstOfType(typ string) *events.Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, ev := range s.events {
		if ev.Type == typ {
			return ev
		}
	}
	return nil
}

func leadStore(t *testing.T) *fileCheckPointStore {
	t.Helper()
	s, err := newFileCheckPointStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func coverageCall(id string) schema.ToolCall {
	return schema.ToolCall{ID: id, Type: "function", Function: schema.FunctionCall{
		Name: "record_coverage", Arguments: `{"surface":"GET /","risk_area":"auth","outcome":"no_issue_found","evidence":"checked the endpoint"}`,
	}}
}

func finishCall(id string) schema.ToolCall {
	return schema.ToolCall{ID: id, Type: "function", Function: schema.FunctionCall{
		Name: "finish_scan", Arguments: `{"executive_summary":"e","methodology":"m","technical_analysis":"t"}`,
	}}
}

func TestLeadLoopFinishStopsAndWritesHistory(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, "")
	tools, err := LifecycleTools(h.lc)
	if err != nil {
		t.Fatal(err)
	}
	fake := &fakeModel{replies: []*schema.Message{
		schema.AssistantMessage("", []schema.ToolCall{coverageCall("c1")}),
		schema.AssistantMessage("", []schema.ToolCall{finishCall("c2")}),
	}}
	store := leadStore(t)
	stateDir := t.TempDir()
	sink := &eventSink{}
	lead, err := NewLeadLoop(LeadDeps{
		RunName: "run1", Target: "https://example.com/", Query: "assess the target",
		Model: fake, Instruction: "do the scan", Tools: tools,
		Store: store, Lifecycle: h.lc, Emit: sink.emit, StateDir: stateDir, MaxTurns: 12,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := lead.Run(ctx); err != nil {
		t.Fatalf("run: %v", err)
	}
	if !h.lc.Finished() {
		t.Fatal("lifecycle not finished after finish_scan")
	}
	// Checkpoint cleaned on a clean finish.
	if _, ok, _ := store.Get(ctx, "run1"); ok {
		t.Fatal("checkpoint should be deleted after a clean finish")
	}
	// Write-ahead history persisted and reloadable.
	hist, err := LoadAgentHistory(AgentHistoryPath(stateDir, "lead"))
	if err != nil {
		t.Fatalf("load history: %v", err)
	}
	if len(hist) == 0 {
		t.Fatal("lead history not written")
	}
	if !containsContent(hist, "assess the target") {
		t.Fatalf("history missing the operator query: %s", dumpMessages(hist))
	}
}

func TestLeadLoopSteerCoalescesIntoFirstTurn(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, "")
	tools, err := LifecycleTools(h.lc)
	if err != nil {
		t.Fatal(err)
	}
	fake := &fakeModel{replies: []*schema.Message{
		schema.AssistantMessage("", []schema.ToolCall{coverageCall("c1")}),
		schema.AssistantMessage("", []schema.ToolCall{finishCall("c2")}),
	}}
	lead, err := NewLeadLoop(LeadDeps{
		RunName: "run1", Query: "assess the target", Model: fake, Instruction: "do the scan",
		Tools: tools, Store: leadStore(t), Lifecycle: h.lc, MaxTurns: 12,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Steer pushed before Run is queued and must fold into the first turn's input.
	lead.Push(OperatorItem{ID: newItemID(), Kind: KindSteer, Agent: "lead", Text: "focus on the payment flow"})
	if err := lead.Run(ctx); err != nil {
		t.Fatalf("run: %v", err)
	}
	first := fake.inputs[0]
	if !containsContent(first, "assess the target") || !containsContent(first, "focus on the payment flow") {
		t.Fatalf("first turn did not coalesce start+steer: %s", dumpMessages(first))
	}
}

func TestLeadLoopApprovalInterruptAndResume(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, "")
	lcTools, err := LifecycleTools(h.lc)
	if err != nil {
		t.Fatal(err)
	}
	matrix, err := NewPolicyMatrix("") // supervised: exec_command is L1
	if err != nil {
		t.Fatal(err)
	}
	var ranExec int32
	exec := NewApprovalTool(recorderTool{name: "exec_command", ran: &ranExec}, matrix, "lead")
	tools := append([]tool.InvokableTool{exec}, lcTools...)

	fake := &fakeModel{replies: []*schema.Message{
		schema.AssistantMessage("", []schema.ToolCall{{ID: "x1", Type: "function",
			Function: schema.FunctionCall{Name: "exec_command", Arguments: `{"command":"id"}`}}}),
		schema.AssistantMessage("", []schema.ToolCall{coverageCall("c1")}),
		schema.AssistantMessage("", []schema.ToolCall{finishCall("c2")}),
	}}
	store := leadStore(t)
	sink := &eventSink{}
	lead, err := NewLeadLoop(LeadDeps{
		RunName: "run1", Query: "assess the target", Model: fake, Instruction: "do the scan",
		Tools: tools, Store: store, Lifecycle: h.lc, Emit: sink.emit, StateDir: t.TempDir(), MaxTurns: 12,
	})
	if err != nil {
		t.Fatal(err)
	}

	// First run interrupts on the exec_command approval.
	if err := lead.Run(ctx); err != ErrAwaitingDecision {
		t.Fatalf("expected ErrAwaitingDecision, got %v", err)
	}
	if atomic.LoadInt32(&ranExec) != 0 {
		t.Fatal("exec ran before approval")
	}
	if _, ok, _ := store.Get(ctx, "run1"); !ok {
		t.Fatal("interrupt should retain the checkpoint")
	}
	req := sink.firstOfType("decision_requested")
	if req == nil {
		t.Fatal("no decision_requested emitted")
	}

	// Operator approves; resume with a new loop against the same checkpoint.
	lead.Push(OperatorItem{ID: req.ID, Kind: KindDecision, Decision: "approve", Scope: "once"})
	if err := lead.Resume(ctx); err != nil {
		t.Fatalf("resume: %v", err)
	}
	if atomic.LoadInt32(&ranExec) != 1 {
		t.Fatalf("exec should run once after approval, ran=%d", ranExec)
	}
	if !h.lc.Finished() {
		t.Fatal("lifecycle not finished after resume")
	}
}

func TestResolveDecisionRejectsUnmatchedID(t *testing.T) {
	l := &LeadLoop{pending: map[string]pendingInterrupt{"op-new": {EinoID: "e1", Kind: "approval"}}}
	if _, _, _, ok := l.resolveDecision(OperatorItem{ID: "op-old", Kind: KindDecision, Decision: "approve"}); ok {
		t.Fatal("unmatched id must not resolve")
	}
	if !l.HasPending("op-new") {
		t.Fatal("op-new must stay pending")
	}
}

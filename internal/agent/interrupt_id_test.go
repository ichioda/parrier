package agent

import (
	"context"
	"sync/atomic"
	"testing"

	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/schema"
)

// TestSiblingInterruptKeepsRequestID runs an approval interrupt and a
// request_decision interrupt in one turn, then resumes only the approval. Eino
// re-runs the decision tool as a non-target sibling; it must re-interrupt under
// its ORIGINAL request ID, not mint a new one that duplicates the pending entry.
func TestSiblingInterruptKeepsRequestID(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, "")
	matrix, err := NewPolicyMatrix("") // supervised: exec_command is L1 -> approval
	if err != nil {
		t.Fatal(err)
	}
	var ranExec int32
	exec := NewApprovalTool(recorderTool{name: "exec_command", ran: &ranExec}, matrix, "lead")
	dec, err := NewDecisionTool("lead")
	if err != nil {
		t.Fatal(err)
	}
	lcTools, err := LifecycleTools(h.lc)
	if err != nil {
		t.Fatal(err)
	}
	tools := append([]tool.InvokableTool{exec, dec}, lcTools...)

	fake := &fakeModel{replies: []*schema.Message{
		schema.AssistantMessage("", []schema.ToolCall{
			{ID: "x1", Type: "function", Function: schema.FunctionCall{Name: "exec_command", Arguments: `{"command":"id"}`}},
			{ID: "d1", Type: "function", Function: schema.FunctionCall{Name: "request_decision", Arguments: `{"question":"proceed?","options":["yes","no"]}`}},
		}),
		schema.AssistantMessage("done", nil),
	}}
	sink := &eventSink{}
	lead, err := NewLeadLoop(LeadDeps{
		RunName: "run1", Query: "assess the target", Model: fake, Instruction: "do the scan",
		Tools: tools, Store: leadStore(t), Lifecycle: h.lc, Emit: sink.emit, StateDir: t.TempDir(), MaxTurns: 12,
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := lead.Run(ctx); err != ErrAwaitingDecision {
		t.Fatalf("expected ErrAwaitingDecision on first run, got %v", err)
	}
	approvalID, decisionID := "", ""
	lead.mu.Lock()
	for reqID, p := range lead.pending {
		switch p.Kind {
		case "approval":
			approvalID = reqID
		case "decision":
			decisionID = reqID
		}
	}
	lead.mu.Unlock()
	if approvalID == "" || decisionID == "" {
		t.Fatalf("both interrupts should be pending: approval=%q decision=%q", approvalID, decisionID)
	}

	// Resume ONLY the approval. The decision interrupt is a non-target sibling.
	lead.Push(OperatorItem{ID: approvalID, Kind: KindDecision, Decision: "approve", Scope: "once"})
	if err := lead.Resume(ctx); err != ErrAwaitingDecision {
		t.Fatalf("sibling should re-interrupt on resume, got %v", err)
	}
	if atomic.LoadInt32(&ranExec) != 1 {
		t.Fatalf("approved tool should have run once, ran=%d", ranExec)
	}

	// The sibling's pending entry must still be the original one, with no
	// second entry minted by the re-run.
	lead.mu.Lock()
	pendingCount := len(lead.pending)
	_, stillPending := lead.pending[decisionID]
	lead.mu.Unlock()
	if pendingCount != 1 || !stillPending {
		t.Fatalf("want exactly the original decision %q pending, got %d entries (still=%v)", decisionID, pendingCount, stillPending)
	}

	// Every decision_requested must carry one of the two original IDs.
	sink.mu.Lock()
	defer sink.mu.Unlock()
	for _, ev := range sink.events {
		if ev.Type != "decision_requested" {
			continue
		}
		if ev.ID != approvalID && ev.ID != decisionID {
			t.Fatalf("re-run minted a new request id %q (original decision %q, approval %q)", ev.ID, decisionID, approvalID)
		}
	}
}

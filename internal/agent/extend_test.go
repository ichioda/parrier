package agent

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/cloudwego/eino/schema"

	"parrier/internal/llm"
)

func TestMeterExtendAgentBudget(t *testing.T) {
	m := newMeter(time.Now(), 0, llm.PricingTable{}, nil)
	m.begin("recon", "recon", "test-model", time.Now())
	if got := m.AgentBudget("recon"); got != 0 {
		t.Fatalf("initial agent budget=%v, want 0", got)
	}
	m.mu.Lock()
	m.agents["recon"].spent = 5
	m.mu.Unlock()
	if m.capReached("recon") {
		t.Fatal("no cap set: capReached must be false")
	}
	if got := m.ExtendAgentBudget("recon", 10); got != 15 {
		t.Fatalf("cap=%v, want 15", got)
	}
	if m.capReached("recon") {
		t.Fatal("spent 5 < cap 15: capReached must be false")
	}
	m.mu.Lock()
	m.agents["recon"].spent = 16
	m.mu.Unlock()
	if !m.capReached("recon") {
		t.Fatal("spent 16 >= cap 15: capReached must be true")
	}
	// A second extension bases on the greater of cap and spend, so it always
	// buys at least the requested amount.
	if got := m.ExtendAgentBudget("recon", 5); got != 21 {
		t.Fatalf("extended cap=%v, want 21", got)
	}
	if m.capReached("recon") {
		t.Fatal("spent 16 < cap 21 after extension: capReached must be false")
	}
}

func TestGateModelExtendTurns(t *testing.T) {
	fake := &fakeModel{replies: []*schema.Message{
		schema.AssistantMessage("", []schema.ToolCall{{ID: "t1", Type: "function", Function: schema.FunctionCall{Name: "noop", Arguments: "{}"}}}),
		schema.AssistantMessage("", []schema.ToolCall{{ID: "t2", Type: "function", Function: schema.FunctionCall{Name: "noop", Arguments: "{}"}}}),
		schema.AssistantMessage("", []schema.ToolCall{{ID: "t3", Type: "function", Function: schema.FunctionCall{Name: "noop", Arguments: "{}"}}}),
	}}
	g := newGateModel(fake, nil, nil)
	if got := g.ExtendTurns(2); got != 2 {
		t.Fatalf("limit=%d, want 2", got)
	}
	for i := 0; i < 2; i++ {
		if _, err := g.Generate(context.Background(), []*schema.Message{schema.UserMessage("hi")}); err != nil {
			t.Fatalf("turn %d: %v", i+1, err)
		}
	}
	if _, err := g.Generate(context.Background(), []*schema.Message{schema.UserMessage("hi")}); !errors.Is(err, ErrAgentTurnLimit) {
		t.Fatalf("third turn err=%v, want ErrAgentTurnLimit", err)
	}
	if fake.calls != 2 {
		t.Fatalf("provider calls=%d, want 2 (limit must stop before the third request)", fake.calls)
	}
	if got := g.ExtendTurns(1); got != 3 {
		t.Fatalf("extended limit=%d, want 3 (2 used + 1; a refused call no longer counts a turn)", got)
	}
	if _, err := g.Generate(context.Background(), []*schema.Message{schema.UserMessage("hi")}); err != nil {
		t.Fatalf("after extension: %v", err)
	}
}

func TestRegistryExtendTurnsAndBudget(t *testing.T) {
	reg := NewWorkerRegistry(trivialFactory(t), 10, 2, 2)
	if _, err := reg.Spawn(context.Background(), specs(RoleRecon), "lead", 1); err != nil {
		t.Fatal(err)
	}
	w, ok := reg.Worker("recon")
	if !ok || w == nil || w.gate == nil {
		t.Fatal("worker/gate missing")
	}
	m := newMeter(time.Now(), 0, llm.PricingTable{}, nil)
	w.gate.meter = m
	w.gate.agentID = "recon"

	turns, budget, ok := reg.Extend("recon", 3, 2.5)
	if !ok || turns != 3 || budget != 2.5 {
		t.Fatalf("extend = (%d,%v,%v), want (3,2.5,true)", turns, budget, ok)
	}
	if got := w.gate.TurnLimit(); got != 3 {
		t.Fatalf("gate turn limit=%d, want 3", got)
	}
	if got := m.AgentBudget("recon"); got != 2.5 {
		t.Fatalf("meter agent budget=%v, want 2.5", got)
	}
	if _, _, ok := reg.Extend("missing", 1, 0); ok {
		t.Fatal("unknown worker must not report success")
	}
}

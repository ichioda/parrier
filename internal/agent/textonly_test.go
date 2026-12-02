package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cloudwego/eino/components/model"
	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/schema"

	"parrier/internal/events"
	"parrier/internal/llm"
	"parrier/internal/tools"
)

func usageMsg(content string, input, cached, output int64) *schema.Message {
	m := schema.AssistantMessage(content, nil)
	m.ResponseMeta = &schema.ResponseMeta{Usage: &schema.TokenUsage{
		PromptTokens:     int(input),
		CompletionTokens: int(output),
		PromptTokenDetails: schema.PromptTokenDetails{
			CachedTokens: int(cached),
		},
	}}
	return m
}

func toolMsg(name, args string) *schema.Message {
	return schema.AssistantMessage("", []schema.ToolCall{{
		ID: "call-1", Type: "function", Function: schema.FunctionCall{Name: name, Arguments: args},
	}})
}

func TestTextOnlyPolicyRetriesThreeTimesThenStops(t *testing.T) {
	fake := &fakeModel{replies: []*schema.Message{
		schema.AssistantMessage("one", nil),
		schema.AssistantMessage("two", nil),
		schema.AssistantMessage("three", nil),
		schema.AssistantMessage("four", nil),
	}}
	fin := &lifecycle{}
	gm := newGateModel(fake, nil, nil)
	gm.lifecycle = fin
	_, err := gm.Generate(context.Background(), []*schema.Message{schema.UserMessage("go")})
	if !errors.Is(err, ErrTextOnlyStop) {
		t.Fatalf("err=%v", err)
	}
	if fake.calls != 4 {
		t.Fatalf("calls=%d want 4", fake.calls)
	}
}

func TestTextOnlyFeedbackIsInjectedThenToolCallContinues(t *testing.T) {
	fake := &fakeModel{replies: []*schema.Message{
		schema.AssistantMessage("still thinking", nil),
		toolMsg("record_coverage", `{"surface":"GET /","risk_area":"auth","outcome":"no_issue_found","evidence":"checked"}`),
	}}
	gm := newGateModel(fake, nil, nil)
	gm.lifecycle = &lifecycle{}
	out, err := gm.Generate(context.Background(), []*schema.Message{schema.UserMessage("go")})
	if err != nil {
		t.Fatal(err)
	}
	if out == nil || len(out.ToolCalls) != 1 || fake.calls != 2 {
		t.Fatalf("out=%+v calls=%d", out, fake.calls)
	}
	in := fake.lastInput()
	if len(in) < 3 {
		t.Fatalf("feedback missing: %v", in)
	}
	if in[len(in)-1].Role != schema.User || !strings.Contains(in[len(in)-1].Content, "previous reply used no tools") {
		t.Fatalf("last message=%+v", in[len(in)-1])
	}
	if !strings.Contains(in[len(in)-2].Content, "still thinking") {
		t.Fatalf("previous assistant text not preserved: %+v", in[len(in)-2])
	}
	if gm.textOnly != 0 {
		t.Fatalf("textOnly=%d after tool call", gm.textOnly)
	}
}

func TestBudgetCapStopsAfterMeteredTurn(t *testing.T) {
	fake := &fakeModel{replies: []*schema.Message{
		usageMsg("", 1_000_000, 0, 0),
	}}
	var mu sync.Mutex
	var evs []*events.Event
	emit := func(ev *events.Event) { mu.Lock(); evs = append(evs, ev); mu.Unlock() }
	pricing, err := llm.LoadPricing(llm.PricingConfig{Input: f64p(1), CachedInput: f64p(0), Output: f64p(1)})
	if err != nil {
		t.Fatal(err)
	}
	m := newMeter(time.Now(), 0.5, pricing, emit)
	m.begin("lead", "lead", "mock/model", time.Now())
	gm := newGateModel(fake, nil, nil)
	gm.meter = m
	gm.agentID = "lead"
	gm.lifecycle = &lifecycle{}
	_, err = gm.Generate(context.Background(), []*schema.Message{schema.UserMessage("go")})
	if !errors.Is(err, ErrBudgetCap) {
		t.Fatalf("err=%v", err)
	}
	if m.spentUSD() != 1.0 {
		t.Fatalf("spent=%v", m.spentUSD())
	}
	mu.Lock()
	defer mu.Unlock()
	var usage, budget *events.Event
	for _, ev := range evs {
		switch ev.Type {
		case "usage_updated":
			usage = ev
		case "budget_updated":
			budget = ev
		}
	}
	if usage == nil || usage.SpentUSD == nil || *usage.SpentUSD != 1.0 {
		t.Fatalf("usage=%+v", usage)
	}
	if budget == nil || budget.SpentUSD == nil || *budget.SpentUSD != 1.0 || budget.CostComplete == nil || !*budget.CostComplete {
		t.Fatalf("budget=%+v", budget)
	}
}

func TestUnknownPricingUnbudgetedRunContinuesIncomplete(t *testing.T) {
	fake := &fakeModel{replies: []*schema.Message{
		usageMsg("", 1_000_000, 0, 100),
	}}
	var mu sync.Mutex
	var evs []*events.Event
	emit := func(ev *events.Event) { mu.Lock(); evs = append(evs, ev); mu.Unlock() }
	m := newMeter(time.Now(), 0, llm.PricingTable{}, emit)
	m.begin("lead", "lead", "mock/model", time.Now())
	gm := newGateModel(fake, nil, nil)
	gm.meter = m
	gm.agentID = "lead"
	gm.lifecycle = &lifecycle{finished: true}
	if _, err := gm.Generate(context.Background(), []*schema.Message{schema.UserMessage("go")}); err != nil {
		t.Fatal(err)
	}
	if m.spentUSD() != 0 || m.isCostComplete() {
		t.Fatalf("spent=%v complete=%v", m.spentUSD(), m.isCostComplete())
	}
	mu.Lock()
	defer mu.Unlock()
	for _, ev := range evs {
		if ev.Type == "budget_updated" {
			if ev.CostComplete == nil || *ev.CostComplete {
				t.Fatalf("budget=%+v", ev)
			}
		}
	}
}

func TestMeterPerAgentAndWorkerReserve(t *testing.T) {
	var mu sync.Mutex
	var evs []*events.Event
	emit := func(ev *events.Event) { mu.Lock(); evs = append(evs, ev); mu.Unlock() }
	pricing, _ := llm.LoadPricing(llm.PricingConfig{Input: f64p(0), CachedInput: f64p(0), Output: f64p(1)})

	m := newMeter(time.Now(), 1.0, pricing, emit)
	m.begin("lead", "lead", "model", time.Now())
	if m.record("lead", "model", &schema.TokenUsage{PromptTokens: 0, CompletionTokens: 800_000}) {
		t.Fatal("lead stopped under the full cap")
	}
	if !m.record("worker-1", "model", &schema.TokenUsage{PromptTokens: 0, CompletionTokens: 150_000}) {
		t.Fatal("worker reserve not enforced at 95% of cap")
	}
	if !m.overWorkerReserve() || m.overCap() {
		t.Fatalf("worker reserve=%v cap=%v", m.overWorkerReserve(), m.overCap())
	}
	if !m.record("lead", "model", &schema.TokenUsage{PromptTokens: 0, CompletionTokens: 100_000}) {
		t.Fatal("lead did not stop at the full run cap")
	}
	if !m.overCap() {
		t.Fatal("run total cap not reached")
	}

	// Per-agent cumulative usage: each record gets its own agent row.
	m3 := newMeter(time.Now(), 0, pricing, emit)
	m3.begin("lead", "lead", "model", time.Now())
	m3.begin("worker-1", "worker-1", "model", time.Now())
	m3.record("lead", "model", &schema.TokenUsage{PromptTokens: 1000, CompletionTokens: 100})
	m3.record("worker-1", "model", &schema.TokenUsage{PromptTokens: 2000, CompletionTokens: 200})
	u := m3.usage()
	if len(u.Agents) != 2 || u.Agents[0].AgentName != "lead" || u.Agents[1].AgentName != "worker-1" {
		t.Fatalf("agents=%+v", u.Agents)
	}
	if u.InputTokens != 3000 || u.Agents[0].InputTokens != 1000 || u.Agents[1].InputTokens != 2000 {
		t.Fatalf("usage=%+v", u)
	}
}

func f64p(v float64) *float64 { return &v }

var _ model.BaseModel[*schema.Message] = (*fakeModel)(nil)

func TestMeterResolvesPricingByResolvedModelRef(t *testing.T) {
	table, err := llm.LoadPricing(llm.PricingConfig{JSON: `{"deepseek-chat":{"input_per_mtok":1,"cached_input_per_mtok":0.1,"output_per_mtok":2}}`})
	if err != nil {
		t.Fatal(err)
	}
	m := newMeter(time.Now(), 0, table, func(*events.Event) {})
	m.begin("lead", "lead", "deepseek/deepseek-chat", time.Now())
	m.record("lead", "", &schema.TokenUsage{PromptTokens: 1_000_000, CompletionTokens: 0})
	if m.spentUSD() != 1.0 || !m.isCostComplete() {
		t.Fatalf("spent=%v complete=%v", m.spentUSD(), m.isCostComplete())
	}
}

func TestGateToolResultFlagsAndFinishedGate(t *testing.T) {
	ws, _ := tools.NewWorkspace(t.TempDir())
	built := buildHostTools(t, ws)
	ctrl := events.NewController(events.ControllerHooks{})
	var results []bool
	gated := &gateTool{
		next: softenToolError(built[0]), ctrl: ctrl, agentID: "lead",
		onResult: func(_ string, _ string, ok bool, _ string) { results = append(results, ok) },
	}
	if _, err := gated.InvokableRun(context.Background(), `{"command":"echo first"}`); err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 || !results[0] {
		t.Fatalf("result flags=%v", results)
	}
}

func TestUnknownToolRecoversThenContinues(t *testing.T) {
	ws, _ := tools.NewWorkspace(t.TempDir())
	built := buildHostTools(t, ws)
	fake := &fakeModel{replies: []*schema.Message{
		schema.AssistantMessage("", []schema.ToolCall{{ID: "u1", Type: "function", Function: schema.FunctionCall{Name: "does_not_exist", Arguments: `{}`}}}),
		schema.AssistantMessage("", []schema.ToolCall{{ID: "w1", Type: "function", Function: schema.FunctionCall{Name: "write_file", Arguments: `{"path":"recovered.txt","content":"ok"}`}}}),
		schema.AssistantMessage("done", nil),
	}}
	a, err := NewChatAgent(context.Background(), BuildConfig{Name: "lead", Model: fake, Tools: built, MaxIterations: 5})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Execute(context.Background(), a, "go", nil); err != nil {
		t.Fatalf("unknown tool aborted the loop: %v", err)
	}
	if data, err := os.ReadFile(filepath.Join(ws.Root, "recovered.txt")); err != nil || string(data) != "ok" {
		t.Fatalf("recovery write failed: %q %v", data, err)
	}
}

func TestWorkerBudgetReserveStopsBeforeLeadCap(t *testing.T) {
	pricing, _ := llm.LoadPricing(llm.PricingConfig{Input: f64p(0), CachedInput: f64p(0), Output: f64p(1)})
	m := newMeter(time.Now(), 1.0, pricing, func(*events.Event) {})
	m.begin("worker-1", "worker-1", "model", time.Now())
	fake := &fakeModel{replies: []*schema.Message{usageMsg("", 0, 0, 950_000)}}
	gm := newGateModel(fake, nil, nil)
	gm.meter = m
	gm.agentID = "worker-1"
	gm.lifecycle = &lifecycle{}
	_, err := gm.Generate(context.Background(), []*schema.Message{schema.UserMessage("go")})
	if !errors.Is(err, ErrBudgetCap) {
		t.Fatalf("err=%v", err)
	}
	if !m.overWorkerReserve() || m.overCap() {
		t.Fatalf("worker reserve=%v cap=%v spent=%v", m.overWorkerReserve(), m.overCap(), m.spentUSD())
	}
}

func TestMalformedToolArgumentsRecover(t *testing.T) {
	ws, _ := tools.NewWorkspace(t.TempDir())
	raw := buildHostTools(t, ws)
	built := make([]tool.InvokableTool, 0, len(raw))
	for _, t := range raw {
		built = append(built, softenToolError(t))
	}
	fake := &fakeModel{replies: []*schema.Message{
		schema.AssistantMessage("", []schema.ToolCall{{ID: "bad", Type: "function", Function: schema.FunctionCall{Name: "write_file", Arguments: `{`}}}),
		schema.AssistantMessage("", []schema.ToolCall{{ID: "good", Type: "function", Function: schema.FunctionCall{Name: "write_file", Arguments: `{"path":"ok.txt","content":"ok"}`}}}),
		schema.AssistantMessage("done", nil),
	}}
	a, err := NewChatAgent(context.Background(), BuildConfig{Name: "lead", Model: fake, Tools: built, MaxIterations: 5})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Execute(context.Background(), a, "go", nil); err != nil {
		t.Fatalf("malformed args aborted the loop: %v", err)
	}
	if data, err := os.ReadFile(filepath.Join(ws.Root, "ok.txt")); err != nil || string(data) != "ok" {
		t.Fatalf("recovery write failed: %q %v", data, err)
	}
}

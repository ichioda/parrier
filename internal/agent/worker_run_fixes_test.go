package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/cloudwego/eino/components/model"
	"github.com/cloudwego/eino/schema"
)

func TestWorkerRequestFallback(t *testing.T) {
	cases := []struct {
		name     string
		argsJSON string
		fallback string
		want     string
	}{
		{
			name:     "explicit request wins",
			argsJSON: `{"request":"inspect login"}`,
			fallback: "default task",
			want:     "inspect login",
		},
		{
			name:     "empty object falls back to registered task",
			argsJSON: `{}`,
			fallback: "Recon android://owasp.mstg.uncrackable3",
			want:     "Recon android://owasp.mstg.uncrackable3",
		},
		{
			name:     "empty string falls back to registered task",
			argsJSON: ``,
			fallback: "Recon android://owasp.mstg.uncrackable3",
			want:     "Recon android://owasp.mstg.uncrackable3",
		},
		{
			name:     "blank request field falls back to registered task",
			argsJSON: `{"request":"   "}`,
			fallback: "Recon android://owasp.mstg.uncrackable3",
			want:     "Recon android://owasp.mstg.uncrackable3",
		},
		{
			name:     "empty args and empty task still yields non-empty prompt",
			argsJSON: `{}`,
			fallback: "",
			want:     "Execute your assigned task.",
		},
		{
			name:     "plain non-json text passes through",
			argsJSON: "probe /admin",
			fallback: "default task",
			want:     "probe /admin",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := workerRequest(tc.argsJSON, tc.fallback); got != tc.want {
				t.Fatalf("workerRequest(%q, %q) = %q, want %q", tc.argsJSON, tc.fallback, got, tc.want)
			}
		})
	}
}

func TestAgentSpecListUnmarshalJSON(t *testing.T) {
	t.Run("array", func(t *testing.T) {
		var args workerSpawnArgs
		if err := json.Unmarshal([]byte(`{"agents":[{"role":"recon","task":"map target"}]}`), &args); err != nil {
			t.Fatalf("unmarshal array: %v", err)
		}
		if len(args.Agents) != 1 || args.Agents[0].Role != "recon" || args.Agents[0].Task != "map target" {
			t.Fatalf("unexpected specs: %+v", args.Agents)
		}
	})

	t.Run("stringified array", func(t *testing.T) {
		var args workerSpawnArgs
		payload := `{"agents":"[{\"role\":\"recon\",\"task\":\"map target\"}]"}`
		if err := json.Unmarshal([]byte(payload), &args); err != nil {
			t.Fatalf("unmarshal stringified array: %v", err)
		}
		if len(args.Agents) != 1 || args.Agents[0].Role != "recon" || args.Agents[0].Task != "map target" {
			t.Fatalf("unexpected specs: %+v", args.Agents)
		}
	})

	t.Run("truncated stringified array returns clear error", func(t *testing.T) {
		var args workerSpawnArgs
		payload := `{"agents":"[{\"role\":\"recon\",\"task\":\"truncated"}`
		err := json.Unmarshal([]byte(payload), &args)
		if err == nil || !strings.Contains(err.Error(), "JSON array") {
			t.Fatalf("want JSON array error, got %v", err)
		}
	})
}

type captureSeqModel struct {
	seen [][]*schema.Message
	idx  int
}

func (m *captureSeqModel) Generate(_ context.Context, in []*schema.Message, _ ...model.Option) (*schema.Message, error) {
	cp := append([]*schema.Message(nil), in...)
	m.seen = append(m.seen, cp)
	m.idx++
	if m.idx == 1 {
		// Simulate an empty response (output_tokens=0, no tool calls).
		return schema.AssistantMessage("", nil), nil
	}
	return &schema.Message{
		Role: schema.Assistant,
		ToolCalls: []schema.ToolCall{{
			ID:       "call_1",
			Function: schema.FunctionCall{Name: "wait_for_workers", Arguments: "{}"},
		}},
	}, nil
}

func (m *captureSeqModel) Stream(context.Context, []*schema.Message, ...model.Option) (*schema.StreamReader[*schema.Message], error) {
	return nil, nil
}

func (m *captureSeqModel) BindTools([]*schema.ToolInfo) error { return nil }

func TestGateModelEmptyReplyPreservesAssistantAlternation(t *testing.T) {
	cm := &captureSeqModel{}
	g := &gateModel{next: cm, maxChars: contextMaxChars}
	g.SetWorkersBusy(func() bool { return true })

	out, err := g.Generate(context.Background(), []*schema.Message{schema.UserMessage("start")})
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if len(out.ToolCalls) != 1 || out.ToolCalls[0].Function.Name != "wait_for_workers" {
		t.Fatalf("unexpected output: %+v", out)
	}
	if len(cm.seen) != 2 {
		t.Fatalf("model calls = %d, want 2", len(cm.seen))
	}
	second := cm.seen[1]
	if len(second) < 3 {
		t.Fatalf("second request too short: %d", len(second))
	}
	// Verify assistant placeholder sits between original user message and retry user nudge.
	if second[len(second)-2].Role != schema.Assistant || strings.TrimSpace(second[len(second)-2].Content) == "" {
		t.Fatalf("expected non-empty assistant placeholder before retry nudge, got %+v", second[len(second)-2])
	}
	if second[len(second)-1].Role != schema.User {
		t.Fatalf("expected retry user nudge last, got %+v", second[len(second)-1])
	}
}

func TestOpenItemsCappedAcrossMultipleWorkers(t *testing.T) {
	h := newHarness(t, "")
	// First worker records 6 open items, second tries 6 more: total open
	// worker items must stay capped at maxOpenItemRows (8).
	if err := h.lc.RecordOpenItems("recon", "recon", []string{"a1", "a2", "a3", "a4", "a5", "a6"}); err != nil {
		t.Fatal(err)
	}
	if err := h.lc.RecordOpenItems("exploit", "exploit", []string{"b1", "b2", "b3", "b4", "b5", "b6"}); err != nil {
		t.Fatal(err)
	}
	if n := len(h.lc.CoverageEntries()); n != maxOpenItemRows {
		t.Fatalf("rows after two workers = %d, want %d", n, maxOpenItemRows)
	}
	// Third worker adds 0 rows because budget is exhausted.
	if err := h.lc.RecordOpenItems("recon-2", "recon", []string{"c1", "c2"}); err != nil {
		t.Fatal(err)
	}
	if n := len(h.lc.CoverageEntries()); n != maxOpenItemRows {
		t.Fatalf("rows after third worker = %d, want %d", n, maxOpenItemRows)
	}
	// Reviewer open items bypass the worker cap.
	if err := h.lc.RecordOpenItems("reviewer", "reviewer", []string{"verify PoC"}); err != nil {
		t.Fatal(err)
	}
	if n := len(h.lc.CoverageEntries()); n != maxOpenItemRows+1 {
		t.Fatalf("rows after reviewer = %d, want %d", n, maxOpenItemRows+1)
	}
}

func TestStateBlockSurfacesTaskDoneWhenConfirmed(t *testing.T) {
	h := newHarness(t, "")
	h.lc.SetStopWhenDone(true)
	if strings.Contains(h.lc.StateBlock(), "task_done(") {
		t.Fatalf("StateBlock should not show task_done before any confirmed finding:\n%s", h.lc.StateBlock())
	}
	if _, err := h.lc.RecordFinding("recon", recordFindingArgs{
		Title: "Recovered secret", Severity: "low", Description: "d", Evidence: "making owasp great again",
	}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(h.lc.StateBlock(), "task_done(") {
		t.Fatalf("StateBlock missing task_done reminder after confirmed finding:\n%s", h.lc.StateBlock())
	}
}

func TestDiminishingReturnsNudger(t *testing.T) {
	confirmed := 0
	var notified []string
	n := newDiminishingReturnsNudger(2, true, func() int { return confirmed }, func(s string) {
		notified = append(notified, s)
	})

	// No confirmed findings yet -> dry workers do not trigger.
	n.RecordWorkerDone()
	n.RecordWorkerDone()
	if got := n.next(5, 100); len(got) != 0 {
		t.Fatalf("unexpected nudge with 0 findings: %v", got)
	}

	// Finding filed -> resets streak.
	confirmed = 1
	n.RecordWorkerDone()
	if got := n.next(6, 100); len(got) != 0 {
		t.Fatalf("unexpected nudge after productive worker: %v", got)
	}

	// Two consecutive dry workers -> fires once with task_done guidance.
	n.RecordWorkerDone()
	if got := n.next(7, 100); len(got) != 0 {
		t.Fatalf("fired after 1 dry worker: %v", got)
	}
	n.RecordWorkerDone()
	got := n.next(8, 100)
	if len(got) != 1 || !strings.Contains(got[0], "task_done") {
		t.Fatalf("want task_done convergence nudge, got %v", got)
	}
	if len(notified) != 1 {
		t.Fatalf("notify count = %d, want 1", len(notified))
	}
	// Never re-fires.
	n.RecordWorkerDone()
	if got2 := n.next(9, 100); len(got2) != 0 {
		t.Fatalf("nudger fired twice: %v", got2)
	}
}

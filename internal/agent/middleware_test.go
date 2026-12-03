package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cloudwego/eino/components/tool"

	"parrier/internal/llm"

	"parrier/internal/events"

	"github.com/cloudwego/eino/components/model"
	"github.com/cloudwego/eino/schema"
)

// TestPolicyMatrixIdentityToolCallArgsRedacted pins the tool_call event
// redaction that keeps identity_add/identity_replay/compare_identities
// secrets (token/headers/cookies) out of the NDJSON event log and stdout:
// the gate-model closures in run.go/worker_factory.go pass raw tool-call
// arguments through this helper before emitting events.NewToolCall.
func TestPolicyMatrixIdentityToolCallArgsRedacted(t *testing.T) {
	raw := map[string]any{
		"name": "user-a", "token": "bearer-secret",
		"headers": map[string]any{"Authorization": "Bearer bearer-secret"},
		"cookies": map[string]any{"session": "sid-secret"},
	}
	got := redactToolCallArgs("identity_add", raw)
	if got["name"] != "user-a" {
		t.Fatalf("non-secret field lost: %v", got)
	}
	for _, k := range []string{"token", "headers", "cookies"} {
		if got[k] != "***" {
			t.Fatalf("%s not redacted: %v", k, got)
		}
	}
	// A tool outside the identity set must pass through untouched.
	other := map[string]any{"token": "not-sensitive-here"}
	if got := redactToolCallArgs("http_request", other); got["token"] != "not-sensitive-here" {
		t.Fatalf("unrelated tool's args were redacted: %v", got)
	}
}

// The drain bug this pins: workers set NO onApplied callback, so their queued
// instructions used to sit in the controller forever (the take was hidden
// behind onApplied != nil). Any gateModel must drain its queue.
func TestGateModelDrainsWithoutOnApplied(t *testing.T) {
	ctrl := events.NewController(events.ControllerHooks{})
	fm := &fakeModel{replies: []*schema.Message{schema.AssistantMessage("ok", []schema.ToolCall{{ID: "t1", Function: schema.FunctionCall{Name: "noop", Arguments: "{}"}}})}}
	g := newGateModel(fm, ctrl, nil) // nil callback: the worker shape
	g.agentID = "worker-1"
	ctrl.QueueInstructionFor("worker-1", "check the s3 bucket policy")
	out, err := g.Generate(context.Background(), []*schema.Message{schema.UserMessage("go")})
	if err != nil || out == nil {
		t.Fatalf("generate: %v", err)
	}
	last := fm.inputs[len(fm.inputs)-1]
	found := false
	for _, m := range last {
		if m.Role == schema.User && strings.Contains(m.Content, "[USER INSTRUCTION]") && strings.Contains(m.Content, "s3 bucket") {
			found = true
		}
	}
	if !found {
		t.Fatalf("instruction never reached the worker's model input: %+v", last)
	}
}

func toolCallReply() *schema.Message {
	return schema.AssistantMessage("", []schema.ToolCall{{ID: "t1", Function: schema.FunctionCall{Name: "noop", Arguments: "{}"}}})
}

func TestStateBlockAppendedNotRecorded(t *testing.T) {
	fm := &fakeModel{replies: []*schema.Message{toolCallReply()}}
	g := newGateModel(fm, nil, nil)
	g.maxChars = 400 // force compaction to run; the block must still survive
	g.SetStateBlock(func() string { return "findings: 2" })
	in := []*schema.Message{schema.SystemMessage("sys")}
	for i := 0; i < 30; i++ {
		in = append(in, schema.UserMessage(strings.Repeat("x", 100)))
	}
	if _, err := g.Generate(context.Background(), in); err != nil {
		t.Fatal(err)
	}
	sent := fm.lastInput()
	if last := sent[len(sent)-1]; last.Content != "[RUN STATE]\nfindings: 2" {
		t.Fatalf("state block not last: %+v", last)
	}
	for _, m := range g.History() {
		if strings.Contains(m.Content, "[RUN STATE]") {
			t.Fatal("state block leaked into history")
		}
	}
	g.SetStateBlock(func() string { return "" })
	fm.replies = append(fm.replies, toolCallReply())
	_, _ = g.Generate(context.Background(), []*schema.Message{schema.UserMessage("go")})
	for _, m := range fm.lastInput() {
		if strings.Contains(m.Content, "[RUN STATE]") {
			t.Fatal("empty state produced a message")
		}
	}
}

func TestLoopDetectionReflectsOncePerHash(t *testing.T) {
	ctrl := events.NewController(events.ControllerHooks{})
	fm := &fakeModel{replies: []*schema.Message{toolCallReply(), toolCallReply()}}
	g := newGateModel(fm, ctrl, nil)
	g.SetLoopDetection(true)
	gt := &gateTool{next: fakeTool{}, ctrl: ctrl, loop: g.loop}
	for i := 0; i < 4; i++ { // key order differs: args are normalized
		args := `{"a":1,"b":2}`
		if i%2 == 1 {
			args = `{"b":2,"a":1}`
		}
		if _, err := gt.InvokableRun(context.Background(), args); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := g.Generate(context.Background(), []*schema.Message{schema.UserMessage("go")}); err != nil {
		t.Fatal(err)
	}
	want := "You have called noop with the same arguments 3 times."
	if n := strings.Count(dumpMessages(fm.lastInput()), want); n != 1 {
		t.Fatalf("reflection count=%d (4th call must not re-fire)", n)
	}
	if _, err := g.Generate(context.Background(), []*schema.Message{schema.UserMessage("go")}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(dumpMessages(fm.lastInput()), want) {
		t.Fatal("one-shot reflection repeated")
	}
}

func TestPreCallBudgetCheckStopsBeforeModel(t *testing.T) {
	pricing, _ := llm.LoadPricing(llm.PricingConfig{Input: f64p(1), CachedInput: f64p(0), Output: f64p(1)})
	build := func(id string) (*gateModel, *fakeModel) {
		m := newMeter(time.Now(), 1.0, pricing, func(*events.Event) {})
		m.begin(id, id, "mock/model", time.Now())
		m.record(id, "", &schema.TokenUsage{PromptTokens: 850_000}) // spent 0.85
		fm := &fakeModel{replies: []*schema.Message{toolCallReply()}}
		g := newGateModel(fm, nil, nil)
		g.meter, g.agentID = m, id
		return g, fm
	}
	// 160k chars = 40k tokens = $0.04: 0.89 is under both limits.
	small := []*schema.Message{schema.UserMessage(strings.Repeat("x", 160_000))}
	g, fm := build("lead")
	if _, err := g.Generate(context.Background(), small); err != nil || fm.calls != 1 {
		t.Fatalf("under cap: err=%v calls=%d", err, fm.calls)
	}
	// 960k tokens = $0.96: over the worker 90% reserve, so the worker stops
	// before paying.
	huge := []*schema.Message{schema.UserMessage(strings.Repeat("x", 960_000*4))}
	g, fm = build("worker-1")
	if _, err := g.Generate(context.Background(), huge); !errors.Is(err, ErrBudgetCap) || fm.calls != 0 {
		t.Fatalf("worker pre-call: err=%v calls=%d", err, fm.calls)
	}
	// The lead is exempt: the estimate ignores cache hits, and refusing its
	// call could cost the finish_scan that writes the report.
	g, fm = build("lead")
	if _, err := g.Generate(context.Background(), huge); fm.calls != 1 {
		t.Fatalf("lead must keep its call: err=%v calls=%d", err, fm.calls)
	}
}

// fakeTool blocks until released or its context dies; the zero value returns at once.
type fakeTool struct {
	started chan struct{}
	release chan struct{}
}

func (fakeTool) Info(context.Context) (*schema.ToolInfo, error) {
	return &schema.ToolInfo{Name: "noop"}, nil
}

func (f fakeTool) InvokableRun(ctx context.Context, _ string, _ ...tool.Option) (string, error) {
	if f.started == nil {
		return "ok", nil
	}
	close(f.started)
	select {
	case <-f.release:
		return "done", nil
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

func TestSeizeCancelsRunningToolPauseDoesNot(t *testing.T) {
	run := func(act func(*events.Controller)) (string, error) {
		ctrl := events.NewController(events.ControllerHooks{})
		ft := fakeTool{started: make(chan struct{}), release: make(chan struct{})}
		gt := &gateTool{next: ft, ctrl: ctrl}
		type res struct {
			out string
			err error
		}
		done := make(chan res, 1)
		go func() {
			o, e := gt.InvokableRun(context.Background(), "{}")
			done <- res{o, e}
		}()
		<-ft.started
		act(ctrl)
		select {
		case r := <-done:
			return r.out, r.err
		case <-time.After(200 * time.Millisecond):
			close(ft.release) // still running: not cancelled
			r := <-done
			return r.out, r.err
		}
	}
	if out, err := run(func(c *events.Controller) { c.Pause() }); err != nil || out != "done" {
		t.Fatalf("pause killed the tool: out=%q err=%v", out, err)
	}
	_, err := run(func(c *events.Controller) { c.Seize("stop") })
	var se *events.SeizeError
	if !errors.As(err, &se) {
		t.Fatalf("seize did not cancel the tool: %v", err)
	}
}

func TestCompactElidesOldToolResultsBeforeDropping(t *testing.T) {
	big := strings.Repeat("A", 5000) + " saved to /workspace/.tool-output/run-7.txt"
	msgs := []*schema.Message{
		schema.SystemMessage("sys"),
		schema.AssistantMessage("", []schema.ToolCall{{ID: "1", Function: schema.FunctionCall{Name: "exec_command", Arguments: "{}"}}}),
		schema.ToolMessage(big, "1"),
	}
	for i := 0; i < 12; i++ {
		msgs = append(msgs, schema.UserMessage(fmt.Sprint("recent ", i)))
	}
	got := Compact(msgs, 4000)
	if len(got) != len(msgs) {
		t.Fatalf("stage 1 should not drop anything: %d -> %d", len(msgs), len(got))
	}
	c := got[2].Content
	if !strings.HasPrefix(c, strings.Repeat("A", 600)) || !strings.Contains(c, "[…elided") || len(c) > 800 {
		t.Fatalf("bad elision: %q", c)
	}
	if got[2].ToolCallID != "1" || msgs[2].Content != big {
		t.Fatal("pairing lost or original mutated")
	}
	// The spill path sits past the kept prefix, so it must be carried over.
	if !strings.Contains(c, "/workspace/.tool-output/run-7.txt") {
		t.Fatalf("spill path lost: %q", c)
	}
}

// Past the budget, consecutive turns must share the previous output as an
// exact prefix (prompt cache) except at the rare batched boundary steps.
func TestCompactPrefixStableAcrossTurns(t *testing.T) {
	msgs := []*schema.Message{schema.SystemMessage("sys"), schema.UserMessage("task")}
	var prev []*schema.Message
	compacted, rewrites := 0, 0
	for turn := 0; turn < 60; turn++ {
		id := fmt.Sprint(turn)
		msgs = append(msgs,
			schema.AssistantMessage("", []schema.ToolCall{{ID: id, Function: schema.FunctionCall{Name: "exec_command", Arguments: "{}"}}}),
			schema.ToolMessage(fmt.Sprintf("%d %s", turn, strings.Repeat("r", 3000)), id))
		out := Compact(msgs, 80000)
		if totalChars(out) == totalChars(msgs) {
			continue
		}
		compacted++
		if prev != nil && (len(out) < len(prev) || dumpMessages(out[:len(prev)]) != dumpMessages(prev)) {
			rewrites++
		}
		prev = out
	}
	if compacted < 25 {
		t.Fatalf("compaction barely ran: %d turns", compacted)
	}
	if max := compacted / 4; rewrites > max { // a sliding boundary rewrites every turn

		t.Fatalf("prefix rewritten on %d of %d compacted turns (want <= %d)", rewrites, compacted, max)
	}
}

// The Anthropic cache breakpoint must sit on the last history message, not on
// the per-turn [RUN STATE]/[USER INSTRUCTION] blocks that never repeat.
func TestAnthropicBreakpointBeforeRunState(t *testing.T) {
	var body struct {
		Messages []struct {
			Content []map[string]any `json:"content"`
		} `json:"messages"`
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"m","type":"message","role":"assistant","model":"claude-x",
			"content":[{"type":"tool_use","id":"t2","name":"noop","input":{}}],
			"stop_reason":"tool_use","stop_sequence":null,"usage":{"input_tokens":1,"output_tokens":1}}`))
	}))
	defer server.Close()
	base, _, err := llm.NewChatModel(context.Background(), llm.Config{
		Model: "claude-x", APIBase: server.URL, Protocol: "anthropic", APIKey: "k",
	})
	if err != nil {
		t.Fatal(err)
	}
	ctrl := events.NewController(events.ControllerHooks{})
	g := newGateModel(base, ctrl, nil)
	g.agentID = "w"
	g.SetStateBlock(func() string { return "findings: 2" })
	ctrl.QueueInstructionFor("w", "check s3")
	in := []*schema.Message{
		schema.SystemMessage("sys"), schema.UserMessage("task"),
		schema.AssistantMessage("", []schema.ToolCall{{ID: "t1", Function: schema.FunctionCall{Name: "noop", Arguments: "{}"}}}),
		schema.ToolMessage("history tail", "t1"),
	}
	if _, err := g.Generate(context.Background(), in); err != nil {
		t.Fatal(err)
	}
	var marked []string
	for _, m := range body.Messages {
		for _, block := range m.Content {
			if _, ok := block["cache_control"]; ok {
				marked = append(marked, fmt.Sprint(block["text"], block["content"]))
			}
		}
	}
	if len(marked) != 1 || !strings.Contains(marked[0], "history tail") {
		t.Fatalf("breakpoint must be on the last history message only, got %q", marked)
	}
	if in[3].Extra != nil {
		t.Fatal("caller history mutated")
	}
}

func TestRedactToolArgsJSON(t *testing.T) {
	args := `{"identity":"user-a","method":"GET","url":"https://t/object","token":"secret-token","headers":{"Authorization":"Bearer secret"},"cookies":{"sid":"secret-cookie"}}`
	got := redactToolArgsJSON("identity_replay", args)
	for _, secret := range []string{"secret-token", "Bearer secret", "secret-cookie"} {
		if strings.Contains(got, secret) {
			t.Fatalf("redacted args leaked %q: %s", secret, got)
		}
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(got), &m); err != nil {
		t.Fatal(err)
	}
	if m["token"] != "***" || m["headers"] != "***" || m["cookies"] != "***" {
		t.Fatalf("secret-shaped fields not redacted: %s", got)
	}
	if m["url"] != "https://t/object" || m["identity"] != "user-a" {
		t.Fatalf("non-secret fields lost: %s", got)
	}
	if passthrough := redactToolArgsJSON("http_request", args); passthrough != args {
		t.Fatalf("non-identity tool must pass through: %s", passthrough)
	}
}

// soloWorkNudger: below threshold it must stay silent regardless of spawned().
func TestSoloWorkNudgerSilentBelowThreshold(t *testing.T) {
	n := newSoloWorkNudger(5, func() int { return 0 }, nil)
	for turn := 1; turn < 5; turn++ {
		if out := n.next(turn, 20); out != nil {
			t.Fatalf("turn %d: fired below threshold: %v", turn, out)
		}
	}
}

// soloWorkNudger: fires exactly once at/after threshold when spawned()==0,
// names spawn_agents, and never fires again even on later solo turns.
func TestSoloWorkNudgerFiresOnceAtThreshold(t *testing.T) {
	var notified []string
	n := newSoloWorkNudger(5, func() int { return 0 }, func(s string) { notified = append(notified, s) })
	out := n.next(5, 20)
	if len(out) != 1 || !strings.Contains(out[0], "spawn_agents") {
		t.Fatalf("turn 5: want one reminder naming spawn_agents, got %v", out)
	}
	if !strings.Contains(out[0], "solo for 5 turns") {
		t.Fatalf("reminder does not state the turn count: %v", out)
	}
	if len(notified) != 1 || notified[0] != out[0] {
		t.Fatalf("notify channel mismatch: %v", notified)
	}
	for turn := 6; turn <= 8; turn++ {
		if out := n.next(turn, 20); out != nil {
			t.Fatalf("turn %d: one-shot reminder re-fired: %v", turn, out)
		}
	}
	if len(notified) != 1 {
		t.Fatalf("notify called more than once: %v", notified)
	}
}

// soloWorkNudger: a worker already spawned by threshold suppresses the
// reminder; if spawned() later drops back to 0 (e.g. the worker finished) the
// reminder still fires once, since it was never consumed.
func TestSoloWorkNudgerSkipsWhenWorkerSpawned(t *testing.T) {
	spawned := 1
	n := newSoloWorkNudger(3, func() int { return spawned }, nil)
	if out := n.next(3, 20); out != nil {
		t.Fatalf("fired despite spawned()=1: %v", out)
	}
	if out := n.next(4, 20); out != nil {
		t.Fatalf("fired despite spawned()=1: %v", out)
	}
	spawned = 0
	out := n.next(5, 20)
	if len(out) != 1 {
		t.Fatalf("did not fire once spawned() dropped to 0: %v", out)
	}
	if out := n.next(6, 20); out != nil {
		t.Fatalf("re-fired after already firing once: %v", out)
	}
}

// The lead's modelWithGates.nudge composes finishNudger and soloWorkNudger:
// when both are due the same turn, both reminders must come back, finish
// first (ordering is not load-bearing, but pinned so a regression is visible).
func TestComposedLeadNudgeReturnsBothReminders(t *testing.T) {
	finishN := newFinishNudger(func() (string, bool) { return "vuln-0001", true }, nil)
	soloN := newSoloWorkNudger(1, func() int { return 0 }, nil)
	combined := func(turn, maxTurns int) []string {
		out := finishN.next(turn, maxTurns)
		return append(out, soloN.next(turn, maxTurns)...)
	}
	out := combined(1, 20)
	if len(out) != 2 {
		t.Fatalf("want 2 reminders when both are due, got %d: %v", len(out), out)
	}
	if !strings.Contains(out[0], "Objective satisfied") {
		t.Fatalf("finish reminder not first: %v", out)
	}
	if !strings.Contains(out[1], "spawn_agents") {
		t.Fatalf("solo reminder not second: %v", out)
	}
}

var _ model.BaseModel[*schema.Message] = (*fakeModel)(nil)

func deliveredGate(t *testing.T, replies int) (*gateModel, *fakeModel, *events.Controller, *steerInbox, *[]*events.Event) {
	t.Helper()
	ctrl := events.NewController(events.ControllerHooks{})
	fm := &fakeModel{}
	for i := 0; i < replies; i++ {
		fm.replies = append(fm.replies, toolCallReply())
	}
	g := newGateModel(fm, ctrl, nil)
	g.agentID = "recon"
	g.inbox = &steerInbox{}
	var got []*events.Event
	g.emit = func(e *events.Event) { got = append(got, e) }
	return g, fm, ctrl, g.inbox, &got
}

func TestGateEmitsDeliveredOnDrain(t *testing.T) {
	g, _, ctrl, inbox, got := deliveredGate(t, 2)
	ctrl.QueueInstructionFor("recon", "look at s3")
	inbox.Push("and iam")
	in := []*schema.Message{schema.UserMessage("go")}
	if _, err := g.Generate(context.Background(), in); err != nil {
		t.Fatal(err)
	}
	if len(*got) != 1 || (*got)[0].Type != "instruction_delivered" || (*got)[0].Agent != "recon" || *(*got)[0].Count != 2 {
		t.Fatalf("events: %+v", *got)
	}
	if _, err := g.Generate(context.Background(), in); err != nil {
		t.Fatal(err)
	}
	if len(*got) != 1 {
		t.Fatalf("second call emitted: %+v", *got)
	}
}

func TestRefusedCallKeepsSteer(t *testing.T) {
	g, _, _, inbox, got := deliveredGate(t, 1)
	g.turnLimit = 1
	g.turns = 1
	inbox.Push("steer me")
	if _, err := g.Generate(context.Background(), []*schema.Message{schema.UserMessage("go")}); !errors.Is(err, ErrAgentTurnLimit) {
		t.Fatalf("err = %v", err)
	}
	if inbox.pendingCount() != 1 || len(*got) != 0 {
		t.Fatalf("steer swallowed: pending=%d events=%d", inbox.pendingCount(), len(*got))
	}
}

func TestDeliveredSteerStaysInHistory(t *testing.T) {
	g, fm, _, inbox, _ := deliveredGate(t, 2)
	in := []*schema.Message{schema.UserMessage("go")}
	inbox.Push("pivot to graphql")
	if _, err := g.Generate(context.Background(), in); err != nil {
		t.Fatal(err)
	}
	// The loop's state grew by an assistant reply and a tool result.
	in2 := append(append([]*schema.Message(nil), in...), toolCallReply(), schema.ToolMessage("ok", "t1"))
	if _, err := g.Generate(context.Background(), in2); err != nil {
		t.Fatal(err)
	}
	sent := fm.lastInput()
	idx := -1
	for i, m := range sent {
		if strings.Contains(m.Content, "pivot to graphql") {
			idx = i
		}
	}
	if idx != 1 {
		t.Fatalf("steer should replay at its original position 1, got %d: %+v", idx, sent)
	}
	if idx == len(sent)-1 {
		t.Fatal("old steer replayed as the newest message")
	}
}

func TestPausedGateDoesNotDeliver(t *testing.T) {
	g, _, ctrl, inbox, got := deliveredGate(t, 1)
	ctrl.PauseAgent("recon")
	inbox.Push("hold on")
	done := make(chan error, 1)
	go func() {
		_, err := g.Generate(context.Background(), []*schema.Message{schema.UserMessage("go")})
		done <- err
	}()
	time.Sleep(100 * time.Millisecond)
	if inbox.pendingCount() != 1 {
		t.Fatal("steer drained while paused")
	}
	ctrl.ResumeAgent("recon")
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if len(*got) != 1 {
		t.Fatalf("want one delivery after resume, got %d", len(*got))
	}
}

func TestRefusedBudgetAndStreamKeepSteer(t *testing.T) {
	g, _, _, inbox, got := deliveredGate(t, 1)
	g.meter = newMeter(time.Now(), 0, llm.PricingTable{}, nil)
	g.meter.begin("recon", "recon", "m", time.Now())
	g.meter.ExtendAgentBudget("recon", 1)
	g.meter.mu.Lock()
	g.meter.agents["recon"].spent = 5
	g.meter.mu.Unlock()
	inbox.Push("keep me")
	in := []*schema.Message{schema.UserMessage("go")}
	if _, err := g.Generate(context.Background(), in); !errors.Is(err, ErrBudgetCap) {
		t.Fatalf("generate err = %v", err)
	}
	if _, err := g.Stream(context.Background(), in); !errors.Is(err, ErrBudgetCap) {
		t.Fatalf("stream budget err = %v", err)
	}
	g.meter = nil
	g.turnLimit, g.turns = 1, 1
	if _, err := g.Stream(context.Background(), in); !errors.Is(err, ErrAgentTurnLimit) {
		t.Fatalf("stream turn err = %v", err)
	}
	if inbox.pendingCount() != 1 || len(*got) != 0 {
		t.Fatalf("steer swallowed: pending=%d events=%d", inbox.pendingCount(), len(*got))
	}
}

// ctxModel blocks its first call until the context is cancelled, then records
// every request it receives.
type ctxModel struct {
	mu     sync.Mutex
	inputs [][]*schema.Message
	first  chan struct{}
}

func (c *ctxModel) Generate(ctx context.Context, in []*schema.Message, _ ...model.Option) (*schema.Message, error) {
	c.mu.Lock()
	c.inputs = append(c.inputs, append([]*schema.Message(nil), in...))
	n := len(c.inputs)
	c.mu.Unlock()
	if n == 1 {
		close(c.first)
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return toolCallReply(), nil
}

func (c *ctxModel) Stream(context.Context, []*schema.Message, ...model.Option) (*schema.StreamReader[*schema.Message], error) {
	return nil, errors.New("stream not used")
}

func TestInterruptCarriesSteerIntoRetry(t *testing.T) {
	ctrl := events.NewController(events.ControllerHooks{})
	cm := &ctxModel{first: make(chan struct{})}
	g := newGateModel(cm, ctrl, nil)
	g.agentID = "lead"
	var got []*events.Event
	g.emit = func(e *events.Event) { got = append(got, e) }
	done := make(chan error, 1)
	go func() {
		_, err := g.Generate(context.Background(), []*schema.Message{schema.UserMessage("go")})
		done <- err
	}()
	<-cm.first
	ctrl.QueueInstructionFor("lead", "pivot now")
	ctrl.InterruptFor("lead")
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	cm.mu.Lock()
	defer cm.mu.Unlock()
	if len(cm.inputs) != 2 || !containsContent(cm.inputs[1], "pivot now") {
		t.Fatalf("retry lacks the steer: %d calls", len(cm.inputs))
	}
	if len(got) != 1 || got[0].Type != "instruction_delivered" {
		t.Fatalf("want exactly one instruction_delivered, got %+v", got)
	}
}

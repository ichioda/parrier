package agent

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cloudwego/eino/components/model"
	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/schema"

	"parrier/internal/events"
)

// bgWaitTimeout bounds every blocking call in these tests so a regression fails
// instead of hanging the run.
const bgWaitTimeout = 10 * time.Second

func bgCtx(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), bgWaitTimeout)
	t.Cleanup(cancel)
	return ctx
}

// bgRegistry builds a registry whose workers come from build. Shutdown runs at
// cleanup, after any release a test registers later (cleanups are LIFO).
func bgRegistry(t *testing.T, build func(name string, role Role) *WorkerAgent) *WorkerRegistry {
	t.Helper()
	reg := NewWorkerRegistry(func(_ context.Context, spec AgentSpec, name string, _ int) (*WorkerAgent, error) {
		return build(name, spec.Role), nil
	}, 10, 4, 2)
	t.Cleanup(reg.Shutdown)
	return reg
}

func spawnRoles(t *testing.T, reg *WorkerRegistry, roles ...Role) {
	t.Helper()
	if _, err := reg.Spawn(context.Background(), specs(roles...), "lead", 1); err != nil {
		t.Fatal(err)
	}
}

// bgFinishReply is a scripted model turn that calls agent_finish with summary.
func bgFinishReply(summary string) *schema.Message {
	return schema.AssistantMessage("", []schema.ToolCall{{
		ID: "finish-" + summary, Type: "function",
		Function: schema.FunctionCall{Name: "agent_finish", Arguments: `{"summary":"` + summary + `"}`},
	}})
}

// bgWorker is a single-turn worker wired with agent_finish plus extra tools.
func bgWorker(t *testing.T, name, role string, m model.BaseModel[*schema.Message], extra ...tool.InvokableTool) *WorkerAgent {
	t.Helper()
	state := &workerState{}
	finish, err := newAgentFinishTool(state, name, role, nil)
	if err != nil {
		t.Fatal(err)
	}
	return singleTurnWorker(t, name, role, m, state, append(extra, finish))
}

// ctxBlockModel blocks every model call until its context ends or release closes.
type ctxBlockModel struct {
	entered chan struct{}
	release chan struct{}
}

func (m *ctxBlockModel) Generate(ctx context.Context, _ []*schema.Message, _ ...model.Option) (*schema.Message, error) {
	select {
	case m.entered <- struct{}{}:
	default:
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-m.release:
		return schema.AssistantMessage("done", nil), nil
	}
}

func (m *ctxBlockModel) Stream(context.Context, []*schema.Message, ...model.Option) (*schema.StreamReader[*schema.Message], error) {
	return nil, errors.New("stream not used")
}

// bgEventSink returns an emit hook and the channel it feeds.
func bgEventSink() (func(*events.Event), chan *events.Event) {
	ch := make(chan *events.Event, 32)
	return func(ev *events.Event) { ch <- ev }, ch
}

func waitEvent(t *testing.T, ch <-chan *events.Event, typ string) *events.Event {
	t.Helper()
	deadline := time.After(bgWaitTimeout)
	for {
		select {
		case ev := <-ch:
			if ev.Type == typ {
				return ev
			}
		case <-deadline:
			t.Fatalf("no %s event within %s", typ, bgWaitTimeout)
		}
	}
}

// The core behaviour: a fast background worker's result is collected while a
// slow one is still running, instead of waiting for the slowest.
func TestBackgroundFastWorkerReturnsBeforeSlowFinishes(t *testing.T) {
	release := make(chan struct{})
	closeRelease := sync.OnceFunc(func() { close(release) })
	reg := bgRegistry(t, func(name string, role Role) *WorkerAgent {
		if role == RoleRecon {
			return bgWorker(t, name, string(role), &fakeModel{replies: []*schema.Message{bgFinishReply("fast done")}})
		}
		return bgWorker(t, name, string(role), &fakeModel{block: release, replies: []*schema.Message{bgFinishReply("slow done")}})
	})
	t.Cleanup(closeRelease)
	spawnRoles(t, reg, RoleRecon, RoleExploit)
	for _, name := range []string{"recon", "exploit"} {
		if handled, err := reg.Start(name, `{"request":"go"}`, nil); !handled || err != nil {
			t.Fatalf("Start(%s) = %v, %v", name, handled, err)
		}
	}

	ctx := bgCtx(t)
	first, err := reg.WaitCompletions(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(first) != 1 || first[0].Name != "recon" || !strings.Contains(first[0].Text, "fast done") {
		t.Fatalf("first completions = %+v, want only the fast worker", first)
	}
	if got := reg.InFlight(); !reflect.DeepEqual(got, []string{"exploit"}) {
		t.Fatalf("in flight after the fast completion = %v, want [exploit]", got)
	}

	closeRelease()
	second, err := reg.WaitCompletions(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(second) != 1 || second[0].Name != "exploit" || !strings.Contains(second[0].Text, "slow done") {
		t.Fatalf("second completions = %+v, want the slow worker", second)
	}
	if n := reg.PendingCompletions(); n != 0 {
		t.Fatalf("pending after collecting everything = %d", n)
	}
}

func TestBackgroundStartRefusesBusyAndUnknown(t *testing.T) {
	release := make(chan struct{})
	closeRelease := sync.OnceFunc(func() { close(release) })
	reg := bgRegistry(t, func(name string, role Role) *WorkerAgent {
		return bgWorker(t, name, string(role), &fakeModel{block: release, replies: []*schema.Message{bgFinishReply("ok")}})
	})
	t.Cleanup(closeRelease)
	spawnRoles(t, reg, RoleRecon)

	if handled, err := reg.Start("recon", "{}", nil); !handled || err != nil {
		t.Fatalf("first Start = %v, %v", handled, err)
	}
	if handled, err := reg.Start("recon", "{}", nil); !handled || !errors.Is(err, ErrWorkerBusy) {
		t.Fatalf("second Start while running = %v, %v; want ErrWorkerBusy", handled, err)
	}
	if handled, err := reg.Start("nope", "{}", nil); handled || err != nil {
		t.Fatalf("Start on unknown worker = %v, %v; want handled=false", handled, err)
	}

	closeRelease()
	if _, err := reg.WaitCompletions(bgCtx(t), nil); err != nil {
		t.Fatal(err)
	}
	// The busy refusal clears once the invocation has finished.
	if handled, err := reg.Start("recon", "{}", nil); !handled || err != nil {
		t.Fatalf("Start after completion = %v, %v", handled, err)
	}
	if _, err := reg.WaitCompletions(bgCtx(t), nil); err != nil {
		t.Fatal(err)
	}
}

// A worker that raises request_decision parks: it stays in flight, the operator
// sees decision_requested tagged with the worker, and answering that ID resumes
// the run to its normal completion. The answer must reach the model as the tool
// result.
func TestBackgroundDecisionParksAndResumesOnAnswer(t *testing.T) {
	decTool, err := NewDecisionTool("recon")
	if err != nil {
		t.Fatal(err)
	}
	m := &fakeModel{replies: []*schema.Message{
		schema.AssistantMessage("", []schema.ToolCall{{
			ID: "d1", Type: "function",
			Function: schema.FunctionCall{Name: "request_decision", Arguments: `{"question":"scan prod?","options":["yes","no"],"default":"no"}`},
		}}),
		bgFinishReply("checked the login flow"),
	}}
	reg := bgRegistry(t, func(name string, role Role) *WorkerAgent {
		return bgWorker(t, name, string(role), m, decTool)
	})
	reg.SetOperator(true)
	emit, seen := bgEventSink()
	reg.SetEmit(emit)
	spawnRoles(t, reg, RoleRecon)

	if handled, err := reg.Start("recon", "{}", nil); !handled || err != nil {
		t.Fatalf("Start = %v, %v", handled, err)
	}
	req := waitEvent(t, seen, "decision_requested")
	if req.Agent != "recon" || req.ID == "" {
		t.Fatalf("decision_requested agent=%q id=%q, want agent recon and a request id", req.Agent, req.ID)
	}
	if got := reg.InFlight(); !reflect.DeepEqual(got, []string{"recon"}) {
		t.Fatalf("parked worker must stay in flight, got %v", got)
	}
	if reg.ResolveDecision(OperatorItem{ID: "no-such-request", Kind: KindDecision, Decision: "no"}) {
		t.Fatal("unknown request id must not resolve")
	}
	if !reg.ResolveDecision(OperatorItem{ID: req.ID, Kind: KindDecision, Decision: "yes"}) {
		t.Fatal("the parked request must resolve by its id")
	}
	if reg.ResolveDecision(OperatorItem{ID: req.ID, Kind: KindDecision, Decision: "no"}) {
		t.Fatal("a request answers only once")
	}

	done, err := reg.WaitCompletions(bgCtx(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(done) != 1 || !strings.Contains(done[0].Text, "checked the login flow") {
		t.Fatalf("completions after resume = %+v", done)
	}
	answered := false
	for _, msg := range m.lastInput() {
		if msg.Role == schema.Tool && msg.Content == "yes" {
			answered = true
		}
	}
	if !answered {
		t.Fatal("the operator's answer did not reach the worker as the request_decision result")
	}
}

// With no operator connected, a worker that pauses for a decision ends at once
// with ErrWorkerNeedsOperator and never emits a prompt nobody can answer.
func TestBackgroundDecisionWithoutOperatorEndsWithNeedsOperator(t *testing.T) {
	decTool, err := NewDecisionTool("recon")
	if err != nil {
		t.Fatal(err)
	}
	m := &fakeModel{replies: []*schema.Message{
		schema.AssistantMessage("", []schema.ToolCall{{
			ID: "d1", Type: "function",
			Function: schema.FunctionCall{Name: "request_decision", Arguments: `{"question":"scan prod?"}`},
		}}),
	}}
	reg := bgRegistry(t, func(name string, role Role) *WorkerAgent {
		return bgWorker(t, name, string(role), m, decTool)
	})
	errCh := make(chan error, 1)
	reg.SetOnDone(func(_, _ string, err error) string {
		errCh <- err
		return "ended without operator"
	})
	emit, seen := bgEventSink()
	reg.SetEmit(emit)
	spawnRoles(t, reg, RoleRecon)

	if _, err := reg.Start("recon", "{}", nil); err != nil {
		t.Fatal(err)
	}
	done, err := reg.WaitCompletions(bgCtx(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(done) != 1 || done[0].Text != "ended without operator" {
		t.Fatalf("completions = %+v", done)
	}
	if err := <-errCh; !errors.Is(err, ErrWorkerNeedsOperator) {
		t.Fatalf("worker end err = %v, want ErrWorkerNeedsOperator", err)
	}
	for drained := false; !drained; {
		select {
		case ev := <-seen:
			if ev.Type == "decision_requested" {
				t.Fatal("no operator is connected, so no decision_requested may be emitted")
			}
		default:
			drained = true
		}
	}
	if got := reg.InFlight(); len(got) != 0 {
		t.Fatalf("in flight after end = %v", got)
	}
}

func TestBackgroundStopAgentCancelsRun(t *testing.T) {
	blocked := &ctxBlockModel{entered: make(chan struct{}, 1), release: make(chan struct{})}
	reg := bgRegistry(t, func(name string, role Role) *WorkerAgent {
		return bgWorker(t, name, string(role), blocked)
	})
	spawnRoles(t, reg, RoleRecon)
	if _, err := reg.Start("recon", "{}", nil); err != nil {
		t.Fatal(err)
	}
	select {
	case <-blocked.entered:
	case <-time.After(bgWaitTimeout):
		t.Fatal("worker never reached its model call")
	}
	if !reg.StopAgent("recon") {
		t.Fatal("StopAgent should reach the background invocation")
	}
	done, err := reg.WaitCompletions(bgCtx(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(done) != 1 || !strings.Contains(done[0].Text, "recon") {
		t.Fatalf("completions after stop = %+v", done)
	}
}

// Shutdown cancels a model-blocked run and a parked decision, then returns only
// after both goroutines have finished their end-of-life work (OnDone). The
// counter is the exit flag: it is bumped in the goroutine right before exit.
func TestBackgroundShutdownCancelsAndWaitsForEveryWorker(t *testing.T) {
	blocked := &ctxBlockModel{entered: make(chan struct{}, 1), release: make(chan struct{})}
	decTool, err := NewDecisionTool("exploit")
	if err != nil {
		t.Fatal(err)
	}
	parkModel := &fakeModel{replies: []*schema.Message{
		schema.AssistantMessage("", []schema.ToolCall{{
			ID: "d1", Type: "function",
			Function: schema.FunctionCall{Name: "request_decision", Arguments: `{"question":"go?"}`},
		}}),
	}}
	reg := bgRegistry(t, func(name string, role Role) *WorkerAgent {
		if role == RoleRecon {
			return bgWorker(t, name, string(role), blocked)
		}
		return bgWorker(t, name, string(role), parkModel, decTool)
	})
	reg.SetOperator(true)
	var exited atomic.Int32
	reg.SetOnDone(func(name, _ string, _ error) string {
		exited.Add(1)
		return name
	})
	emit, seen := bgEventSink()
	reg.SetEmit(emit)
	spawnRoles(t, reg, RoleRecon, RoleExploit)
	for _, name := range []string{"recon", "exploit"} {
		if _, err := reg.Start(name, "{}", nil); err != nil {
			t.Fatal(err)
		}
	}
	select {
	case <-blocked.entered:
	case <-time.After(bgWaitTimeout):
		t.Fatal("recon never reached its model call")
	}
	waitEvent(t, seen, "decision_requested")

	reg.Shutdown()
	if n := exited.Load(); n != 2 {
		t.Fatalf("Shutdown returned with %d of 2 workers exited", n)
	}
	if got := reg.InFlight(); len(got) != 0 {
		t.Fatalf("in flight after Shutdown = %v", got)
	}
	if n := reg.PendingCompletions(); n != 2 {
		t.Fatalf("completions queued at Shutdown = %d, want 2", n)
	}
	if handled, err := reg.Start("recon", "{}", nil); !handled || err == nil {
		t.Fatalf("Start after Shutdown = %v, %v; want an error", handled, err)
	}
	reg.Shutdown() // idempotent
}

func TestWaitWorkersToolOutput(t *testing.T) {
	empty := NewWorkerRegistry(nil, 10, 2, 2)
	emptyTool, err := NewWaitWorkersTool(empty, nil)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := emptyTool.InvokableRun(bgCtx(t), "{}"); err != nil || out != "no workers running" {
		t.Fatalf("empty registry = %q, %v; want \"no workers running\"", out, err)
	}

	release := make(chan struct{})
	closeRelease := sync.OnceFunc(func() { close(release) })
	reg := bgRegistry(t, func(name string, role Role) *WorkerAgent {
		if role == RoleRecon {
			return bgWorker(t, name, string(role), &fakeModel{replies: []*schema.Message{bgFinishReply("fast done")}})
		}
		return bgWorker(t, name, string(role), &fakeModel{block: release, replies: []*schema.Message{bgFinishReply("slow done")}})
	})
	t.Cleanup(closeRelease)
	spawnRoles(t, reg, RoleRecon, RoleExploit)
	for _, name := range []string{"recon", "exploit"} {
		if _, err := reg.Start(name, "{}", nil); err != nil {
			t.Fatal(err)
		}
	}
	waitTool, err := NewWaitWorkersTool(reg, nil)
	if err != nil {
		t.Fatal(err)
	}

	out, err := waitTool.InvokableRun(bgCtx(t), "{}")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(out, "### recon\n") || !strings.Contains(out, "fast done") ||
		!strings.HasSuffix(out, "\n\nstill running: exploit") || strings.Contains(out, "### exploit") {
		t.Fatalf("first wait output = %q", out)
	}

	closeRelease()
	out, err = waitTool.InvokableRun(bgCtx(t), "{}")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(out, "### exploit\n") || !strings.Contains(out, "slow done") || strings.Contains(out, "still running") {
		t.Fatalf("second wait output = %q", out)
	}

	out, err = waitTool.InvokableRun(bgCtx(t), "{}")
	if err != nil || out != "no workers running" {
		t.Fatalf("wait with nothing running = %q, %v; want \"no workers running\"", out, err)
	}
}

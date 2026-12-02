package agent

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/cloudwego/eino/components/model"
	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/schema"

	"parrier/internal/events"
)

// trivialFactory builds a single-turn worker that replies "ok" and finishes.
func trivialFactory(t *testing.T) WorkerFactory {
	return func(ctx context.Context, spec AgentSpec, name string, depth int) (*WorkerAgent, error) {
		fake := &fakeModel{replies: []*schema.Message{schema.AssistantMessage("ok", nil)}}
		return singleTurnWorker(t, name, string(spec.Role), fake, nil, nil), nil
	}
}

func specs(roles ...Role) []AgentSpec {
	out := make([]AgentSpec, 0, len(roles))
	for _, r := range roles {
		out = append(out, AgentSpec{Role: r, Task: "t"})
	}
	return out
}

func TestRegistrySpawnLimits(t *testing.T) {
	ctx := context.Background()
	reg := NewWorkerRegistry(trivialFactory(t), 3, 2, 2)

	if _, err := reg.Spawn(ctx, specs(RoleRecon, RoleExploit, RoleValidate), "lead", 1); err == nil {
		t.Fatal("batch larger than max concurrent should be refused")
	}
	if _, err := reg.Spawn(ctx, specs(RoleRecon), "lead", 3); err == nil {
		t.Fatal("depth over max should be refused")
	}
	if _, err := reg.Spawn(ctx, []AgentSpec{{Role: "bogus", Task: "t"}}, "lead", 1); err == nil {
		t.Fatal("invalid role should be refused")
	}
	if _, err := reg.Spawn(ctx, []AgentSpec{{Role: RoleRecon, Task: "  "}}, "lead", 1); err == nil {
		t.Fatal("empty task should be refused")
	}
	// Fill to the total cap, then one more batch must be refused.
	if _, err := reg.Spawn(ctx, specs(RoleRecon, RoleExploit), "lead", 1); err != nil {
		t.Fatal(err)
	}
	if _, err := reg.Spawn(ctx, specs(RoleValidate, RoleReport), "lead", 1); err == nil {
		t.Fatal("total over max should be refused")
	}
	if reg.Total() != 2 {
		t.Fatalf("total=%d", reg.Total())
	}
}

func TestRegistryUniqueNamesAndList(t *testing.T) {
	ctx := context.Background()
	reg := NewWorkerRegistry(trivialFactory(t), 10, 4, 3)

	names, err := reg.Spawn(ctx, specs(RoleRecon, RoleRecon), "lead", 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(names) != 2 || names[0] != "recon" || names[1] != "recon-2" {
		t.Fatalf("names=%v", names)
	}
	infos := reg.ToolInfos(ctx)
	got := map[string]bool{}
	for _, i := range infos {
		got[i.Name] = true
	}
	if !got["recon"] || !got["recon-2"] {
		t.Fatalf("tool infos=%v", got)
	}
	list := reg.List()
	if len(list) != 2 || list[0].Role != "recon" || list[0].Parent != "lead" || list[0].Depth != 1 {
		t.Fatalf("list=%+v", list)
	}
	// Spawn only registers the workers as callable tools; neither has been
	// invoked yet, so both start idle and Active() (which counts "running")
	// sees none.
	if list[0].Status != workerIdle || list[1].Status != workerIdle {
		t.Fatalf("spawned workers should start idle, got %+v", list)
	}
	if active := reg.Active(); len(active) != 0 {
		t.Fatalf("active before any invoke=%v", active)
	}
	if _, _, err := reg.Invoke(ctx, "recon", `{"request":"look"}`); err != nil {
		t.Fatal(err)
	}
	if _, _, err := reg.Invoke(ctx, "recon-2", `{"request":"look"}`); err != nil {
		t.Fatal(err)
	}
	// Invoke sets running; nothing has moved either to a terminal status yet
	// (that is the caller's job, via SetStatus, once Invoke returns).
	if active := reg.Active(); len(active) != 2 {
		t.Fatalf("active after invoke=%v", active)
	}
	reg.SetStatus("recon", "completed")
	if active := reg.Active(); len(active) != 1 || active[0] != "recon-2" {
		t.Fatalf("active after status=%v", active)
	}
}

// TestRegistryInvokeEmitsAgentStartedOnce: agent_started fires exactly once,
// on the worker's first Invoke, not at Spawn — a spawned-but-never-invoked
// worker must not appear as running in the event stream (and the TUI it
// drives). A second invocation of the same worker must not re-emit it.
func TestRegistryInvokeEmitsAgentStartedOnce(t *testing.T) {
	ctx := context.Background()
	reg := NewWorkerRegistry(trivialFactory(t), 10, 2, 2)
	var mu sync.Mutex
	var started []*events.Event
	reg.SetEmit(func(e *events.Event) {
		if e.Type == "agent_started" {
			mu.Lock()
			started = append(started, e)
			mu.Unlock()
		}
	})

	if _, err := reg.Spawn(ctx, specs(RoleRecon), "lead", 1); err != nil {
		t.Fatal(err)
	}
	if list := reg.List(); len(list) != 1 || list[0].Status != workerIdle {
		t.Fatalf("spawned worker should start idle, got %+v", list)
	}
	mu.Lock()
	if len(started) != 0 {
		t.Fatalf("agent_started fired at spawn, want none yet: %v", started)
	}
	mu.Unlock()

	if _, _, err := reg.Invoke(ctx, "recon", `{"request":"a"}`); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	if len(started) != 1 || started[0].Name != "recon" || started[0].Role != "recon" {
		t.Fatalf("want exactly one agent_started for recon after first invoke, got %+v", started)
	}
	mu.Unlock()
	if list := reg.List(); len(list) != 1 || list[0].Status != workerRunning {
		t.Fatalf("status after invoke=%+v, want running (terminal status is the caller's job)", list)
	}

	if _, _, err := reg.Invoke(ctx, "recon", `{"request":"b"}`); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	if len(started) != 1 {
		t.Fatalf("second invocation re-emitted agent_started: %+v", started)
	}
	mu.Unlock()

	reg.SetStatus("recon", events.AgentCompleted)
	if list := reg.List(); len(list) != 1 || list[0].Status != events.AgentCompleted {
		t.Fatalf("terminal status not applied: %+v", list)
	}
}

func TestRegistryInvoke(t *testing.T) {
	ctx := context.Background()
	reg := NewWorkerRegistry(trivialFactory(t), 10, 2, 2)
	if _, err := reg.Spawn(ctx, specs(RoleRecon), "lead", 1); err != nil {
		t.Fatal(err)
	}
	out, handled, err := reg.Invoke(ctx, "recon", `{"request":"look around"}`)
	if err != nil || !handled {
		t.Fatalf("handled=%v err=%v", handled, err)
	}
	if out == "" {
		t.Fatal("empty worker output")
	}
	if _, handled, _ := reg.Invoke(ctx, "nope", `{}`); handled {
		t.Fatal("unknown worker should not be handled")
	}
	if _, ok := reg.Lookup("recon"); !ok {
		t.Fatal("lookup missed registered worker")
	}
}

// stallModel signals entry on entered, then blocks until release is closed, so
// a test can observe exactly when a worker's model is executing.
type stallModel struct {
	entered chan struct{}
	release chan struct{}
}

func (m *stallModel) Generate(ctx context.Context, _ []*schema.Message, _ ...model.Option) (*schema.Message, error) {
	m.entered <- struct{}{}
	<-m.release
	return schema.AssistantMessage("ok", nil), nil
}

func (m *stallModel) Stream(context.Context, []*schema.Message, ...model.Option) (*schema.StreamReader[*schema.Message], error) {
	return nil, context.Canceled
}

func TestRegistryConcurrencySemaphore(t *testing.T) {
	ctx := context.Background()
	release := make(chan struct{})
	models := []*stallModel{
		{entered: make(chan struct{}, 1), release: release},
		{entered: make(chan struct{}, 1), release: release},
	}
	idx := 0
	factory := func(_ context.Context, spec AgentSpec, name string, depth int) (*WorkerAgent, error) {
		m := models[idx]
		idx++
		return singleTurnWorker(t, name, string(spec.Role), m, nil, nil), nil
	}
	reg := NewWorkerRegistry(factory, 10, 1, 2)
	// maxConcurrent=1 caps a batch at 1, so register the two workers separately.
	if _, err := reg.Spawn(ctx, specs(RoleRecon), "lead", 1); err != nil {
		t.Fatal(err)
	}
	if _, err := reg.Spawn(ctx, specs(RoleExploit), "lead", 1); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); reg.Invoke(ctx, "recon", `{"request":"a"}`) }()
	<-models[0].entered // first worker holds the only slot and is executing

	go func() { defer wg.Done(); reg.Invoke(ctx, "exploit", `{"request":"b"}`) }()
	// With maxConcurrent=1 the second worker cannot reach its model while the
	// first holds the slot.
	select {
	case <-models[1].entered:
		t.Fatal("second worker ran while first held the semaphore")
	case <-time.After(50 * time.Millisecond):
	}

	close(release) // let the first finish and free the slot
	<-models[1].entered
	wg.Wait()
}

var _ tool.InvokableTool = (*limitedTool)(nil)

// blockingTool is a fake worker tool whose InvokableRun blocks until its
// context is cancelled, then returns ctx.Err() — the one observable signal
// that StopAgent actually reached the in-flight call instead of a no-op.
type blockingTool struct{ entered chan struct{} }

func (b *blockingTool) Info(context.Context) (*schema.ToolInfo, error) {
	return &schema.ToolInfo{Name: "blocking"}, nil
}

func (b *blockingTool) InvokableRun(ctx context.Context, _ string, _ ...tool.Option) (string, error) {
	b.entered <- struct{}{}
	<-ctx.Done()
	return "", ctx.Err()
}

// registerFakeWorker wires a tool directly into the registry's maps, bypassing
// Spawn: these tests exercise Invoke/StopAgent's cancellation plumbing, not
// worker construction (already covered by TestRegistryInvoke and friends).
func registerFakeWorker(r *WorkerRegistry, name string, t tool.InvokableTool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.order = append(r.order, name)
	r.tools[name] = t
	r.byName[name] = &WorkerInfo{Name: name}
}

// TestWorkerRegistryStopAgent: StopAgent cancels exactly the named worker's
// in-flight call (observed as context.Canceled reaching InvokableRun), and
// returns false for an idle or unknown worker — never panics, never touches
// another name.
func TestWorkerRegistryStopAgent(t *testing.T) {
	reg := NewWorkerRegistry(nil, 10, 2, 2)
	bt := &blockingTool{entered: make(chan struct{})}
	registerFakeWorker(reg, "recon", bt)

	if reg.StopAgent("recon") {
		t.Fatal("StopAgent on an idle worker should return false")
	}
	if reg.StopAgent("nope") {
		t.Fatal("StopAgent on an unknown worker should return false")
	}

	errCh := make(chan error, 1)
	go func() {
		_, _, err := reg.Invoke(context.Background(), "recon", "{}")
		errCh <- err
	}()
	<-bt.entered // the call is genuinely running now

	if !reg.StopAgent("recon") {
		t.Fatal("StopAgent should cancel the in-flight invocation")
	}
	if err := <-errCh; !errors.Is(err, context.Canceled) {
		t.Fatalf("invocation err=%v, want context.Canceled", err)
	}
	if reg.StopAgent("recon") {
		t.Fatal("StopAgent after the call returned should return false (no in-flight call left)")
	}
}

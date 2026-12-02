package agent

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/schema"

	"parrier/internal/events"
)

// blockTool is a worker tool that reports it has started, then holds the worker
// until release closes. onRelease (may be nil) runs once it is released.
type blockTool struct {
	started   chan<- struct{}
	release   <-chan struct{}
	onRelease func()
}

func (blockTool) Info(context.Context) (*schema.ToolInfo, error) {
	return &schema.ToolInfo{Name: "block", Desc: "hold the worker until the test releases it"}, nil
}

func (b blockTool) InvokableRun(ctx context.Context, _ string, _ ...tool.Option) (string, error) {
	b.started <- struct{}{}
	select {
	case <-b.release:
	case <-ctx.Done():
		return "", ctx.Err()
	}
	if b.onRelease != nil {
		b.onRelease()
	}
	return "released", nil
}

// pursueEventLog records event types from pursue's emit hook. Safe for the
// worker goroutine and the test goroutine to share.
type pursueEventLog struct {
	mu    sync.Mutex
	types []string
}

func (l *pursueEventLog) emit(ev *events.Event) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.types = append(l.types, ev.Type)
}

func (l *pursueEventLog) count(typ string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, got := range l.types {
		if got == typ {
			n++
		}
	}
	return n
}

// TestPursueFindingReturnsBeforeWorkerFinishes: pursue_finding starts the worker
// and returns while the worker is still blocked. The result is collected later
// through WaitCompletions, which is where the pursuit closes and the impact
// outcome is reported.
func TestPursueFindingReturnsBeforeWorkerFinishes(t *testing.T) {
	h := newHarness(t, "")
	if _, err := h.lc.RecordFinding("lead", recordFindingArgs{Title: "Reflected XSS", Severity: "high", Evidence: "e"}); err != nil {
		t.Fatal(err)
	}
	const id = "vuln-0001"

	release := make(chan struct{})
	started := make(chan struct{}, 1)
	factory := func(ctx context.Context, spec AgentSpec, name string, depth int) (*WorkerAgent, error) {
		fake := &fakeModel{replies: []*schema.Message{
			schema.AssistantMessage("", []schema.ToolCall{toolCall("c1", "block")}),
			bgFinishReply("proven"),
		}}
		bt := blockTool{started: started, release: release, onRelease: func() {
			if _, err := h.lc.RecordImpact("validate", recordImpactArgs{FindingID: id, Status: "proven", Evidence: "reproduced"}); err != nil {
				t.Errorf("record_impact: %v", err)
			}
		}}
		return bgWorker(t, name, string(spec.Role), fake, bt), nil
	}
	reg := NewWorkerRegistry(factory, 10, 2, 2)
	t.Cleanup(reg.Shutdown)
	var log pursueEventLog

	type result struct {
		out string
		err error
	}
	ret := make(chan result, 1)
	go func() {
		out, err := pursueFinding(context.Background(), h.lc, reg, log.emit, pursueFindingArgs{FindingID: id})
		ret <- result{out, err}
	}()
	var got result
	select {
	case got = <-ret:
	case <-time.After(bgWaitTimeout):
		close(release)
		t.Fatal("pursue_finding blocked on its worker instead of returning")
	}
	if got.err != nil {
		t.Fatalf("pursue_finding err = %v", got.err)
	}
	want := "pursuit of " + id + " started on worker validate in the background; its result arrives via wait_for_workers."
	if got.out != want {
		t.Fatalf("pursue_finding out = %q, want %q", got.out, want)
	}

	// The worker is running now, still parked on release.
	select {
	case <-started:
	case <-time.After(bgWaitTimeout):
		close(release)
		t.Fatal("worker never started")
	}
	if p, _ := h.lc.pursuitOf(id); !p.open {
		t.Fatal("pursuit should be open while its worker runs")
	}
	if inflight := reg.InFlight(); len(inflight) != 1 || inflight[0] != "validate" {
		t.Fatalf("InFlight = %v, want [validate]", inflight)
	}

	close(release)
	done, err := reg.WaitCompletions(bgCtx(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(done) != 1 {
		t.Fatalf("completions = %d, want 1", len(done))
	}
	wantPrefix := "pursuit of " + id + " on worker validate finished (impact: proven):"
	if !strings.HasPrefix(done[0].Text, wantPrefix) {
		t.Fatalf("completion text = %q, want prefix %q", done[0].Text, wantPrefix)
	}
	if p, _ := h.lc.pursuitOf(id); p.open {
		t.Fatal("pursuit still open after the worker finished")
	}
	if after := h.lc.FindByID(id); after == nil || after.ImpactStatus != "proven" {
		t.Fatalf("impact status = %+v, want proven", after)
	}
	if n := log.count("pursuit_started"); n != 1 {
		t.Fatalf("pursuit_started = %d, want exactly 1", n)
	}
	if n := log.count("impact_proven"); n != 1 {
		t.Fatalf("impact_proven = %d, want exactly 1", n)
	}
}

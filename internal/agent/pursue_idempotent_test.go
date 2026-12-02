package agent

import (
	"context"
	"strings"
	"testing"

	"github.com/cloudwego/eino/schema"
)

// TestPursueFindingIdempotentAcrossReRun: while a pursuit is open and its worker
// is still running, Eino re-runs pursue_finding with the same args. The re-run
// must reuse that worker: it reports busy, spawns nothing, and emits no second
// pursuit_started. Once the worker finishes, exactly one pursuit_started has
// been emitted in total.
func TestPursueFindingIdempotentAcrossReRun(t *testing.T) {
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
			bgFinishReply("done"),
		}}
		return bgWorker(t, name, string(spec.Role), fake, blockTool{started: started, release: release}), nil
	}
	reg := NewWorkerRegistry(factory, 10, 2, 2)
	t.Cleanup(reg.Shutdown)
	var log pursueEventLog
	args := pursueFindingArgs{FindingID: id}

	first, err := pursueFinding(context.Background(), h.lc, reg, log.emit, args)
	if err != nil || !strings.Contains(first, "started on worker validate") {
		t.Fatalf("first run out=%q err=%v, want a background start", first, err)
	}
	select {
	case <-started:
	case <-bgCtx(t).Done():
		close(release)
		t.Fatal("worker never started")
	}

	// Re-run with the same args while the worker is still blocked.
	again, err := pursueFinding(context.Background(), h.lc, reg, log.emit, args)
	if err != nil {
		t.Fatalf("re-run err = %v", err)
	}
	if !strings.Contains(again, "busy") || !strings.Contains(again, "wait_for_workers") {
		t.Fatalf("re-run out = %q, want a busy message pointing at wait_for_workers", again)
	}
	if got := reg.Total(); got != 1 {
		t.Fatalf("after re-run spawned=%d, want exactly 1", got)
	}
	if p, _ := h.lc.pursuitOf(id); !p.open {
		t.Fatal("re-run closed the pursuit while its worker is still running")
	}

	close(release)
	done, err := reg.WaitCompletions(bgCtx(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(done) != 1 {
		t.Fatalf("completions = %d, want 1", len(done))
	}
	if p, _ := h.lc.pursuitOf(id); p.open {
		t.Fatal("pursuit still open after the worker finished")
	}
	if got := reg.Total(); got != 1 {
		t.Fatalf("spawned=%d, want exactly 1", got)
	}
	if got := log.count("pursuit_started"); got != 1 {
		t.Fatalf("pursuit_started=%d, want exactly 1", got)
	}
}

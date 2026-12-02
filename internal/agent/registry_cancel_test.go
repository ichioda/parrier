package agent

import (
	"context"
	"errors"
	"testing"

	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/schema"
)

// releaseGateTool is a worker tool whose calls finish only when one release token is
// sent (the call that receives it returns "done") or when its context is
// cancelled. entered reports each call that has started.
type releaseGateTool struct {
	entered chan struct{}
	release chan struct{}
}

func (g *releaseGateTool) Info(context.Context) (*schema.ToolInfo, error) {
	return &schema.ToolInfo{Name: "gate"}, nil
}

func (g *releaseGateTool) InvokableRun(ctx context.Context, _ string, _ ...tool.Option) (string, error) {
	g.entered <- struct{}{}
	select {
	case <-g.release:
		return "done", nil
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

type invokeResult struct {
	out string
	err error
}

// TestRegistryStopAgentCancelsEveryConcurrentInvocation: two overlapping
// invocations of the same worker name each register a cancel; StopAgent must
// cancel both, not just the latest one.
func TestRegistryStopAgentCancelsEveryConcurrentInvocation(t *testing.T) {
	reg := NewWorkerRegistry(nil, 10, 2, 2)
	bt := &blockingTool{entered: make(chan struct{})}
	registerFakeWorker(reg, "recon", bt)

	results := make(chan error, 2)
	for i := 0; i < 2; i++ {
		go func() {
			_, _, err := reg.Invoke(context.Background(), "recon", "{}")
			results <- err
		}()
	}
	<-bt.entered
	<-bt.entered // both calls are genuinely running

	if !reg.StopAgent("recon") {
		t.Fatal("StopAgent should cancel the in-flight invocations")
	}
	for i := 0; i < 2; i++ {
		if err := <-results; !errors.Is(err, context.Canceled) {
			t.Fatalf("invocation %d err=%v, want context.Canceled", i, err)
		}
	}
	if reg.StopAgent("recon") {
		t.Fatal("StopAgent after both calls returned should return false")
	}
}

// TestRegistryFinishedInvocationKeepsOthersCancellable: when one of two
// overlapping invocations returns on its own, its deregistration must not
// remove the other call's cancel, so StopAgent still reaches the survivor.
func TestRegistryFinishedInvocationKeepsOthersCancellable(t *testing.T) {
	reg := NewWorkerRegistry(nil, 10, 2, 2)
	gt := &releaseGateTool{entered: make(chan struct{}, 2), release: make(chan struct{}, 1)}
	registerFakeWorker(reg, "recon", gt)

	results := make(chan invokeResult, 2)
	for i := 0; i < 2; i++ {
		go func() {
			out, _, err := reg.Invoke(context.Background(), "recon", "{}")
			results <- invokeResult{out, err}
		}()
	}
	<-gt.entered
	<-gt.entered

	gt.release <- struct{}{} // exactly one call finishes on its own
	first := <-results
	if first.err != nil || first.out != "done" {
		t.Fatalf("first finished call = (%q, %v), want (\"done\", nil)", first.out, first.err)
	}

	if !reg.StopAgent("recon") {
		t.Fatal("StopAgent should still reach the invocation that is in flight")
	}
	if second := <-results; !errors.Is(second.err, context.Canceled) {
		t.Fatalf("surviving call err=%v, want context.Canceled", second.err)
	}
	if reg.StopAgent("recon") {
		t.Fatal("no invocation should remain after both calls returned")
	}
}

package agent

import (
	"context"
	"testing"
	"time"

	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/schema"
)

// blockingFakeTool sends its name on entered as soon as InvokableRun starts,
// then blocks on release until the test lets it finish. It is the shared
// probe both tests below use to observe exactly when a tool call's body
// starts executing, independent of when it returns.
type blockingFakeTool struct {
	name    string
	entered chan string
	release chan struct{}
}

func (b *blockingFakeTool) Info(context.Context) (*schema.ToolInfo, error) {
	return &schema.ToolInfo{Name: b.name, Desc: b.name}, nil
}

func (b *blockingFakeTool) InvokableRun(ctx context.Context, _ string, _ ...tool.Option) (string, error) {
	b.entered <- b.name
	<-b.release
	return b.name + " done", nil
}

var _ tool.InvokableTool = (*blockingFakeTool)(nil)

func toolCall(id, name string) schema.ToolCall {
	return schema.ToolCall{ID: id, Type: "function", Function: schema.FunctionCall{Name: name, Arguments: "{}"}}
}

// TestAdapterToolsRunConcurrentlyInOneMessage is the regression test for the
// root-cause bug: ExecuteSequentially=true on the Eino ToolsNode serialized
// every tool call in one assistant message, including worker AgentTool
// calls, so naming several workers "in parallel" actually ran them one after
// another. With ExecuteSequentially=false, two blocking non-lifecycle tools
// named in the SAME message must both enter their body before either one is
// allowed to return.
func TestAdapterToolsRunConcurrentlyInOneMessage(t *testing.T) {
	entered := make(chan string, 2)
	release := make(chan struct{})
	a := &blockingFakeTool{name: "tool_a", entered: entered, release: release}
	b := &blockingFakeTool{name: "tool_b", entered: entered, release: release}

	fake := &fakeModel{replies: []*schema.Message{
		schema.AssistantMessage("", []schema.ToolCall{toolCall("1", "tool_a"), toolCall("2", "tool_b")}),
		schema.AssistantMessage("done", nil),
	}}
	agent, err := NewChatAgent(context.Background(), BuildConfig{
		Name: "lead", Instruction: "x", Model: fake,
		Tools: []tool.InvokableTool{a, b}, MaxIterations: 5,
	})
	if err != nil {
		t.Fatal(err)
	}

	done := make(chan struct{})
	go func() {
		_, _ = Execute(context.Background(), agent, "go", nil)
		close(done)
	}()

	seen := map[string]bool{}
	for len(seen) < 2 {
		select {
		case name := <-entered:
			seen[name] = true
		case <-time.After(2 * time.Second):
			t.Fatalf("both tools never entered concurrently; ToolsNode is still serializing (saw %v)", seen)
		}
	}
	close(release)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("agent run never finished after releasing both tools")
	}
}

// TestAdapterLifecycleToolsSerializeWhileOthersRunConcurrently proves the
// serialTool wrapper: two lifecycle-named tools (record_finding,
// record_coverage) called in the SAME message never run their bodies at the
// same time, while two non-lifecycle tools (tool_a, tool_b) called in that
// same message run concurrently with everything else, exactly as the first
// test shows in isolation.
func TestAdapterLifecycleToolsSerializeWhileOthersRunConcurrently(t *testing.T) {
	entered := make(chan string, 4)
	releaseLifecycle := make(chan struct{})
	releaseOthers := make(chan struct{})
	rf := &blockingFakeTool{name: "record_finding", entered: entered, release: releaseLifecycle}
	rc := &blockingFakeTool{name: "record_coverage", entered: entered, release: releaseLifecycle}
	ta := &blockingFakeTool{name: "tool_a", entered: entered, release: releaseOthers}
	tb := &blockingFakeTool{name: "tool_b", entered: entered, release: releaseOthers}

	fake := &fakeModel{replies: []*schema.Message{
		schema.AssistantMessage("", []schema.ToolCall{
			toolCall("1", "record_finding"), toolCall("2", "record_coverage"),
			toolCall("3", "tool_a"), toolCall("4", "tool_b"),
		}),
		schema.AssistantMessage("done", nil),
	}}
	agent, err := NewChatAgent(context.Background(), BuildConfig{
		Name: "lead", Instruction: "x", Model: fake,
		Tools: []tool.InvokableTool{rf, rc, ta, tb}, MaxIterations: 5,
	})
	if err != nil {
		t.Fatal(err)
	}

	done := make(chan struct{})
	go func() {
		_, _ = Execute(context.Background(), agent, "go", nil)
		close(done)
	}()

	// One lifecycle tool, tool_a and tool_b must all enter without waiting on
	// each other. Which lifecycle tool wins the shared mutex is up to the
	// scheduler; the other must NOT enter while the winner holds it.
	lifecycle := map[string]bool{"record_finding": true, "record_coverage": true}
	seen := map[string]bool{}
	first := ""
	for len(seen) < 3 {
		select {
		case name := <-entered:
			if lifecycle[name] {
				if first != "" {
					t.Fatalf("%s entered while %s held the lifecycle mutex; lifecycle tools are not serialized", name, first)
				}
				first = name
			}
			seen[name] = true
		case <-time.After(2 * time.Second):
			t.Fatalf("concurrent tools never all entered (saw %v)", seen)
		}
	}
	if first == "" {
		t.Fatalf("no lifecycle tool entered (saw %v)", seen)
	}
	select {
	case name := <-entered:
		t.Fatalf("unexpected extra entry %q while %s still holds the lifecycle mutex", name, first)
	case <-time.After(100 * time.Millisecond):
	}

	close(releaseOthers)
	close(releaseLifecycle) // frees the winner; the other lifecycle tool can now acquire the mutex

	select {
	case name := <-entered:
		if !lifecycle[name] || name == first {
			t.Fatalf("expected the other lifecycle tool to enter next, got %q", name)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("the second lifecycle tool never entered after %s released the mutex", first)
	}

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("agent run never finished")
	}
}

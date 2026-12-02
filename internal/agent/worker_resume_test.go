package agent

import (
	"context"
	"strings"
	"testing"

	"github.com/cloudwego/eino/adk"
	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/schema"
)

// A worker that raises a decision interrupt sits behind adk.NewAgentTool. When
// the lead resumes, the agent tool resumes the worker through a bridge runner,
// which requires WorkerAgent to implement adk.ResumableAgent. This drives the
// full lead -> worker -> interrupt -> resume -> completion cycle.
func TestWorkerDecisionInterruptResumesAcrossAgentTool(t *testing.T) {
	ctx := context.Background()

	state := &workerState{}
	finish, err := newAgentFinishTool(state, "recon", "recon", nil)
	if err != nil {
		t.Fatal(err)
	}
	decTool, err := NewDecisionTool("recon")
	if err != nil {
		t.Fatal(err)
	}
	workerModel := &fakeModel{replies: []*schema.Message{
		schema.AssistantMessage("", []schema.ToolCall{{
			ID: "w1", Type: "function",
			Function: schema.FunctionCall{Name: "request_decision", Arguments: `{"question":"scan prod?","options":["yes","no"],"default":"no"}`},
		}}),
		schema.AssistantMessage("", []schema.ToolCall{{
			ID: "w2", Type: "function",
			Function: schema.FunctionCall{Name: "agent_finish", Arguments: `{"summary":"checked the login flow"}`},
		}}),
	}}
	worker := singleTurnWorker(t, "recon", "recon", workerModel, state, []tool.InvokableTool{decTool, finish})

	leadModel := &fakeModel{replies: []*schema.Message{
		schema.AssistantMessage("", []schema.ToolCall{{
			ID: "l1", Type: "function",
			Function: schema.FunctionCall{Name: "recon", Arguments: `{"request":"check the login flow"}`},
		}}),
		schema.AssistantMessage("lead done", nil),
	}}
	leadTools := []tool.InvokableTool{adk.NewAgentTool(ctx, worker).(tool.InvokableTool)}
	lead, err := NewChatAgent(ctx, BuildConfig{
		Name: "lead", Description: "lead", Instruction: "delegate", Model: leadModel,
		Tools: leadTools, MaxIterations: 6,
	})
	if err != nil {
		t.Fatal(err)
	}
	store, err := newFileCheckPointStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	runner := adk.NewRunner(ctx, adk.RunnerConfig{Agent: lead, CheckPointStore: store})

	iter := runner.Run(ctx, []*schema.Message{schema.UserMessage("go")}, adk.WithCheckPointID("run1"))
	targets := map[string]any{}
	for {
		ev, ok := iter.Next()
		if !ok {
			break
		}
		if ev == nil {
			continue
		}
		if ev.Err != nil {
			t.Fatalf("first run error: %v", ev.Err)
		}
		if ev.Action != nil && ev.Action.Interrupted != nil {
			for _, ic := range ev.Action.Interrupted.InterruptContexts {
				targets[ic.ID] = "yes"
			}
		}
	}
	if len(targets) == 0 {
		t.Fatal("worker decision did not interrupt the lead run")
	}

	iter2, err := runner.ResumeWithParams(ctx, "run1", &adk.ResumeParams{Targets: targets})
	if err != nil {
		t.Fatalf("resume failed: %v", err)
	}
	var sawCompletion, sawLeadDone bool
	for {
		ev, ok := iter2.Next()
		if !ok {
			break
		}
		if ev == nil {
			continue
		}
		if ev.Err != nil {
			t.Fatalf("resume error (worker not resumable?): %v", ev.Err)
		}
		msg := messageOf(ev)
		if msg == nil {
			continue
		}
		if strings.Contains(msg.Content, "checked the login flow") {
			sawCompletion = true
		}
		if msg.Role == schema.Assistant && msg.Content == "lead done" {
			sawLeadDone = true
		}
	}
	if !sawCompletion {
		t.Fatal("resumed worker did not post its completion through the agent tool")
	}
	if !sawLeadDone {
		t.Fatal("lead did not finish after the resumed worker returned")
	}
	if !state.Finished() {
		t.Fatal("worker state not finished after resume")
	}
}

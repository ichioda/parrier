package agent

import (
	"context"
	"testing"

	"github.com/cloudwego/eino/adk"
	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/schema"
)

func TestDecisionToolInterruptResumeReturnsChoice(t *testing.T) {
	ctx := context.Background()
	decTool, err := NewDecisionTool("lead")
	if err != nil {
		t.Fatal(err)
	}
	fake := &fakeModel{replies: []*schema.Message{
		schema.AssistantMessage("", []schema.ToolCall{{
			ID: "c1", Type: "function",
			Function: schema.FunctionCall{Name: "request_decision", Arguments: `{"question":"proceed?","options":["yes","no"],"default":"no"}`},
		}}),
		schema.AssistantMessage("acknowledged", nil),
	}}
	agent, err := NewChatAgent(ctx, BuildConfig{
		Name: "lead", Description: "lead", Instruction: "ask", Model: fake,
		Tools: []tool.InvokableTool{decTool}, MaxIterations: 6,
	})
	if err != nil {
		t.Fatal(err)
	}
	store, err := newFileCheckPointStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	runner := adk.NewRunner(ctx, adk.RunnerConfig{Agent: agent, CheckPointStore: store})

	iter := runner.Run(ctx, []*schema.Message{schema.UserMessage("decide")}, adk.WithCheckPointID("run1"))
	var interruptID string
	for {
		ev, ok := iter.Next()
		if !ok {
			break
		}
		if ev == nil {
			continue
		}
		if ev.Err != nil {
			t.Fatalf("run error: %v", ev.Err)
		}
		if ev.Action != nil && ev.Action.Interrupted != nil {
			ctxs := ev.Action.Interrupted.InterruptContexts
			if len(ctxs) == 0 {
				t.Fatal("no interrupt contexts")
			}
			interruptID = ctxs[0].ID
			req, ok := ctxs[0].Info.(*DecisionRequest)
			if !ok {
				t.Fatalf("interrupt info not *DecisionRequest: %T", ctxs[0].Info)
			}
			if req.Question != "proceed?" || len(req.Options) != 2 {
				t.Fatalf("decision request not carried: %+v", req)
			}
		}
	}
	if interruptID == "" {
		t.Fatal("request_decision did not interrupt")
	}

	iter2, err := runner.ResumeWithParams(ctx, "run1", &adk.ResumeParams{
		Targets: map[string]any{interruptID: "yes"},
	})
	if err != nil {
		t.Fatalf("resume: %v", err)
	}
	sawChoice := false
	for {
		ev, ok := iter2.Next()
		if !ok {
			break
		}
		if ev == nil || ev.Err != nil {
			if ev != nil && ev.Err != nil {
				t.Fatalf("resume error: %v", ev.Err)
			}
			continue
		}
		msg := messageOf(ev)
		if msg != nil && msg.Role == schema.Tool && msg.Content == "yes" {
			sawChoice = true
		}
	}
	if !sawChoice {
		t.Fatal("resumed decision tool did not return the chosen option as its result")
	}
}

func TestDecisionToolUsesDefaultWhenNoData(t *testing.T) {
	ctx := context.Background()
	decTool, err := NewDecisionTool("lead")
	if err != nil {
		t.Fatal(err)
	}
	fake := &fakeModel{replies: []*schema.Message{
		schema.AssistantMessage("", []schema.ToolCall{{
			ID: "c1", Type: "function",
			Function: schema.FunctionCall{Name: "request_decision", Arguments: `{"question":"proceed?","default":"no"}`},
		}}),
		schema.AssistantMessage("acknowledged", nil),
	}}
	agent, err := NewChatAgent(ctx, BuildConfig{
		Name: "lead", Description: "lead", Instruction: "ask", Model: fake,
		Tools: []tool.InvokableTool{decTool}, MaxIterations: 6,
	})
	if err != nil {
		t.Fatal(err)
	}
	store, err := newFileCheckPointStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	runner := adk.NewRunner(ctx, adk.RunnerConfig{Agent: agent, CheckPointStore: store})
	iter := runner.Run(ctx, []*schema.Message{schema.UserMessage("decide")}, adk.WithCheckPointID("run1"))
	var interruptID string
	for {
		ev, ok := iter.Next()
		if !ok {
			break
		}
		if ev != nil && ev.Action != nil && ev.Action.Interrupted != nil {
			interruptID = ev.Action.Interrupted.InterruptContexts[0].ID
		}
	}
	if interruptID == "" {
		t.Fatal("no interrupt")
	}
	// Resume targeting the interrupt but with no data (nil) -> tool falls back to
	// its default answer.
	iter2, err := runner.ResumeWithParams(ctx, "run1", &adk.ResumeParams{
		Targets: map[string]any{interruptID: nil},
	})
	if err != nil {
		t.Fatalf("resume: %v", err)
	}
	sawDefault := false
	for {
		ev, ok := iter2.Next()
		if !ok {
			break
		}
		if msg := messageOf(ev); msg != nil && msg.Role == schema.Tool && msg.Content == "no" {
			sawDefault = true
		}
	}
	if !sawDefault {
		t.Fatal("decision tool did not fall back to its default answer")
	}
}

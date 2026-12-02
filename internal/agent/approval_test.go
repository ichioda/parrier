package agent

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/cloudwego/eino/adk"
	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/schema"
)

// recorderTool is a minimal invokable tool that counts executions. Its name is
// configurable so the policy matrix can classify it (e.g. "exec_command" = L1).
type recorderTool struct {
	name string
	ran  *int32
}

func (r recorderTool) Info(context.Context) (*schema.ToolInfo, error) {
	return &schema.ToolInfo{
		Name: r.name,
		Desc: "test tool " + r.name,
		ParamsOneOf: schema.NewParamsOneOfByParams(map[string]*schema.ParameterInfo{
			"command": {Type: schema.String, Desc: "command", Required: false},
		}),
	}, nil
}

func (r recorderTool) InvokableRun(context.Context, string, ...tool.Option) (string, error) {
	atomic.AddInt32(r.ran, 1)
	return "executed", nil
}

// runApprovalScenario builds a lead-less ChatModelAgent around an approval-gated
// recorder tool, runs it through a Runner with a checkpoint store until it
// interrupts, then resumes with the given decision. It returns how many times
// the underlying tool ran and the resume events.
func runApprovalScenario(t *testing.T, approved bool) (ran int32, resumeTexts []string) {
	t.Helper()
	ctx := context.Background()
	var counter int32
	matrix, err := NewPolicyMatrix("") // supervised: exec_command is L1 -> approval
	if err != nil {
		t.Fatal(err)
	}
	gated := NewApprovalTool(recorderTool{name: "exec_command", ran: &counter}, matrix, "lead")

	fake := &fakeModel{replies: []*schema.Message{
		schema.AssistantMessage("", []schema.ToolCall{{
			ID: "c1", Type: "function",
			Function: schema.FunctionCall{Name: "exec_command", Arguments: `{"command":"id"}`},
		}}),
		schema.AssistantMessage("done", nil),
	}}
	agent, err := NewChatAgent(ctx, BuildConfig{
		Name: "lead", Description: "lead", Instruction: "do it", Model: fake,
		Tools: []tool.InvokableTool{gated}, MaxIterations: 6,
	})
	if err != nil {
		t.Fatal(err)
	}

	store, err := newFileCheckPointStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	runner := adk.NewRunner(ctx, adk.RunnerConfig{Agent: agent, CheckPointStore: store})

	iter := runner.Run(ctx, []*schema.Message{schema.UserMessage("run it")}, adk.WithCheckPointID("run1"))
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
			t.Fatalf("unexpected run error: %v", ev.Err)
		}
		if ev.Action != nil && ev.Action.Interrupted != nil {
			ctxs := ev.Action.Interrupted.InterruptContexts
			if len(ctxs) == 0 {
				t.Fatal("interrupt event carried no contexts")
			}
			interruptID = ctxs[0].ID
			if _, ok := ctxs[0].Info.(*ApprovalRequest); !ok {
				t.Fatalf("interrupt info is not *ApprovalRequest: %T", ctxs[0].Info)
			}
		}
	}
	if interruptID == "" {
		t.Fatal("tool did not interrupt for approval")
	}
	if atomic.LoadInt32(&counter) != 0 {
		t.Fatal("tool ran before approval")
	}

	iter2, err := runner.ResumeWithParams(ctx, "run1", &adk.ResumeParams{
		Targets: map[string]any{interruptID: &ApprovalDecision{Approved: approved, Scope: "once"}},
	})
	if err != nil {
		t.Fatalf("resume: %v", err)
	}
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
		if msg := messageOf(ev); msg != nil && msg.Content != "" {
			resumeTexts = append(resumeTexts, msg.Content)
		}
	}
	return atomic.LoadInt32(&counter), resumeTexts
}

func TestApprovalInterruptResumeApprove(t *testing.T) {
	ran, texts := runApprovalScenario(t, true)
	if ran != 1 {
		t.Fatalf("approved tool should run exactly once, ran=%d", ran)
	}
	joined := strings.Join(texts, " | ")
	if !strings.Contains(joined, "executed") {
		t.Fatalf("resume did not carry tool execution result: %q", joined)
	}
}

func TestApprovalInterruptResumeDeny(t *testing.T) {
	ran, texts := runApprovalScenario(t, false)
	if ran != 0 {
		t.Fatalf("denied tool must not run, ran=%d", ran)
	}
	joined := strings.Join(texts, " | ")
	if !strings.Contains(joined, "DENIED") {
		t.Fatalf("deny did not produce a denial result: %q", joined)
	}
}

func TestApprovalForbiddenNeverInterrupts(t *testing.T) {
	ctx := context.Background()
	var counter int32
	matrix, _ := NewPolicyMatrix("")
	gated := NewApprovalTool(recorderTool{name: "exec_command", ran: &counter}, matrix, "lead")
	// A destructive shell shape classifies FORBIDDEN -> refuse with an error,
	// never a StatefulInterrupt.
	out, err := gated.InvokableRun(ctx, `{"command":"rm -rf /"}`)
	if err == nil {
		t.Fatalf("forbidden call must error, got %q", out)
	}
	if atomic.LoadInt32(&counter) != 0 {
		t.Fatal("forbidden call must not execute the tool")
	}
	var sig interface{ Error() string }
	_ = sig
	if !strings.Contains(err.Error(), "FORBIDDEN") {
		t.Fatalf("error should name the forbidden class: %v", err)
	}
}

func TestApprovalSessionScopeRemembers(t *testing.T) {
	d := newDecisionStore("")
	if _, ok := d.lookup("exec_command"); ok {
		t.Fatal("empty store should not remember anything")
	}
	// "once" is never remembered.
	d.remember("exec_command", ApprovalDecision{Approved: true, Scope: "once"})
	if _, ok := d.lookup("exec_command"); ok {
		t.Fatal("once-scoped decision must not persist")
	}
	// "session" is remembered.
	d.remember("exec_command", ApprovalDecision{Approved: true, Scope: "session"})
	dec, ok := d.lookup("exec_command")
	if !ok || !dec.Approved {
		t.Fatalf("session decision not remembered: ok=%v dec=%+v", ok, dec)
	}
}

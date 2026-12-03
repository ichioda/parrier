package agent

import (
	"context"
	"encoding/json"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"parrier/internal/events"
)

// The production headless path drives the lead through LeadLoop + WorkerRegistry:
// the lead spawns a worker (registration), invokes it by name (started in the
// background), collects the completion with wait_for_workers, and finishes.
// There is no wait_agents.
func TestHeadlessWorkerToolPathNoWaitAgents(t *testing.T) {
	leadSpawn := scriptReply{tools: []scriptTool{{id: "spawn", name: "spawn_agents", args: `{"agents":[{"role":"recon","task":"map it"}]}`}}}
	leadInvoke := scriptReply{tools: []scriptTool{{id: "call", name: "recon", args: `{"request":"map it"}`}}}
	leadCoverage := scriptReply{tools: []scriptTool{{id: "cov", name: "record_coverage", args: `{"surface":"GET /","risk_area":"auth","outcome":"no_issue_found","evidence":"checked"}`}}}
	leadFinish := finishReply()
	leadFinal := finalReply()
	workerFinish := scriptReply{tools: []scriptTool{{id: "wfin", name: "agent_finish", args: `{"summary":"mapped the surface","success":true}`}}}

	script := &routingProvider{queues: map[string][]scriptReply{
		"lead":   {leadSpawn, leadInvoke, waitWorkersReply(), leadCoverage, leadFinish, leadFinal},
		"worker": {workerFinish},
	}}
	server := script.server(t)
	defer server.Close()

	var out strings.Builder
	opts := graphOptions(t, &out, server.URL, 0)
	res, err := RunHeadless(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 0 || res.Reason != "finished_by_tool" {
		t.Fatalf("result=%+v", res)
	}
	// wait_agents is gone; spawn_agents/list_agents/recon are the worker surface.
	if script.hasTool("lead", "wait_agents") {
		t.Fatal("lead still advertises wait_agents")
	}
	if !script.hasTool("lead", "spawn_agents") || !script.hasTool("lead", "list_agents") {
		t.Fatal("lead missing spawn_agents/list_agents")
	}
	evs := parseEvents(t, out.String())
	var started, finished bool
	for _, ev := range decodeTyped[struct {
		Name string `json:"name"`
		Role string `json:"role"`
	}](t, evs, "agent_started") {
		if ev.Name == "recon" && ev.Role == "recon" {
			started = true
		}
	}
	for _, ev := range decodeTyped[struct {
		Name   string `json:"name"`
		Status string `json:"status"`
	}](t, evs, "agent_finished") {
		if ev.Name == "recon" && ev.Status == events.AgentCompleted {
			finished = true
		}
	}
	if !started || !finished {
		t.Fatalf("worker lifecycle missing: started=%v finished=%v", started, finished)
	}
	if len(decodeTyped[map[string]any](t, evs, "scan_completed")) != 1 {
		t.Fatalf("scan not completed: %v", eventTypes(evs))
	}
}

// A risky tool call (record_coverage reclassified L1 by the policy matrix)
// interrupts the lead for an operator decision. A decision control line on stdin
// approves it; the tool then executes and the run finishes. This proves the
// ApprovalTool interrupt + LeadLoop resume wiring end to end.
func TestHeadlessApprovalResumeViaControlLine(t *testing.T) {
	script := &providerScript{replies: []scriptReply{
		coverageReply(),
		finishReply(),
		finalReply(),
	}}
	server := script.server(t)
	defer server.Close()

	// Operator approves the request by its id once decision_requested shows up
	// on the output stream.
	stdinReader, stdinWriter := io.Pipe()
	defer stdinWriter.Close()

	var out lockedBuilder
	opts := pricedOptions(t, new(strings.Builder), server.URL, 0)
	opts.Stdout = &out
	opts.Stdin = stdinReader
	baseEnv := opts.Env
	opts.Env = func(k string) string {
		if k == "PARRIER_APPROVAL_POLICY" {
			return `{"mode":"supervised","tools":{"record_coverage":"L1"}}`
		}
		if baseEnv != nil {
			return baseEnv(k)
		}
		return ""
	}

	go func() {
		for i := 0; i < 600; i++ {
			for _, line := range strings.Split(out.String(), "\n") {
				var env struct {
					Event struct {
						Type string `json:"type"`
						ID   string `json:"id"`
					} `json:"event"`
				}
				if json.Unmarshal([]byte(line), &env) == nil && env.Event.Type == "decision_requested" && env.Event.ID != "" {
					_, _ = stdinWriter.Write([]byte(`{"type":"decision","id":"` + env.Event.ID + `","decision":"approve","scope":"once"}` + "\n"))
					return
				}
			}
			time.Sleep(50 * time.Millisecond)
		}
	}()

	done := make(chan Result, 1)
	go func() {
		res, err := RunHeadless(context.Background(), opts)
		if err != nil {
			t.Errorf("RunHeadless: %v", err)
		}
		done <- res
	}()

	var res Result
	select {
	case res = <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("run did not finish (approval resume deadlocked)")
	}
	if res.Reason != "finished_by_tool" {
		t.Fatalf("result=%+v\n%s", res, out.String())
	}
	evs := parseEvents(t, out.String())
	if len(decodeTyped[map[string]any](t, evs, "decision_requested")) == 0 {
		t.Fatalf("no decision_requested emitted: %v", eventTypes(evs))
	}
	if len(decodeTyped[map[string]any](t, evs, "coverage_recorded")) != 1 {
		t.Fatalf("record_coverage did not execute after approval: %v", eventTypes(evs))
	}
	if len(decodeTyped[map[string]any](t, evs, "scan_completed")) != 1 {
		t.Fatalf("scan not completed after approval: %v", eventTypes(evs))
	}
}

// lockedBuilder is a strings.Builder safe for the engine writing while a test
// goroutine polls it.
type lockedBuilder struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *lockedBuilder) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuilder) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

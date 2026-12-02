package agent

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"parrier/internal/events"
)

const (
	bgFastTask    = "fast track: check the login form for CSRF"
	bgSlowTask    = "slow track: enumerate the admin area"
	bgFastSummary = "fast track: login form has no CSRF token"
	bgSlowSummary = "slow track: admin area enumerated"
)

// bgWriter is a goroutine-safe event sink. The test's model handler polls the
// event stream while the run is still writing it.
type bgWriter struct {
	mu sync.Mutex
	b  strings.Builder
}

func (w *bgWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.Write(p)
}

func (w *bgWriter) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.String()
}

// agentFinishedIn reports whether the event stream so far carries agent_finished
// for name.
func agentFinishedIn(stream, name string) bool {
	for _, line := range strings.Split(stream, "\n") {
		var env parsedEvent
		if json.Unmarshal([]byte(line), &env) != nil {
			continue
		}
		var ev struct {
			Type string `json:"type"`
			Name string `json:"name"`
		}
		if json.Unmarshal(env.Event, &ev) == nil && ev.Type == "agent_finished" && ev.Name == name {
			return true
		}
	}
	return false
}

// leadTodoStatuses reads the lead's todo file as id -> status.
func leadTodoStatuses(runs string) map[string]string {
	out := map[string]string{}
	data, err := os.ReadFile(filepath.Join(runs, "test-run", "workspace", ".todos", "lead.json"))
	if err != nil {
		return out
	}
	var items []struct {
		ID     string `json:"id"`
		Status string `json:"status"`
	}
	if err := json.Unmarshal(data, &items); err != nil {
		return out
	}
	for _, it := range items {
		out[it.ID] = it.Status
	}
	return out
}

// TestBackgroundRunCollectsFastWorkerWhileSlowRuns drives RunHeadless with the
// lead starting two workers in one message. The fast worker answers at once; the
// slow worker's model call blocks until the test releases it. The lead collects
// the fast result while the slow one is still running, keeps working in a model
// call made before the slow worker finishes, and finishes only after it has
// collected both results.
func TestBackgroundRunCollectsFastWorkerWhileSlowRuns(t *testing.T) {
	releaseSlow := make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(releaseSlow) }) }

	stream := &bgWriter{}
	runs := t.TempDir()

	var (
		mu         sync.Mutex
		leadReqs   []string
		todoAt     = map[int]map[string]string{}
		workerSeen = map[string]bool{}
	)

	// leadScript[n-1] answers the lead's n-th model call.
	leadScript := []scriptReply{
		{prompt: 100, completion: 5, tools: []scriptTool{{id: "todo", name: "todo", args: `{"action":"add","items":[{"content":"fast track: login form"},{"content":"slow track: admin area"}]}`}}},
		{prompt: 100, completion: 5, tools: []scriptTool{{id: "spawn", name: "spawn_agents", args: `{"agents":[{"role":"recon","task":"` + bgFastTask + `","todo_id":"todo-1"},{"role":"exploit","task":"` + bgSlowTask + `","todo_id":"todo-2"}]}`}}},
		{prompt: 100, completion: 5, tools: []scriptTool{
			{id: "inv-fast", name: "recon", args: `{"request":"` + bgFastTask + `"}`},
			{id: "inv-slow", name: "exploit", args: `{"request":"` + bgSlowTask + `"}`},
		}},
		waitWorkersReply(),
		// 5: slow worker still in flight; finish_scan refuses.
		finishReply(),
		// 6: slow worker done but its result not collected; finish_scan refuses.
		finishReply(),
		{prompt: 100, completion: 5, tools: []scriptTool{{id: "cov", name: "record_coverage", args: `{"surface":"POST /login","risk_area":"auth","outcome":"no_issue_found","evidence":"lead checked"}`}}},
		waitWorkersReply(),
		finishReply(),
		finalReply(),
	}
	// hooks run before the reply to the n-th lead call, outside the lock.
	snapshot := func(n int) {
		mu.Lock()
		defer mu.Unlock()
		todoAt[n] = leadTodoStatuses(runs)
	}
	waitFinished := func(name string) {
		deadline := time.Now().Add(30 * time.Second)
		for !agentFinishedIn(stream.String(), name) {
			if time.Now().After(deadline) {
				t.Errorf("worker %s never finished", name)
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	hooks := map[int]func(){
		2: func() { snapshot(2) },
		5: func() {
			snapshot(5)
			if agentFinishedIn(stream.String(), "exploit") {
				t.Error("slow worker finished before the lead's fifth call")
			}
		},
		6: func() {
			release()
			waitFinished("exploit")
		},
	}

	var leadCalls int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read provider request: %v", err)
			return
		}
		var body map[string]any
		if err := json.Unmarshal(raw, &body); err != nil {
			t.Errorf("decode provider request: %v", err)
			return
		}
		var reply scriptReply
		switch {
		case routeRole(body) == "worker":
			// Each worker finishes on its first model call; any later call is a
			// plain text turn, as in the routing provider.
			mu.Lock()
			key := "fast"
			finishArgs := `{"summary":"` + bgFastSummary + `","success":true}`
			if strings.Contains(string(raw), bgSlowTask) {
				key = "slow"
				finishArgs = `{"summary":"` + bgSlowSummary + `","success":true}`
			}
			first := !workerSeen[key]
			workerSeen[key] = true
			mu.Unlock()
			if key == "slow" && first {
				<-releaseSlow
			}
			reply = scriptReply{content: "script exhausted", prompt: 10, completion: 2}
			if first {
				reply = scriptReply{prompt: 100, completion: 10, tools: []scriptTool{{id: "wfin-" + key, name: "agent_finish", args: finishArgs}}}
			}
		default:
			mu.Lock()
			leadCalls++
			n := leadCalls
			leadReqs = append(leadReqs, string(raw))
			mu.Unlock()
			if hook := hooks[n]; hook != nil {
				hook()
			}
			if n > len(leadScript) {
				t.Errorf("lead made unscripted call %d", n)
				reply = finalReply()
			} else {
				reply = leadScript[n-1]
			}
		}
		writeScriptedReply(t, w, reply)
	}))
	defer server.Close()
	defer release()

	opts := graphOptions(t, &strings.Builder{}, server.URL, 0)
	opts.Settings.OutputDir = runs
	opts.Settings.HostRunsDir = runs
	opts.Settings.Timeout = 60 * time.Second
	opts.Settings.MaxTurns = 20
	opts.Stdout = stream
	res, err := RunHeadless(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 0 || res.Reason != "finished_by_tool" {
		t.Fatalf("result=%+v", res)
	}

	mu.Lock()
	reqs := append([]string(nil), leadReqs...)
	todos := todoAt
	mu.Unlock()
	if len(reqs) != len(leadScript) {
		t.Fatalf("lead made %d model calls, want %d", len(reqs), len(leadScript))
	}

	if !strings.Contains(reqs[0], `"wait_for_workers"`) {
		t.Fatal("lead was not offered wait_for_workers")
	}
	// The fifth call came after wait_for_workers returned the fast result, and
	// before the slow worker finished.
	if !strings.Contains(reqs[4], "still running: exploit") || !strings.Contains(reqs[4], bgFastSummary) {
		t.Fatalf("wait_for_workers did not return the fast result with the slow one still running: %.800s", reqs[4])
	}
	if strings.Contains(reqs[4], bgSlowSummary) {
		t.Fatal("slow result was visible before the slow worker finished")
	}
	if !strings.Contains(reqs[5], "cannot finish while 1 child agent(s) are active: exploit") {
		t.Fatalf("finish_scan not refused while the slow worker ran: %.800s", reqs[5])
	}
	if !strings.Contains(reqs[6], "not yet collected") {
		t.Fatalf("finish_scan not refused for an uncollected result: %.800s", reqs[6])
	}
	if !strings.Contains(reqs[8], bgSlowSummary) {
		t.Fatalf("slow result not collected by wait_for_workers: %.800s", reqs[8])
	}

	// Todo ticks: pending on the batch add, in_progress while the workers run
	// (the fast one done once it is collected), both done at the end.
	if got := todos[2]; got["todo-1"] != "pending" || got["todo-2"] != "pending" {
		t.Fatalf("todos after the batch add = %v, want both pending", got)
	}
	if got := todos[5]; got["todo-1"] != "done" || got["todo-2"] != "in_progress" {
		t.Fatalf("todos while the slow worker runs = %v, want todo-1 done and todo-2 in_progress", got)
	}
	if got := leadTodoStatuses(runs); got["todo-1"] != "done" || got["todo-2"] != "done" {
		t.Fatalf("final todos = %v, want both done", got)
	}

	evs := parseEvents(t, stream.String())
	finished := map[string]string{}
	for _, ev := range decodeTyped[struct {
		Name   string `json:"name"`
		Status string `json:"status"`
	}](t, evs, "agent_finished") {
		finished[ev.Name] = ev.Status
	}
	if finished["recon"] != events.AgentCompleted || finished["exploit"] != events.AgentCompleted {
		t.Fatalf("worker agent_finished events = %v", finished)
	}
}

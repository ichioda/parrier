package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cloudwego/eino/schema"

	"parrier/internal/events"
	"parrier/internal/report"
)

func (p *routingProvider) resetQueues(queues map[string][]scriptReply) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.queues = queues
}

func (p *routingProvider) countRole(role string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := 0
	for _, req := range p.requests {
		if req.role == role {
			n++
		}
	}
	return n
}

func (p *routingProvider) roleJSON(role string) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	var bodies []map[string]any
	for _, req := range p.requests {
		if req.role == role {
			bodies = append(bodies, req.body)
		}
	}
	data, _ := json.Marshal(bodies)
	return string(data)
}

func readEventFile(t *testing.T, runDir string) []events.Envelope {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(runDir, "events.ndjson"))
	if err != nil {
		t.Fatal(err)
	}
	var out []events.Envelope
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var env events.Envelope
		if err := json.Unmarshal([]byte(line), &env); err != nil {
			t.Fatalf("bad event line %q: %v", line, err)
		}
		out = append(out, env)
	}
	return out
}

func eventSequence(envs []events.Envelope) []uint64 {
	out := make([]uint64, 0, len(envs))
	for _, env := range envs {
		out = append(out, env.Seq)
	}
	return out
}

func TestResumePreservesFindingsIDsAgentsAndSeq(t *testing.T) {
	leadSpawn := scriptReply{prompt: 100, completion: 10, tools: []scriptTool{{id: "spawn", name: "spawn_agents", args: `{"agents":[{"role":"recon","task":"worker task marker recon"}]}`}}}
	leadInvoke := scriptReply{prompt: 100, completion: 10, tools: []scriptTool{{id: "call", name: "recon", args: `{"request":"worker task marker recon"}`}}}
	workerFinding := scriptReply{prompt: 100, completion: 20, tools: []scriptTool{{id: "wf", name: "record_finding", args: `{"title":"Worker SSI","severity":"high","description":"worker reproduced SSI","evidence":"worker settled marker flag{resume}","cvss_score":8.1}`}}}
	workerFinish := scriptReply{prompt: 100, completion: 10, tools: []scriptTool{{id: "wfin", name: "agent_finish", args: `{"summary":"worker settled marker completion","success":true}`}}}
	leadText := func(i int) scriptReply {
		return scriptReply{content: "still thinking " + string(rune('0'+i)), prompt: 100, completion: 5}
	}
	script := &routingProvider{queues: map[string][]scriptReply{
		"lead":   {leadSpawn, leadInvoke, waitWorkersReply(), leadText(1), leadText(2), leadText(3), leadText(4)},
		"worker": {workerFinding, workerFinish},
	}}
	server := script.server(t)
	defer server.Close()

	var firstOut strings.Builder
	firstOpts := graphOptions(t, &firstOut, server.URL, 0)
	firstOpts.Settings.RunName = "resume-run"
	firstOpts.Settings.Objective = "worker settled marker"
	first, err := RunHeadless(context.Background(), firstOpts)
	if err != nil {
		t.Fatal(err)
	}
	if first.ExitCode != 3 || first.Reason != "text_only_stop" {
		t.Fatalf("first run=%+v", first)
	}
	firstRecord, err := report.ReadRunRecord(first.RunDir)
	if err != nil {
		t.Fatal(err)
	}
	firstEvents, err := os.ReadFile(filepath.Join(first.RunDir, "events.ndjson"))
	if err != nil {
		t.Fatal(err)
	}
	workerRequestsBefore := script.countRole("worker")
	workerHistoryPath := AgentHistoryPath(filepath.Join(first.RunDir, ".state"), "recon")
	workerHistoryBefore, err := os.ReadFile(workerHistoryPath)
	if err != nil {
		t.Fatalf("worker history missing: %v", err)
	}
	msgStore, err := loadMessageStore(messagesPath(first.RunDir))
	if err != nil {
		t.Fatal(err)
	}
	if err := msgStore.SetPending([]string{"restored instruction marker"}); err != nil {
		t.Fatal(err)
	}

	// The next process starts with completed recon worker preserved, no worker rerun.
	script.resetQueues(map[string][]scriptReply{
		"lead": {
			{prompt: 100, completion: 10, tools: []scriptTool{{id: "lf", name: "record_finding", args: `{"title":"Lead finding","severity":"critical","description":"lead confirmed","evidence":"lead marker","cvss_score":9.1}`}}},
			{prompt: 100, completion: 5, tools: []scriptTool{{id: "cov", name: "record_coverage", args: `{"surface":"GET /","risk_area":"auth","outcome":"reported","evidence":"lead checked"}`}}},
			// Both confirmed medium+ findings (the worker's restored vuln-0001 and
			// the lead's new vuln-0002) start with ImpactStatus unproven (recall
			// v1) and block finish_scan until ruled out or pursued.
			{prompt: 100, completion: 5, tools: []scriptTool{{id: "imp1", name: "record_impact", args: `{"finding_id":"vuln-0001","status":"not_exploitable","evidence":"no escalation path found"}`}}},
			{prompt: 100, completion: 5, tools: []scriptTool{{id: "imp2", name: "record_impact", args: `{"finding_id":"vuln-0002","status":"not_exploitable","evidence":"no escalation path found"}`}}},
			finishReply(),
			finalReply(),
		},
		"worker": {},
	})

	var resumeOut strings.Builder
	resumeOpts := firstOpts
	resumeOpts.ResumeDir = first.RunDir
	resumeOpts.Target = ""
	resumeOpts.ScanMode = ""
	resumeOpts.Settings.RunName = "ignored"
	resumeOpts.Settings.Objective = ""
	resumeOpts.Settings.OutputDir = t.TempDir()
	resumeOpts.Stdout = &resumeOut
	resumed, err := RunHeadless(context.Background(), resumeOpts)
	if err != nil {
		t.Fatal(err)
	}
	if resumed.ExitCode != 2 || resumed.Reason != "finished_by_tool" {
		t.Fatalf("resume=%+v", resumed)
	}
	if script.countRole("worker") != workerRequestsBefore {
		t.Fatalf("completed worker was rerun: %d -> %d", workerRequestsBefore, script.countRole("worker"))
	}
	workerHistoryAfter, err := os.ReadFile(workerHistoryPath)
	if err != nil || string(workerHistoryAfter) != string(workerHistoryBefore) {
		t.Fatal("completed worker history changed on resume")
	}

	var findings []report.Finding
	readJSONFile(t, filepath.Join(first.RunDir, "vulnerabilities.json"), &findings)
	if len(findings) != 2 || findings[0].ID != "vuln-0001" || findings[1].ID != "vuln-0002" {
		t.Fatalf("findings=%+v", findings)
	}
	if findings[0].AgentName != "recon" || findings[1].AgentName != "lead" {
		t.Fatalf("authorship churned: %+v", findings)
	}
	if findings[0].Title != "Worker SSI" {
		t.Fatalf("restored finding changed: %+v", findings[0])
	}

	afterRecord, err := report.ReadRunRecord(first.RunDir)
	if err != nil {
		t.Fatal(err)
	}
	if afterRecord.Status != "completed" || afterRecord.StartTime != firstRecord.StartTime {
		t.Fatalf("record=%+v first=%+v", afterRecord, firstRecord)
	}
	if afterRecord.LLMUsage.Requests <= firstRecord.LLMUsage.Requests {
		t.Fatalf("restored usage did not accumulate: %+v", afterRecord.LLMUsage)
	}

	envs := readEventFile(t, first.RunDir)
	for i, seq := range eventSequence(envs) {
		if seq != uint64(i+1) {
			t.Fatalf("seq discontinuity at line %d: %v", i+1, eventSequence(envs))
		}
	}
	rawAfter, _ := os.ReadFile(filepath.Join(first.RunDir, "events.ndjson"))
	if !strings.HasPrefix(string(rawAfter), string(firstEvents)) {
		t.Fatal("resume did not append to the existing event log")
	}
	runStarted, objectiveMet, finished := 0, 0, 0
	for _, env := range envs {
		switch env.Event.Type {
		case "run_started":
			runStarted++
		case "objective_met":
			objectiveMet++
		case "run_finished":
			if env.Event.Status == "completed" {
				finished++
			}
		}
	}
	if runStarted != 1 {
		t.Fatalf("run_started count=%d", runStarted)
	}
	if objectiveMet != 1 {
		t.Fatalf("objective_met replayed or missing: %d", objectiveMet)
	}
	if finished != 1 {
		t.Fatalf("completed run_finished count=%d", finished)
	}

	// The resumed request carries settled lead history (the worker completion
	// was in the transcript) and the resume prompt.
	resumeLeadJSON := script.roleJSON("lead")
	if !strings.Contains(resumeLeadJSON, "Resume this engagement") {
		t.Fatalf("resume prompt missing from provider request: %.1200s", resumeLeadJSON)
	}
	if !strings.Contains(resumeLeadJSON, "worker settled marker completion") {
		t.Fatal("settled lead history was not seeded into the resumed request")
	}
	if !strings.Contains(resumeLeadJSON, "[USER INSTRUCTION] restored instruction marker") {
		t.Fatal("pending messages.json instruction was not restored into the resumed request")
	}

	// agents.json projection (registry reconstruction on resume) is WS4 and not
	// part of this slice; the worker's settled transcript lives in recon.history
	// and its completion in the lead transcript, both asserted above/below.

	var state resumeState
	readJSONFile(t, resumeStatePath(first.RunDir), &state)
	if state.Version != 1 || state.NextFinding != 2 || state.Objective != "worker settled marker" {
		t.Fatalf("resume state=%+v", state)
	}

	var messages map[string]agentQueue
	readJSONFile(t, messagesPath(first.RunDir), &messages)
	q := messages["lead"]
	if q.Pending == nil || q.InFlight == nil || len(q.Pending) != 0 || len(q.InFlight) != 0 {
		t.Fatalf("messages shape=%+v", messages)
	}

	leadHistory, err := LoadAgentHistory(AgentHistoryPath(filepath.Join(first.RunDir, ".state"), "lead"))
	if err != nil || len(leadHistory) == 0 {
		t.Fatalf("lead history=%d err=%v", len(leadHistory), err)
	}
}

func TestResumeRefusesCompletedRun(t *testing.T) {
	script := &routingProvider{queues: map[string][]scriptReply{
		"lead": {
			{prompt: 100, completion: 5, tools: []scriptTool{{id: "cov", name: "record_coverage", args: `{"surface":"GET /","risk_area":"auth","outcome":"no_issue_found","evidence":"checked"}`}}},
			finishReply(),
			finalReply(),
		},
	}}
	server := script.server(t)
	defer server.Close()
	var out strings.Builder
	opts := pricedOptions(t, &out, server.URL, 0)
	opts.Settings.RunName = "completed-run"
	first, err := RunHeadless(context.Background(), opts)
	if err != nil || first.ExitCode != 0 {
		t.Fatalf("first=%+v err=%v", first, err)
	}
	before, _ := os.ReadFile(filepath.Join(first.RunDir, "events.ndjson"))
	requests := len(script.requests)
	resume := opts
	resume.ResumeDir = first.RunDir
	resume.Target = ""
	resume.ScanMode = ""
	resume.Stdout = &strings.Builder{}
	if _, err := RunHeadless(context.Background(), resume); err == nil || !strings.Contains(err.Error(), "already completed") {
		t.Fatalf("resume completed: %v", err)
	}
	after, _ := os.ReadFile(filepath.Join(first.RunDir, "events.ndjson"))
	if string(before) != string(after) || len(script.requests) != requests {
		t.Fatal("refused resume appended events or called the provider")
	}

}

func TestResumeRestoresBudgetAndStopsBeforeModelCall(t *testing.T) {
	script := &routingProvider{queues: map[string][]scriptReply{
		"lead": {{content: "expensive turn", prompt: 1_000_000, completion: 1_000_000}},
	}}
	server := script.server(t)
	defer server.Close()
	var out strings.Builder
	opts := pricedOptions(t, &out, server.URL, 0.5)
	opts.Settings.RunName = "budget-run"
	in, cached, output := 1.0, 0.0, 1.0
	opts.Settings.PriceInputPerMTok = &in
	opts.Settings.PriceCachedInputPerMTok = &cached
	opts.Settings.PriceOutputPerMTok = &output
	first, err := RunHeadless(context.Background(), opts)
	if err != nil || first.ExitCode != 3 || first.Reason != "budget_cap" {
		t.Fatalf("first=%+v err=%v", first, err)
	}
	requests := len(script.requests)
	script.resetQueues(map[string][]scriptReply{"lead": {}})
	resume := opts
	resume.ResumeDir = first.RunDir
	resume.Target = ""
	resume.ScanMode = ""
	resume.Stdout = &strings.Builder{}
	second, err := RunHeadless(context.Background(), resume)
	if err != nil {
		t.Fatal(err)
	}
	if second.ExitCode != 3 || second.Reason != "budget_cap" {
		t.Fatalf("resume=%+v", second)
	}
	if len(script.requests) != requests {
		t.Fatalf("budget-stopped resume made %d new model calls", len(script.requests)-requests)
	}
	envs := readEventFile(t, first.RunDir)
	last := envs[len(envs)-1]
	if last.Event.Type != "run_finished" || last.Event.Status != "budget_cap" {
		t.Fatalf("last event=%+v", last.Event)
	}
}

func TestMessageStoreShapeAndRestore(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "messages.json")
	store, err := loadMessageStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetPending([]string{"focus on auth"}); err != nil {
		t.Fatal(err)
	}
	reloaded, err := loadMessageStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := reloaded.Texts(); len(got) != 1 || got[0] != "focus on auth" {
		t.Fatalf("restored=%v", got)
	}
	if err := reloaded.SetPending([]string{"focus on auth", "check IDOR"}); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	var doc map[string]agentQueue
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	q := doc["lead"]
	if len(q.Pending) != 2 || q.Pending[0].ID != 1 || q.Pending[1].ID != 2 || len(q.InFlight) != 0 {
		t.Fatalf("shape=%+v", q)
	}
	if err := reloaded.SetPending(nil); err != nil {
		t.Fatal(err)
	}
	final, _ := loadMessageStore(path)
	if len(final.Texts()) != 0 {
		t.Fatalf("drain did not persist: %v", final.Texts())
	}
}

func TestAgentHistoryRoundTripAndFormatErrors(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "lead.history.json")
	msgs := []*schema.Message{
		schema.SystemMessage("old system"),
		schema.UserMessage("marker prompt"),
		schema.AssistantMessage("answer", nil),
	}
	if err := SaveAgentHistory(path, msgs); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadAgentHistory(path)
	if err != nil || len(loaded) != 2 || loaded[0].Content != "marker prompt" {
		t.Fatalf("loaded=%d err=%v", len(loaded), err)
	}
	var file agentHistoryFile
	readJSONFile(t, path, &file)
	if file.Format != 1 || len(file.Messages) != 2 {
		t.Fatalf("file=%+v", file)
	}
	unpaired := []*schema.Message{schema.UserMessage("go"), schema.AssistantMessage("", []schema.ToolCall{{ID: "c1", Type: "function", Function: schema.FunctionCall{Name: "x"}}})}
	if err := SaveAgentHistory(path, unpaired); err != nil {
		t.Fatal(err)
	}
	loaded, _ = LoadAgentHistory(path)
	if len(loaded) != 1 || loaded[0].Role != schema.User {
		t.Fatalf("unpaired tail not trimmed: %+v", loaded)
	}
	if err := os.WriteFile(path, []byte(`{"format":99,"messages":[]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadAgentHistory(path); err == nil {
		t.Fatal("wrong history format accepted")
	}
	if err := os.WriteFile(path, []byte(`{not json`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadAgentHistory(path); err == nil {
		t.Fatal("malformed history accepted")
	}
}

func TestEventLogResumeValidationAndSeq(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	f, seq, err := openEventLog(dir, "run-a", false)
	if err != nil || seq != 0 {
		t.Fatalf("new log: seq=%d err=%v", seq, err)
	}
	em := events.NewEmitterAt(f, "run-a", seq)
	if err := em.Emit(events.NewRunStarted("run-a", "https://example.com/", "m", "lite", 1)); err != nil {
		t.Fatal(err)
	}
	if err := em.Emit(events.NewAgentMessage("lead", "one")); err != nil {
		t.Fatal(err)
	}
	em.Close()
	f.Close()

	before, _ := os.ReadFile(filepath.Join(dir, "events.ndjson"))
	if _, _, err := openEventLog(dir, "run-b", true); err == nil || !strings.Contains(err.Error(), "belongs to run run-a") {
		t.Fatalf("wrong run accepted: %v", err)
	}
	after, _ := os.ReadFile(filepath.Join(dir, "events.ndjson"))
	if string(before) != string(after) {
		t.Fatal("refused resume modified the log")
	}
	f2, seq2, err := openEventLog(dir, "run-a", true)
	if err != nil || seq2 != 2 {
		t.Fatalf("resume seq=%d err=%v", seq2, err)
	}
	f2.Close()
}

func TestDeletedFindingIDsSetResumeFloor(t *testing.T) {
	rec := &report.RunRecord{DeletedVulnerabilityReports: []report.DeletedVulnerabilityReport{
		{ID: "vuln-0003"}, {ID: "not-a-finding"}, {ID: "vuln-0007"},
	}}
	if got := maxDeletedFinding(rec, 2); got != 7 {
		t.Fatalf("floor=%d", got)
	}
	if got := maxDeletedFinding(rec, 9); got != 9 {
		t.Fatalf("existing next id lowered: %d", got)
	}
}

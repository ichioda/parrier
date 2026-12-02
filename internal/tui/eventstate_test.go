package tui

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"parrier/internal/events"
)

// ---------- target resolution ----------

func TestResolveTarget(t *testing.T) {
	dir := t.TempDir()
	apk := filepath.Join(dir, "drop.apk")
	if err := os.WriteFile(apk, []byte("PK"), 0o644); err != nil {
		t.Fatal(err)
	}
	doc := filepath.Join(dir, "scope.md")
	if err := os.WriteFile(doc, []byte("# scope"), 0o644); err != nil {
		t.Fatal(err)
	}
	hostDir := filepath.Join(dir, "build.local")
	if err := os.Mkdir(hostDir, 0o755); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name      string
		directive string
		paths     []string
		want      string
		mode      Mode
		found     bool
	}{
		{
			name:      "android package",
			directive: "hunt the deep links in android://com.example.app today",
			want:      "android://com.example.app",
			mode:      ModeAndroidDynamic,
			found:     true,
		},
		{
			name:      "https url",
			directive: "test https://staging.example.com/login please",
			want:      "https://staging.example.com/login",
			mode:      ModeWeb,
			found:     true,
		},
		{
			name:      "host with port",
			directive: "scan example.com:8443 thoroughly",
			want:      "example.com:8443",
			mode:      ModeWeb,
			found:     true,
		},
		{
			name:      "ip with port",
			directive: "audit 10.20.30.40:9443",
			want:      "10.20.30.40:9443",
			mode:      ModeWeb,
			found:     true,
		},
		{
			name:      "existing apk",
			directive: apk,
			want:      apk,
			mode:      ModeStatic,
			found:     true,
		},
		{
			name:      "existing apk as chip",
			directive: "static pass on the drop",
			paths:     []string{apk},
			want:      apk,
			mode:      ModeStatic,
			found:     true,
		},
		{
			name:      "quoted windows path",
			directive: `"` + apk + `" now please`,
			want:      apk,
			mode:      ModeStatic,
			found:     true,
		},
		{
			name:      "path inside a sentence",
			directive: "audit " + doc + " please",
			want:      doc,
			mode:      ModeStatic,
			found:     true,
		},
		{
			name:      "url wins over a dropped apk",
			directive: "https://staging.example.com",
			paths:     []string{apk},
			want:      "https://staging.example.com",
			mode:      ModeWeb,
			found:     true,
		},
		{
			name:      "quoted windows path that does not exist",
			directive: `"C:\work\Downloads\nothing-here.apk" scan it`,
			found:     false,
		},
		{
			name:      "bare apk name is not a host",
			directive: "app.apk",
			found:     false,
		},
		{
			name:      "ambiguous sentence",
			directive: "find bugs in the login flow",
			found:     false,
		},
		{
			name:      "empty directive",
			directive: "   ",
			found:     false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ResolveTarget(tc.directive, tc.paths)
			if got.Found != tc.found {
				t.Fatalf("Found = %v, want %v (result %#v)", got.Found, tc.found, got)
			}
			if !tc.found {
				if got.Target != "" {
					t.Fatalf("unresolved target must be empty, got %q", got.Target)
				}
				return
			}
			if got.Target != tc.want {
				t.Fatalf("Target = %q, want %q", got.Target, tc.want)
			}
			if got.Mode != tc.mode {
				t.Fatalf("Mode = %q, want %q", got.Mode, tc.mode)
			}
		})
	}
}

func TestResolveTargetRefusesSourceTargets(t *testing.T) {
	dir := t.TempDir()
	hostDir := filepath.Join(dir, "build.local")
	if err := os.Mkdir(hostDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, directive string
		paths           []string
	}{
		{"https git remote", "review https://github.com/acme/target-repo.git", nil},
		{"ssh git remote", "clone git@github.com:acme/target-repo.git then audit", nil},
		{"existing directory", dir, nil},
		{"existing directory as chip", "audit this codebase", []string{dir}},
		{"directory named like a host", hostDir, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := ResolveTarget(tc.directive, tc.paths)
			if got.Found || !errors.Is(got.Err, ErrSourceTarget) {
				t.Fatalf("got %#v, want a source-target refusal", got)
			}
		})
	}
}

func TestLooksLikeHostPort(t *testing.T) {
	yes := []string{"example.com", "example.com:443", "10.0.0.5", "10.0.0.5:8080", "sub.example.co.uk"}
	no := []string{"app.apk", "C:\\Work\\notes.md", "/tmp/x", "localhost", "a..b", "example.com/x", "user@example.com", "example.c0m"}
	for _, s := range yes {
		if !looksLikeHostPort(s) {
			t.Errorf("looksLikeHostPort(%q) = false, want true", s)
		}
	}
	for _, s := range no {
		if looksLikeHostPort(s) {
			t.Errorf("looksLikeHostPort(%q) = true, want false", s)
		}
	}
}

// ---------- run name ----------

func TestSanitizeRunName(t *testing.T) {
	cases := map[string]string{
		"":                 "", // checked separately: random suffix
		"  ":               "",
		"../../etc/passwd": "etc-passwd",
		`C:\runs\my run`:   "C-runs-my-run",
		"tui-engagement 1": "tui-engagement-1",
		"...":              "",
	}
	for in, want := range cases {
		got := sanitizeRunName(in)
		if want == "" {
			if !strings.HasPrefix(got, "tui-") || len(got) <= len("tui-") {
				t.Fatalf("sanitizeRunName(%q) = %q, want a tui- prefixed default", in, got)
			}
			if got != filepath.Base(got) {
				t.Fatalf("sanitizeRunName(%q) = %q, not a single path segment", in, got)
			}
			continue
		}
		if got != want {
			t.Fatalf("sanitizeRunName(%q) = %q, want %q", in, got, want)
		}
	}
}

// ---------- event state ----------

// script marshals events with real sequence numbers, exactly as the emitter does.
func script(t *testing.T, runID string, evs ...*events.Event) [][]byte {
	t.Helper()
	out := make([][]byte, 0, len(evs))
	for i, ev := range evs {
		line, err := ev.MarshalLine(runID, uint64(i+1))
		if err != nil {
			t.Fatalf("marshal %s: %v", ev.Type, err)
		}
		out = append(out, line)
	}
	return out
}

func TestEventStateScript(t *testing.T) {
	state := NewEventState()
	complete := true
	cvss := 7.5
	lines := script(t, "run-1",
		events.NewRunStarted("run-1", "https://t.example", "deepseek/deepseek-chat", "high", 1_700_000_000_000),
		events.NewStatus(events.StatusLive),
		events.NewAgentStarted("lead", "lead", "deepseek/deepseek-chat"),
		events.NewToolCall("lead", "frida_spawn_hook", map[string]any{"package": "com.example.app"}),
		events.NewToolResult("frida_spawn_hook", "", true, "spawned, 42 hooks installed"),
		events.NewFinding(events.FindingRecorded{ID: "f-1", Title: "Exported activity", AgentName: "lead", Severity: "HIGH", CVSSScore: &cvss}),
		events.NewCoverage("android", "deeplink", "tested", "adb am start ok", true),
		events.NewAgentMessage("lead", "I found an exported activity."),
		events.NewUsage("lead", 0.25, 1000, 200, 100, 10, 1200),
		events.NewBudget(0.25, 10, 1000, 100, &complete),
		events.NewStatus(events.StatusPaused),
		events.NewStatus(events.StatusLive),
		events.NewUsage("lead", 0.5, 1500, 300, 200, 13, 2400),
		events.NewBudget(0.5, 10, 1500, 200, &complete),
		events.NewAgentFinished("lead", events.AgentCompleted),
		events.NewRunFinished(events.FinishCompleted, "", 60_000, &events.Totals{SpentUSD: 0.5, CostComplete: &complete}),
	)
	for _, line := range lines {
		state.Apply(line)
	}

	snap := state.Snapshot()
	if snap.RunID != "run-1" || snap.Target != "https://t.example" {
		t.Fatalf("run identity = %q/%q", snap.RunID, snap.Target)
	}
	if snap.Model != "deepseek/deepseek-chat" || snap.Effort != "high" {
		t.Fatalf("model/effort = %q/%q", snap.Model, snap.Effort)
	}
	if !snap.StartedAt.Equal(time.UnixMilli(1_700_000_000_000)) {
		t.Fatalf("StartedAt = %v", snap.StartedAt)
	}
	if snap.Seq != uint64(len(lines)) {
		t.Fatalf("Seq = %d, want %d", snap.Seq, len(lines))
	}
	if snap.GapAt != 0 || snap.GapEvents != 0 {
		t.Fatalf("unexpected gap: %d/%d", snap.GapAt, snap.GapEvents)
	}
	if snap.Cost != 0.5 || snap.CapUSD != 10 || !snap.CostComplete {
		t.Fatalf("cost = %v cap = %v complete = %v", snap.Cost, snap.CapUSD, snap.CostComplete)
	}
	if snap.Turns != 2 {
		t.Fatalf("Turns = %d, want 2", snap.Turns)
	}
	if !snap.Finished || snap.FinishStatus != events.FinishCompleted {
		t.Fatalf("finished = %v/%q", snap.Finished, snap.FinishStatus)
	}
	if snap.Elapsed != time.Minute {
		t.Fatalf("Elapsed = %v, want 1m", snap.Elapsed)
	}
	if snap.Status != events.FinishCompleted {
		t.Fatalf("Status = %q", snap.Status)
	}

	if len(snap.Agents) != 1 {
		t.Fatalf("agents = %d, want 1", len(snap.Agents))
	}
	lead := snap.Agents[0]
	if lead.Name != "lead" || lead.Role != "lead" || lead.Kind != KindLead || lead.Label != "orchestrator" {
		t.Fatalf("lead identity = %#v", lead)
	}
	if lead.ModelShort != "deepseek-chat" {
		t.Fatalf("ModelShort = %q", lead.ModelShort)
	}
	if lead.State != AgentDone {
		t.Fatalf("State = %q, want done", lead.State)
	}
	if lead.SpentUSD != 0.5 || lead.Turns != 2 || lead.InputTokens != 1500 || lead.OutputTokens != 300 || lead.CachedInputTokens != 200 {
		t.Fatalf("lead usage = %#v", lead)
	}
	if lead.LastTool != "frida_spawn_hook" {
		t.Fatalf("LastTool = %q", lead.LastTool)
	}

	if len(snap.InFlight) != 0 {
		t.Fatalf("in-flight after result = %#v", snap.InFlight)
	}
	if len(snap.Complete) != 1 {
		t.Fatalf("completed calls = %d, want 1", len(snap.Complete))
	}
	done := snap.Complete[0]
	if done.Tool != "frida_spawn_hook" || done.Agent != "lead" || !done.OK || done.Summary == "" {
		t.Fatalf("completed call = %#v", done)
	}

	if len(snap.Findings) != 1 {
		t.Fatalf("findings = %d, want 1", len(snap.Findings))
	}
	f := snap.Findings[0]
	if f.ID != "f-1" || f.Severity != "high" || f.Agent != "lead" || f.CVSSScore == nil || *f.CVSSScore != 7.5 {
		t.Fatalf("finding = %#v", f)
	}

	if len(snap.Coverage) != 1 || !snap.Coverage[0].NeedsFollowUp {
		t.Fatalf("coverage = %#v", snap.Coverage)
	}

	counts := snap.FindingCounts()
	if len(counts) != 1 || counts[0].Severity != "high" || counts[0].Count != 1 {
		t.Fatalf("finding counts = %#v", counts)
	}
}

func TestEventStateGapAndReplay(t *testing.T) {
	state := NewEventState()
	first, _ := events.NewRunStarted("r", "t", "m", "high", 0).MarshalLine("r", 1)
	second, _ := events.NewStatus(events.StatusLive).MarshalLine("r", 2)
	fifth, _ := events.NewAgentStarted("lead", "lead", "m").MarshalLine("r", 5)

	state.Apply(first)
	state.Apply(second)
	state.Apply(second) // duplicate (resume replay) is ignored
	state.Apply(fifth)

	snap := state.Snapshot()
	if snap.Seq != 5 {
		t.Fatalf("Seq = %d, want 5", snap.Seq)
	}
	if snap.GapAt != 3 || snap.GapEvents != 2 {
		t.Fatalf("gap = first %d, count %d; want 3/2", snap.GapAt, snap.GapEvents)
	}
	if len(snap.Agents) != 1 {
		t.Fatalf("duplicate apply created %d agents, want 1", len(snap.Agents))
	}
}

func TestEventStateUnknownAndMalformed(t *testing.T) {
	state := NewEventState()
	state.Apply(json.RawMessage(`{"schema_version":2,"run_id":"r","seq":1,"event":{"type":"quantum_telemetry","x":1}}`))
	state.Apply(json.RawMessage(`not json at all`))

	snap := state.Snapshot()
	if len(snap.Unknown) != 2 {
		t.Fatalf("unknown lines = %d, want 2", len(snap.Unknown))
	}
	if snap.Unknown[0].Type != "quantum_telemetry" || snap.Unknown[0].Seq != 1 {
		t.Fatalf("typed passthrough = %#v", snap.Unknown[0])
	}
	if !strings.Contains(string(snap.Unknown[0].Raw), "quantum_telemetry") {
		t.Fatalf("raw passthrough lost the line: %s", snap.Unknown[0].Raw)
	}
	if snap.Unknown[1].Type != "" || len(snap.Unknown[1].Raw) == 0 {
		t.Fatalf("malformed line not kept: %#v", snap.Unknown[1])
	}
}

func TestEventStateOrphanResultAndCallIDPairing(t *testing.T) {
	state := NewEventState()
	// tool_call with an explicit call_id: the result pairs by id, not FIFO.
	call, _ := (&events.Event{Type: "tool_call", Agent: "lead", Tool: "read_file", CallID: "call-9", Args: map[string]any{"path": "a.txt"}}).MarshalLine("r", 1)
	other, _ := (&events.Event{Type: "tool_call", Agent: "lead", Tool: "read_file", CallID: "call-10"}).MarshalLine("r", 2)
	result, _ := events.NewToolResult("read_file", "call-9", false, "no such file").MarshalLine("r", 3)
	orphan, _ := events.NewToolResult("exec_command", "call-404", true, "orphan").MarshalLine("r", 4)
	for _, line := range [][]byte{call, other, result, orphan} {
		state.Apply(line)
	}

	snap := state.Snapshot()
	if len(snap.InFlight) != 1 || snap.InFlight[0].CallID != "call-10" {
		t.Fatalf("in-flight = %#v, want only call-10", snap.InFlight)
	}
	if len(snap.Complete) != 2 {
		t.Fatalf("completed = %#v, want 2 rows", snap.Complete)
	}
	if snap.Complete[0].CallID != "call-9" || snap.Complete[0].OK || snap.Complete[0].Summary != "no such file" {
		t.Fatalf("paired result = %#v", snap.Complete[0])
	}
	if snap.Complete[1].Tool != "exec_command" || !snap.Complete[1].OK {
		t.Fatalf("orphan result = %#v", snap.Complete[1])
	}
	if snap.Complete[0].Args["path"] != "a.txt" {
		t.Fatalf("args lost in pairing: %#v", snap.Complete[0].Args)
	}
}

// ---------- decisions (WS3/WS5: operator approval/decision channel) ----------

func TestEventStatePendingDecisionRequestedThenResolved(t *testing.T) {
	state := NewEventState()
	for _, line := range script(t, "run-1",
		&events.Event{Type: "decision_requested", ID: "op-1", Agent: "lead", Tool: "exec_command",
			Question: "approval required: exec_command (medium)", Risk: "medium"},
	) {
		state.Apply(line)
	}

	pending := state.PendingDecisions()
	if len(pending) != 1 {
		t.Fatalf("pending = %d, want 1", len(pending))
	}
	if got := pending[0]; got.ID != "op-1" || got.Agent != "lead" || got.Tool != "exec_command" ||
		got.Risk != "medium" || got.Text != "approval required: exec_command (medium)" {
		t.Fatalf("pending decision = %#v", got)
	}
	snap := state.Snapshot()
	if n := len(snap.Timeline); n == 0 || !strings.Contains(snap.Timeline[n-1].Text, "decision requested") {
		t.Fatalf("no decision_requested notice in timeline: %#v", snap.Timeline)
	}

	state2 := NewEventState()
	for _, line := range script(t, "run-1",
		&events.Event{Type: "decision_requested", ID: "op-1", Agent: "lead", Tool: "exec_command",
			Question: "q", Risk: "medium"},
		&events.Event{Type: "decision_resolved", ID: "op-1", Decision: "approve", Scope: "once", Agent: "operator"},
	) {
		state2.Apply(line)
	}
	if got := state2.PendingDecisions(); len(got) != 0 {
		t.Fatalf("pending after resolve = %#v, want empty", got)
	}
	snap2 := state2.Snapshot()
	if n := len(snap2.Timeline); n == 0 || !strings.Contains(snap2.Timeline[n-1].Text, "decision resolved") {
		t.Fatalf("no decision_resolved notice in timeline: %#v", snap2.Timeline)
	}

	// Duplicate resolve (e.g. the engine's own event landing after an
	// optimistic ResolveDecision already cleared it) is idempotent: no panic,
	// still empty.
	dup, err := (&events.Event{Type: "decision_resolved", ID: "op-1", Decision: "approve", Scope: "once", Agent: "operator"}).MarshalLine("run-1", 3)
	if err != nil {
		t.Fatal(err)
	}
	state2.Apply(dup)
	if got := state2.PendingDecisions(); len(got) != 0 {
		t.Fatalf("pending after duplicate resolve = %#v, want still empty", got)
	}
}

func TestEventStateResolveDecisionIsOptimistic(t *testing.T) {
	state := NewEventState()
	for _, line := range script(t, "run-1",
		&events.Event{Type: "decision_requested", ID: "op-9", Agent: "lead", Tool: "request_decision",
			Question: "pivot?", Options: []string{"yes", "no"}},
	) {
		state.Apply(line)
	}
	if len(state.PendingDecisions()) != 1 {
		t.Fatal("decision did not register as pending")
	}

	// Resolving before the engine's own decision_resolved arrives (the TUI's
	// optimistic clear on send) removes it immediately.
	state.ResolveDecision("op-9")
	if got := state.PendingDecisions(); len(got) != 0 {
		t.Fatalf("pending after ResolveDecision = %#v, want empty", got)
	}

	// Resolving an id that was never pending (unknown, or already cleared)
	// must not panic and must not disturb anything.
	state.ResolveDecision("op-does-not-exist")
	if got := state.PendingDecisions(); len(got) != 0 {
		t.Fatalf("pending after unknown ResolveDecision = %#v, want still empty", got)
	}
}

func TestEventStateDecisionMalformedEventIgnored(t *testing.T) {
	state := NewEventState()
	// A decision_requested with no id: never tracked as pending, never panics.
	line, err := (&events.Event{Type: "decision_requested", Agent: "lead", Question: "no id here"}).MarshalLine("run-1", 1)
	if err != nil {
		t.Fatal(err)
	}
	state.Apply(line)
	if got := state.PendingDecisions(); len(got) != 0 {
		t.Fatalf("pending = %#v, want empty for an id-less request", got)
	}

	// Outright malformed JSON: kept as an unknown line, never crashes the state.
	state.Apply(json.RawMessage(`{not valid json`))
	if got := state.Snapshot().Unknown; len(got) != 1 {
		t.Fatalf("unknown lines = %d, want 1", len(got))
	}
}

func TestEventStateCompletedRingBounded(t *testing.T) {
	state := NewEventState()
	for i := 0; i < maxCompletedCalls+25; i++ {
		call, _ := (&events.Event{Type: "tool_call", Agent: "lead", Tool: "exec_command"}).MarshalLine("r", uint64(i*2+1))
		result, _ := events.NewToolResult("exec_command", "", true, "ok").MarshalLine("r", uint64(i*2+2))
		state.Apply(call)
		state.Apply(result)
	}
	snap := state.Snapshot()
	if len(snap.Complete) != maxCompletedCalls {
		t.Fatalf("completed ring = %d, want %d", len(snap.Complete), maxCompletedCalls)
	}
	if len(snap.InFlight) != 0 {
		t.Fatalf("in-flight leaked: %d", len(snap.InFlight))
	}
}

func TestSnapshotIsImmutable(t *testing.T) {
	state := NewEventState()
	lines := script(t, "r",
		events.NewAgentStarted("lead", "lead", "m/x"),
		events.NewToolCall("lead", "exec_command", map[string]any{"command": "id"}),
		events.NewFinding(events.FindingRecorded{ID: "f-1", Title: "t", Severity: "low"}),
	)
	for _, line := range lines {
		state.Apply(line)
	}

	first := state.Snapshot()
	first.Agents[0].Name = "mutated"
	first.Findings[0].Title = "mutated"
	first.InFlight[0].Args["command"] = "mutated"

	second := state.Snapshot()
	if second.Agents[0].Name != "lead" {
		t.Fatalf("snapshot leaked agent mutation: %q", second.Agents[0].Name)
	}
	if second.Findings[0].Title != "t" {
		t.Fatalf("snapshot leaked finding mutation: %q", second.Findings[0].Title)
	}
	if second.InFlight[0].Args["command"] != "id" {
		t.Fatalf("snapshot leaked args mutation: %#v", second.InFlight[0].Args)
	}
}

func TestEventStateConcurrentApplyAndSnapshot(t *testing.T) {
	state := NewEventState()
	const rounds = 50
	lines := make([][]byte, 0, rounds*2)
	for i := 0; i < rounds; i++ {
		call, err := (&events.Event{Type: "tool_call", Agent: "lead", Tool: "exec_command", Args: map[string]any{"i": i}}).MarshalLine("r", uint64(i*2+1))
		if err != nil {
			t.Fatal(err)
		}
		result, err := events.NewToolResult("exec_command", "", true, "ok").MarshalLine("r", uint64(i*2+2))
		if err != nil {
			t.Fatal(err)
		}
		lines = append(lines, call, result)
	}

	var wg sync.WaitGroup
	stop := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				_ = state.Snapshot()
			}
		}
	}()

	// Four replays of the same ordered stream (attach + a restarted tailer):
	// sequence dedupe must keep the state exactly once.
	var writers sync.WaitGroup
	for w := 0; w < 4; w++ {
		writers.Add(1)
		go func() {
			defer writers.Done()
			for _, line := range lines {
				state.Apply(line)
			}
		}()
	}
	writers.Wait()
	close(stop)
	wg.Wait()

	snap := state.Snapshot()
	if snap.Seq != uint64(len(lines)) {
		t.Fatalf("Seq = %d, want %d", snap.Seq, len(lines))
	}
	if snap.GapAt != 0 || snap.GapEvents != 0 {
		t.Fatalf("replay produced a false gap: %d/%d", snap.GapAt, snap.GapEvents)
	}
	if len(snap.InFlight) != 0 {
		t.Fatalf("in-flight = %d, want 0", len(snap.InFlight))
	}
	if len(snap.Complete) != rounds {
		t.Fatalf("completed = %d, want %d", len(snap.Complete), rounds)
	}
	if len(snap.Agents) != 1 {
		t.Fatalf("agents = %d, want 1", len(snap.Agents))
	}
}

func TestAgentIdentityAndShortModel(t *testing.T) {
	cases := []struct {
		name, role string
		kind       AgentKind
		label      string
	}{
		{"lead", "lead", KindLead, "orchestrator"},
		{"reviewer", "reviewer", KindReviewer, "reviewer"},
		{"engine", "", KindSystem, "system"},
		{"worker-2", "exploit", KindWorker, "exploit"},
		{"worker-3", "recon", KindWorker, "recon"},
		{"mystery", "", KindWorker, "mystery"},
	}
	for _, tc := range cases {
		kind, label := agentIdentity(tc.name, tc.role)
		if kind != tc.kind || label != tc.label {
			t.Errorf("agentIdentity(%q,%q) = %q/%q, want %q/%q", tc.name, tc.role, kind, label, tc.kind, tc.label)
		}
	}
	if got := shortModel("deepseek/deepseek-chat"); got != "deepseek-chat" {
		t.Errorf("shortModel = %q", got)
	}
	if got := shortModel("gpt-4o"); got != "gpt-4o" {
		t.Errorf("shortModel = %q", got)
	}
}

// agent_thought must land in the timeline as its own kind (the reasoning
// trace renders dim-italic, separate from agent_message) and count as
// activity for the agent.
func TestAgentThoughtTimeline(t *testing.T) {
	state := NewEventState()
	for _, line := range script(t, "run-1",
		events.NewRunStarted("run-1", "https://t.example", "m", "high", 1),
		events.NewAgentStarted("recon", "recon", "m"),
		events.NewAgentThought("recon", "the 404 pattern suggests a virtual host"),
		events.NewAgentMessage("recon", "enum done"),
	) {
		state.Apply(line)
	}
	snap := state.Snapshot()
	var thought, msg int
	for _, it := range snap.Timeline {
		switch it.Kind {
		case ItemThought:
			thought++
			if it.Text != "the 404 pattern suggests a virtual host" || it.Agent != "recon" {
				t.Fatalf("thought item = %+v", it)
			}
		case ItemMessage:
			msg++
		}
	}
	if thought != 1 || msg != 1 {
		t.Fatalf("thought=%d msg=%d", thought, msg)
	}
	if a := state.agents["recon"]; a == nil || a.State != AgentWorking {
		t.Fatalf("thought did not mark the agent working: %+v", a)
	}
}

func TestFindingUpdateReplacesInsteadOfAppending(t *testing.T) {
	state := NewEventState()
	for _, line := range script(t, "r",
		events.NewAgentStarted("lead", "lead", "m/x"),
		events.NewAgentStarted("worker-1", "recon", "m/x"),
		events.NewFinding(events.FindingRecorded{ID: "f-1", Title: "SQLi", Severity: "high", AgentName: "worker-1"}),
		events.NewFinding(events.FindingRecorded{ID: "f-1", Title: "SQL injection", Severity: "critical", AgentName: "lead"}),
	) {
		state.Apply(line)
	}
	snap := state.Snapshot()
	if len(snap.Findings) != 1 {
		t.Fatalf("findings = %d, want one upserted finding: %+v", len(snap.Findings), snap.Findings)
	}
	f := snap.Findings[0]
	if f.ID != "f-1" || f.Title != "SQL injection" || f.Severity != "critical" || f.Agent != "worker-1" {
		t.Fatalf("finding = %+v", f)
	}
	counts := snap.FindingCounts()
	if len(counts) != 1 || counts[0].Severity != "critical" || counts[0].Count != 1 {
		t.Fatalf("finding counts = %+v", counts)
	}
	for _, a := range snap.Agents {
		if a.Name == "worker-1" && a.Findings != 1 {
			t.Fatalf("worker finding count = %d", a.Findings)
		}
		if a.Name == "lead" && a.Findings != 0 {
			t.Fatalf("lead finding count = %d", a.Findings)
		}
	}
}

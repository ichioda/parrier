package tui

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"parrier/internal/events"
)

// fakeChildEnv switches the test binary into fake-engine mode. It is read in
// TestMain, before flag parsing, so the engine argv the supervisor passes
// ("-n -t ... --scan-mode deep") is never parsed by the testing package.
const fakeChildEnv = "PARRIER_TUI_FAKE_CHILD_DIR"

func TestMain(m *testing.M) {
	if dir := os.Getenv(fakeChildEnv); dir != "" {
		os.Exit(fakeChildMain(dir))
	}
	// Isolate the whole suite from the operator's real provider store:
	// every model would otherwise inherit whatever profile happens to be
	// selected on this machine.
	if dir, err := os.MkdirTemp("", "parrier-providers-*"); err == nil {
		defer os.RemoveAll(dir)
		os.Setenv("PARRIER_PROVIDERS_PATH", filepath.Join(dir, "providers.json"))
	}
	os.Exit(m.Run())
}

// fakeChildMain is a stand-in engine: it dumps its argv + provider env, writes a
// realistic v2 NDJSON log into the run directory it was told to use, answers
// every stdin verb, and exits 0 on seize. It never calls a model.
func fakeChildMain(dir string) int {
	argv := os.Args[1:]
	envKeys := []string{
		"PARRIER_MODEL", "PARRIER_API_KEY", "LLM_API_BASE", "PARRIER_PROTOCOL",
		"PARRIER_PRICE_INPUT_PER_MTOK", "PARRIER_PRICE_CACHED_INPUT_PER_MTOK", "PARRIER_PRICE_OUTPUT_PER_MTOK",
		"PARRIER_ANDROID_DEVICE", "PARRIER_INSTRUCTION",
	}
	env := map[string]string{}
	for _, k := range envKeys {
		env[k] = os.Getenv(k)
	}
	dump, _ := json.Marshal(map[string]any{"args": argv, "env": env})
	// Write then rename: readers poll for child.json and must never see it
	// half-written (CI caught "unexpected end of JSON input").
	tmp := filepath.Join(dir, "child.json.tmp")
	_ = os.WriteFile(tmp, dump, 0o644)
	_ = os.Rename(tmp, filepath.Join(dir, "child.json"))

	runName := argValue(argv, "--run-name")
	if runName == "" {
		runName = "fake-run"
	}
	output := argValue(argv, "--output")
	if output == "" {
		output = "parrier_runs"
	}
	runDir := filepath.Join(output, runName)
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		fmt.Fprintln(os.Stderr, "fake-child: mkdir:", err)
		return 1
	}
	evFile, err := os.OpenFile(filepath.Join(runDir, eventsFileName), os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	if err != nil {
		fmt.Fprintln(os.Stderr, "fake-child: open events:", err)
		return 1
	}

	em := events.NewEmitter(evFile, runName)
	emit := func(ev *events.Event) {
		if err := em.Emit(ev); err != nil {
			fmt.Fprintln(os.Stderr, "fake-child: emit:", err)
		}
	}
	complete := true
	spent := 0.25

	// Both streams must land in tui-child.log, and stdout must never be treated
	// as the events channel by the TUI.
	fmt.Fprintln(os.Stderr, "fake-child: started")
	fmt.Fprintln(os.Stdout, `{"note":"child stdout is not the events stream"}`)

	emit(events.NewRunStarted(runName, argValue(argv, "-t"), "fake/model-x", "high", time.Now().UnixMilli()))
	emit(events.NewStatus(events.StatusLive))
	emit(events.NewAgentStarted("lead", "lead", "fake/model-x"))
	emit(events.NewToolCall("lead", "frida_spawn_hook", map[string]any{
		"package": "com.example.app", "script": "hook.js",
	}))
	emit(events.NewFinding(events.FindingRecorded{
		ID: "f-1", Title: "Exported activity is unprotected", AgentName: "lead", Severity: "high",
	}))
	emit(events.NewUsage("lead", spent, 1000, 200, 100, 10, 1200))
	emit(events.NewBudget(spent, 10, 1000, 100, &complete))

	verbs, _ := os.OpenFile(filepath.Join(dir, "verbs.ndjson"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if verbs != nil {
		defer verbs.Close()
	}

	scanner := bufio.NewScanner(os.Stdin)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		if verbs != nil {
			_, _ = verbs.WriteString(line + "\n")
			_ = verbs.Sync()
		}
		var verb controlVerb
		if json.Unmarshal([]byte(line), &verb) != nil {
			fmt.Fprintln(os.Stderr, "fake-child: bad verb:", line)
			continue
		}
		switch verb.Type {
		case "instruction":
			emit(events.NewAgentMessage("lead", "ack: "+verb.Text))
			spent = 0.5
			emit(events.NewUsage("lead", spent, 1500, 300, 200, 13, 2400))
			emit(events.NewBudget(spent, 10, 1500, 200, &complete))
		case "pause":
			emit(events.NewStatus(events.StatusPaused))
		case "resume":
			emit(events.NewStatus(events.StatusLive))
		case "seize":
			// No call_id here on purpose: the real engine omits it on
			// tool_call, so the TUI must pair results by tool name FIFO.
			emit(events.NewToolResult("frida_spawn_hook", "", true, "spawned, 42 hooks installed"))
			emit(events.NewAgentFinished("lead", events.AgentCompleted))
			emit(events.NewRunFinished(events.FinishSeized, "operator seized", 5000,
				&events.Totals{SpentUSD: spent, CostComplete: &complete}))
			_ = evFile.Close()
			return 0
		}
	}
	_ = evFile.Close()
	return 0
}

// containsArg reports whether a bare flag is present in argv.
func containsArg(argv []string, flag string) bool {
	for _, a := range argv {
		if a == flag {
			return true
		}
	}
	return false
}

// argValue reads "--flag value" or "-flag value" from argv.
func argValue(argv []string, flag string) string {
	for i, a := range argv {
		if a == flag && i+1 < len(argv) {
			return argv[i+1]
		}
		if strings.HasPrefix(a, flag+"=") {
			return strings.TrimPrefix(a, flag+"=")
		}
	}
	return ""
}

func waitFor(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timeout after %v waiting for %s", timeout, what)
}

// TestSupervisorFakeChildEndToEnd is the phase 2a core deliverable: spawn, stdin
// verbs, event flow through the real tailer into EventState, exit delivery, and
// the detach-safe child log — with no engine and no model call.
func TestSupervisorFakeChildEndToEnd(t *testing.T) {
	dir := t.TempDir()
	runsDir := filepath.Join(dir, "runs")
	t.Setenv(fakeChildEnv, dir)

	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}

	sup := NewSupervisor(RunConfig{
		Target:      "https://staging.example.com",
		Instruction: "map the login flow",
		RunName:     "fake-run",
		Model:       "fake/model-x",
		APIKey:      "sk-test-secret",
		BaseURL:     "http://127.0.0.1:4010/v1",
		Protocol:    "openai",
		Prices:      &Prices{InputMtok: 1.5, CachedInputMtok: 0.15, OutputMtok: 3},
		Budget:      5,
		MaxTurns:    7,
		BinPath:     exe,
		RunsDir:     runsDir,
	})
	if got, want := sup.RunName(), "fake-run"; got != want {
		t.Fatalf("RunName = %q, want %q", got, want)
	}
	if got, want := sup.RunDir(), filepath.Join(runsDir, "fake-run"); got != want {
		t.Fatalf("RunDir = %q, want %q", got, want)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	state := NewEventState()
	tailErr := make(chan error, 1)
	go func() { tailErr <- TailEvents(ctx, sup.RunDir(), 0, state.Apply, 20*time.Millisecond) }()

	if err := sup.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}

	waitFor(t, 20*time.Second, "lead agent from the events log", func() bool {
		snap := state.Snapshot()
		return len(snap.Agents) == 1 && snap.Agents[0].Name == "lead" && snap.Agents[0].Kind == KindLead
	})
	waitFor(t, 20*time.Second, "in-flight tool call", func() bool {
		snap := state.Snapshot()
		return len(snap.InFlight) == 1 && snap.InFlight[0].Tool == "frida_spawn_hook"
	})
	waitFor(t, 20*time.Second, "first usage/cost update", func() bool {
		return state.Snapshot().Cost == 0.25
	})

	// Control verbs reach the child's stdin in order.
	if err := sup.SendInstruction("focus on the auth flow"); err != nil {
		t.Fatalf("SendInstruction: %v", err)
	}
	if err := sup.Pause(); err != nil {
		t.Fatalf("Pause: %v", err)
	}
	if err := sup.Resume(); err != nil {
		t.Fatalf("Resume: %v", err)
	}
	waitFor(t, 20*time.Second, "pause/resume round trip", func() bool {
		snap := state.Snapshot()
		return snap.Status == events.StatusLive && snap.Turns >= 2
	})
	if err := sup.Seize(); err != nil {
		t.Fatalf("Seize: %v", err)
	}

	var res ExitResult
	select {
	case res = <-sup.Wait():
	case <-time.After(20 * time.Second):
		t.Fatal("timeout waiting for the child to exit")
	}
	if res.Code != 0 || res.Err != "" {
		t.Fatalf("ExitResult = %#v, want code 0", res)
	}

	waitFor(t, 20*time.Second, "run_finished", func() bool { return state.Snapshot().Finished })

	snap := state.Snapshot()
	if snap.FinishStatus != events.FinishSeized || snap.FinishReason != "operator seized" {
		t.Fatalf("finish = %q/%q", snap.FinishStatus, snap.FinishReason)
	}
	if snap.Cost != 0.5 || snap.Turns != 2 {
		t.Fatalf("cost/turns = %v/%d, want 0.5/2", snap.Cost, snap.Turns)
	}
	if snap.GapAt != 0 || snap.GapEvents != 0 {
		t.Fatalf("unexpected seq gap: %d/%d", snap.GapAt, snap.GapEvents)
	}
	if len(snap.Findings) != 1 || snap.Findings[0].Severity != "high" {
		t.Fatalf("findings = %#v", snap.Findings)
	}
	if len(snap.InFlight) != 0 {
		t.Fatalf("in-flight should be settled, got %#v", snap.InFlight)
	}
	if len(snap.Complete) != 1 {
		t.Fatalf("completed calls = %d, want 1", len(snap.Complete))
	}
	call := snap.Complete[0]
	if call.Tool != "frida_spawn_hook" || call.Agent != "lead" || !call.OK {
		t.Fatalf("completed call = %#v", call)
	}
	if call.Summary != "spawned, 42 hooks installed" {
		t.Fatalf("summary = %q", call.Summary)
	}
	if snap.Agents[0].State != AgentDone {
		t.Fatalf("lead state = %q, want done", snap.Agents[0].State)
	}

	// A verb after exit is a typed error, never a panic.
	if err := sup.Pause(); !errors.Is(err, ErrChildNotRunning) {
		t.Fatalf("Pause after exit = %v, want ErrChildNotRunning", err)
	}

	// The control bridge wrote exactly the verbs, in order, to the child.
	verbLines := readLines(t, filepath.Join(dir, "verbs.ndjson"))
	if len(verbLines) != 4 {
		t.Fatalf("verbs = %d (%v), want 4", len(verbLines), verbLines)
	}
	for i, want := range []string{"instruction", "pause", "resume", "seize"} {
		var v controlVerb
		if err := json.Unmarshal([]byte(verbLines[i]), &v); err != nil {
			t.Fatalf("verb %d not JSON: %v", i, err)
		}
		if v.Type != want {
			t.Fatalf("verb %d = %q, want %q", i, v.Type, want)
		}
	}
	var instr controlVerb
	if err := json.Unmarshal([]byte(verbLines[0]), &instr); err != nil {
		t.Fatal(err)
	}
	if instr.Text != "focus on the auth flow" {
		t.Fatalf("instruction text = %q", instr.Text)
	}

	// Spawn contract: exact flags, provider env, secret never in argv.
	var child struct {
		Args []string          `json:"args"`
		Env  map[string]string `json:"env"`
	}
	raw, err := os.ReadFile(filepath.Join(dir, "child.json"))
	if err != nil {
		t.Fatalf("child argv dump: %v", err)
	}
	if err := json.Unmarshal(raw, &child); err != nil {
		t.Fatalf("child argv dump: %v", err)
	}
	if !containsArg(child.Args, "-n") {
		t.Fatalf("child argv is missing -n (headless): %v", child.Args)
	}
	wantArgs := map[string]string{
		"-t":           "https://staging.example.com",
		"--scan-mode":  scanModeDeep,
		"--run-name":   "fake-run",
		"--max-budget": "5",
		"--max-turns":  "7",
		"--output":     runsDir,
	}
	for flag, want := range wantArgs {
		if got := argValue(child.Args, flag); got != want {
			t.Fatalf("child arg %s = %q, want %q (argv %v)", flag, got, want, child.Args)
		}
	}
	if strings.Contains(strings.Join(child.Args, " "), "sk-test-secret") {
		t.Fatal("API key leaked into the child argv")
	}
	wantEnv := map[string]string{
		"PARRIER_MODEL":                       "fake/model-x",
		"PARRIER_API_KEY":                     "sk-test-secret",
		"LLM_API_BASE":                        "http://127.0.0.1:4010/v1",
		"PARRIER_PROTOCOL":                    "openai",
		"PARRIER_PRICE_INPUT_PER_MTOK":        "1.5",
		"PARRIER_PRICE_CACHED_INPUT_PER_MTOK": "0.15",
		"PARRIER_PRICE_OUTPUT_PER_MTOK":       "3",
	}
	for key, want := range wantEnv {
		if got := child.Env[key]; got != want {
			t.Fatalf("child env %s = %q, want %q", key, got, want)
		}
	}

	// Detach-safe log: both child streams land in <run>/tui-child.log.
	logText := string(readFile(t, sup.ChildLogPath()))
	for _, want := range []string{"fake-child: started", "child stdout is not the events stream"} {
		if !strings.Contains(logText, want) {
			t.Fatalf("child log missing %q; log:\n%s", want, logText)
		}
	}

	// Tailer stops cleanly on cancel.
	cancel()
	select {
	case err := <-tailErr:
		if err != nil {
			t.Fatalf("TailEvents returned %v, want nil on cancel", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("tailer did not stop on context cancel")
	}
}

func TestSupervisorRefusesSpawnWithoutTarget(t *testing.T) {
	sup := NewSupervisor(RunConfig{RunName: "x", RunsDir: t.TempDir()})
	if err := sup.Start(); err == nil {
		t.Fatal("Start without a target should fail")
	}
	if err := sup.Seize(); !errors.Is(err, ErrChildNotRunning) {
		t.Fatalf("control before Start = %v, want ErrChildNotRunning", err)
	}
	if err := sup.Start(); err == nil {
		t.Fatal("Start twice should fail")
	}
}

func TestSupervisorDefaultRunNameIsTuiPrefixed(t *testing.T) {
	sup := NewSupervisor(RunConfig{Target: "example.com", RunsDir: t.TempDir()})
	name := sup.RunName()
	if !strings.HasPrefix(name, "tui-") {
		t.Fatalf("default run name = %q, want tui- prefix", name)
	}
	if name != filepath.Base(name) {
		t.Fatalf("default run name = %q, not a single path segment", name)
	}
}

// ---------- tailer ----------

func TestTailEventsIncremental(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, eventsFileName)
	f := createFile(t, path)

	var mu sync.Mutex
	var got []string
	apply := func(raw json.RawMessage) {
		mu.Lock()
		got = append(got, string(raw))
		mu.Unlock()
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = TailEvents(ctx, dir, 0, apply, 20*time.Millisecond) }()

	first, _ := events.NewRunStarted("r", "t", "m", "high", 0).MarshalLine("r", 1)
	writeLine(t, f, first)
	waitCount(t, &mu, &got, 1)

	second, _ := events.NewStatus(events.StatusLive).MarshalLine("r", 2)
	writeLine(t, f, second)
	waitCount(t, &mu, &got, 2)

	time.Sleep(80 * time.Millisecond) // no duplicate applies while idle
	mu.Lock()
	n := len(got)
	mu.Unlock()
	if n != 2 {
		t.Fatalf("applied %d lines while idle, want 2", n)
	}
}

func TestTailEventsPartialLineWaitsForNewline(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, eventsFileName)
	f := createFile(t, path)

	var mu sync.Mutex
	var got []string
	apply := func(raw json.RawMessage) {
		mu.Lock()
		got = append(got, string(raw))
		mu.Unlock()
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = TailEvents(ctx, dir, 0, apply, 20*time.Millisecond) }()

	line, _ := events.NewRunStarted("r", "t", "m", "high", 0).MarshalLine("r", 1)
	if _, err := f.Write(line); err != nil { // no trailing newline yet
		t.Fatal(err)
	}
	time.Sleep(120 * time.Millisecond)
	mu.Lock()
	n := len(got)
	mu.Unlock()
	if n != 0 {
		t.Fatalf("applied %d partial lines, want 0", n)
	}

	if _, err := f.Write([]byte("\n")); err != nil {
		t.Fatal(err)
	}
	waitCount(t, &mu, &got, 1)

	mu.Lock()
	only := got[0]
	mu.Unlock()
	if !strings.Contains(only, `"run_started"`) {
		t.Fatalf("applied line = %q", only)
	}
}

func TestTailEventsTruncationAndRecreate(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, eventsFileName)
	f := createFile(t, path)

	var mu sync.Mutex
	var got []string
	apply := func(raw json.RawMessage) {
		mu.Lock()
		got = append(got, string(raw))
		mu.Unlock()
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = TailEvents(ctx, dir, 0, apply, 20*time.Millisecond) }()

	for i := 1; i <= 2; i++ {
		line, _ := events.NewStatus(events.StatusLive).MarshalLine("r", uint64(i))
		writeLine(t, f, line)
	}
	waitCount(t, &mu, &got, 2)

	// Truncate in place: the offset must reset, not skip the new content.
	// The append handle must be closed first: Windows denies SetEndOfFile on an
	// O_APPEND handle, which is a test-harness limit, not a tailer one.
	_ = f.Close()
	if err := os.Truncate(path, 0); err != nil {
		t.Fatalf("truncate: %v", err)
	}
	f = createFile(t, path)
	short, _ := events.NewStatus(events.StatusPaused).MarshalLine("r", 3)
	writeLine(t, f, short)
	waitCount(t, &mu, &got, 3)

	// Recreate (rename/replace): a fresh file is tailed from zero.
	f.Close()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	f = createFile(t, path)
	reborn, _ := events.NewStatus(events.StatusStopped).MarshalLine("r", 4)
	writeLine(t, f, reborn)
	waitCount(t, &mu, &got, 4)

	mu.Lock()
	last := got[len(got)-1]
	mu.Unlock()
	if !strings.Contains(last, events.StatusStopped) {
		t.Fatalf("last applied line = %q", last)
	}
}

func TestTailEventsFileNotYetCreated(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "not-yet")

	var mu sync.Mutex
	var got []string
	apply := func(raw json.RawMessage) {
		mu.Lock()
		got = append(got, string(raw))
		mu.Unlock()
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- TailEvents(ctx, dir, 0, apply, 20*time.Millisecond) }()

	time.Sleep(60 * time.Millisecond)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	f := createFile(t, filepath.Join(dir, eventsFileName))
	line, _ := events.NewRunStarted("r", "t", "m", "high", 0).MarshalLine("r", 1)
	writeLine(t, f, line)
	waitCount(t, &mu, &got, 1)

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("TailEvents = %v, want nil", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("tailer did not stop")
	}
}

func TestTailEventsFromOffset(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, eventsFileName)
	f := createFile(t, path)

	line1, _ := events.NewStatus(events.StatusLive).MarshalLine("r", 1)
	writeLine(t, f, line1)
	line2, _ := events.NewStatus(events.StatusPaused).MarshalLine("r", 2)
	writeLine(t, f, line2)

	var mu sync.Mutex
	var got []string
	apply := func(raw json.RawMessage) {
		mu.Lock()
		got = append(got, string(raw))
		mu.Unlock()
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = TailEvents(ctx, dir, int64(len(line1)+1), apply, 20*time.Millisecond) }()

	waitCount(t, &mu, &got, 1)
	mu.Lock()
	only := got[0]
	mu.Unlock()
	if !strings.Contains(only, events.StatusPaused) {
		t.Fatalf("resumed at the wrong offset: %q", only)
	}
}

// ---------- helpers ----------

func createFile(t *testing.T, path string) *os.File {
	t.Helper()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		t.Fatalf("create %s: %v", path, err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f
}

func writeLine(t *testing.T, f *os.File, line []byte) {
	t.Helper()
	if _, err := f.Write(append(append([]byte(nil), line...), '\n')); err != nil {
		t.Fatalf("write: %v", err)
	}
}

func waitCount(t *testing.T, mu *sync.Mutex, got *[]string, want int) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(*got)
		mu.Unlock()
		if n >= want {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	n := len(*got)
	mu.Unlock()
	t.Fatalf("timeout waiting for %d applied lines, have %d", want, n)
}

func readLines(t *testing.T, path string) []string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var out []string
	for _, line := range strings.Split(string(raw), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			out = append(out, line)
		}
	}
	return out
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return raw
}

// TestSendDecisionAndSteerProduceExactJSON: SendDecision and SendSteer must
// each write exactly the control line internal/agent/interactive.go's
// ParseControlLine expects (type/id/decision/scope/agent/text/interrupt), and
// both must fail with ErrChildNotRunning once the child has exited — the same
// contract writeVerb already gives Pause/Resume/Seize.
func TestSendDecisionAndSteerProduceExactJSON(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(fakeChildEnv, dir)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	runsDir := t.TempDir()
	sup := NewSupervisor(RunConfig{
		Target: "https://decision.example", RunName: "decision-run",
		Model: "fake/model", RunsDir: runsDir, BinPath: exe,
	})
	if err := sup.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}

	if err := sup.SendDecision("op-1", "approve", "once", "looks safe"); err != nil {
		t.Fatalf("SendDecision: %v", err)
	}
	if err := sup.SendSteer("recon-2", "pivot to the s3 bucket", true); err != nil {
		t.Fatalf("SendSteer: %v", err)
	}
	if err := sup.SendStopAgent("recon-2"); err != nil {
		t.Fatalf("SendStopAgent: %v", err)
	}
	if err := sup.SendExtend("recon-2", 15, 2.5); err != nil {
		t.Fatalf("SendExtend: %v", err)
	}

	var verbs []string
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if data, err := os.ReadFile(filepath.Join(dir, "verbs.ndjson")); err == nil {
			verbs = nil
			for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
				if line = strings.TrimSpace(line); line != "" {
					verbs = append(verbs, line)
				}
			}
			if len(verbs) >= 4 {
				break
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	if len(verbs) != 4 {
		t.Fatalf("verbs = %d (%v), want 4", len(verbs), verbs)
	}

	var decision controlVerb
	if err := json.Unmarshal([]byte(verbs[0]), &decision); err != nil {
		t.Fatalf("decision verb not JSON: %v", err)
	}
	if decision.Type != "decision" || decision.ID != "op-1" || decision.Decision != "approve" ||
		decision.Scope != "once" || decision.Reason != "looks safe" {
		t.Fatalf("decision verb = %#v", decision)
	}

	var steer controlVerb
	if err := json.Unmarshal([]byte(verbs[1]), &steer); err != nil {
		t.Fatalf("steer verb not JSON: %v", err)
	}
	if steer.Type != "steer" || steer.Agent != "recon-2" || steer.Text != "pivot to the s3 bucket" || !steer.Interrupt {
		t.Fatalf("steer verb = %#v", steer)
	}

	var stop controlVerb
	if err := json.Unmarshal([]byte(verbs[2]), &stop); err != nil {
		t.Fatalf("stop_agent verb not JSON: %v", err)
	}
	if stop.Type != "stop_agent" || stop.Agent != "recon-2" {
		t.Fatalf("stop_agent verb = %#v", stop)
	}

	var extend controlVerb
	if err := json.Unmarshal([]byte(verbs[3]), &extend); err != nil {
		t.Fatalf("extend verb not JSON: %v", err)
	}
	if extend.Type != "extend" || extend.Agent != "recon-2" || extend.Turns != 15 || extend.BudgetUSD != 2.5 {
		t.Fatalf("extend verb = %#v", extend)
	}

	if err := sup.Seize(); err != nil {
		t.Fatalf("seize: %v", err)
	}
	select {
	case <-sup.Wait():
	case <-time.After(10 * time.Second):
		t.Fatal("timeout waiting for the child to exit")
	}

	if err := sup.SendDecision("op-1", "approve", "once", ""); !errors.Is(err, ErrChildNotRunning) {
		t.Fatalf("SendDecision after exit = %v, want ErrChildNotRunning", err)
	}
	if err := sup.SendSteer("recon-2", "x", false); !errors.Is(err, ErrChildNotRunning) {
		t.Fatalf("SendSteer after exit = %v, want ErrChildNotRunning", err)
	}
	if err := sup.SendStopAgent("recon-2"); !errors.Is(err, ErrChildNotRunning) {
		t.Fatalf("SendStopAgent after exit = %v, want ErrChildNotRunning", err)
	}
}

// TestBtwVerbReachesChild: /btw on the run screen writes one instruction verb
// addressed to the target agent on the child's stdin — the run keeps going.
func TestBtwVerbReachesChild(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(fakeChildEnv, dir)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	runsDir := t.TempDir()
	cfg := RunConfig{
		Target: "https://btw.example", Instruction: "map it", RunName: "btw-run",
		Model: "fake/model", RunsDir: runsDir, BinPath: exe, ScanMode: "deep",
	}
	sup := NewSupervisor(cfg)
	if err := sup.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	defer func() { _ = sup.Seize() }()

	r := newRunScreen(cfg, sup, newTheme(true))
	for _, line := range script(t, "btw-run",
		events.NewAgentStarted("lead", "lead", "fake/model"),
		events.NewAgentStarted("worker-1", "recon", "fake/model"),
	) {
		r.state.Apply(line)
	}
	if cmd := r.runSlash(slashCmd{name: "btw", args: "@worker-1 pivot to the s3 bucket"}); cmd != nil {
		_ = cmd
	}
	if cmd := r.runSlash(slashCmd{name: "btw", args: "@lead global nudge"}); cmd != nil {
		_ = cmd
	}
	if cmd := r.runSlash(slashCmd{name: "btw", args: "@ghost nope"}); cmd != nil {
		_ = cmd
	}
	deadline := time.Now().Add(5 * time.Second)
	var verbs []string
	for time.Now().Before(deadline) {
		data, _ := os.ReadFile(filepath.Join(dir, "verbs.ndjson"))
		verbs = strings.Split(strings.TrimSpace(string(data)), "\n")
		if len(verbs) >= 2 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	joined := strings.Join(verbs, "\n")
	if !strings.Contains(joined, `"type":"instruction"`) || !strings.Contains(joined, `"agent":"worker-1"`) || !strings.Contains(joined, "pivot to the s3 bucket") {
		t.Fatalf("per-agent verb missing: %s", joined)
	}
	if !strings.Contains(joined, "global nudge") {
		t.Fatalf("broadcast verb missing: %s", joined)
	}
	if strings.Contains(joined, "nope") {
		t.Fatalf("unknown agent must not reach the child: %s", joined)
	}
}

// A log rewritten between two passes, with longer content and the same file
// identity (truncate-and-write in place, or Linux reusing a deleted file's
// inode), must be read from its start, not from the old offset mid-line.
func TestTailPassRewrittenLongerSameIdentity(t *testing.T) {
	path := filepath.Join(t.TempDir(), eventsFileName)
	if err := os.WriteFile(path, []byte("{\"a\":1}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var got []string
	apply := func(raw json.RawMessage) { got = append(got, string(raw)) }
	prev, off := tailPass(path, nil, 0, apply)
	if err := os.WriteFile(path, []byte("{\"reborn\":true}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	tailPass(path, prev, off, apply)
	if len(got) != 2 || got[1] != `{"reborn":true}` {
		t.Fatalf("applied %q, want the rewritten line whole", got)
	}
}

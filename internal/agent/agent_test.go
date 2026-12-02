package agent

import (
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

	"github.com/cloudwego/eino/components/model"
	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/schema"

	"parrier/internal/config"
	"parrier/internal/events"
	"parrier/internal/policy"
	"parrier/internal/report"
	"parrier/internal/sandbox/sandboxtest"
	"parrier/internal/tools"
)

// fakeModel is a scripted model.BaseModel. It records every input so tests can
// assert what the Eino agent actually sends, with no provider involved.
type fakeModel struct {
	mu      sync.Mutex
	inputs  [][]*schema.Message
	replies []*schema.Message
	err     error
	block   chan struct{}
	calls   int
}

func (f *fakeModel) Generate(ctx context.Context, in []*schema.Message, _ ...model.Option) (*schema.Message, error) {
	if f.block != nil {
		<-f.block
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.inputs = append(f.inputs, append([]*schema.Message(nil), in...))
	if f.err != nil {
		return nil, f.err
	}
	if f.calls >= len(f.replies) {
		return schema.AssistantMessage("done", nil), nil
	}
	reply := f.replies[f.calls]
	f.calls++
	return reply, nil
}

func (f *fakeModel) Stream(context.Context, []*schema.Message, ...model.Option) (*schema.StreamReader[*schema.Message], error) {
	return nil, errors.New("stream not used")
}

func (f *fakeModel) lastInput() []*schema.Message {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.inputs) == 0 {
		return nil
	}
	return f.inputs[len(f.inputs)-1]
}

func buildHostTools(t *testing.T, ws *tools.Workspace) []tool.InvokableTool {
	t.Helper()
	executor := sandboxtest.LocalRunner{Dir: ws.Root}
	built, err := tools.Build(tools.Config{
		Workspace: ws, Executor: executor, Checker: policy.NewChecker(policy.DefaultRules()),
		AgentName: "lead", Shared: &tools.SharedState{},
	})
	if err != nil {
		t.Fatal(err)
	}
	return built
}

func TestChatAgentExecutesToolLoop(t *testing.T) {
	ws, err := tools.NewWorkspace(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	built := buildHostTools(t, ws)
	fake := &fakeModel{replies: []*schema.Message{
		schema.AssistantMessage("", []schema.ToolCall{{
			ID: "call-1", Type: "function",
			Function: schema.FunctionCall{Name: "write_file", Arguments: `{"path":"proof.txt","content":"evidence"}`},
		}}),
		schema.AssistantMessage("finished", nil),
	}}
	a, err := NewChatAgent(context.Background(), BuildConfig{
		Name: "lead", Instruction: "test instruction", Model: fake, Tools: built, MaxIterations: 5,
	})
	if err != nil {
		t.Fatal(err)
	}
	var texts []string
	stats, err := Execute(context.Background(), a, "go", func(text string) { texts = append(texts, text) })
	if err != nil {
		t.Fatal(err)
	}
	if stats.Turns != 2 || stats.ToolCalls != 1 {
		t.Fatalf("stats=%+v", stats)
	}
	if stats.FinalText != "finished" || len(texts) != 1 || texts[0] != "finished" {
		t.Fatalf("texts=%v final=%q", texts, stats.FinalText)
	}
	data, err := os.ReadFile(filepath.Join(ws.Root, "proof.txt"))
	if err != nil || string(data) != "evidence" {
		t.Fatalf("tool did not run: %q %v", data, err)
	}

	// The second request must contain the tool result produced by the first.
	var sawToolResult bool
	for _, msg := range fake.lastInput() {
		if msg.Role == schema.Tool && strings.Contains(msg.Content, "wrote") {
			sawToolResult = true
		}
	}
	if !sawToolResult {
		t.Fatalf("tool result missing from second request: %s", dumpMessages(fake.lastInput()))
	}
}

func TestGatedModelInjectsInstructions(t *testing.T) {
	fake := &fakeModel{replies: []*schema.Message{schema.AssistantMessage("ok", nil)}}
	ctrl := events.NewController(events.ControllerHooks{})
	gm := newGateModel(fake, ctrl, nil)
	gm.lifecycle = &lifecycle{finished: true}
	applied := 0
	gm.onApplied = func(n int) { applied = n }

	if err := ctrl.Serve(context.Background(), strings.NewReader(`{"type":"instruction","text":"focus on auth"}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := gm.Generate(context.Background(), []*schema.Message{schema.UserMessage("hi")}); err != nil {
		t.Fatal(err)
	}
	if applied != 1 {
		t.Fatalf("applied=%d", applied)
	}
	in := fake.lastInput()
	last := in[len(in)-1]
	if last.Role != schema.User || !strings.Contains(last.Content, "[USER INSTRUCTION] focus on auth") {
		t.Fatalf("instruction not injected: %+v", last)
	}
}

func TestGatedModelPauseBlocks(t *testing.T) {
	fake := &fakeModel{}
	ctrl := events.NewController(events.ControllerHooks{})
	gm := newGateModel(fake, ctrl, nil)
	gm.lifecycle = &lifecycle{finished: true}
	ctrl.Pause()
	done := make(chan error, 1)
	go func() {
		_, err := gm.Generate(context.Background(), []*schema.Message{schema.UserMessage("hi")})
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatalf("model ran while paused: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	ctrl.Resume()
	if err := <-done; err != nil {
		t.Fatalf("after resume: %v", err)
	}
}

func TestGatedToolSeizeReturnsError(t *testing.T) {
	ws, _ := tools.NewWorkspace(t.TempDir())
	built := buildHostTools(t, ws)
	ctrl := events.NewController(events.ControllerHooks{})
	ctrl.Seize("stop")
	var results []string
	gated := newGateTool(built[0], ctrl, func(name, callID string, ok bool, summary string) {
		results = append(results, fmt.Sprintf("%s:%v", name, ok))
	})
	if _, err := gated.InvokableRun(context.Background(), `{"command":"echo hi"}`); err == nil {
		t.Fatal("tool ran after seize")
	}
	if len(results) != 0 {
		t.Fatalf("result reported for refused dispatch: %v", results)
	}
}

func TestCompactDeterministicEvidenceAware(t *testing.T) {
	msgs := []*schema.Message{schema.SystemMessage("system")}
	for i := 0; i < 40; i++ {
		msgs = append(msgs, schema.UserMessage(fmt.Sprintf("chatter %d %s", i, strings.Repeat("x", 200))))
	}
	evidence := schema.UserMessage("evidence: response header X-Powered-By leaked version 1.2.3")
	msgs = append(msgs, evidence)
	msgs = append(msgs, schema.AssistantMessage("tool args", []schema.ToolCall{{
		ID: "1", Type: "function", Function: schema.FunctionCall{Name: "exec_command", Arguments: `{"command":"id"}`},
	}}))
	msgs = append(msgs, schema.ToolMessage("uid=0(root)", "1"))
	for i := 0; i < 3; i++ {
		msgs = append(msgs, schema.UserMessage("recent "+fmt.Sprint(i)))
	}

	first := Compact(msgs, 2000)
	second := Compact(msgs, 2000)
	if len(first) >= len(msgs) {
		t.Fatalf("not compacted: %d -> %d", len(msgs), len(first))
	}
	if first[0].Role != schema.System || first[0].Content != "system" {
		t.Fatalf("system message lost: %+v", first[0])
	}
	if !strings.Contains(first[1].Content, compactMarker) {
		t.Fatalf("missing marker: %+v", first[1])
	}
	if dumpMessages(first) != dumpMessages(second) {
		t.Fatal("compaction is not deterministic")
	}
	var keptEvidence, keptTool bool
	for _, m := range first {
		if m.Content == evidence.Content {
			keptEvidence = true
		}
		if m.Role == schema.Tool && m.Content == "uid=0(root)" {
			keptTool = true
		}
	}
	if !keptEvidence || !keptTool {
		t.Fatalf("evidence/tool state dropped:\n%s", dumpMessages(first))
	}
	if !strings.Contains(first[len(first)-1].Content, "recent 2") {
		t.Fatal("recent tail dropped")
	}
	if got := Compact(msgs, 1<<20); len(got) != len(msgs) {
		t.Fatal("compacted under budget")
	}
}

func TestSystemPromptDoesNotInlineSkillBodies(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "core"), 0o755); err != nil {
		t.Fatal(err)
	}
	body := "ULTRA SECRET SKILL BODY"
	if err := os.WriteFile(filepath.Join(root, "core", "sqli.md"),
		[]byte("---\nname: sqli\ndescription: SQL injection\n---\n\n"+body), 0o644); err != nil {
		t.Fatal(err)
	}
	catalog, err := tools.LoadCatalog(root)
	if err != nil {
		t.Fatal(err)
	}
	prompt := systemPrompt(NormalizeForTest(t, "https://example.com/"), "quick", catalog.Prompt(), "", "balanced", false)
	if !strings.Contains(prompt, "sqli — SQL injection") {
		t.Fatalf("skill index missing:\n%s", prompt)
	}
	if strings.Contains(prompt, body) {
		t.Fatal("skill body inlined")
	}
}

func NormalizeForTest(t *testing.T, target string) report.TargetInfo {
	t.Helper()
	got, err := NormalizeTarget(target)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestSourceTargetsRefused(t *testing.T) {
	const want = "source-code targets are not supported in this edition; give a URL, host, IP or app file"
	for _, in := range []string{
		t.TempDir(), ".", "https://github.com/org/repo.git", "https://github.com/org/repo.git/",
		"git@github.com:org/repo.git", "git://example.com/repo", "repo.git",
	} {
		if _, err := NormalizeTarget(in); err == nil || err.Error() != want {
			t.Errorf("NormalizeTarget(%q) err=%v, want %q", in, err, want)
		}
	}
	for _, typ := range []string{"repository", "local_code", ""} {
		if err := supportedTargetType(typ); !errors.Is(err, ErrSourceTarget) {
			t.Errorf("supportedTargetType(%q)=%v, want refusal", typ, err)
		}
	}
	if _, err := normalizeLiveTargets([]string{t.TempDir()}, nil); err == nil {
		t.Error("a directory must not be accepted as a live target")
	}
}

func TestNormalizeTarget(t *testing.T) {
	cases := []struct {
		in      string
		kind    string
		key     string
		want    string
		wantErr bool
	}{
		{"https://example.com/x?q=1", "web_application", "target_url", "https://example.com/x?q=1", false},
		{"8.8.8.8", "ip_address", "target_ip", "8.8.8.8", false},
		{"example.com/path", "web_application", "target_url", "https://example.com/path", false},
		{"example.com", "web_application", "target_url", "https://example.com", false},
		{"", "", "", "", true},
		{"not a target", "", "", "", true},
		{"ftp://example.com/x", "", "", "", true},
		{"https://", "", "", "", true},
	}
	for _, tc := range cases {
		got, err := NormalizeTarget(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Errorf("NormalizeTarget(%q) should fail, got %+v", tc.in, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("NormalizeTarget(%q): %v", tc.in, err)
			continue
		}
		if got.Type != tc.kind {
			t.Errorf("NormalizeTarget(%q) type=%q want %q", tc.in, got.Type, tc.kind)
		}
		if v, _ := got.Details[tc.key].(string); v != tc.want {
			t.Errorf("NormalizeTarget(%q) details[%s]=%q want %q", tc.in, tc.key, v, tc.want)
		}
	}
}

// --- headless run tests -----------------------------------------------------

func testOptions(t *testing.T, out *strings.Builder, target string) Options {
	t.Helper()
	runs := t.TempDir()
	return Options{
		Target:   target,
		ScanMode: "quick",
		Settings: config.Settings{
			RunName:   "test-run",
			OutputDir: runs, HostRunsDir: runs,
			Effort:   config.EffortLite,
			MaxTurns: 6,
			Model:    "",
			Timeout:  time.Second,
		},
		Stdout: out,
		Stderr: &strings.Builder{},
		Now:    func() time.Time { return time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC) },
		Env:    func(string) string { return "" },
	}
}

type parsedEvent struct {
	SchemaVersion int             `json:"schema_version"`
	RunID         string          `json:"run_id"`
	Seq           uint64          `json:"seq"`
	Event         json.RawMessage `json:"event"`
}

func parseEvents(t *testing.T, out string) []parsedEvent {
	t.Helper()
	var events []parsedEvent
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		if line == "" {
			continue
		}
		var env parsedEvent
		if err := json.Unmarshal([]byte(line), &env); err != nil {
			t.Fatalf("bad event line %q: %v", line, err)
		}
		if env.SchemaVersion != 2 {
			t.Fatalf("schema=%d", env.SchemaVersion)
		}
		if env.Seq != uint64(len(events)+1) {
			t.Fatalf("seq=%d at line %d", env.Seq, len(events)+1)
		}
		events = append(events, env)
	}
	return events
}

func eventTypes(events []parsedEvent) []string {
	var out []string
	for _, e := range events {
		var payload struct {
			Type string `json:"type"`
		}
		_ = json.Unmarshal(e.Event, &payload)
		out = append(out, payload.Type)
	}
	return out
}

func TestHeadlessNoModelIsHonest(t *testing.T) {
	var out strings.Builder
	opts := testOptions(t, &out, "https://example.com/")
	res, err := RunHeadless(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 1 || res.Reason != "no_model" {
		t.Fatalf("result=%+v", res)
	}
	for _, name := range []string{"run.json", "vulnerabilities.json", "coverage.json", "penetration_test_report.md"} {
		if _, err := os.Stat(filepath.Join(res.RunDir, name)); err != nil {
			t.Errorf("missing artifact %s: %v", name, err)
		}
	}
	types := eventTypes(parseEvents(t, out.String()))
	if len(types) < 4 || types[0] != "run_started" || types[1] != "run_status_changed" || types[len(types)-1] != "run_finished" {
		t.Fatalf("event lifecycle=%v", types)
	}

	var record struct {
		Status  string  `json:"status"`
		EndTime *string `json:"end_time"`
	}
	readJSONFile(t, filepath.Join(res.RunDir, "run.json"), &record)
	if record.Status != "failed" || record.EndTime == nil {
		t.Fatalf("run.json=%+v", record)
	}
	var coverage struct {
		Summary struct {
			Gaps int `json:"gaps"`
		} `json:"summary"`
		Completeness struct {
			Complete bool     `json:"complete"`
			Caveats  []string `json:"caveats"`
		} `json:"completeness"`
	}
	readJSONFile(t, filepath.Join(res.RunDir, "coverage.json"), &coverage)
	if coverage.Completeness.Complete || coverage.Summary.Gaps != 1 {
		t.Fatalf("coverage=%+v", coverage)
	}
	report, err := os.ReadFile(filepath.Join(res.RunDir, "penetration_test_report.md"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(report), "No scan was performed") || !strings.Contains(string(report), "No model configured") {
		t.Fatalf("report is not honest:\n%s", report)
	}
	// No analysis means no findings and no vuln report files.
	if _, err := os.Stat(filepath.Join(res.RunDir, "vulnerabilities", "vuln-0001.md")); err == nil {
		t.Fatal("fabricated finding artifact")
	}
}

func TestHeadlessInvalidTarget(t *testing.T) {
	var out strings.Builder
	opts := testOptions(t, &out, "not a target")
	res, err := RunHeadless(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 1 || res.Reason != "invalid_target" {
		t.Fatalf("result=%+v", res)
	}
	types := eventTypes(parseEvents(t, out.String()))
	if types[0] != "run_started" || types[len(types)-1] != "run_finished" {
		t.Fatalf("types=%v", types)
	}
}

func TestHeadlessBannedTarget(t *testing.T) {
	var out strings.Builder
	opts := testOptions(t, &out, "https://agency.gov/portal")
	// The shipped default is permissive; bans are operator-configured. This
	// run bans the domain explicitly and must still be refused.
	opts.Env = func(key string) string {
		if key == "PARRIER_TARGET_BANS" {
			return "gov"
		}
		return ""
	}
	res, err := RunHeadless(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 1 || res.Reason != "target_banned" {
		t.Fatalf("result=%+v", res)
	}
	report, _ := os.ReadFile(filepath.Join(res.RunDir, "penetration_test_report.md"))
	if !strings.Contains(string(report), "operator ban list") {
		t.Fatalf("refusal not recorded:\n%s", report)
	}
	var record struct {
		Targets []map[string]any `json:"targets_info"`
	}
	readJSONFile(t, filepath.Join(res.RunDir, "run.json"), &record)
	if len(record.Targets) != 1 {
		t.Fatalf("targets=%v", record.Targets)
	}
}

func TestHeadlessPolicyConfigError(t *testing.T) {
	var out strings.Builder
	opts := testOptions(t, &out, "https://example.com/")
	opts.Env = func(key string) string {
		if key == "PARRIER_TARGET_BANS" {
			return "{not json"
		}
		return ""
	}
	res, err := RunHeadless(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if res.Reason != "config_error" {
		t.Fatalf("result=%+v", res)
	}
}

func readJSONFile(t *testing.T, path string, v any) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, v); err != nil {
		t.Fatal(err)
	}
}

func dumpMessages(msgs []*schema.Message) string {
	var b strings.Builder
	for i, m := range msgs {
		b.WriteString(fmt.Sprintf("[%d %s] %s\n", i, m.Role, m.Content))
	}
	return b.String()
}

func TestNormalizeTargetAndroidAPK(t *testing.T) {
	dir := t.TempDir()
	apk := filepath.Join(dir, "app.apk")
	if err := os.WriteFile(apk, []byte("PK\x03\x04"), 0o644); err != nil {
		t.Fatal(err)
	}
	info := NormalizeForTest(t, apk)
	if info.Type != "android_app" || info.Details["target_apk"] != apk || info.Details["apk_format"] != "apk" {
		t.Fatalf("apk info=%+v", info)
	}
	if targetForAdmission(info) != apk {
		t.Fatalf("admission target=%q", targetForAdmission(info))
	}
}

func TestNormalizeTargetDynamicAndroid(t *testing.T) {
	info := NormalizeForTest(t, "android://owasp.mstg.uncrackable1")
	if info.Type != "android_app_dynamic" || info.Details["target_package"] != "owasp.mstg.uncrackable1" {
		t.Fatalf("android info=%+v", info)
	}
	if targetForAdmission(info) != "android://owasp.mstg.uncrackable1" {
		t.Fatalf("admission target=%q", targetForAdmission(info))
	}
	for _, bad := range []string{"android://", "android://nodots", "android://pkg.example/extra"} {
		if _, err := NormalizeTarget(bad); err == nil {
			t.Fatalf("%q must be rejected", bad)
		}
	}
}

func TestAndroidTargetsForceAndroidSkills(t *testing.T) {
	skills := filepath.Join("..", "..", "skills")
	cases := []struct {
		targetType string
		want       []string
	}{
		// android://: dynamic by definition.
		{"android_app_dynamic", []string{"android_dynamic_frida"}},
		// Local APK: static start, but it moves onto a device mid-engagement.
		{"android_app", []string{"android_app_testing", "android_dynamic_frida"}},
	}
	for _, tc := range cases {
		t.Run(tc.targetType, func(t *testing.T) {
			catalog, err := tools.LoadCatalog(skills)
			if err != nil {
				t.Fatal(err)
			}
			forceAndroidSkills(catalog, tc.targetType)
			standing := catalog.Essential()
			for _, name := range tc.want {
				// Fails loudly if a skill is renamed or dropped: ForceLoad silently
				// skips unknown names, so this is the guard that keeps resolving.
				if !strings.Contains(standing, "## "+name+"\n") {
					t.Fatalf("%s not inlined for %s:\n%s", name, tc.targetType, standing)
				}
			}
		})
	}
	// A non-android target must not pay the token cost.
	for _, targetType := range []string{"web_app", ""} {
		plain, err := tools.LoadCatalog(skills)
		if err != nil {
			t.Fatal(err)
		}
		forceAndroidSkills(plain, targetType)
		standing := plain.Essential()
		for _, name := range []string{"android_app_testing", "android_dynamic_frida"} {
			if strings.Contains(standing, "## "+name+"\n") {
				t.Fatalf("%s forced onto non-android target %q", name, targetType)
			}
		}
	}
}

func TestEventSinkFileSuppressesStdoutButKeepsReplayLog(t *testing.T) {
	var out strings.Builder
	opts := testOptions(t, &out, "https://example.com/")
	opts.Settings.EventSink = "file"
	res, err := RunHeadless(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if out.Len() != 0 {
		t.Fatalf("file sink wrote stdout: %q", out.String())
	}
	data, err := os.ReadFile(filepath.Join(res.RunDir, "events.ndjson"))
	if err != nil || len(data) == 0 {
		t.Fatalf("replay log missing: %v", err)
	}
	if !strings.Contains(string(data), "run_started") {
		t.Fatalf("replay log=%s", data)
	}
}

// abortingModel mirrors a live provider request: the first call sits on the
// wire until its context is cancelled, then reports that cancellation. Later
// calls succeed. start receives one token per entry so a test can tell when the
// request is in flight.
type abortingModel struct {
	mu    sync.Mutex
	calls int
	start chan struct{}
}

func (m *abortingModel) Generate(ctx context.Context, _ []*schema.Message, _ ...model.Option) (*schema.Message, error) {
	m.mu.Lock()
	m.calls++
	n := m.calls
	m.mu.Unlock()
	m.start <- struct{}{}
	if n == 1 {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return schema.AssistantMessage("ok", nil), nil
}

func (m *abortingModel) Stream(context.Context, []*schema.Message, ...model.Option) (*schema.StreamReader[*schema.Message], error) {
	return nil, errors.New("stream not used")
}

func (m *abortingModel) callCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.calls
}

// A pause aborts the request already on the wire. The engine must not surface
// the cancellation as a run error: it re-enters the gate, holds until resume,
// then issues one fresh request.
func TestGatedModelCancelsInFlightOnPause(t *testing.T) {
	fake := &abortingModel{start: make(chan struct{}, 4)}
	ctrl := events.NewController(events.ControllerHooks{})
	gm := newGateModel(fake, ctrl, nil)
	gm.lifecycle = &lifecycle{finished: true}

	done := make(chan error, 1)
	go func() {
		_, err := gm.Generate(context.Background(), []*schema.Message{schema.UserMessage("hi")})
		done <- err
	}()
	<-fake.start // the request is in flight
	ctrl.Pause()
	select {
	case err := <-done:
		t.Fatalf("Generate returned while paused: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	ctrl.Resume()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("after resume: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("resumed call never completed")
	}
	if n := fake.callCount(); n != 2 {
		t.Fatalf("model calls=%d want 2 (aborted request + one fresh one)", n)
	}
}

// A seize also aborts the request on the wire, and the aborted request is never
// retried: the gate re-enters and returns the seize error that finalizes the run.
func TestGatedModelCancelsInFlightOnSeize(t *testing.T) {
	fake := &abortingModel{start: make(chan struct{}, 4)}
	ctrl := events.NewController(events.ControllerHooks{})
	gm := newGateModel(fake, ctrl, nil)
	gm.lifecycle = &lifecycle{finished: true}

	done := make(chan error, 1)
	go func() {
		_, err := gm.Generate(context.Background(), []*schema.Message{schema.UserMessage("hi")})
		done <- err
	}()
	<-fake.start
	start := time.Now()
	ctrl.Seize("operator stop")
	select {
	case err := <-done:
		var seized *events.SeizeError
		if !errors.As(err, &seized) {
			t.Fatalf("err = %v want *events.SeizeError", err)
		}
	case <-time.After(time.Second):
		t.Fatal("seize did not return promptly")
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("seize took %s", elapsed)
	}
	if n := fake.callCount(); n != 1 {
		t.Fatalf("model calls=%d want 1 (no retry of the aborted request)", n)
	}
}

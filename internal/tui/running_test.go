package tui

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"parrier/internal/events"
)

// runningFixture writes a real events.ndjson on disk (no child process) and
// returns the screen that tails it.
func runningFixture(t *testing.T, w, h int, evs ...*events.Event) *runScreen {
	t.Helper()
	root := t.TempDir()
	cfg := RunConfig{RunsDir: root, RunName: "run-x", Target: "example.com", Budget: 10, MaxTurns: 150}
	runDir := filepath.Join(root, sanitizeRunName(cfg.RunName))
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	var buf bytes.Buffer
	for i, ev := range evs {
		line, err := ev.MarshalLine(cfg.RunName, uint64(i+1))
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		buf.Write(line)
		buf.WriteByte('\n')
	}
	if err := os.WriteFile(filepath.Join(runDir, eventsFileName), buf.Bytes(), 0o644); err != nil {
		t.Fatalf("write events: %v", err)
	}
	r := newRunScreen(cfg, nil, newTheme(true))
	r.setSize(w, h)
	return r
}

func appendEvent(t *testing.T, r *runScreen, seq uint64, ev *events.Event) {
	t.Helper()
	line, err := ev.MarshalLine(r.cfg.RunName, seq)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	f, err := os.OpenFile(filepath.Join(r.runDir, eventsFileName), os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o644)
	if err != nil {
		t.Fatalf("open events: %v", err)
	}
	defer f.Close()
	if _, err := f.Write(append(line, '\n')); err != nil {
		t.Fatalf("append: %v", err)
	}
	// Skip the poll throttle so a test never depends on wall-clock timing.
	r.lastPoll = time.Time{}
}

func liveEvents() []*events.Event {
	return []*events.Event{
		events.NewRunStarted("run-x", "example.com", "deepseek/deepseek-chat", "high", 0),
		events.NewAgentStarted("lead", "lead", "deepseek/deepseek-chat"),
		events.NewAgentMessage("lead", "Recon starts with the login endpoint."),
		events.NewToolCall("lead", "exec_command", map[string]any{"command": "curl -s https://example.com/login"}),
		events.NewToolResult("exec_command", "", true, "HTTP/1.1 200 OK — 812 bytes"),
	}
}

// Every layout must fit the terminal exactly: no line wider than the terminal,
// no row count drift, rail only when there is room for it.
func TestRunningLayoutFits(t *testing.T) {
	for _, w := range []int{100, 120, 140} {
		for _, h := range []int{30, 40} {
			r := runningFixture(t, w, h, liveEvents()...)
			out := stripANSI(r.render())
			lines := strings.Split(out, "\n")
			if len(lines) != h {
				t.Fatalf("%dx%d: %d rows, want %d", w, h, len(lines), h)
			}
			for i, l := range lines {
				if got := ansi.StringWidth(l); got > w {
					t.Fatalf("%dx%d: row %d is %d cells (max %d): %q", w, h, i, got, w, l)
				}
			}
			if !strings.Contains(out, "◉ lead") {
				t.Fatalf("%dx%d: rail missing:\n%s", w, h, out)
			}
			if !strings.Contains(out, "● example.com") || strings.Contains(out, "● live") || !strings.Contains(out, "✓ run") {
				t.Fatalf("%dx%d: header/transcript missing:\n%s", w, h, out)
			}
		}
	}

	// Below 100 cols the rail is out of the layout; ctrl+a overlays it. The
	// rail-only marker is the footer counter — the thinking status row above the
	// box names agents with the same ◉ glyph the rail rows use.
	for _, size := range [][2]int{{80, 30}, {99, 40}} {
		r := runningFixture(t, size[0], size[1], liveEvents()...)
		out := stripANSI(r.render())
		if strings.Contains(out, "  to-do ") {
			t.Fatalf("%d cols: rail should be hidden:\n%s", size[0], out)
		}
		r.Update(teaKey("ctrl+a"))
		out = stripANSI(r.render())
		if !strings.Contains(out, "  to-do ") {
			t.Fatalf("%d cols: ctrl+a did not overlay the rail:\n%s", size[0], out)
		}
		if rows := strings.Split(out, "\n"); len(rows) != size[1] {
			t.Fatalf("%d cols overlay: %d rows, want %d", size[0], len(rows), size[1])
		}
	}
}

func stripANSI(s string) string { return ansi.Strip(strings.TrimRight(s, "\n")) }

// The follow pill exists only while the operator is off the tail.
func TestFollowPillOnlyWhenScrolledUp(t *testing.T) {
	evs := liveEvents()
	for i := 0; i < 40; i++ {
		evs = append(evs, events.NewAgentMessage("lead", "filler line to give the viewport something to scroll"))
	}
	r := runningFixture(t, 120, 24, evs...)
	r.skipReveal()

	if out := stripANSI(r.render()); strings.Contains(out, "new events") {
		t.Fatalf("pill shown while at the tail:\n%s", out)
	}
	if !r.follow {
		t.Fatal("fresh screen is not following the tail")
	}

	r.Update(teaKey("pgup"))
	if r.follow {
		t.Fatal("pgup did not detach from the tail")
	}
	appendEvent(t, r, 100, events.NewAgentMessage("lead", "a brand new event while detached"))
	out := stripANSI(r.render())
	if !strings.Contains(out, "new events") {
		t.Fatalf("pill missing while detached:\n%s", out)
	}

	r.Update(teaKey("end"))
	if !r.follow || r.unread != 0 {
		t.Fatalf("end did not return to the tail: follow=%v unread=%d", r.follow, r.unread)
	}
	if out := stripANSI(r.render()); strings.Contains(out, "new events") {
		t.Fatalf("pill survived returning to the tail:\n%s", out)
	}
}

// Enter on a transcript line toggles the tool row's detail; state lives in the
// screen, not in the renderer.
func TestEnterExpandsToolRow(t *testing.T) {
	r := runningFixture(t, 120, 30, liveEvents()...)
	out := stripANSI(r.render())
	if strings.Contains(out, "── output ──") {
		t.Fatalf("tool row expanded by default:\n%s", out)
	}

	idx := -1
	for i, key := range r.lineKeys {
		if key != "" {
			idx = i
			break
		}
	}
	if idx < 0 {
		t.Fatal("no expandable transcript line")
	}
	r.focus = paneTranscript
	r.focusLine = idx
	r.Update(teaKey("enter"))
	if out := stripANSI(r.render()); !strings.Contains(out, "── output ──") || !strings.Contains(out, "curl -s") {
		t.Fatalf("enter did not expand the row:\n%s", out)
	}
	r.Update(teaKey("enter"))
	if out := stripANSI(r.render()); strings.Contains(out, "── output ──") {
		t.Fatalf("second enter did not collapse the row:\n%s", out)
	}
}

// The animation contract: a quiet finished run schedules no frames at all.
func TestIdleRunSchedulesNoTicks(t *testing.T) {
	finished := append(liveEvents(),
		&events.Event{Type: "run_finished", Status: events.FinishCompleted, Reason: "objective_met",
			Totals: &events.Totals{SpentUSD: 1.5, CostComplete: boolp(true)}},
	)
	r := runningFixture(t, 120, 30, finished...)
	r.render() // let the state catch up before asking about animations
	r.skipReveal()
	snap := r.snapshot()
	if !snap.Finished {
		t.Fatal("fixture is not finished")
	}
	// The cost lands with run_finished, so the budget bar tweens once (300ms);
	// after that the finished screen is completely static.
	now := time.Now()
	r.track(snap, now)
	settle := now.Add(time.Second)
	if r.animating(snap, settle) {
		t.Fatal("finished run is still animating after the budget tween")
	}
	if cmd := r.Update(tickMsg{at: settle}); cmd != nil {
		t.Fatal("finished run scheduled another tick")
	}

	// A live run with an agent working does animate.
	live := runningFixture(t, 120, 30, liveEvents()...)
	live.render()
	if !live.animating(live.snapshot(), time.Now()) {
		t.Fatal("live run is not animating")
	}
	if cmd := live.Update(tickMsg{at: time.Now()}); cmd == nil {
		t.Fatal("live run scheduled no tick")
	}
}

// Ctrl+S asks first, inline; n cancels without touching the child.
func TestSeizeConfirmIsInline(t *testing.T) {
	r := runningFixture(t, 120, 30, liveEvents()...)
	r.Update(teaKey("ctrl+s"))
	if !r.confirmSeize {
		t.Fatal("ctrl+s did not ask for confirmation")
	}
	if hint := r.hint(); !strings.Contains(hint, "y / n") {
		t.Fatalf("hint = %q, want the y/n prompt", hint)
	}
	r.Update(teaKey("n"))
	if r.confirmSeize {
		t.Fatal("n did not cancel the seize")
	}
	if len(r.notices) == 0 || !strings.Contains(r.notices[len(r.notices)-1].Text, "cancelled") {
		t.Fatalf("notices = %#v, want the cancellation", r.notices)
	}

	// Without a supervisor the y path reports honestly instead of panicking.
	r.Update(teaKey("ctrl+s"))
	r.Update(teaKey("y"))
	if r.confirmSeize {
		t.Fatal("y left the confirmation open")
	}
	last := r.notices[len(r.notices)-1].Text
	if !strings.Contains(last, "no supervisor") {
		t.Fatalf("notice = %q, want the honest no-supervisor line", last)
	}
}

// A child that dies without run_finished says so, with the log path.
func TestChildExitWithoutFinish(t *testing.T) {
	r := runningFixture(t, 120, 30, liveEvents()...)
	r.render()
	r.Update(exitMsg{res: ExitResult{Code: 2}})
	r.skipReveal()
	out := stripANSI(r.render())
	// The exit notice is machinery: the ticker carries its head, and the full
	// text (with the log path) is in the system feed / drawer.
	if !strings.Contains(out, "child exited (code 2)") {
		t.Fatalf("exit notice missing from the ticker:\n%s", out)
	}
	if n := len(r.sysFeed); n == 0 || !strings.Contains(r.sysFeed[n-1].Text, childLogName) {
		t.Fatalf("feed = %+v, want the child log path in the exit notice", r.sysFeed)
	}
	// ...and a dead child stops the tick loop.
	if r.animating(r.snapshot(), time.Now()) {
		t.Fatal("dead child still animating")
	}
}

// Welcome Enter with a directive + target launches, and the running screen
// renders from the run directory the supervisor owns.
func TestWelcomeLaunchesRunningScreen(t *testing.T) {
	root := t.TempDir()
	m := newModel(root)
	m.providersPath = filepath.Join(t.TempDir(), "providers.json")
	m.profiles, m.selID = nil, ""
	t.Setenv("PARRIER_MODEL", "test/model")
	// Complete env pricing: the typed budget is only carried when the engine can
	// meter the run (partial or absent pricing launches unbudgeted).
	t.Setenv("PARRIER_PRICE_INPUT_PER_MTOK", "1.5")
	t.Setenv("PARRIER_PRICE_CACHED_INPUT_PER_MTOK", "0.15")
	t.Setenv("PARRIER_PRICE_OUTPUT_PER_MTOK", "3")
	m.Update(tea.WindowSizeMsg{Width: 120, Height: 36})

	cfgSeen := make(chan RunConfig, 1)
	m.spawn = func(cfg RunConfig) (*Supervisor, error) {
		cfgSeen <- cfg
		sup := NewSupervisor(cfg) // never started: no process in a unit test
		if err := os.MkdirAll(sup.RunDir(), 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		var buf bytes.Buffer
		for i, ev := range liveEvents() {
			line, err := ev.MarshalLine(cfg.RunName, uint64(i+1))
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}
			buf.Write(line)
			buf.WriteByte('\n')
		}
		if err := os.WriteFile(filepath.Join(sup.RunDir(), eventsFileName), buf.Bytes(), 0o644); err != nil {
			t.Fatalf("write events: %v", err)
		}
		return sup, nil
	}

	// The target is set explicitly (URL paste is prose now); the directive
	// Enter launches on that single keypress.
	m.setTargetField("https://shop.example/api")
	m.ta.SetValue("hunt for IDOR on the api")
	m.Update(keyPress(tea.KeyEnter)) // launches

	select {
	case cfg := <-cfgSeen:
		if cfg.Target != "https://shop.example/api" || cfg.Model != "test/model" || cfg.Budget != defaultBudget {
			t.Fatalf("run config = %#v", cfg)
		}
		if !strings.Contains(cfg.Instruction, "hunt for IDOR") {
			t.Fatalf("instruction = %q", cfg.Instruction)
		}
		if !strings.HasPrefix(cfg.RunName, "tui-") {
			t.Fatalf("run name = %q, want the tui- prefix", cfg.RunName)
		}
	default:
		t.Fatal("spawn was never called")
	}
	if m.running == nil {
		t.Fatal("no running screen after launch")
	}
	m.running.skipReveal()
	out := stripANSI(m.View().Content)
	for _, want := range []string{"● example.com", "◉ lead", "Recon starts with the login endpoint."} {
		if !strings.Contains(out, want) {
			t.Fatalf("running view missing %q:\n%s", want, out)
		}
	}
}

// The whole phase-2b path with a real child process: welcome handoff -> spawn
// -> tail -> render -> instruction echo -> seize -> FINISHED card. The fake
// child stands in for the engine (no model call, real pipes and files).
func TestRunningScreenWithRealChild(t *testing.T) {
	if testing.Short() {
		t.Skip("spawns a process")
	}
	dir := t.TempDir()
	t.Setenv(fakeChildEnv, dir)
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}

	m := newModel(t.TempDir())
	m.providersPath = filepath.Join(t.TempDir(), "providers.json")
	m.profiles, m.selID = nil, ""
	t.Setenv("PARRIER_MODEL", "fake/model-x")
	m.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
	m.spawn = func(cfg RunConfig) (*Supervisor, error) {
		cfg.BinPath = exe
		sup := NewSupervisor(cfg)
		if err := sup.Start(); err != nil {
			return nil, err
		}
		return sup, nil
	}

	m.setTargetField("https://staging.example.com")
	m.ta.SetValue("bypass the root check")
	m.Update(keyPress(tea.KeyEnter)) // launches in one directive keypress
	if m.running == nil {
		t.Fatalf("no running screen: %s", m.feedback)
	}
	r := m.running

	waitFor(t, 15*time.Second, "the child's first events", func() bool {
		r.poll(true)
		return r.snapshot().Seq >= 7
	})
	r.skipReveal()
	out := stripANSI(r.render())
	for _, want := range []string{"● https://staging.example.com", "frida spawn hook", "▌ ▲ HIGH · lead", "▌ Exported activity is unprotected"} {
		if !strings.Contains(out, want) {
			t.Fatalf("live view missing %q:\n%s", want, out)
		}
	}

	// An instruction travels over the real stdin pipe and comes back as events,
	// with the operator's own line echoed in the transcript.
	r.ta.SetValue("focus on the deeplink")
	r.Update(teaKey("enter"))
	if len(r.echoes) != 1 || !strings.Contains(r.echoes[0].Text, "focus on the deeplink") {
		t.Fatalf("echo = %#v", r.echoes)
	}
	waitFor(t, 15*time.Second, "the instruction ack", func() bool {
		r.poll(true)
		for _, it := range r.snapshot().Timeline {
			if it.Kind == ItemMessage && strings.Contains(it.Text, "ack: focus on the deeplink") {
				return true
			}
		}
		return false
	})
	r.skipReveal()
	if out := stripANSI(r.render()); !strings.Contains(out, "▎ ❯ you") || !strings.Contains(out, "ack: focus on the deeplink") {
		t.Fatalf("instruction not reflected in the transcript:\n%s", out)
	}

	// Seize with the inline confirm, then the FINISHED card from run_finished.
	r.Update(teaKey("ctrl+s"))
	r.Update(teaKey("y"))
	waitFor(t, 15*time.Second, "run_finished", func() bool {
		r.poll(true)
		return r.snapshot().Finished
	})
	r.skipReveal()
	out = stripANSI(r.render())
	for _, want := range []string{"seized", "operator seized", "artifacts", "[e] extend"} {
		if !strings.Contains(out, want) {
			t.Fatalf("finished view missing %q:\n%s", want, out)
		}
	}

	select {
	case res := <-r.sup.Wait():
		if res.Code != 0 {
			t.Fatalf("child exit = %#v, want code 0", res)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("child did not exit after seize")
	}

	// /new returns the console to the welcome screen (the parent owns the screen
	// switch, so the key goes through the model).
	r.ta.SetValue("/new")
	m.Update(teaKey("enter"))
	if m.running != nil {
		t.Fatal("/new did not release the running screen")
	}
	if welcome := stripANSI(m.View().Content); !strings.Contains(welcome, "target: none") {
		t.Fatalf("/new did not restore the welcome screen: %q", welcome)
	}
}

// TestDecisionBannerRendersAndKeysSend covers the operator decision channel
// end to end on the running screen: a decision_requested event renders the
// banner (agent/tool/risk/question/options/key hints), y/n answer an
// approval, a digit answers a request_decision's options, each optimistically
// clears the pending item, and the ordinary prompt still sends instructions
// afterward. r.runDir is pointed at an empty directory (no events.ndjson) so
// render()'s own file poll never races the real child's own event stream —
// every state transition here is the explicit r.state.Apply the test drives;
// only the control verbs travel the real stdin pipe to the fake child.
func TestDecisionBannerRendersAndKeysSend(t *testing.T) {
	if testing.Short() {
		t.Skip("spawns a process")
	}
	dir := t.TempDir()
	t.Setenv(fakeChildEnv, dir)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cfg := RunConfig{
		Target: "https://decision.example", Instruction: "map it", RunName: "decision-run",
		Model: "fake/model", RunsDir: t.TempDir(), BinPath: exe, ScanMode: "deep",
	}
	sup := NewSupervisor(cfg)
	if err := sup.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	defer func() { _ = sup.Seize() }()

	r := newRunScreen(cfg, sup, newTheme(true))
	r.runDir = t.TempDir() // no events.ndjson here: Apply is manual below
	r.setSize(120, 36)

	approval, err := (&events.Event{
		Type: "decision_requested", ID: "op-1", Agent: "lead", Tool: "exec_command",
		Question: "approval required: exec_command (medium)", Risk: "medium",
	}).MarshalLine(cfg.RunName, 1)
	if err != nil {
		t.Fatal(err)
	}
	r.state.Apply(approval)

	out := stripANSI(r.render())
	for _, want := range []string{"lead:", "exec_command", "medium", "y approve", "n deny"} {
		if !strings.Contains(out, want) {
			t.Fatalf("banner missing %q:\n%s", want, out)
		}
	}

	r.Update(teaKey("y"))
	r.Update(teaKey("enter"))
	if got := r.state.PendingDecisions(); len(got) != 0 {
		t.Fatalf("approval still pending after y: %#v", got)
	}

	decision, err := (&events.Event{
		Type: "decision_requested", ID: "op-2", Agent: "lead", Tool: "request_decision",
		Question: "which lead to pursue?", Options: []string{"sqli", "idor", "xss"},
	}).MarshalLine(cfg.RunName, 2)
	if err != nil {
		t.Fatal(err)
	}
	r.state.Apply(decision)
	out = stripANSI(r.render())
	if !strings.Contains(out, "which lead to pursue?") || !strings.Contains(out, "1)sqli") {
		t.Fatalf("decision banner missing question/options:\n%s", out)
	}
	r.Update(teaKey("1"))
	r.Update(teaKey("enter"))
	if got := r.state.PendingDecisions(); len(got) != 0 {
		t.Fatalf("decision still pending after 1: %#v", got)
	}

	// The reserved banner row is gone and the prompt still works: a normal
	// instruction sends exactly as it did before any decision landed.
	r.ta.SetValue("proceed carefully")
	r.Update(teaKey("enter"))
	if len(r.echoes) != 1 || !strings.Contains(r.echoes[0].Text, "proceed carefully") {
		t.Fatalf("echo after decisions = %#v", r.echoes)
	}

	var verbs []string
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if data, err := os.ReadFile(filepath.Join(dir, "verbs.ndjson")); err == nil {
			verbs = nil
			for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
				if line = strings.TrimSpace(line); line != "" {
					verbs = append(verbs, line)
				}
			}
			if len(verbs) >= 3 {
				break
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	if len(verbs) != 3 {
		t.Fatalf("verbs = %d (%v), want 3", len(verbs), verbs)
	}
	joined := strings.Join(verbs, "\n")
	if !strings.Contains(joined, `"type":"decision"`) || !strings.Contains(joined, `"id":"op-1"`) || !strings.Contains(joined, `"decision":"approve"`) {
		t.Fatalf("approval verb missing: %s", joined)
	}
	if !strings.Contains(joined, `"id":"op-2"`) || !strings.Contains(joined, `"decision":"sqli"`) {
		t.Fatalf("decision verb missing: %s", joined)
	}
	if !strings.Contains(joined, `"type":"instruction"`) || !strings.Contains(joined, "proceed carefully") {
		t.Fatalf("instruction verb missing: %s", joined)
	}
}

// TestFreeformDecisionSubmitSendsExactJSON covers REQUIRED #1: a pending
// request_decision with no options takes free-typed draft text as its answer
// instead of an instruction — echoed into the transcript, the pending
// decision cleared, the prompt cleared, and the exact decision verb written
// on the child's stdin (id/decision/scope, scope always "once" from enter).
func TestFreeformDecisionSubmitSendsExactJSON(t *testing.T) {
	if testing.Short() {
		t.Skip("spawns a process")
	}
	dir := t.TempDir()
	t.Setenv(fakeChildEnv, dir)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cfg := RunConfig{
		Target: "https://freeform.example", RunName: "freeform-run",
		Model: "fake/model", RunsDir: t.TempDir(), BinPath: exe, ScanMode: "deep",
	}
	sup := NewSupervisor(cfg)
	if err := sup.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	defer func() { _ = sup.Seize() }()

	r := newRunScreen(cfg, sup, newTheme(true))
	r.runDir = t.TempDir() // manual Apply below, not the fake child's own log
	r.setSize(120, 36)

	ask, err := (&events.Event{
		Type: "decision_requested", ID: "op-free", Agent: "lead", Tool: "request_decision",
		Question: "what should recon focus on next?",
	}).MarshalLine(cfg.RunName, 1)
	if err != nil {
		t.Fatal(err)
	}
	r.state.Apply(ask)

	r.ta.SetValue("the admin panel under /internal")
	r.Update(teaKey("enter"))

	if got := r.state.PendingDecisions(); len(got) != 0 {
		t.Fatalf("decision still pending after free-form submit: %#v", got)
	}
	if len(r.echoes) != 1 || r.echoes[0].Text != "the admin panel under /internal" {
		t.Fatalf("echo = %#v", r.echoes)
	}
	if v := strings.TrimSpace(r.ta.Value()); v != "" {
		t.Fatalf("prompt not cleared: %q", v)
	}

	var verbs []string
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		data, _ := os.ReadFile(filepath.Join(dir, "verbs.ndjson"))
		if lines := strings.Split(strings.TrimSpace(string(data)), "\n"); len(lines) >= 1 && lines[0] != "" {
			verbs = lines
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if len(verbs) != 1 {
		t.Fatalf("verbs = %d (%v), want 1", len(verbs), verbs)
	}
	var v controlVerb
	if err := json.Unmarshal([]byte(verbs[0]), &v); err != nil {
		t.Fatalf("verb not JSON: %v", err)
	}
	if v.Type != "decision" || v.ID != "op-free" || v.Decision != "the admin panel under /internal" || v.Scope != "once" {
		t.Fatalf("decision verb = %#v", v)
	}
}

// TestSteerAndStopAgentSlashVerbsReachChild: /steer and /stop-agent on the
// run screen write their control verbs on the child's stdin exactly, and
// /steer's rejections (empty agent/text, "lead") never reach the pipe at all.
func TestSteerAndStopAgentSlashVerbsReachChild(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(fakeChildEnv, dir)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cfg := RunConfig{
		Target: "https://steer.example", RunName: "steer-run",
		Model: "fake/model", RunsDir: t.TempDir(), BinPath: exe, ScanMode: "deep",
	}
	sup := NewSupervisor(cfg)
	if err := sup.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	defer func() { _ = sup.Seize() }()

	r := newRunScreen(cfg, sup, newTheme(true))
	r.runDir = t.TempDir() // roster comes from the Apply below, not a child log
	for i, ev := range []*events.Event{events.NewAgentStarted("lead", "lead", "m"), events.NewAgentStarted("worker-1", "worker-1", "m", "lead")} {
		line, err := ev.MarshalLine(cfg.RunName, uint64(i+1))
		if err != nil {
			t.Fatal(err)
		}
		r.state.Apply(line)
	}

	for _, args := range []string{"", "worker-1", "lead go faster"} {
		if cmd := r.runSlash(slashCmd{name: "steer", args: args}); cmd != nil {
			_ = cmd
		}
	}
	if cmd := r.runSlash(slashCmd{name: "steer", args: "worker-1 pivot to auth"}); cmd != nil {
		_ = cmd
	}
	if cmd := r.runSlash(slashCmd{name: "steer", args: "! worker-1 stop and recheck"}); cmd != nil {
		_ = cmd
	}
	if cmd := r.runSlash(slashCmd{name: "stop-agent", args: "worker-1"}); cmd != nil {
		_ = cmd
	}
	if cmd := r.runSlash(slashCmd{name: "extend-worker", args: "worker-1 15 2.5"}); cmd != nil {
		_ = cmd
	}
	// Rejected target: no verb may reach the pipe.
	if cmd := r.runSlash(slashCmd{name: "extend-worker", args: "lead 15"}); cmd != nil {
		_ = cmd
	}

	var verbs []string
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		data, _ := os.ReadFile(filepath.Join(dir, "verbs.ndjson"))
		verbs = nil
		for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
			if line = strings.TrimSpace(line); line != "" {
				verbs = append(verbs, line)
			}
		}
		if len(verbs) >= 4 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if len(verbs) != 4 {
		t.Fatalf("verbs = %d (%v), want 4 (rejected /steer and lead /extend-worker must never reach the pipe)", len(verbs), verbs)
	}

	var steer1 controlVerb
	if err := json.Unmarshal([]byte(verbs[0]), &steer1); err != nil {
		t.Fatalf("steer verb not JSON: %v", err)
	}
	if steer1.Type != "steer" || steer1.Agent != "worker-1" || steer1.Text != "pivot to auth" || steer1.Interrupt {
		t.Fatalf("steer verb = %#v", steer1)
	}

	var steer2 controlVerb
	if err := json.Unmarshal([]byte(verbs[1]), &steer2); err != nil {
		t.Fatalf("interrupt steer verb not JSON: %v", err)
	}
	if steer2.Type != "steer" || steer2.Agent != "worker-1" || steer2.Text != "stop and recheck" || !steer2.Interrupt {
		t.Fatalf("interrupt steer verb = %#v", steer2)
	}

	var stop controlVerb
	if err := json.Unmarshal([]byte(verbs[2]), &stop); err != nil {
		t.Fatalf("stop_agent verb not JSON: %v", err)
	}
	if stop.Type != "stop_agent" || stop.Agent != "worker-1" {
		t.Fatalf("stop_agent verb = %#v", stop)
	}

	var ext controlVerb
	if err := json.Unmarshal([]byte(verbs[3]), &ext); err != nil {
		t.Fatalf("extend verb not JSON: %v", err)
	}
	if ext.Type != "extend" || ext.Agent != "worker-1" || ext.Turns != 15 || ext.BudgetUSD != 2.5 {
		t.Fatalf("extend verb = %#v", ext)
	}
}

// TestParseSteer unit-tests the arg grammar directly: empty agent/text and a
// "lead" target are all refused with a notice-worthy error, never silently
// accepted, and the optional leading "!"/"--interrupt" flag is the only way
// Interrupt becomes true.
func TestParseSteer(t *testing.T) {
	if _, _, _, err := parseSteer(""); err == nil {
		t.Fatal("empty args should be refused")
	}
	if _, _, _, err := parseSteer("worker-1"); err == nil {
		t.Fatal("agent with no text should be refused")
	}
	if _, _, _, err := parseSteer("lead do something"); err == nil {
		t.Fatal("lead target should be refused · no lead fallback")
	}
	agent, text, interrupt, err := parseSteer("worker-1 pivot to auth")
	if err != nil || agent != "worker-1" || text != "pivot to auth" || interrupt {
		t.Fatalf("agent=%q text=%q interrupt=%v err=%v", agent, text, interrupt, err)
	}
	agent, text, interrupt, err = parseSteer("--interrupt worker-1 stop now")
	if err != nil || agent != "worker-1" || text != "stop now" || !interrupt {
		t.Fatalf("agent=%q text=%q interrupt=%v err=%v", agent, text, interrupt, err)
	}
}

// teaKey builds a key press from its keystroke spelling.
func teaKey(s string) tea.KeyPressMsg {
	switch s {
	case "ctrl+a":
		return tea.KeyPressMsg{Code: 'a', Mod: tea.ModCtrl}
	case "ctrl+s":
		return tea.KeyPressMsg{Code: 's', Mod: tea.ModCtrl}
	case "ctrl+p":
		return tea.KeyPressMsg{Code: 'p', Mod: tea.ModCtrl}
	case "ctrl+t":
		return tea.KeyPressMsg{Code: 't', Mod: tea.ModCtrl}
	case "ctrl+l":
		return tea.KeyPressMsg{Code: 'l', Mod: tea.ModCtrl}
	case "ctrl+y":
		return tea.KeyPressMsg{Code: 'y', Mod: tea.ModCtrl}
	case "pgup":
		return tea.KeyPressMsg{Code: tea.KeyPgUp}
	case "pgdown":
		return tea.KeyPressMsg{Code: tea.KeyPgDown}
	case "home":
		return tea.KeyPressMsg{Code: tea.KeyHome}
	case "end":
		return tea.KeyPressMsg{Code: tea.KeyEnd}
	case "enter":
		return tea.KeyPressMsg{Code: tea.KeyEnter}
	case "tab":
		return tea.KeyPressMsg{Code: tea.KeyTab}
	case "esc":
		return tea.KeyPressMsg{Code: tea.KeyEscape}
	}
	return tea.KeyPressMsg{Code: []rune(s)[0]}
}

// The running screen's prompt box grows the same way, and the transcript body
// gives back exactly the rows it takes so nothing below the box is clipped.
func TestRunningPromptBoxWrapsAndGrows(t *testing.T) {
	const para = "audit the login endpoint for authorization bypass on every role "
	for _, h := range []int{30, 40} {
		r := runningFixture(t, 100, h, liveEvents()...)
		body := r.bodyH
		if got := r.ta.Height(); got != 1 {
			t.Fatalf("%dx%d: empty box = %d rows, want 1", 100, h, got)
		}

		r.Update(tea.PasteMsg{Content: strings.Repeat(para, 8) + "needs-review"})
		if got := r.ta.Height(); got != promptMaxRows {
			t.Fatalf("%dx%d: wrapped box = %d rows, want the %d-row cap", 100, h, got, promptMaxRows)
		}
		if r.ta.ScrollYOffset() == 0 || !strings.Contains(stripANSI(r.ta.View()), "needs-review") {
			t.Fatalf("%dx%d: box did not scroll to the cursor: offset=%d", 100, h, r.ta.ScrollYOffset())
		}
		if want := body - (promptMaxRows - 1); r.bodyH != want {
			t.Fatalf("%dx%d: body = %d rows, want %d (the box took the rest)", 100, h, r.bodyH, want)
		}
		out := stripANSI(r.render())
		rows := strings.Split(out, "\n")
		if len(rows) != h {
			t.Fatalf("%dx%d: render is %d rows, want exactly %d", 100, h, len(rows), h)
		}
		if !strings.Contains(rows[h-1], "⏎ send") {
			t.Fatalf("%dx%d: hint row pushed off screen: %q", 100, h, rows[h-1])
		}

		// ctrl+u empties the draft: the box shrinks and the body grows back.
		r.Update(tea.KeyPressMsg{Code: 'u', Mod: tea.ModCtrl})
		if got := r.ta.Height(); got != 1 || r.bodyH != body {
			t.Fatalf("%dx%d: after ctrl+u box = %d rows, body = %d, want 1 / %d", 100, h, got, r.bodyH, body)
		}

		// Sending a long instruction resets the draft, so the box shrinks back
		// and the body takes the rows back in the same frame.
		r.Update(tea.PasteMsg{Content: strings.Repeat(para, 8)})
		r.Update(teaKey("enter"))
		if got := r.ta.Height(); got != 1 || r.bodyH != body {
			t.Fatalf("%dx%d: after send box = %d rows, body = %d, want 1 / %d", 100, h, got, r.bodyH, body)
		}
		if rows := strings.Split(stripANSI(r.render()), "\n"); !strings.Contains(rows[h-1], "⏎ send") {
			t.Fatalf("%dx%d: hint row moved after send: %q", 100, h, rows[h-1])
		}
	}
}

// pipeSupervisor is a supervisor whose child stdin is a real pipe, so a test can
// assert the exact control verb a keypress emits without spawning a process.
func pipeSupervisor(t *testing.T) (*Supervisor, *os.File) {
	t.Helper()
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	t.Cleanup(func() { _ = pr.Close(); _ = pw.Close() })
	sup := &Supervisor{cfg: RunConfig{RunsDir: t.TempDir(), RunName: "run-x"}, runName: "run-x",
		stdin: pw, started: true, done: make(chan ExitResult, 1)}
	return sup, pr
}

// readVerb returns the next control line the screen wrote to the child. The
// buffer is line-based: one write is one verb, even when the pipe hands back
// two queued verbs in one read.
func readVerb(t *testing.T, r *bufio.Reader) string {
	t.Helper()
	line, err := r.ReadString('\n')
	if err != nil {
		t.Fatalf("read verb: %v", err)
	}
	return strings.TrimSpace(line)
}

// noVerb asserts the screen wrote nothing more to the child.
func noVerb(t *testing.T, r *bufio.Reader) {
	t.Helper()
	wrote := make(chan string, 1)
	go func() {
		line, err := r.ReadString('\n')
		if err != nil {
			wrote <- ""
			return
		}
		wrote <- line
	}()
	select {
	case got := <-wrote:
		t.Fatalf("unexpected verb %q", got)
	case <-time.After(50 * time.Millisecond):
	}
}

// Esc interrupts, it does not stop: one pause verb, no seize, no confirmation,
// and the header says interrupted in the paused amber.
func TestEscInterruptsInsteadOfSeizing(t *testing.T) {
	sup, pr := pipeSupervisor(t)
	r := newRunScreen(RunConfig{RunsDir: t.TempDir(), RunName: "run-x", Budget: 10, MaxTurns: 150}, sup, newTheme(true))
	r.setSize(120, 30)

	r.Update(teaKey("esc"))
	if r.confirmSeize {
		t.Fatal("esc opened a stop confirmation")
	}
	if r.stopRequested {
		t.Fatal("esc requested a stop")
	}
	if !r.interruptRequested {
		t.Fatal("esc did not interrupt")
	}
	verbs := bufio.NewReader(pr)
	if verb := readVerb(t, verbs); !strings.Contains(verb, `"type":"pause"`) {
		t.Fatalf("verb = %q want a pause command", verb)
	}
	noVerb(t, verbs) // and never a seize behind it

	out := stripANSI(r.render())
	if !strings.Contains(out, "● interrupted") {
		t.Fatalf("header does not read interrupted:\n%s", out)
	}
	if hint := r.hint(); !strings.HasPrefix(hint, runFooter) {
		t.Fatalf("interrupted footer = %q, want the fixed footer %q", hint, runFooter)
	}
	// The way back is the interrupt notice plus the keymap; the footer is not
	// allowed to grow a fourth explanation.
	if !strings.Contains(out, "enter sends and resumes") {
		t.Fatalf("the interrupt notice does not say how to continue:\n%s", out)
	}
	if !strings.Contains(keymapAll(), "ctrl+p") {
		t.Fatal("ctrl+p is not listed in the keymap overlay")
	}
	if !strings.Contains(runFooter, "esc interrupt") || strings.Contains(runFooter, "esc stop") ||
		strings.Contains(runFooter, "ctrl+p") {
		t.Fatalf("footer = %q, want esc interrupt and no chords that moved to ?", runFooter)
	}
}

// Send implies continue: while interrupted, enter writes the instruction first
// and the resume second.
func TestSendWhileInterruptedResumes(t *testing.T) {
	sup, pr := pipeSupervisor(t)
	r := newRunScreen(RunConfig{RunsDir: t.TempDir(), RunName: "run-x", Budget: 10, MaxTurns: 150}, sup, newTheme(true))
	r.setSize(120, 30)
	verbs := bufio.NewReader(pr)

	r.Update(teaKey("esc"))
	if verb := readVerb(t, verbs); !strings.Contains(verb, `"type":"pause"`) {
		t.Fatalf("verb = %q want a pause command", verb)
	}

	r.ta.SetValue("check the login flow for a bypass")
	r.Update(teaKey("enter"))

	instr := readVerb(t, verbs)
	if !strings.Contains(instr, `"type":"instruction"`) || !strings.Contains(instr, "check the login flow") {
		t.Fatalf("first verb = %q want the instruction", instr)
	}
	if res := readVerb(t, verbs); !strings.Contains(res, `"type":"resume"`) {
		t.Fatalf("second verb = %q want the resume", res)
	}
	if r.interruptRequested {
		t.Fatal("still interrupted after the resume went out")
	}
	noVerb(t, verbs)
}

// A live run sends the instruction alone: no resume it never needed.
func TestSendWhileLiveDoesNotResume(t *testing.T) {
	sup, pr := pipeSupervisor(t)
	r := newRunScreen(RunConfig{RunsDir: t.TempDir(), RunName: "run-x", Budget: 10, MaxTurns: 150}, sup, newTheme(true))
	r.setSize(120, 30)

	r.ta.SetValue("keep going")
	r.Update(teaKey("enter"))
	verbs := bufio.NewReader(pr)
	if verb := readVerb(t, verbs); !strings.Contains(verb, `"type":"instruction"`) {
		t.Fatalf("verb = %q want the instruction only", verb)
	}
	noVerb(t, verbs)
}

// Ctrl+S keeps its inline y/n confirmation, and y sends the same verb.
func TestCtrlSStillConfirms(t *testing.T) {
	sup, pr := pipeSupervisor(t)
	r := newRunScreen(RunConfig{RunsDir: t.TempDir(), RunName: "run-x", Budget: 10, MaxTurns: 150}, sup, newTheme(true))
	r.setSize(120, 30)

	r.Update(teaKey("ctrl+s"))
	if !r.confirmSeize {
		t.Fatal("ctrl+s did not ask for confirmation")
	}
	if hint := r.hint(); !strings.Contains(hint, "y / n") {
		t.Fatalf("hint = %q want the y/n prompt", hint)
	}
	r.Update(teaKey("y"))
	if r.confirmSeize || !r.stopRequested {
		t.Fatalf("confirmSeize=%v stopRequested=%v", r.confirmSeize, r.stopRequested)
	}
	if verb := readVerb(t, bufio.NewReader(pr)); !strings.Contains(verb, `"type":"seize"`) {
		t.Fatalf("verb = %q want a seize command", verb)
	}
}

// A finished run is already stopped: esc writes nothing at all.
func TestEscOnFinishedRunIsInert(t *testing.T) {
	sup, pr := pipeSupervisor(t)
	r := newRunScreen(RunConfig{RunsDir: t.TempDir(), RunName: "run-x", Budget: 10, MaxTurns: 150}, sup, newTheme(true))
	r.setSize(120, 30)
	if err := os.MkdirAll(r.runDir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	appendEvent(t, r, 1, &events.Event{Type: "run_finished", Status: events.FinishCompleted, Reason: "objective_met"})
	r.render()
	if !r.snapshot().Finished {
		t.Fatal("fixture is not finished")
	}
	r.Update(teaKey("esc"))
	if r.stopRequested || r.interruptRequested {
		t.Fatalf("esc on a finished run: stop=%v interrupt=%v", r.stopRequested, r.interruptRequested)
	}
	noVerb(t, bufio.NewReader(pr))
}

// wrappedTranscript builds a run whose transcript renders well over a hundred
// rows, so a page move has scrollback to reveal.
func wrappedTranscript(t *testing.T, msgs int) []*events.Event {
	t.Helper()
	body := strings.Repeat("authorization was checked against the session on every role ", 4)
	evs := liveEvents()
	for i := 0; i < msgs; i++ {
		evs = append(evs, events.NewAgentMessage("lead", body))
	}
	return evs
}

// runStateDump is every field an empty Enter must leave untouched.
func runStateDump(r *runScreen) string {
	r.render() // settle content/layout so both dumps are post-frame
	return fmt.Sprintf("draft=%q chips=%q notices=%v echoes=%d follow=%v unread=%d off=%d focus=%d railSel=%d expanded=%d lines=%d confirm=%v exited=%v",
		r.ta.Value(), r.chips, r.notices, len(r.echoes), r.follow, r.unread, r.vp.YOffset(),
		r.focus, r.railSel, len(r.expanded), len(r.lineKeys), r.confirmSeize, r.exited != nil)
}

// Enter with an empty draft does nothing at all: no feedback line, no state
// change. The chips hint is the one message that stays, because it says why the
// attachments cannot travel.
func TestEmptyEnterIsSilent(t *testing.T) {
	r := runningFixture(t, 120, 30, liveEvents()...)
	r.skipReveal()

	before := runStateDump(r)
	r.Update(teaKey("enter"))
	after := runStateDump(r)
	if before != after {
		t.Fatalf("empty enter changed state:\n before %s\n after  %s", before, after)
	}
	if out := stripANSI(r.render()); strings.Contains(out, "nothing to send") {
		t.Fatalf("empty enter printed feedback:\n%s", out)
	}

	// A chip with no instruction is informative, not noise: it stays.
	r.addChip("report.pdf")
	r.Update(teaKey("enter"))
	if len(r.notices) != 1 || !strings.Contains(r.notices[0].Text, "attachments waiting") {
		t.Fatalf("notices = %v, want the chips hint only", r.notices)
	}
	if r.ta.Value() != "" || len(r.echoes) != 0 {
		t.Fatalf("chips hint moved state: draft=%q echoes=%d", r.ta.Value(), len(r.echoes))
	}
}

// PgUp/PgDn page the transcript, Home/End jump it, and the follow pill appears
// exactly while the tail is out of view.
func TestTranscriptScrollKeys(t *testing.T) {
	r := runningFixture(t, 120, 30, wrappedTranscript(t, 25)...)
	r.skipReveal()
	r.render()
	if got := len(r.lineKeys); got < 100 {
		t.Fatalf("fixture renders %d transcript lines, want at least 100", got)
	}
	page := r.vp.Height()
	bottom := r.vp.YOffset()
	if bottom < 2*page {
		t.Fatalf("fixture has %d rows of scrollback, want at least two pages of %d", bottom, page)
	}

	r.Update(teaKey("pgup"))
	if got := r.vp.YOffset(); got != bottom-page {
		t.Fatalf("first pgup: offset %d, want %d", got, bottom-page)
	}
	r.Update(teaKey("pgup"))
	if got := r.vp.YOffset(); got != bottom-2*page {
		t.Fatalf("second pgup: offset %d, want %d", got, bottom-2*page)
	}
	if r.follow {
		t.Fatal("pgup kept following the tail")
	}

	appendEvent(t, r, 500, events.NewAgentMessage("lead", "a brand new event while detached"))
	if out := stripANSI(r.render()); !strings.Contains(out, "new events") {
		t.Fatalf("follow pill missing while detached:\n%s", out)
	}

	beforeDown := r.vp.YOffset()
	r.Update(teaKey("pgdown"))
	if got := r.vp.YOffset(); got != beforeDown+r.vp.Height() {
		t.Fatalf("pgdown: offset %d, want %d", got, beforeDown+r.vp.Height())
	}
	r.Update(teaKey("end"))
	if !r.follow || r.unread != 0 || !r.vp.AtBottom() {
		t.Fatalf("end left follow=%v unread=%d atBottom=%v, want the tail",
			r.follow, r.unread, r.vp.AtBottom())
	}
	if out := stripANSI(r.render()); strings.Contains(out, "new events") {
		t.Fatalf("pill survived returning to the tail:\n%s", out)
	}

	r.Update(teaKey("pgup"))
	r.Update(teaKey("home"))
	if got := r.vp.YOffset(); got != 0 || r.follow {
		t.Fatalf("home: offset %d follow=%v, want the top", got, r.follow)
	}
}

// Scrolling belongs to the transcript in every focus mode, and the stop
// confirmation (which owns y/n/esc) must not eat the scroll keys.
func TestScrollKeysIgnoreFocusMode(t *testing.T) {
	for _, focus := range []pane{paneInput, paneTranscript} {
		r := runningFixture(t, 120, 30, wrappedTranscript(t, 12)...)
		r.skipReveal()
		r.render()
		r.focus = focus
		before := r.vp.YOffset()
		if before == 0 {
			t.Fatalf("focus %d: fixture does not overflow the viewport", focus)
		}
		r.Update(teaKey("pgup"))
		if got := r.vp.YOffset(); got >= before {
			t.Fatalf("focus %d: pgup left the offset at %d (was %d)", focus, got, before)
		}
		if r.focus != focus {
			t.Fatalf("focus %d: scrolling moved the focus to %d", focus, r.focus)
		}
	}

	r := runningFixture(t, 120, 30, wrappedTranscript(t, 12)...)
	r.skipReveal()
	r.render()
	r.confirmSeize = true
	before := r.vp.YOffset()
	r.Update(teaKey("pgup"))
	if got := r.vp.YOffset(); got >= before {
		t.Fatalf("stop confirm ate pgup: offset %d, want < %d", got, before)
	}
	if !r.confirmSeize {
		t.Fatal("scrolling answered the stop confirmation")
	}
}

// UI v2 slice 2: two focus stops, no rail stop. Tab toggles the box and the
// transcript, and the cursor follows it.
func TestTabTogglesTwoFocusStops(t *testing.T) {
	r := runningFixture(t, 120, 30, liveEvents()...)
	r.skipReveal()
	r.render()
	if r.focus != paneInput || !r.ta.Focused() {
		t.Fatalf("focus = %v focused=%v, want the box", r.focus, r.ta.Focused())
	}
	r.Update(teaKey("tab"))
	if r.focus != paneTranscript {
		t.Fatalf("first tab: focus = %v, want the transcript", r.focus)
	}
	if r.ta.Focused() {
		t.Fatal("the box kept the cursor while the transcript owns the keys")
	}
	r.Update(teaKey("tab"))
	if r.focus != paneInput || !r.ta.Focused() {
		t.Fatalf("second tab: focus = %v focused=%v, want the box back", r.focus, r.ta.Focused())
	}
	// There is no third stop to cycle into: six more tabs land on the same two.
	for i := 0; i < 6; i++ {
		r.Update(teaKey("tab"))
		if r.focus != paneInput && r.focus != paneTranscript {
			t.Fatalf("tab %d left the focus outside the two stops: %v", i, r.focus)
		}
	}
	// A rail click does not steal the keys, so tab keeps meaning "input ↔
	// transcript" no matter what the mouse touched.
	r.render()
	row, ok := r.hits.find(hitRailRow + "0")
	if !ok {
		t.Fatal("no rail rect")
	}
	r.Update(clickAt(row.x+1, row.y))
	if r.focus != paneInput && r.focus != paneTranscript {
		t.Fatalf("a rail click moved the focus to %v", r.focus)
	}
}

// arrowKey is one ↑/↓ press: teaKey only spells printable keys, and these must
// not arrive as letters.
func arrowKey(up bool) tea.KeyPressMsg {
	if up {
		return tea.KeyPressMsg{Code: tea.KeyUp}
	}
	return tea.KeyPressMsg{Code: tea.KeyDown}
}

// ↑↓ follow the stop: the multi-line box moves its own cursor, the transcript
// scrolls only when it owns the keys.
func TestArrowKeysFollowTheFocusStop(t *testing.T) {
	r := runningFixture(t, 120, 30, wrappedTranscript(t, 12)...)
	r.skipReveal()
	r.render()
	r.ta.SetValue("first line\nsecond line")
	r.ta.CursorEnd()
	atLine := r.ta.Line()
	if atLine != 1 {
		t.Fatalf("draft cursor on line %d, want the second", atLine)
	}
	off := r.vp.YOffset()

	r.Update(arrowKey(true))
	if r.ta.Line() != 0 {
		t.Fatalf("↑ with the box focused left the draft cursor on line %d", r.ta.Line())
	}
	if got := r.vp.YOffset(); got != off {
		t.Fatalf("↑ with the box focused scrolled the transcript: %d → %d", off, got)
	}

	r.Update(teaKey("tab")) // transcript focus
	off = r.vp.YOffset()
	r.Update(arrowKey(true))
	if got := r.vp.YOffset(); got != off-1 {
		t.Fatalf("↑ with the transcript focused: offset %d, want %d", got, off-1)
	}
	r.Update(arrowKey(false))
	if got := r.vp.YOffset(); got != off {
		t.Fatalf("↓ with the transcript focused: offset %d, want %d", got, off)
	}
	// PgUp/PgDn never depend on the stop (da7e1a7): they scroll either way.
	for _, focus := range []pane{paneInput, paneTranscript} {
		r.focus = focus
		r.applyFocus()
		before := r.vp.YOffset()
		r.Update(teaKey("pgup"))
		if got := r.vp.YOffset(); got >= before {
			t.Fatalf("focus %v: pgup left the offset at %d (was %d)", focus, got, before)
		}
	}
}

// The running footer is concise and non-redundant: chords that live in `?` stay
// out of it.
func TestRunningFooterStrings(t *testing.T) {
	if runFooter != "⏎ send  ·  esc interrupt  ·  ^s stop  ·  ? keys" {
		t.Fatalf("runFooter = %q", runFooter)
	}
	if n := strings.Count(runFooter, "·") + 1; n > 4 {
		t.Fatalf("footer has %d items, want at most four: %q", n, runFooter)
	}
	for _, banned := range []string{"ctrl+p", "ctrl+a", "ctrl+c", "ctrl+w", "tab panes", "ctrl+s stop (confirm)"} {
		if strings.Contains(runFooter, banned) {
			t.Fatalf("footer still advertises %q: %q", banned, runFooter)
		}
	}
	r := runningFixture(t, 120, 30, liveEvents()...)
	r.skipReveal()
	if out := stripANSI(r.render()); !strings.Contains(out, runFooter) {
		t.Fatalf("footer %q missing:\n%s", runFooter, out)
	}
	// The same line in every focus stop: a footer that changes text per mode is
	// the thing this slice removes.
	r.Update(teaKey("tab"))
	if out := stripANSI(r.render()); !strings.Contains(out, runFooter) {
		t.Fatalf("footer changed with the focus stop:\n%s", out)
	}
	if hint := r.hint(); !strings.HasPrefix(hint, runFooter) {
		t.Fatalf("hint() = %q, want the fixed footer", hint)
	}
	// The paused run keeps the footer and says "why" in the notice instead.
	r.Update(teaKey("esc"))
	if hint := r.hint(); !strings.HasPrefix(hint, runFooter) {
		t.Fatalf("interrupted hint = %q, want %q", hint, runFooter)
	}
}

func echoRun(t *testing.T, sup *Supervisor) *runScreen {
	t.Helper()
	r := runningFixture(t, 120, 30, events.NewRunStarted("run-x", "example.com", "m", "high", 10))
	r.sup = sup
	return r
}

func TestEchoDeliveredOnEvent(t *testing.T) {
	sup, pr := pipeSupervisor(t)
	go func() { _, _ = io.Copy(io.Discard, pr) }()
	r := echoRun(t, sup)
	for _, m := range []string{"alpha msg", "bravo msg"} {
		if err := r.submitDraft(m); err != nil {
			t.Fatal(err)
		}
	}
	appendEvent(t, r, 100, events.NewInstructionDelivered("lead", 1))
	out := stripANSI(r.render())
	if !strings.Contains(out, "❯ you") || !strings.Contains(out, "● delivered") || !strings.Contains(out, "○ queued") {
		t.Fatalf("want one delivered and one queued:\n%s", out)
	}
	if !r.echoes[0].Delivered || r.echoes[1].Delivered {
		t.Fatalf("delivered flags = %v %v, want oldest only", r.echoes[0].Delivered, r.echoes[1].Delivered)
	}
}

func TestEchoIgnoresOtherAgentsDelivery(t *testing.T) {
	sup, pr := pipeSupervisor(t)
	go func() { _, _ = io.Copy(io.Discard, pr) }()
	r := echoRun(t, sup)
	r.agentFilter = "recon"
	if err := r.submitDraft("look here"); err != nil {
		t.Fatal(err)
	}
	appendEvent(t, r, 100, &events.Event{Type: "budget_updated", SpentUSD: f64p(0.1)})
	appendEvent(t, r, 101, events.NewInstructionDelivered("lead", 5))
	r.render()
	if r.echoes[0].Delivered {
		t.Fatal("another agent's delivery flipped the dot")
	}
	appendEvent(t, r, 102, events.NewInstructionDelivered("recon", 1))
	r.render()
	if !r.echoes[0].Delivered {
		t.Fatal("recon delivery did not flip the dot")
	}
}

func TestFailedSendAddsNoEcho(t *testing.T) {
	sup := &Supervisor{cfg: RunConfig{RunsDir: t.TempDir(), RunName: "run-x"}, runName: "run-x", done: make(chan ExitResult, 1)}
	r := echoRun(t, sup)
	if err := r.submitDraft("hello"); err != nil {
		t.Fatal(err)
	}
	if len(r.echoes) != 0 {
		t.Fatalf("echoes = %d after a failed send", len(r.echoes))
	}
	found := false
	for _, n := range r.notices {
		if strings.Contains(n.Text, "child not running · instruction not sent") {
			found = true
		}
	}
	if !found {
		t.Fatalf("notice missing: %+v", r.notices)
	}
}

func TestWriteVerbTimesOut(t *testing.T) {
	sup, _ := pipeSupervisor(t) // nobody reads the read end
	start := time.Now()
	err := sup.SendInstruction(strings.Repeat("x", 1<<20))
	if err == nil || !strings.Contains(err.Error(), "engine is not reading controls") {
		t.Fatalf("err = %v, want not-reading error", err)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("write took %v", d)
	}
	// A partial line may be in the pipe: later writes must be refused fast.
	start = time.Now()
	err = sup.SendStopAgent("recon")
	if err == nil || !strings.Contains(err.Error(), "engine is not reading controls") || time.Since(start) > time.Second {
		t.Fatalf("second write err = %v after %v, want an immediate refusal", err, time.Since(start))
	}
}

func TestEchoBaselineOnAttach(t *testing.T) {
	sup, pr := pipeSupervisor(t)
	go func() { _, _ = io.Copy(io.Discard, pr) }()
	r := runningFixture(t, 120, 30, events.NewRunStarted("run-x", "example.com", "m", "high", 10),
		events.NewInstructionDelivered("lead", 3))
	r.sup = sup
	r.render() // the attached screen has already read the file
	if err := r.submitDraft("fresh msg"); err != nil {
		t.Fatal(err)
	}
	if out := stripANSI(r.render()); !strings.Contains(out, "○ queued") || r.echoes[0].Delivered {
		t.Fatalf("pre-attach deliveries marked the echo delivered:\n%s", out)
	}
	appendEvent(t, r, 100, events.NewInstructionDelivered("lead", 1))
	if out := stripANSI(r.render()); !strings.Contains(out, "● delivered") {
		t.Fatalf("new delivery did not flip the dot:\n%s", out)
	}
}

// --- typing never triggers an action ---

func typeRun(r *runScreen, s string) {
	for _, c := range s {
		r.Update(tea.KeyPressMsg{Code: c, Text: string(c)})
	}
}

// chatFixture is a live run with lead + recon and a pipe-backed supervisor.
func chatFixture(t *testing.T) (*runScreen, *bufio.Reader) {
	t.Helper()
	evs := append(liveEvents(), events.NewAgentStarted("recon", "recon", "m", "lead"))
	r := runningFixture(t, 120, 30, evs...)
	sup, pr := pipeSupervisor(t)
	r.sup = sup
	r.render()
	return r, bufio.NewReader(pr)
}

func applyDecision(t *testing.T, r *runScreen, ev *events.Event, seq uint64) {
	t.Helper()
	appendEvent(t, r, seq, ev)
	r.poll(true)
}

func TestUnknownSlashSentAsText(t *testing.T) {
	r, pr := chatFixture(t)
	const text = "/admin returns 500 without auth"
	r.ta.SetValue(text)
	r.Update(teaKey("enter"))
	if v := readVerb(t, pr); v != `{"type":"instruction","text":"`+text+`"}` {
		t.Fatalf("verb = %s", v)
	}
}

func TestSlashTabSeparator(t *testing.T) {
	got, ok := parseSlash("/steer\trecon hi")
	if !ok || got.name != "steer" || got.args != "recon hi" {
		t.Fatalf("got %#v ok=%v", got, ok)
	}
}

func TestSteerKeepsMultilineVerbatim(t *testing.T) {
	agent, text, _, err := parseSteer("recon line one\n    indented\tTAB")
	if err != nil || agent != "recon" || text != "line one\n    indented\tTAB" {
		t.Fatalf("agent=%q text=%q err=%v", agent, text, err)
	}
}

func TestBtwRequiresAt(t *testing.T) {
	r, pr := chatFixture(t)
	r.ta.SetValue("/btw reocn check X")
	r.Update(teaKey("enter"))
	if n := r.notices[len(r.notices)-1].Text; !strings.Contains(n, "/btw @agent") {
		t.Fatalf("notice = %q", n)
	}
	noVerb(t, pr)
}

func TestSteerUnknownAgentRefused(t *testing.T) {
	r, pr := chatFixture(t)
	r.ta.SetValue("/steer ghost hi")
	r.Update(teaKey("enter"))
	n := r.notices[len(r.notices)-1].Text
	if !strings.Contains(n, "ghost") || !strings.Contains(n, "lead, recon") {
		t.Fatalf("notice = %q", n)
	}
	noVerb(t, pr)
}

func approvalFixture(t *testing.T) (*runScreen, *bufio.Reader) {
	r, pr := chatFixture(t)
	applyDecision(t, r, &events.Event{Type: "decision_requested", ID: "op-1", Agent: "lead",
		Tool: "exec_command", Question: "approval required", Risk: "medium"}, 90)
	return r, pr
}

func TestArmedApproveTwoKeys(t *testing.T) {
	r, pr := approvalFixture(t)
	r.Update(tea.KeyPressMsg{Code: 'y', Text: "y"})
	if len(r.pendingDecisions()) != 1 {
		t.Fatal("y alone answered the decision")
	}
	if h := r.hint(); h != "approve · enter confirms" {
		t.Fatalf("hint = %q", h)
	}
	r.Update(teaKey("enter"))
	var v controlVerb
	if err := json.Unmarshal([]byte(readVerb(t, pr)), &v); err != nil || v.Type != "decision" || v.ID != "op-1" || v.Decision != "approve" {
		t.Fatalf("verb = %#v err=%v", v, err)
	}
}

func TestArmedKeyBecomesText(t *testing.T) {
	r, pr := approvalFixture(t)
	typeRun(r, "no, try X")
	noVerb(t, pr)
	if got := r.ta.Value(); got != "no, try X" {
		t.Fatalf("box = %q", got)
	}
	if r.armed != nil || len(r.pendingDecisions()) != 1 {
		t.Fatal("typing disturbed the pending decision")
	}
}

func TestArmedEscDisarms(t *testing.T) {
	r, pr := approvalFixture(t)
	r.Update(tea.KeyPressMsg{Code: 'n', Text: "n"})
	r.Update(teaKey("esc"))
	r.Update(teaKey("enter"))
	if r.armed != nil || r.ta.Value() != "" {
		t.Fatal("esc left the action armed or text behind")
	}
	noVerb(t, pr)
}

func TestArmedStopAgentBecomesText(t *testing.T) {
	r, pr := chatFixture(t)
	for i, a := range r.snapshot().Agents {
		if a.Name == "recon" {
			r.railSel = i
		}
	}
	typeRun(r, "xss in search")
	noVerb(t, pr)
	if got := r.ta.Value(); got != "xss in search" {
		t.Fatalf("box = %q", got)
	}
}

func TestFreeformAnswerOnlyFromAskingChat(t *testing.T) {
	r, pr := chatFixture(t)
	applyDecision(t, r, &events.Event{Type: "decision_requested", ID: "op-q", Agent: "lead",
		Tool: "request_decision", Question: "what next?"}, 90)
	r.agentFilter = "recon"
	r.ta.SetValue("slow down")
	r.Update(teaKey("enter"))
	var v controlVerb
	if err := json.Unmarshal([]byte(readVerb(t, pr)), &v); err != nil || v.Type != "steer" && v.Type != "instruction" || v.Agent != "recon" {
		t.Fatalf("verb = %#v err=%v", v, err)
	}
	if len(r.pendingDecisions()) != 1 {
		t.Fatal("the lead's question was answered from recon's chat")
	}
}

func TestUnknownCommandHintListsAll(t *testing.T) {
	r, _ := chatFixture(t)
	r.ta.SetValue("/ ")
	r.Update(teaKey("enter"))
	n := r.notices[len(r.notices)-1].Text
	for _, c := range runCommands {
		if !strings.Contains(n, "/"+c.name) {
			t.Fatalf("hint %q misses /%s", n, c.name)
		}
	}
}

func TestArmedPasteDisarms(t *testing.T) {
	r, pr := approvalFixture(t)
	r.Update(tea.KeyPressMsg{Code: 'y', Text: "y"})
	r.Update(tea.PasteMsg{Content: "es, but skip the admin panel"})
	if got := r.ta.Value(); got != "yes, but skip the admin panel" || len(r.pendingDecisions()) != 1 {
		t.Fatalf("box = %q pending = %d", got, len(r.pendingDecisions()))
	}
	r.Update(teaKey("enter")) // sends the text as an instruction, never the approval
	var v controlVerb
	if err := json.Unmarshal([]byte(readVerb(t, pr)), &v); err != nil || v.Type != "instruction" || v.Text != "yes, but skip the admin panel" {
		t.Fatalf("verb = %#v err=%v", v, err)
	}
	if len(r.pendingDecisions()) != 1 {
		t.Fatal("decision was answered")
	}
}

func TestArmedBackspaceDisarms(t *testing.T) {
	r, pr := approvalFixture(t)
	r.Update(tea.KeyPressMsg{Code: 'y', Text: "y"})
	r.Update(tea.KeyPressMsg{Code: tea.KeyBackspace})
	typeRun(r, "no")
	if got := r.ta.Value(); got != "no" || r.armed != nil {
		t.Fatalf("box = %q armed = %v", got, r.armed)
	}
	noVerb(t, pr)
}

func TestArmedQuestionMarkBecomesText(t *testing.T) {
	r, _ := approvalFixture(t)
	r.Update(tea.KeyPressMsg{Code: 'y', Text: "y"})
	r.Update(tea.KeyPressMsg{Code: '?', Text: "?"})
	if got := r.ta.Value(); got != "y?" || r.km.open {
		t.Fatalf("box = %q keymap open = %v", got, r.km.open)
	}
}

func TestArmedDropsWhenDecisionGone(t *testing.T) {
	r, _ := approvalFixture(t)
	r.Update(tea.KeyPressMsg{Code: 'y', Text: "y"})
	r.state.ResolveDecision("op-1")
	r.track(r.snapshot(), time.Now())
	if r.armed != nil {
		t.Fatal("armed action outlived its decision")
	}
}

func TestMultilineArgLessCommandSentAsText(t *testing.T) {
	r, pr := chatFixture(t)
	const text = "/report\nmore text"
	r.ta.SetValue(text)
	r.Update(teaKey("enter"))
	var v controlVerb
	if err := json.Unmarshal([]byte(readVerb(t, pr)), &v); err != nil || v.Type != "instruction" || v.Text != text {
		t.Fatalf("verb = %#v err=%v", v, err)
	}
}

func TestBtwLeadSwitchesToLeadChat(t *testing.T) {
	r, _ := chatFixture(t)
	r.agentFilter = "recon"
	r.ta.SetValue("/btw @lead")
	r.Update(teaKey("enter"))
	r.Update(teaKey("enter"))
	if r.agentFilter != "" {
		t.Fatalf("agentFilter = %q", r.agentFilter)
	}
}

// A finished run advertises only what works, and ctrl+s does nothing.
func TestFinishedFooterAndPlaceholder(t *testing.T) {
	sup, pr := pipeSupervisor(t)
	r := runningFixture(t, 120, 30, liveEvents()...)
	r.sup = sup
	appendEvent(t, r, 6, events.NewRunFinished(events.FinishCompleted, "objective_met", 1000, nil))
	out := stripANSI(r.render())
	want := "e extend · n new run · v artifacts · q quit · ? keys"
	if !strings.Contains(out, want) || r.hint() != want {
		t.Fatalf("footer missing %q:\n%s", want, out)
	}
	if r.ta.Placeholder != "run finished · e extends it with a next step" {
		t.Fatalf("placeholder = %q", r.ta.Placeholder)
	}
	r.Update(teaKey("ctrl+s"))
	if r.confirmSeize || r.armed != nil {
		t.Fatal("ctrl+s armed something on a finished run")
	}
	noVerb(t, bufio.NewReader(pr))
}

// Replay's card lists only the keys replay honors, in the live order, and the
// rail does not advertise `o open`.
func TestReplayCardKeyOrder(t *testing.T) {
	t.Setenv("TMPDIR", "/tmp")
	dir := replayDir(t, "completed", finishedEvents(t)...)
	r := newReplayScreen(dir, newTheme(true), 140, 32)
	out := stripANSI(r.render())
	if !strings.Contains(out, "[n] home · [v] artifacts · [q] quit") {
		t.Fatalf("card key row missing:\n%s", out)
	}
	if strings.Contains(out, "o open") {
		t.Fatalf("replay advertises o open:\n%s", out)
	}
}

// A decision left open when the run finishes is moot: no banner, and y types.
func TestFinishedRunDropsPendingDecision(t *testing.T) {
	sup, pr := pipeSupervisor(t)
	r := runningFixture(t, 120, 30, liveEvents()...)
	r.sup = sup
	appendEvent(t, r, 6, &events.Event{Type: "decision_requested", ID: "op-1", Agent: "lead",
		Tool: "exec_command", Question: "approval required", Risk: "medium"})
	appendEvent(t, r, 7, events.NewRunFinished(events.FinishCompleted, "objective_met", 1000, nil))
	if out := stripANSI(r.render()); strings.Contains(out, "y approve") {
		t.Fatalf("banner survives run_finished:\n%s", out)
	}
	r.Update(tea.KeyPressMsg{Code: 'y', Text: "y"})
	if r.armed != nil {
		t.Fatal("y armed an approval on a finished run")
	}
	noVerb(t, bufio.NewReader(pr))
}

// The banner says the tool and the risk once even when the question already does.
func TestDecisionBannerNoRepeat(t *testing.T) {
	d := PendingDecision{ID: "op-1", Agent: "lead", Tool: "exec_command", Risk: "high",
		Text: "approval required: exec_command (high)"}
	got := ansi.Strip(decisionBannerLine(d, 1, newTheme(true), 200))
	if strings.Count(got, "exec_command") != 1 || strings.Count(got, "high") != 1 {
		t.Fatalf("banner repeats itself: %q", got)
	}
}

// Enter on a finding row (and a click on it) opens that finding's detail modal.
func TestFindingRowOpensDetail(t *testing.T) {
	evs := append(liveEvents(), events.NewFinding(events.FindingRecorded{
		ID: "F-1", Title: "Reflected XSS", Severity: "high", AgentName: "lead", Description: "payload echoed"}))
	find := func(r *runScreen) (int, hitRect) {
		r.skipReveal()
		r.render()
		for _, h := range r.hits.rects {
			i, ok := hitIndex(h.id, hitTxLine)
			if ok && i < len(r.lineKeys) && strings.HasPrefix(r.lineKeys[i], "finding:") {
				return i, h
			}
		}
		t.Fatal("no finding row carries a key")
		return 0, hitRect{}
	}
	keyed := runningFixture(t, 120, 30, evs...)
	idx, _ := find(keyed)
	keyed.Update(teaKey("tab"))
	keyed.focusLine = idx
	keyed.Update(teaKey("enter"))
	if !keyed.detail.open || !strings.Contains(keyed.detail.body, "F-1") {
		t.Fatalf("enter did not open the finding: %+v", keyed.detail)
	}
	clicked := runningFixture(t, 120, 30, evs...)
	_, rect := find(clicked)
	clicked.Update(clickAt(rect.x+1, rect.y))
	if !clicked.detail.open || !strings.Contains(clicked.detail.body, "F-1") {
		t.Fatalf("click did not open the finding: %+v", clicked.detail)
	}
}

// A question that names the tool but not the risk still shows the risk, once.
func TestDecisionBannerKeepsRiskWhenQuestionOmitsIt(t *testing.T) {
	d := PendingDecision{ID: "op-1", Agent: "lead", Tool: "exec_command", Risk: "high",
		Text: "run exec_command on host"}
	got := ansi.Strip(decisionBannerLine(d, 1, newTheme(true), 200))
	if strings.Count(got, "exec_command") != 1 || strings.Count(got, "(high)") != 1 {
		t.Fatalf("banner = %q", got)
	}
	d = PendingDecision{ID: "op-2", Agent: "lead", Tool: "", Risk: "high", Text: "go?"}
	if got := ansi.Strip(decisionBannerLine(d, 1, newTheme(true), 200)); !strings.Contains(got, "(high)") {
		t.Fatalf("empty tool dropped the risk: %q", got)
	}
}

// Opening a finding while approve is armed must not let enter approve from the modal.
func TestArmedApproveDoesNotFireFromFindingModal(t *testing.T) {
	r, pr := approvalFixture(t)
	applyDecision(t, r, events.NewFinding(events.FindingRecorded{
		ID: "F-9", Title: "XSS", Severity: "high", AgentName: "lead"}), 91)
	r.skipReveal()
	r.Update(tea.KeyPressMsg{Code: 'y', Text: "y"})
	r.render()
	var rect hitRect
	for _, h := range r.hits.rects {
		if i, ok := hitIndex(h.id, hitTxLine); ok && i < len(r.lineKeys) && strings.HasPrefix(r.lineKeys[i], "finding:") {
			rect = h
			break
		}
	}
	if rect.id == "" {
		t.Fatal("no finding row")
	}
	r.Update(clickAt(rect.x+1, rect.y))
	if !r.detail.open {
		t.Fatal("modal did not open")
	}
	r.Update(teaKey("enter"))
	noVerb(t, pr)
	if len(r.pendingDecisions()) != 1 {
		t.Fatal("decision answered from inside the modal")
	}
}

func slashRun(r *runScreen, cmd string) {
	r.ta.SetValue(cmd)
	r.Update(teaKey("enter"))
}

func TestResumeSlashResumesLiveRun(t *testing.T) {
	r, pr := chatFixture(t)
	slashRun(r, "/resume")
	if v := readVerb(t, pr); !strings.Contains(v, `"type":"resume"`) {
		t.Fatalf("verb = %s, want resume", v)
	}
	noVerb(t, pr)
}

func TestPauseSlashTwiceSendsOnePause(t *testing.T) {
	r, pr := chatFixture(t)
	slashRun(r, "/pause")
	if v := readVerb(t, pr); !strings.Contains(v, `"type":"pause"`) {
		t.Fatalf("verb = %s, want pause", v)
	}
	appendEvent(t, r, 200, events.NewStatus(events.StatusPaused))
	r.poll(true)
	slashRun(r, "/pause")
	noVerb(t, pr)
}

func TestTypedTextKeepsLeadingNavKeys(t *testing.T) {
	r, _ := chatFixture(t)
	typeRun(r, "ok go")
	if got := r.ta.Value(); got != "ok go" {
		t.Fatalf("box = %q", got)
	}
	r.ta.SetValue("")
	typeRun(r, "[x] check")
	if got := r.ta.Value(); got != "[x] check" {
		t.Fatalf("box = %q", got)
	}
}

func TestFinishedWorkerRefusesMessages(t *testing.T) {
	evs := append(liveEvents(), events.NewAgentStarted("recon", "recon", "m", "lead"), events.NewAgentFinished("recon", events.AgentCompleted))
	r := runningFixture(t, 120, 30, evs...)
	sup, pr := pipeSupervisor(t)
	r.sup = sup
	r.render()
	rd := bufio.NewReader(pr)
	r.agentFilter = "recon"
	r.ta.SetValue("one more thing")
	r.Update(teaKey("enter"))
	slashRun(r, "/steer recon again")
	slashRun(r, "/btw @recon again")
	if len(r.echoes) != 0 {
		t.Fatalf("echoes = %+v", r.echoes)
	}
	if n := r.notices[len(r.notices)-1].Text; !strings.Contains(n, "recon already finished") {
		t.Fatalf("notice = %q", n)
	}
	noVerb(t, rd)
}

func TestFreeformDecisionEchoTakesNoDeliverySlot(t *testing.T) {
	r, pr := chatFixture(t)
	go func() { _, _ = io.Copy(io.Discard, pr) }()
	applyDecision(t, r, &events.Event{Type: "decision_requested", ID: "op-q", Agent: "lead",
		Tool: "request_decision", Question: "what next?"}, 90)
	r.ta.SetValue("the admin panel")
	r.Update(teaKey("enter"))
	r.ta.SetValue("focus on auth")
	r.Update(teaKey("enter"))
	if len(r.echoes) != 2 {
		t.Fatalf("echoes = %+v", r.echoes)
	}
	appendEvent(t, r, 100, events.NewInstructionDelivered("lead", 1))
	r.render()
	if !r.echoes[1].Delivered {
		t.Fatal("the steer was not marked delivered")
	}
}

func TestFreeformDecisionEchoDeliveredOnEngineResolve(t *testing.T) {
	r, pr := chatFixture(t)
	go func() { _, _ = io.Copy(io.Discard, pr) }()
	applyDecision(t, r, &events.Event{Type: "decision_requested", ID: "op-q", Agent: "lead",
		Tool: "request_decision", Question: "what next?"}, 90)
	r.ta.SetValue("the admin panel")
	r.Update(teaKey("enter"))
	r.render()
	if r.echoes[0].Delivered {
		t.Fatal("echo delivered on the console's optimistic resolve")
	}
	appendEvent(t, r, 100, events.NewDecisionResolved("op-q", "the admin panel", "once", "operator"))
	r.render()
	if !r.echoes[0].Delivered {
		t.Fatal("engine decision_resolved did not deliver the echo")
	}
}

func TestRedrawIntegratedTickerDividerMergedStatusAndTitledBox(t *testing.T) {
	evs := append(liveEvents(), events.NewAgentStarted("recon", "recon", "m", "lead"))
	for i := 0; i < 30; i++ {
		evs = append(evs, events.NewAgentMessage("lead", "filler transcript line to allow scrolling up"))
		evs = append(evs, events.NewAgentMessage("recon", "recon filler line to allow scrolling up"))
	}

	for _, size := range [][2]int{{120, 34}, {140, 40}} {
		w, h := size[0], size[1]
		r := runningFixture(t, w, h, evs...)
		r.skipReveal()
		r.notice("sandbox: android image active")
		frame := r.render()
		plain := stripANSI(frame)
		lines := strings.Split(plain, "\n")
		if len(lines) != h {
			t.Fatalf("%dx%d: rendered %d rows, want %d", w, h, len(lines), h)
		}

		// 1. Integrated ticker rule at row 1 with ┬ aligned exactly over │ divider.
		railW := railWidthFor(w)
		divX := w - railW - 2
		if got := ansi.Cut(lines[1], divX, divX+1); got != "┬" {
			t.Fatalf("%dx%d: ticker rule col %d = %q, want ┬\n%s", w, h, divX, got, lines[1])
		}
		if got := ansi.Cut(lines[2], divX, divX+1); got != "│" {
			t.Fatalf("%dx%d: body col %d = %q, want │\n%s", w, h, divX, got, lines[2])
		}
		if !strings.HasSuffix(lines[1], "! log") || !strings.Contains(lines[1], "sandbox: android image active") {
			t.Fatalf("%dx%d: ticker row missing notice or ! log: %q", w, h, lines[1])
		}

		// 2. Hit rects align truthfully with transcript, rail, and borderless hairline composer.
		if !strings.Contains(frame, "agents") || strings.Contains(plain, "AGENTS") {
			t.Fatalf("%dx%d: lowercase agents rail header wrong", w, h)
		}
		railRect, ok := r.hits.find(hitRailRow + "1")
		if !ok || railRect.x != w-railW || railRect.w != railW {
			t.Fatalf("%dx%d: recon rail rect = %+v, want x=%d w=%d", w, h, railRect, w-railW, railW)
		}
		if tx := firstRect(t, r.hits, hitTxLine); tx.w != w-railW-3 {
			t.Fatalf("%dx%d: transcript hit width = %d, want %d", w, h, tx.w, w-railW-3)
		}

		// 3. Borderless hairline composer: horizontal hairline with ┴ aligned to │/┬,
		// no rounded prompt box, and `lead › ` prefix (plus 2 reclaimed body rows).
		if strings.Contains(plain, "╭─ lead") || strings.Contains(plain, "╰─") {
			t.Fatalf("%dx%d: old rounded prompt box survived:\n%s", w, h, plain)
		}
		if !strings.Contains(plain, "lead › ") {
			t.Fatalf("%dx%d: composer missing 'lead › ' prefix:\n%s", w, h, plain)
		}
		if strings.Contains(plain, "lead › ›") {
			t.Fatalf("%dx%d: double prompt glyph in composer:\n%s", w, h, plain)
		}
		if got := ansi.Cut(lines[h-3], divX, divX+1); got != "┴" {
			t.Fatalf("%dx%d: hairline col %d = %q, want ┴\n%s", w, h, divX, got, lines[h-3])
		}
		if r.bodyH != h-5 {
			t.Fatalf("%dx%d: bodyH = %d, want %d (2 rows reclaimed from rounded box + idle status)", w, h, r.bodyH, h-5)
		}
		prect, ok := r.hits.find(hitPrompt)
		if !ok || prect.x != 0 || prect.w != w || prect.y != h-2 {
			t.Fatalf("%dx%d: hitPrompt = %+v, want x=0 y=%d w=%d", w, h, prect, h-2, w)
		}

		// Filtered chat + unread pill share the single merged status row without shifting layout,
		// without repeating `← recon · esc lead` or `tab · [ ] tabs · o open`.
		r.agentFilter = "recon"
		r.render()
		r.Update(teaKey("pgup"))
		appendEvent(t, r, 999, events.NewAgentMessage("recon", "unread worker line"))
		filtered := stripANSI(r.render())
		if len(strings.Split(filtered, "\n")) != h {
			t.Fatalf("%dx%d: filtered+pill changed frame height", w, h)
		}
		if strings.Contains(filtered, "← recon · esc lead") {
			t.Fatalf("%dx%d: status row repeated agent filter navigation:\n%s", w, h, filtered)
		}
		if strings.Contains(filtered, "tab · [ ] tabs") || strings.Contains(filtered, "o open") {
			t.Fatalf("%dx%d: rail showed floating key hint:\n%s", w, h, filtered)
		}
		if !strings.Contains(filtered, "◷ recon thinking") || !strings.Contains(filtered, "new events  ⏎") {
			t.Fatalf("%dx%d: merged status row missing thinking/pill:\n%s", w, h, filtered)
		}
		if strings.Count(filtered, "◷ recon thinking") != 1 {
			t.Fatalf("%dx%d: recon thinking duplicated on screen:\n%s", w, h, filtered)
		}
		if !strings.Contains(filtered, "recon › ") {
			t.Fatalf("%dx%d: filtered composer missing 'recon › ' prefix:\n%s", w, h, filtered)
		}
		if !strings.Contains(filtered, "⏎ send  ·  esc lead  ·  x pause  ·  ? keys") {
			t.Fatalf("%dx%d: agent chat footer wrong:\n%s", w, h, filtered)
		}
		pillRect, ok := r.hits.find(hitPill)
		if !ok || pillRect.x+pillRect.w != w {
			t.Fatalf("%dx%d: hitPill = %+v, want right-aligned at %d", w, h, pillRect, w)
		}
		filteredFrame := r.render()
		assertNoNonCaretBackgroundSGR(t, filteredFrame, r)

		// Pending decision banner pins key hints on the right even with a long question.
		longQ := strings.Repeat("verify-long-command-argument ", 8)
		dec := PendingDecision{ID: "d1", Agent: "lead", Tool: "exec_command", Risk: "high", Text: longQ}
		banner := ansi.Strip(decisionBannerLine(dec, 2, r.th, w))
		if !strings.HasSuffix(banner, "· y approve · n deny · +1 more") || ansi.StringWidth(banner) != w {
			t.Fatalf("%dx%d: approval banner cut hints or wrong width: %q", w, h, banner)
		}
		optDec := PendingDecision{ID: "d2", Agent: "lead", Tool: "request_decision", Text: longQ, Options: []string{"alpha", "beta"}}
		optBanner := ansi.Strip(decisionBannerLine(optDec, 1, r.th, w))
		if !strings.HasSuffix(optBanner, "· 1–9 answer") || ansi.StringWidth(optBanner) != w {
			t.Fatalf("%dx%d: option banner cut hints or wrong width: %q", w, h, optBanner)
		}

		// Waiting decision switches composer prefix to `⚠ decision › `.
		applyDecision(t, r, &events.Event{
			Type: "decision_requested", ID: "op-9", Agent: "lead", Tool: "exec_command", Question: longQ, Risk: "high",
		}, 1000)
		decFrame := r.render()
		if !strings.Contains(stripANSI(decFrame), "⚠ decision › ") {
			t.Fatalf("%dx%d: waiting decision composer prefix missing:\n%s", w, h, stripANSI(decFrame))
		}
		assertNoNonCaretBackgroundSGR(t, decFrame, r)
	}
}

func assertNoNonCaretBackgroundSGR(t *testing.T, frame string, r *runScreen) {
	t.Helper()
	promptRect, hasPrompt := r.hits.find(hitPrompt)
	for y, line := range strings.Split(frame, "\n") {
		hits := backgroundSGR(line)
		if len(hits) == 0 {
			continue
		}
		if hasPrompt && y >= promptRect.y && y < promptRect.y+promptRect.h {
			continue
		}
		t.Fatalf("row %d emitted background SGR %v outside prompt caret: %q", y, hits, line)
	}
}

// tickerRow must never exceed r.w (causing `! log` to wrap onto a second line),
// and must omit any stray `⌁` when there is no active ticker notice.
func TestTickerRowExactWidthAndNoStrayGlyph(t *testing.T) {
	for _, w := range []int{20, 60, 99, 100, 120, 140} {
		r := runningFixture(t, w, 24, events.NewRunStarted("run-x", "example.com", "m", "high", 0))
		r.render()
		idle := ansi.Strip(r.tickerRow(time.Now()))
		if got := ansi.StringWidth(idle); got != w {
			t.Fatalf("w=%d idle tickerRow width = %d, want %d: %q", w, got, w, idle)
		}
		if strings.Contains(idle, "⌁") {
			t.Fatalf("w=%d idle tickerRow drew stray ⌁: %q", w, idle)
		}
		if !strings.HasSuffix(idle, "! log") {
			t.Fatalf("w=%d idle tickerRow missing ! log suffix: %q", w, idle)
		}

		// With a long/wide notice active, width still equals w and ! log stays flush right.
		r.notice(strings.Repeat("sandbox-warning-⚡ ", 10))
		r.trackTicker(r.feed(r.snapshot()), time.Now())
		active := ansi.Strip(r.tickerRow(r.tickerAt))
		if got := ansi.StringWidth(active); got != w {
			t.Fatalf("w=%d active tickerRow width = %d, want %d: %q", w, got, w, active)
		}
		if !strings.HasPrefix(active, "⌁ ") || !strings.HasSuffix(active, "! log") {
			t.Fatalf("w=%d active tickerRow missing ⌁ or ! log: %q", w, active)
		}

		// After tickerFade, ⌁ disappears again.
		faded := ansi.Strip(r.tickerRow(r.tickerAt.Add(tickerFade + time.Second)))
		if got := ansi.StringWidth(faded); got != w || strings.Contains(faded, "⌁") || !strings.HasSuffix(faded, "! log") {
			t.Fatalf("w=%d faded tickerRow = %q (w=%d)", w, faded, got)
		}
	}
}

func TestThoughtFoldClickAndKeyOnRunScreen(t *testing.T) {
	r := runningFixture(t, 120, 30,
		events.NewRunStarted("run-x", "example.com", "m", "high", 0),
		events.NewAgentStarted("lead", "lead", "m"),
		events.NewAgentThought("lead", "First sentence of reasoning about the target.\nSecond distinct reasoning paragraph that stays hidden until expanded.\nThird reasoning paragraph."),
		events.NewAgentMessage("lead", "proceeding with recon"),
	)
	r.skipReveal()
	collapsed := r.render()
	assertNoNonCaretBackgroundSGR(t, collapsed, r)
	if !strings.Contains(stripANSI(collapsed), "  · First sentence") || !strings.Contains(stripANSI(collapsed), "3L ⌄") || strings.Contains(stripANSI(collapsed), "Second distinct reasoning") {
		t.Fatalf("thought should start collapsed:\n%s", stripANSI(collapsed))
	}

	var thRect hitRect
	for _, h := range r.hits.rects {
		if i, ok := hitIndex(h.id, hitTxLine); ok && i < len(r.lineKeys) && strings.HasPrefix(r.lineKeys[i], thoughtKeyPrefix) {
			thRect = h
			break
		}
	}
	if thRect.id == "" {
		t.Fatal("no clickable hit rect for collapsed thought row")
	}

	r.Update(clickAt(thRect.x+2, thRect.y))
	expanded := r.render()
	assertNoNonCaretBackgroundSGR(t, expanded, r)
	plainExp := stripANSI(expanded)
	for _, want := range []string{"  ▾ thought", "⌃", "  │ ", "  ╰ ", "Second distinct reasoning"} {
		if !strings.Contains(plainExp, want) {
			t.Fatalf("expanded thought missing %q:\n%s", want, plainExp)
		}
	}

	// Pressing enter on the focused transcript line collapses it again.
	r.Update(teaKey("enter"))
	again := stripANSI(r.render())
	if strings.Contains(again, "Second distinct reasoning") {
		t.Fatalf("enter did not collapse expanded thought:\n%s", again)
	}
}

func TestCtrlYYankAndMouseToggle(t *testing.T) {
	restore := writeClipboard
	writeClipboard = func(text string) error {
		return fmt.Errorf("missing clipboard: %w", exec.ErrNotFound)
	}
	defer func() { writeClipboard = restore }()

	r := runningFixture(t, 120, 30,
		events.NewRunStarted("run-x", "example.com", "m", "high", 0),
		events.NewAgentStarted("lead", "lead", "m"),
		events.NewAgentMessage("lead", "First assistant answer."),
		events.NewFinding(events.FindingRecorded{
			ID: "vuln-1", Title: "Exposed token endpoint", Evidence: "HTTP 200 /oauth/debug",
			Severity: "high", AgentName: "lead",
		}),
	)
	r.skipReveal()
	r.render()

	// 1. No active selection, latest item in view is a finding -> yanks title + evidence via OSC 52.
	cmd := r.Update(teaKey("ctrl+y"))
	drainCopyCmd(t, r, cmd, "Exposed token endpoint\nHTTP 200 /oauth/debug")
	if out := stripANSI(r.render()); !strings.Contains(out, "copied 2 lines") {
		t.Fatalf("status row missing copied confirmation:\n%s", out)
	}

	// 2. When latest item in view is an assistant message -> yanks that message.
	appendEvent(t, r, 10, events.NewAgentMessage("lead", "Confirmed auth bypass on /oauth/debug."))
	r.poll(true)
	r.skipReveal()
	r.render()
	cmd = r.Update(teaKey("ctrl+y"))
	drainCopyCmd(t, r, cmd, "Confirmed auth bypass on /oauth/debug.")

	// 3. When a transcript selection is active -> ctrl+y copies the selection.
	r.sel = transcriptSel{active: true, from: 0, to: 1}
	wantSel := r.selText(0, 1)
	cmd = r.Update(teaKey("ctrl+y"))
	drainCopyCmd(t, r, cmd, wantSel)

	// 4. `/mouse` and `m` (transcript focused) toggle MouseMode without hijacking typing in prompt.
	if v := r.View(); v.MouseMode != tea.MouseModeAllMotion {
		t.Fatalf("initial MouseMode = %v, want MouseModeAllMotion", v.MouseMode)
	}
	r.ta.SetValue("milk")
	r.Update(tea.KeyPressMsg{Code: 'm', Text: "m"})
	if r.mouseOff || r.ta.Value() != "milkm" {
		t.Fatalf("typing 'm' in input pane toggled mouseOff=%v draft=%q", r.mouseOff, r.ta.Value())
	}
	r.ta.SetValue("/mouse")
	r.Update(teaKey("enter"))
	if !r.mouseOff || r.View().MouseMode != tea.MouseModeNone {
		t.Fatalf("/mouse did not disable mouse capture: mouseOff=%v mode=%v", r.mouseOff, r.View().MouseMode)
	}
	r.focus = paneTranscript
	r.applyFocus()
	r.Update(tea.KeyPressMsg{Code: 'm', Text: "m"})
	if r.mouseOff || r.View().MouseMode != tea.MouseModeAllMotion {
		t.Fatalf("m in transcript pane did not restore mouse capture: mouseOff=%v mode=%v", r.mouseOff, r.View().MouseMode)
	}
}

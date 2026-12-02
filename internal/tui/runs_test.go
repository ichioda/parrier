package tui

import (
	"fmt"
	"os"
	"strings"

	"charm.land/bubbles/v2/spinner"
	tea "charm.land/bubbletea/v2"
	"parrier/internal/events"
	"parrier/internal/report"
	"path/filepath"
	"testing"
	"time"
)

func writeRunFixture(t *testing.T, root, name, manifest string, mod time.Time) {
	t.Helper()
	dir := filepath.Join(root, name)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "run.json")
	if err := os.WriteFile(path, []byte(manifest), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, mod, mod); err != nil {
		t.Fatal(err)
	}
}

// writeRunFinishedEvents makes a fixture dir Terminal for the liveness sweep:
// a log whose last line is run_finished.
func writeRunFinishedEvents(t *testing.T, root, name string) {
	t.Helper()
	log := "{\"schema_version\":2,\"run_id\":%q,\"seq\":1,\"event\":{\"type\":\"run_started\"}}\n" +
		"{\"schema_version\":2,\"run_id\":%q,\"seq\":2,\"event\":{\"type\":\"run_finished\",\"status\":\"completed\"}}\n"
	if err := os.WriteFile(filepath.Join(root, name, "events.ndjson"), []byte(fmt.Sprintf(log, name, name)), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestReadRecentRuns(t *testing.T) {
	root := t.TempDir()
	now := time.Now()

	writeRunFixture(t, root, "oldest", `{"status":"completed","llm_usage":{"cost":0.25}}`, now.Add(-3*time.Hour))
	writeRunFixture(t, root, "newest", `{"status":"stopped","llm_usage":{"cost":1.5}}`, now.Add(-1*time.Hour))
	writeRunFixture(t, root, "middle", `{"status":"running"}`, now.Add(-2*time.Hour))
	writeRunFixture(t, root, "broken", `{`, now.Add(-4*time.Hour))

	if err := os.MkdirAll(filepath.Join(root, "no-manifest"), 0o755); err != nil {
		t.Fatal(err)
	}

	got := readRecentRuns(root, 5)
	names := make([]string, len(got))
	for i, r := range got {
		names[i] = r.Name
	}
	want := []string{"newest", "middle", "oldest"}
	if len(names) != len(want) {
		t.Fatalf("runs = %v, want %v", names, want)
	}
	for i := range want {
		if names[i] != want[i] {
			t.Fatalf("runs = %v, want %v", names, want)
		}
	}

	if got[0].Status != "stopped" || got[0].Cost != 1.5 {
		t.Fatalf("newest = %#v, want status stopped cost 1.5", got[0])
	}
	if got[1].Status != "running" || got[1].Cost != 0 {
		t.Fatalf("middle = %#v, want status running cost 0", got[1])
	}
	if got[2].Dir != filepath.Join(root, "oldest") {
		t.Fatalf("dir = %q, want oldest run dir", got[2].Dir)
	}

	limited := readRecentRuns(root, 2)
	if len(limited) != 2 || limited[0].Name != "newest" || limited[1].Name != "middle" {
		t.Fatalf("limited = %#v, want newest+middle", limited)
	}
}

func TestReadRecentRunsMissingRoot(t *testing.T) {
	if got := readRecentRuns(filepath.Join(t.TempDir(), "nope"), 5); got != nil {
		t.Fatalf("got %#v, want nil", got)
	}
}

// Two runs tracked at once: ctrl+w leaves the live run for the welcome view
// without dropping it, the runs panel lists it as live, and clicking the live
// row switches the view back to that run's screen.
func TestMultiRunSwitchViaPanel(t *testing.T) {
	m := welcomeFixture(t, 100, 40)

	// Two live run screens over real run fixtures (replay screens idle without
	// a supervisor, which is exactly the multi-run inactive state).
	now := time.Now()
	writeRunFixture(t, m.runsRoot, "run-alpha", `{"status":"completed","llm_usage":{"cost":0.4}}`, now)
	writeRunFixture(t, m.runsRoot, "run-beta", `{"status":"running","llm_usage":{"cost":0.1}}`, now)
	// The pill counts the sweep, not the screen list: both dirs carry live
	// engines (an earlier TUI instance could have spawned either). Real
	// engine markers with this test process's pid+token make the sweep see
	// them as Live — the detach path re-sweeps and must keep the count.
	tok, err := report.SelfCreationToken()
	if err != nil {
		t.Skipf("no creation token on this platform: %v", err)
	}
	for _, name := range []string{"run-alpha", "run-beta"} {
		if err := report.WriteEngineFile(filepath.Join(m.runsRoot, name), report.EngineFile{
			PID: os.Getpid(), Created: tok, RunID: name, StartedAt: now.Format(time.RFC3339),
		}); err != nil {
			t.Fatal(err)
		}
	}
	m.runsLive = map[string]report.LiveState{"run-alpha": report.Live, "run-beta": report.Live}
	a := newReplayScreen(filepath.Join(m.runsRoot, "run-alpha"), m.theme, 100, 40)
	b := newReplayScreen(filepath.Join(m.runsRoot, "run-beta"), m.theme, 100, 40)
	m.liveRuns = []*runScreen{a, b}
	m.running = a

	// ctrl+w detaches the view: welcome shows, the run stays tracked.
	m.running.detachView = true
	m.Update(tickMsg{}) // the screen tick reaches the running block without side effects
	if m.running != nil {
		t.Fatal("detach did not return to the welcome view")
	}
	if len(m.liveRuns) != 2 {
		t.Fatalf("detach dropped tracking: %d live", len(m.liveRuns))
	}
	if !strings.Contains(stripANSI(m.View().Content), "2 running") {
		t.Fatalf("welcome pill missing the parallel count")
	}

	// Panel: live section lists both; click beta switches to its screen.
	m.runsPanel = newRunsPanel(m.liveRuns, m.runs, m.theme)
	m.runsPanel.setWidth(72)
	_ = m.View()
	beta, ok := m.hits.find(hitRunsLive + "1")
	if !ok {
		t.Fatal("no live row for beta")
	}
	m.Update(clickAt(beta.x+2, beta.y)) // first click selects
	if m.running != nil {
		t.Fatal("the first click must only select the row")
	}
	_ = m.View()
	beta, _ = m.hits.find(hitRunsLive + "1")
	m.Update(clickAt(beta.x+2, beta.y)) // second click activates
	if m.running != b {
		t.Fatalf("click did not switch to beta (running=%v)", m.running)
	}

	// Finishing a run releases it from tracking.
	m.dropRun(a)
	if len(m.liveRuns) != 1 || m.liveRuns[0] != b {
		t.Fatalf("dropRun left %d screens", len(m.liveRuns))
	}
}

// A live run is ONE line: name · state · findings + severity · cost. Past
// runs sit under the separator; every row is one line, selected or not.
func TestRunsPanelLiveCard(t *testing.T) {
	m := welcomeFixture(t, 100, 40)
	evs := []*events.Event{
		events.NewRunStarted("run-x", "example.com", "m", "high", 0),
		events.NewAgentStarted("lead", "lead", "m"),
		events.NewAgentStarted("recon", "worker", "m"),
		events.NewAgentFinished("recon", events.AgentCompleted),
		events.NewBudget(0.74, 120, 0, 0, nil),
		events.NewFinding(events.FindingRecorded{ID: "F-1", Title: "XSS", Severity: "high"}),
	}
	r := runningFixture(t, 100, 34, evs...)
	// runningFixture writes the log but only a tick would tail it: apply the
	// same lines straight through the state, which is what the tailer does.
	for i, ev := range evs {
		line, err := ev.MarshalLine(r.cfg.RunName, uint64(i+1))
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		r.state.Apply(line)
	}

	m.liveRuns = []*runScreen{r}
	writeRunFixture(t, m.runsRoot, "run-past", `{"status":"completed","llm_usage":{"cost":0.5}}`, time.Now())
	m.runs = readRecentRuns(m.runsRoot, recentRunsLimit)
	m.openRunsPanel()
	out := stripANSI(m.View().Content)

	for _, want := range []string{
		"running 1", // tab label with count
		"history",
		"1h",     // the severity breakdown tail
		"$0.740", // cost
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("panel missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "run-past") {
		t.Fatalf("history rows must not show on the running tab:\n%s", out)
	}
}

// The runs pill: hidden when there is nothing to show, a static dot when only
// past runs exist, a spinner frame (with a ticking loop) while a run screen is
// tracked — and the loop drops when the last live screen goes away.
func TestRunsPillStates(t *testing.T) {
	m := newModel(t.TempDir())
	m.Update(tea.WindowSizeMsg{Width: 100, Height: 30})

	if out := stripANSI(m.render()); strings.Contains(out, "● runs") || strings.Contains(out, " live · ") {
		t.Fatalf("pill must hide with no runs:\n%s", out)
	}

	// Only recent runs: static dot, no live count, no tick loop.
	writeRunFixture(t, m.runsRoot, "run-a", `{"status":"completed","llm_usage":{"cost":0.5}}`, time.Now())
	m.runs = readRecentRuns(m.runsRoot, recentRunsLimit)
	out := stripANSI(m.render())
	if !strings.Contains(out, "history: 1 run") || strings.Contains(out, "running") {
		t.Fatalf("pill = %q, want the static dot with the recent count", out)
	}
	if cmd := m.syncRunsSpinner(); cmd != nil {
		t.Fatal("no live runs: the tick loop must not start")
	}

	// A tracked run screen plus a live engine in the sweep (the TUI launches
	// the engine; the sweep is what proves it lives — here it is foreign, so
	// the count must still come from the map, not the screen list).
	r := runningFixture(t, 100, 30, events.NewRunStarted("run-live", "example.com", "m", "high", 0))
	m.liveRuns = append(m.liveRuns, r)
	if cmd := m.syncRunsSpinner(); cmd == nil {
		t.Fatal("0→1 transition did not start the spinner tick loop")
	}
	// The sweep is the pill's truth (the refresh inside syncRunsSpinner
	// clobbers a hand-set map, so seed it after): run-live is a live engine.
	m.runsLive = map[string]report.LiveState{"run-live": report.Live}
	out = stripANSI(m.render())
	if !strings.Contains(out, "1 running") || strings.Contains(out, "● 1 running") {
		t.Fatalf("pill = %q, want the spinner frame and the live count", out)
	}

	// A tick advances the spinner frame.
	frame := strings.TrimSpace(m.runsSpinner.View())
	tick, ok := m.runsSpinner.Tick().(spinner.TickMsg)
	if !ok {
		t.Fatal("spinner.Tick returned no TickMsg")
	}
	if _, cmd := m.Update(tick); cmd == nil {
		t.Fatal("the tick loop died while a run screen is tracked")
	}
	if got := strings.TrimSpace(m.runsSpinner.View()); got == frame {
		t.Fatalf("the tick did not advance the frame (%q)", got)
	}

	// The last live screen dropped: the next tick stops the loop and the pill
	// returns to the static dot.
	m.dropRun(r)
	m.runsLive = map[string]report.LiveState{}
	if _, cmd := m.Update(m.runsSpinner.Tick().(spinner.TickMsg)); cmd != nil {
		t.Fatal("the tick loop must stop when no live screen is tracked")
	}
	out = stripANSI(m.render())
	if !strings.Contains(out, "● history: 1 run") || strings.Contains(out, "running") {
		t.Fatalf("pill = %q, want the static dot after the live screen dropped", out)
	}
}

// The todo panel renders in the rail when the agent wrote .todos files.
func TestTodosRenderInRail(t *testing.T) {
	r := runningFixture(t, 120, 34, events.NewAgentStarted("lead", "lead", "m"))
	todoDir := filepath.Join(r.runDir, "workspace", ".todos")
	if err := os.MkdirAll(todoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	items := `[{"id":"t1","content":"map the attack surface","status":"in_progress","priority":"high"},{"id":"t2","content":"test auth bypass","status":"pending","priority":"med"},{"id":"t3","content":"enumerate roles","status":"done","priority":"low"}]`
	if err := os.WriteFile(filepath.Join(todoDir, "lead.json"), []byte(items), 0o644); err != nil {
		t.Fatal(err)
	}
	out := stripANSI(r.render())
	if !strings.Contains(out, "to-do 1/3") || !strings.Contains(out, "map the attack surface") {
		t.Fatalf("todo panel missing from the rail:\n%s", out[len(out)-2000:])
	}
	if !strings.Contains(out, "test auth bypass") {
		t.Fatal("pending todo missing")
	}
}

// `d` opens the selected run's artifacts dir through the seam; esc with a
// filter applied clears the filter first, and the next esc closes the panel.
func TestRunsPanelKeysDAndEsc(t *testing.T) {
	root := t.TempDir()
	writeRunFixture(t, root, "run-a", `{"status":"completed","llm_usage":{"cost":0.5}}`, time.Now())
	m := newModel(root)
	m.Update(tea.WindowSizeMsg{Width: 100, Height: 30})
	m.openRunsPanel()
	p := m.runsPanel

	opened := ""
	p.openDir = func(dir string) error {
		opened = dir
		return nil
	}
	if cmd := p.update(teaKey("d")); cmd != nil || opened != m.runs[0].Dir {
		t.Fatalf("d opened %q (want %q)", opened, m.runs[0].Dir)
	}

	// A typed filter eats esc once (clear), then the next esc closes.
	p.setFilter("zz")
	p.update(teaKey("esc"))
	if p.closed || p.filter != "" {
		t.Fatal("esc must clear the filter before closing")
	}
	p.update(teaKey("esc"))
	if !p.closed {
		t.Fatal("the second esc on an unfiltered panel must close it")
	}
}

// TestPlainROpenIsTextNotPanel: a bare `r` is ALWAYS a character — even on an
// empty box, where an earlier gate swallowed the first letter of drafts like
// "review ..." and opened the panel instead. ctrl+r is the chord that opens.
func TestPlainROpenIsTextNotPanel(t *testing.T) {
	m := newModel(t.TempDir())
	m.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
	m.ta.Focus() // typing needs the box focused; newModel alone does not focus it
	// ctrl+r must have something to show: seed one finished run.
	writeRunFixture(t, m.runsRoot, "run-a", `{"status":"completed","llm_usage":{"cost":0.5}}`, time.Now())
	writeRunFinishedEvents(t, m.runsRoot, "run-a")

	// First character of the draft: must land in the box, panel closed.
	// (v2 KeyPressMsg carries the rune in Text — Code alone inserts nothing.)
	m.Update(tea.KeyPressMsg{Code: 'r', Text: "r"})
	if m.runsPanel != nil {
		t.Fatal("plain r on an empty box opened the runs panel")
	}
	if got := m.ta.Value(); got != "r" {
		t.Fatalf("plain r was swallowed: draft = %q", got)
	}

	// And mid-draft it stays text (the previous gate's covered case).
	m.Update(tea.KeyPressMsg{Code: 'u', Text: "u"})
	if got := m.ta.Value(); got != "ru" {
		t.Fatalf("draft should be \"ru\", got %q", got)
	}

	// The chord opens the panel regardless of the draft (it may show a
	// "no runs" state when the dir is empty; with a seeded run it opens).
	m.Update(tea.KeyPressMsg{Code: 'r', Mod: tea.ModCtrl})
	if m.runsPanel == nil {
		t.Fatal("ctrl+r did not open the runs panel")
	}
}

// TestHoverRendersComposedUnderline: hover must compose the underline INTO
// each segment style, never wrap an already-styled row in another Render —
// nested styling leaks stray escape resets (visible as literal text on some
// terminal profiles) and dies at the first inner reset anyway.
func TestHoverRendersComposedUnderline(t *testing.T) {
	root := t.TempDir()
	writeRunFixture(t, root, "run-alpha", `{"status":"completed","llm_usage":{"cost":0.4}}`, time.Now())
	writeRunFinishedEvents(t, root, "run-alpha")
	m := newModel(root)
	m.Update(tea.WindowSizeMsg{Width: 100, Height: 40})
	m.openRunsPanel()
	if m.runsPanel == nil {
		t.Fatalf("panel nil, runs=%d live=%d", len(m.runs), len(m.liveRuns))
	}
	m.runsPanel.hover = hitRunsRow + "0"
	out := m.View().Content
	var line string
	for _, l := range strings.Split(out, "\n") {
		if strings.Contains(stripANSI(l), "run-alpha") { // underline interleaves escapes between letters
			line = l
		}
	}
	if line == "" {
		t.Fatal("run row not rendered")
	}
	// Hover follows the app-wide pattern: an underline param (4) inside a
	// composed segment style on PLAIN content — never a second style.Render
	// wrapping the already-styled row (the nested-ANSI bug this pins).
	if !hasUnderline(line) {
		t.Fatalf("hovered run row must underline:\n%q", line)
	}
	if bg := backgroundSGR(line); len(bg) != 0 {
		t.Fatalf("hover must stay foreground-only (§7): %v", bg)
	}
}

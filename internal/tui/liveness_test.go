package tui

import (
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"parrier/internal/report"
)

// A zombie run renders with the ⊘ glyph and the word stale, sorts BELOW the
// finished runs regardless of mtime, and stays replay-able like a terminal
// one (enter opens the replay).
func TestRunsPanelZombieRowOrderAndReplay(t *testing.T) {
	root := t.TempDir()
	now := time.Now()
	// newer zombie, older finished run: mtime alone would put the zombie on
	// top — the partition must not let it.
	writeRunFixture(t, root, "zombie-run", `{"status":"running","llm_usage":{"cost":0.1}}`, now)
	writeRunFixture(t, root, "done-run", `{"status":"completed","llm_usage":{"cost":0.5}}`, now.Add(-time.Hour))
	writeRunFinishedEvents(t, root, "done-run")

	m := newModel(root)
	m.Update(tea.WindowSizeMsg{Width: 140, Height: 40})
	m.openRunsPanel() // open refreshes the sweep + annotation

	if m.runs[0].Name != "done-run" || m.runs[1].Name != "zombie-run" {
		t.Fatalf("order = [%s %s], want done-run before zombie-run", m.runs[0].Name, m.runs[1].Name)
	}
	if m.runs[1].state != report.Zombie || m.runs[0].state != report.Terminal {
		t.Fatalf("states = [%v %v], want [Terminal Zombie]", m.runs[0].state, m.runs[1].state)
	}
	out := stripANSI(m.View().Content)
	if !strings.Contains(out, "done-run") || !strings.Contains(out, "✓") {
		t.Fatalf("panel missing the finished row:\n%s", out)
	}
	// The zombie row is what the delegate draws for it (the 2-item panel
	// pages it onto the next page): ⊘ glyph, the word stale, still pickable.
	zRow := stripANSI(m.runsPanel.row(runItem{info: m.runs[1]}, false, false))
	if !strings.Contains(zRow, "⊘ zombie-run") {
		t.Fatalf("zombie row = %q, want the ⊘ glyph", zRow)
	}

	// Replay-able: selecting the zombie row and pressing enter opens the
	// replay, exactly like a terminal run.
	m.runsPanel.sel = 1
	m.runsPanel.activate()
	if m.runsPanel.picked != 1 {
		t.Fatalf("picked = %d, want the zombie row", m.runsPanel.picked)
	}
}

// A Live row silent for longer than the idle window appends the display-only
// idle hint; it never changes the state (still Live, still no stale word).
func TestRunsPanelIdleSuffix(t *testing.T) {
	th := newTheme(true)
	d := newRunsPanel(nil, nil, th)
	row := stripANSI(d.row(runItem{info: runInfo{
		Name: "quiet-run", Status: "running", state: report.Live, idle: 5 * time.Minute,
	}}, false, false))
	if !strings.Contains(row, "quiet-run") || !strings.Contains(row, "idle 5m") {
		t.Fatalf("live row = %q, want the idle suffix", row)
	}
	if strings.Contains(row, "stale") {
		t.Fatalf("a live row must never render as stale: %q", row)
	}

	// Fresh live row: no idle hint.
	row = stripANSI(d.row(runItem{info: runInfo{Name: "busy-run", Status: "running", state: report.Live}}, false, false))
	if strings.Contains(row, "idle") {
		t.Fatalf("row = %q, want no idle hint while fresh", row)
	}
}

// The pill's live count comes from the sweep map, not the in-memory screen
// list: a foreign engine (spawned by an earlier TUI instance, no screen
// here) still counts.
func TestRunsPillCountsSweepNotScreens(t *testing.T) {
	m := newModel(t.TempDir())
	m.Update(tea.WindowSizeMsg{Width: 140, Height: 40})
	writeRunFixture(t, m.runsRoot, "foreign", `{"status":"running"}`, time.Now())
	m.runs = readRecentRuns(m.runsRoot, recentRunsLimit)
	m.runsLive = map[string]report.LiveState{"foreign": report.Live}

	out := stripANSI(m.render())
	if !strings.Contains(out, "1 running") {
		t.Fatalf("pill = %q, want the sweep's parallel run (foreign engine)", out)
	}
	if len(m.liveRuns) != 0 {
		t.Fatalf("precondition: no screens tracked this session")
	}
}

// annotateLiveness is a no-op without a sweep (unreadable root): rows render
// exactly as the manifest read them.
func TestAnnotateLivenessNilMapNoop(t *testing.T) {
	runs := []runInfo{{Name: "a", Status: "completed"}, {Name: "b", Status: "running"}}
	annotateLiveness(runs, nil)
	if runs[0].state != report.Terminal || runs[0].idle != 0 || runs[1].state != report.Terminal {
		t.Fatalf("nil sweep mutated rows: %+v", runs)
	}
}

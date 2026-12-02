package tui

import (
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
)

// Enter on a history row opens THAT run even when the liveness sweep rebuilt
// m.runs while the panel was open. The pick must carry the directory, not an
// index into a list that has since changed.
func TestRunsPanelEnterOpensSelectedRunAfterSweep(t *testing.T) {
	m := welcomeFixture(t, 100, 40)
	now := time.Now()
	writeRunFixture(t, m.runsRoot, "run-old", `{"status":"completed"}`, now.Add(-2*time.Hour))
	writeRunFixture(t, m.runsRoot, "run-new", `{"status":"completed"}`, now.Add(-time.Hour))
	m.refreshRuns()
	m.openRunsPanel()
	m.runsPanel.setTab(runsTabHistory)
	sel, ok := m.runsPanel.selected()
	if !ok {
		t.Fatal("no history row selected")
	}
	want := sel.info.Dir

	// A newer run appears while the panel is open: the sweep shifts every index.
	writeRunFixture(t, m.runsRoot, "run-newest", `{"status":"completed"}`, now)
	m.refreshRuns()

	m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	if m.running == nil {
		t.Fatalf("enter did not open a run (runs=%d)", len(m.runs))
	}
	if m.running.runDir != want {
		t.Fatalf("opened %s, want the selected %s", m.running.runDir, want)
	}
}

// Enter on a running row switches to that run's live screen (the click path
// already did; the key path used to drop the switch).
func TestRunsPanelEnterSwitchesLiveScreen(t *testing.T) {
	m := welcomeFixture(t, 100, 40)
	a := newReplayScreen(t.TempDir(), m.theme, 100, 40)
	m.liveRuns = []*runScreen{a}
	m.openRunsPanel()
	m.runsPanel.setTab(runsTabRunning)
	m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	if m.running != a {
		t.Fatalf("enter on a live row did not switch to its screen (running=%v)", m.running != nil)
	}
}

package tui

import (
	"fmt"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"parrier/internal/events"
	"parrier/internal/report"
)

func histPanel(t *testing.T, n int) (*runsPanel, []runInfo) {
	t.Helper()
	root := t.TempDir()
	for i := 0; i < n; i++ {
		writeRunFixture(t, root, fmt.Sprintf("run-%02d", i),
			fmt.Sprintf(`{"status":"completed","targets_info":[{"original":"https://t%02d.example"}],"llm_usage":{"cost":0.5}}`, i),
			time.Now().Add(-time.Duration(i)*time.Minute))
	}
	runs := readRecentRuns(root, 100)
	return newRunsPanel(nil, runs, newTheme(true)), runs
}

func drawText(p *runsPanel) string {
	b, _ := p.draw()
	return stripANSI(b)
}

func TestRunsPanelOpensOnTab(t *testing.T) {
	p, runs := histPanel(t, 2)
	if p.tab != runsTabHistory {
		t.Fatal("nothing live: must open on history")
	}
	runs[0].state = report.Live
	p = newRunsPanel(nil, runs, newTheme(true))
	if p.tab != runsTabRunning || len(p.running) != 1 || len(p.history) != 1 {
		t.Fatalf("tab=%d running=%d history=%d, want running 1/1", p.tab, len(p.running), len(p.history))
	}
	if out := drawText(p); !strings.Contains(out, "running 1") || !strings.Contains(out, "history 1") {
		t.Fatalf("tab labels lack counts:\n%s", out)
	}
}

func TestRunsPanelTabSwitching(t *testing.T) {
	_, runs := histPanel(t, 2)
	runs[0].state = report.Live
	p := newRunsPanel(nil, runs, newTheme(true))
	p.update(rkey("tab"))
	if p.tab != runsTabHistory {
		t.Fatal("tab did not move to history")
	}
	p.update(rkey("left"))
	if p.tab != runsTabRunning {
		t.Fatal("left did not move back to running")
	}
	_, hits := p.draw()
	found := false
	for _, h := range hits {
		found = found || h.id == hitRunsTab+"1"
	}
	if !found {
		t.Fatal("no history tab rect")
	}
	p.click(hitRunsTab + "1")
	if p.tab != runsTabHistory {
		t.Fatal("clicking the history tab did not switch")
	}
}

func TestRunsPanelFilterAndEsc(t *testing.T) {
	p, _ := histPanel(t, 5)
	for _, k := range []string{"t", "0", "3"} {
		p.update(rkey(k))
	}
	if got := p.items(); len(got) != 1 || got[0].name() != "run-03" {
		t.Fatalf("filter t03 -> %d items, want run-03 only (target match)", len(got))
	}
	p.update(rkey("backspace"))
	if p.filter != "t0" {
		t.Fatalf("filter = %q after backspace", p.filter)
	}
	p.update(rkey("esc"))
	if p.closed || p.filter != "" {
		t.Fatalf("first esc must clear the filter only (closed=%v filter=%q)", p.closed, p.filter)
	}
	p.update(rkey("esc"))
	if !p.closed {
		t.Fatal("second esc must close")
	}
	p, _ = histPanel(t, 2)
	p.update(rkey("z"))
	if out := drawText(p); !strings.Contains(out, "no match") {
		t.Fatalf("missing the no-match state:\n%s", out)
	}
}

// e/d are commands only on an empty filter (history tab); once typing started
// they are filter text.
func TestRunsPanelLettersOnlyWithEmptyFilter(t *testing.T) {
	p, runs := histPanel(t, 3)
	opened := ""
	p.openDir = func(d string) error { opened = d; return nil }
	p.update(rkey("r")) // typing: filter = "r"
	p.update(rkey("e"))
	p.update(rkey("d"))
	if p.filter != "red" || p.extendIdx >= 0 || opened != "" || p.closed {
		t.Fatalf("filter=%q extend=%d opened=%q closed=%v: letters must feed the filter", p.filter, p.extendIdx, opened, p.closed)
	}
	p.setFilter("")
	p.update(rkey("d"))
	if opened != runs[0].Dir {
		t.Fatalf("d opened %q, want %q", opened, runs[0].Dir)
	}
	p.update(rkey("e"))
	if p.extendIdx != 0 || !p.closed {
		t.Fatalf("e did not arm the extension (idx=%d closed=%v)", p.extendIdx, p.closed)
	}
	// on the running tab they are plain filter text
	runs[0].state = report.Live
	p = newRunsPanel(nil, runs, newTheme(true))
	p.update(rkey("e"))
	if p.filter != "e" || p.extendIdx >= 0 {
		t.Fatalf("e on the running tab must be filter text (filter=%q)", p.filter)
	}
}

func TestRunsPanelEnterRunningSwitchesHistoryReplays(t *testing.T) {
	r := runningFixture(t, 100, 30, events.NewRunStarted("run-live", "example.com", "m", "high", 0))
	_, runs := histPanel(t, 2)
	p := newRunsPanel([]*runScreen{r}, runs, newTheme(true))
	p.update(rkey("enter"))
	if p.switchTo != r || !p.closed {
		t.Fatal("enter on running must switch to the live screen")
	}
	p = newRunsPanel([]*runScreen{r}, runs, newTheme(true))
	p.update(rkey("tab"))
	p.update(rkey("down"))
	p.update(rkey("enter"))
	if p.picked != 1 || p.switchTo != nil {
		t.Fatalf("enter on history picked %d, want replay of row 1", p.picked)
	}
}

func TestRunsPanelFitsAndOverflows(t *testing.T) {
	p, _ := histPanel(t, runsPanelRows+5)
	p.setWidth(44)
	box, hits := p.draw()
	if out := stripANSI(box); !strings.Contains(out, "↓ 5 more") {
		t.Fatalf("missing overflow marker:\n%s", out)
	}
	if len(hits) != runsPanelRows+2 { // two tabs + the visible rows
		t.Fatalf("hits = %d, want %d", len(hits), runsPanelRows+2)
	}
	for _, l := range strings.Split(box, "\n") {
		if w := lipgloss.Width(l); w > p.width {
			t.Fatalf("line wider than the panel (%d > %d): %q", w, p.width, stripANSI(l))
		}
	}
	for i := 0; i < 12; i++ {
		p.update(rkey("down"))
	}
	if out := drawText(p); !strings.Contains(out, "↓ 2 more") {
		t.Fatalf("window did not scroll:\n%s", out)
	}
}

func TestRunsPanelWheelAndClickSelect(t *testing.T) {
	p, _ := histPanel(t, 4)
	p.wheel(wheelStep)
	if p.sel != 3 {
		t.Fatalf("wheel down: sel=%d", p.sel)
	}
	p.wheel(-wheelStep)
	if p.sel != 0 {
		t.Fatalf("wheel up: sel=%d", p.sel)
	}
	p.click(hitRunsRow + "2")
	if p.sel != 2 || p.picked >= 0 {
		t.Fatalf("first click must only select (sel=%d picked=%d)", p.sel, p.picked)
	}
	p.click(hitRunsRow + "2")
	if p.picked != 2 {
		t.Fatalf("second click must activate (picked=%d)", p.picked)
	}
}

// rkey extends teaKey with the navigation keys the runs panel reads.
func rkey(s string) tea.KeyPressMsg {
	switch s {
	case "left":
		return tea.KeyPressMsg{Code: tea.KeyLeft}
	case "down":
		return tea.KeyPressMsg{Code: tea.KeyDown}
	case "backspace":
		return tea.KeyPressMsg{Code: tea.KeyBackspace}
	}
	return teaKey(s)
}

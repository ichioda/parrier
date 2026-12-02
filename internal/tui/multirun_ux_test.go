package tui

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
)

// A live run never blocks starting another: /new detaches to the welcome,
// ctrl+r detaches straight into the runs panel, and the run stays tracked.
func TestLiveRunNewAndSwitchKeepTheRun(t *testing.T) {
	m := welcomeFixture(t, 100, 40)
	writeRunFixture(t, m.runsRoot, "run-alpha", `{"status":"running"}`, time.Now())
	a := newReplayScreen(filepath.Join(m.runsRoot, "run-alpha"), m.theme, 100, 40)
	a.replay = false // a live screen, not a read-only replay
	m.liveRuns = []*runScreen{a}

	m.running = a
	a.runSlash(slashCmd{name: "new"})
	m.Update(tickMsg{})
	if m.running != nil || len(m.liveRuns) != 1 {
		t.Fatalf("/new on a live run: running=%v tracked=%d, want welcome with the run kept", m.running, len(m.liveRuns))
	}
	if !strings.Contains(m.feedback, "keeps running") {
		t.Fatalf("feedback = %q, want the run named as still running", m.feedback)
	}

	m.running = a
	m.Update(tea.KeyPressMsg{Code: 'r', Mod: tea.ModCtrl})
	if m.running != nil || m.runsPanel == nil {
		t.Fatal("ctrl+r on a run must open the runs panel over the welcome")
	}
}

// On a finished run, e puts /extend in the box; typing an instruction full of
// the single-key letters (q, n, v) stays text; the instruction is the args,
// never the command itself.
func TestFinishedExtendFlow(t *testing.T) {
	r := finishedScreen(t)
	r.Update(teaKey("e"))
	if got := r.ta.Value(); got != "/extend " {
		t.Fatalf("e on the finished card: box = %q, want /extend", got)
	}
	r.ta.SetValue("/extend query the api ")
	for _, k := range []string{"q", "n", "v"} {
		if cmd := r.Update(teaKey(k)); cmd != nil && isQuit(cmd) {
			t.Fatalf("%q while typing quit the console", k)
		}
	}
	if r.quitScreen {
		t.Fatal("typing n in a draft left the finished screen")
	}
	r.ta.SetValue("/extend query the api")
	r.Update(teaKey("enter"))
	if r.extendInstruction != "query the api" || !r.quitScreen {
		t.Fatalf("instruction = %q quit=%v, want the args only", r.extendInstruction, r.quitScreen)
	}
}

// /extend on the welcome opens the runs panel on the history tab, where e
// arms the extension.
func TestWelcomeExtendOpensHistory(t *testing.T) {
	m := welcomeFixture(t, 100, 40)
	writeRunFixture(t, m.runsRoot, "run-old", `{"status":"completed"}`, time.Now())
	m.runSlash(slashCmd{name: "extend"})
	if m.runsPanel == nil || m.runsPanel.tab != runsTabHistory || !strings.Contains(m.runsPanel.note, "extend") {
		t.Fatal("/extend must open past runs with the e hint")
	}
}

func isQuit(cmd tea.Cmd) bool {
	_, ok := cmd().(tea.QuitMsg)
	return ok
}

package tui

import (
	"errors"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
)

// doneModel is a home screen with a target, ready to show the box.
func doneModel(t *testing.T, width int) *model {
	t.Helper()
	t.Setenv("PARRIER_MODEL", "test/model")
	m := newModel(t.TempDir())
	m.Update(tea.WindowSizeMsg{Width: width, Height: 40})
	m.setTargetField("ctf.local:8080")
	return m
}

// borderLines is the box's top and bottom border as plain text.
func borderLines(m *model) (top, bottom string) {
	lines := strings.Split(stripANSI(m.promptPart().text), "\n")
	return lines[0], lines[len(lines)-1]
}

func TestStopWhenDoneBorderStates(t *testing.T) {
	for _, w := range []int{120, 80, 50, 36, 30} {
		m := doneModel(t, w)
		check := func(name, want string) {
			t.Helper()
			top, bottom := borderLines(m)
			if !strings.Contains(bottom, want) || !strings.HasPrefix(bottom, "└─ ") || !strings.HasSuffix(bottom, "┘") {
				t.Fatalf("w=%d %s: bottom = %q, want it to contain %q", w, name, bottom, want)
			}
			if lipgloss.Width(bottom) != lipgloss.Width(top) || lipgloss.Width(bottom) != m.contentW {
				t.Fatalf("w=%d %s: bottom width %d, top %d, box %d", w, name, lipgloss.Width(bottom), lipgloss.Width(top), m.contentW)
			}
		}
		check("off", "[ ] stop when done")
		m.ta.SetValue("find SQL injection")
		m.setStopWhenDone(true)
		check("on", "[x] stop when done")
		if _, b := borderLines(m); strings.Contains(b, "write a task") {
			t.Fatalf("w=%d: hint shown with a task: %q", w, b)
		}
		m.ta.SetValue("")
		check("on, no task", "[x] stop when done")
		if w >= 80 {
			check("hint", "[x] stop when done · write a task above")
		}
	}
}

func TestStopWhenDoneClickToggles(t *testing.T) {
	m := doneModel(t, 100)
	m.ta.SetValue("focus on the upload endpoint")
	m.render()
	r, ok := m.hits.find(hitWelcomeStrip + "stopdone")
	if !ok {
		t.Fatal("no toggle rect")
	}
	// The rect sits on the drawn cells.
	row := []rune(strings.Split(stripANSI(m.render()), "\n")[r.y])
	if got := string(row[r.x : r.x+r.w]); got != "[ ] stop when done" {
		t.Fatalf("rect covers %q", got)
	}
	m.Update(clickAt(r.x, r.y))
	if !m.stopWhenDone || !strings.HasPrefix(m.feedback, "stop when done · the run ends when parrier accomplishes the task") {
		t.Fatalf("on: %v %q", m.stopWhenDone, m.feedback)
	}
	m.render()
	r, _ = m.hits.find(hitWelcomeStrip + "stopdone")
	m.Update(clickAt(r.x+r.w-1, r.y))
	if m.stopWhenDone || m.feedback != "stop when done off · full scan" {
		t.Fatalf("off: %v %q", m.stopWhenDone, m.feedback)
	}
	if m.ta.Value() != "focus on the upload endpoint" || m.ask != nil {
		t.Fatalf("toggle touched the draft or opened an ask: %q %v", m.ta.Value(), m.ask)
	}
}

func TestStopWhenDoneHoverUnderlinesOnly(t *testing.T) {
	m := doneModel(t, 100)
	_, plain := borderLines(m)
	before := m.promptPart().text
	m.hoverID = hitWelcomeStrip + "stopdone"
	if m.promptPart().text == before {
		t.Fatal("hover must restyle the toggle")
	}
	if _, hot := borderLines(m); hot != plain {
		t.Fatalf("hover changed the text: %q vs %q", hot, plain)
	}
}

func TestStopWhenDoneSlash(t *testing.T) {
	m := newModel(t.TempDir())
	run := func(args string) { m.runSlash(slashCmd{name: "stop-when-done", args: args}) }
	run("")
	if !m.stopWhenDone || !strings.HasPrefix(m.feedback, "stop when done · ") {
		t.Fatalf("bare toggle on: %v %q", m.stopWhenDone, m.feedback)
	}
	run("")
	if m.stopWhenDone || m.feedback != "stop when done off · full scan" {
		t.Fatalf("bare toggle off: %v %q", m.stopWhenDone, m.feedback)
	}
	run("on")
	run("on")
	if !m.stopWhenDone {
		t.Fatal("on is not idempotent")
	}
	run("off")
	if m.stopWhenDone {
		t.Fatal("off failed")
	}
	run("maybe")
	if m.stopWhenDone || !feedbackIsError(m.feedback) {
		t.Fatalf("usage: %v %q", m.stopWhenDone, m.feedback)
	}
	if feedbackIsError("stop when done · the run ends when parrier accomplishes the task") ||
		feedbackIsError("stop when done ignored · no task") {
		t.Fatal("stop-when-done notes must not read as errors")
	}
	// /objective is gone: it no longer changes anything.
	m.runSlash(slashCmd{name: "objective", args: "FLAG{x}"})
	if m.stopWhenDone {
		t.Fatal("/objective changed state")
	}
}

func TestStopWhenDoneRunConfigAndTags(t *testing.T) {
	m := doneModel(t, 100)
	m.profiles, m.selID = roleTestProfiles(), "lead"
	cfgFor := func(task string) RunConfig {
		t.Helper()
		cfg, err := m.runConfig(m.resolved(), task)
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	if cfgFor("find sqli").StopWhenDone || strings.Contains(m.launchTags(), "stop when done") {
		t.Fatal("off must not set the flag or tag")
	}
	m.setStopWhenDone(true)
	if !cfgFor("find sqli").StopWhenDone || !strings.Contains(m.launchTags(), " · stop when done") {
		t.Fatalf("on: tags %q", m.launchTags())
	}
	if cfgFor("   ").StopWhenDone {
		t.Fatal("an empty task must not stop on done")
	}
}

func TestStopWhenDoneEnvOnlyWhenOnWithTask(t *testing.T) {
	has := func(cfg RunConfig) bool {
		for _, e := range (&Supervisor{cfg: cfg}).env() {
			if e == "PARRIER_STOP_WHEN_DONE=1" {
				return true
			}
		}
		return false
	}
	if has(RunConfig{Instruction: "x"}) || has(RunConfig{StopWhenDone: true}) || has(RunConfig{StopWhenDone: true, Instruction: " "}) {
		t.Fatal("env set when it must not be")
	}
	if !has(RunConfig{StopWhenDone: true, Instruction: "x"}) {
		t.Fatal("env missing with the flag on and a task")
	}
}

// It is a preference like run mode: it survives a launch, and a launch with no
// task goes ahead as a full scan and says the toggle was ignored.
func TestStopWhenDonePersistsAcrossLaunches(t *testing.T) {
	m := doneModel(t, 100)
	var cfgs []RunConfig
	spawn := func(cfg RunConfig) (*Supervisor, error) {
		cfgs = append(cfgs, cfg)
		return &Supervisor{cfg: cfg}, nil
	}
	m.spawn = spawn
	m.setStopWhenDone(true)
	m.ta.SetValue("find sqli")
	m.Update(keyPress(tea.KeyEnter))
	if m.running == nil || len(cfgs) != 1 || !cfgs[0].StopWhenDone {
		t.Fatalf("launch 1: running=%v cfgs=%+v feedback=%q", m.running != nil, cfgs, m.feedback)
	}
	if !m.stopWhenDone {
		t.Fatal("toggle cleared by a launch")
	}

	// Empty task: still launches, flag dropped, the operator is told.
	m = doneModel(t, 100)
	m.spawn = spawn
	m.setStopWhenDone(true)
	m.Update(keyPress(tea.KeyEnter))
	if m.running == nil || cfgs[len(cfgs)-1].StopWhenDone {
		t.Fatalf("empty task: running=%v cfg=%+v", m.running != nil, cfgs[len(cfgs)-1])
	}
	if !strings.Contains(m.feedback, "stop when done ignored · no task") || feedbackIsError(m.feedback) {
		t.Fatalf("feedback = %q", m.feedback)
	}
	if !m.stopWhenDone {
		t.Fatal("toggle cleared by an ignored launch")
	}

	// A failed launch keeps everything for the retry.
	m = doneModel(t, 100)
	m.spawn = func(RunConfig) (*Supervisor, error) { return nil, errors.New("boom") }
	m.setStopWhenDone(true)
	m.ta.SetValue("go")
	m.Update(keyPress(tea.KeyEnter))
	if m.running != nil || !m.stopWhenDone || !strings.Contains(m.feedback, "stop when done") {
		t.Fatalf("failed launch: running=%v on=%v feedback=%q", m.running != nil, m.stopWhenDone, m.feedback)
	}
}

func TestStopWhenDonePaletteAndKeymap(t *testing.T) {
	const desc = "end the run when the task is accomplished"
	found := false
	for _, c := range paletteCommands {
		if c.name == "objective" {
			t.Fatal("palette still lists /objective")
		}
		if c.name == "stop-when-done" {
			found = c.desc == desc && !c.arg
		}
	}
	if !found {
		t.Fatal("palette lacks /stop-when-done")
	}
	found = false
	for _, g := range keymapGroups {
		for _, r := range g.rows {
			if r.keys == "/objective" {
				t.Fatal("keymap still lists /objective")
			}
			if r.keys == "/stop-when-done" && r.what == desc {
				found = true
			}
		}
	}
	if !found {
		t.Fatal("keymap lacks /stop-when-done")
	}
}

package tui

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
)

// TestRunModeDefaultsToFullAuto: the welcome screen's run-mode row is a
// per-launch HITL choice, and full auto is the default. Interactive is opt-in
// and sets PARRIER_INTERACTIVE=1; full auto sets 0 and forces the auto approval
// policy, overriding a stray host value.
func TestRunModeDefaultsToFullAuto(t *testing.T) {
	t.Setenv("PARRIER_INTERACTIVE", "1") // host env must not win
	t.Setenv("PARRIER_MODEL", "fake/model")
	m := newModel(t.TempDir())
	if !m.autoRun {
		t.Fatal("new runs must default to full auto")
	}
	if out := stripANSI(m.render()); !strings.Contains(out, "full auto") {
		t.Fatalf("settings list must show the full-auto default:\n%s", out)
	}
	if cfg, err := m.runConfig(TargetResult{Target: "example.com", Found: true}, ""); err != nil || !cfg.Auto {
		t.Fatalf("runConfig Auto=%v err=%v, want true", cfg.Auto, err)
	}
	env := strings.Join((&Supervisor{cfg: RunConfig{Auto: true}}).env(), "\n")
	if !strings.Contains(env, "PARRIER_INTERACTIVE=0") {
		t.Fatalf("auto env missing PARRIER_INTERACTIVE=0:\n%s", env)
	}
	if strings.Contains(env, "PARRIER_INTERACTIVE=1") {
		t.Fatalf("auto env kept the host interactive value:\n%s", env)
	}
	if !strings.Contains(env, `PARRIER_APPROVAL_POLICY={"mode":"auto"}`) {
		t.Fatalf("auto env missing forced approval policy:\n%s", env)
	}

	m.runSlash(slashCmd{name: "runmode"})
	if m.autoRun {
		t.Fatal("/runmode did not switch to interactive")
	}
	if out := stripANSI(m.render()); !strings.Contains(out, "interactive") {
		t.Fatalf("settings list must show interactive after the toggle:\n%s", out)
	}
	if cfg, err := m.runConfig(TargetResult{Target: "example.com", Found: true}, ""); err != nil || cfg.Auto {
		t.Fatalf("runConfig Auto=%v err=%v, want false", cfg.Auto, err)
	}
	env = strings.Join((&Supervisor{cfg: RunConfig{Auto: false}}).env(), "\n")
	if !strings.Contains(env, "PARRIER_INTERACTIVE=1") {
		t.Fatalf("interactive env missing PARRIER_INTERACTIVE=1:\n%s", env)
	}
	m.runSlash(slashCmd{name: "runmode", args: "auto"})
	if !m.autoRun {
		t.Fatal("/runmode auto did not switch back")
	}
}

func TestRenderHeaderOmitsFullAutoBadge(t *testing.T) {
	out := stripANSI(strings.Join(renderHeader(Snapshot{}, newTheme(true), renderOpts{Width: 120, Auto: true}), ""))
	if strings.Contains(out, "full auto") {
		t.Fatalf("header must omit noisy full auto badge:\n%s", out)
	}
}

// TestRunModeSegmentsShowBothStatesTextually: the settings row names the
// active mode and what it means, so the state reads without relying on color.
func TestRunModeSegmentsShowBothStatesTextually(t *testing.T) {
	m := welcomeFixture(t, 100, 40)
	if out := stripANSI(m.render()); !strings.Contains(out, "full auto") {
		t.Fatalf("auto row must name full auto:\n%s", out)
	}
	m.toggleRunMode()
	if out := stripANSI(m.render()); !strings.Contains(out, "interactive") {
		t.Fatalf("interactive row must name interactive:\n%s", out)
	}
}

// TestRunModeToggleByClickAndKeyboard: the settings row's hit target and the
// ctrl+l chord both flip autoRun and leave a one-sentence feedback line naming
// the new mode, same as /runmode.
func TestRunModeToggleByClickAndKeyboard(t *testing.T) {
	m := welcomeFixture(t, 100, 40)
	if !m.autoRun {
		t.Fatal("default must be full auto")
	}
	r, ok := m.hits.find(hitWelcomeStrip + "runmode")
	if !ok {
		t.Fatal("no run-mode row hit target")
	}
	m.Update(clickAt(r.x+1, r.y))
	if m.autoRun {
		t.Fatal("clicking the run-mode row did not switch to interactive")
	}
	if !strings.Contains(m.feedback, "run mode") || !strings.Contains(m.feedback, "interactive") {
		t.Fatalf("feedback = %q, want a short sentence naming interactive", m.feedback)
	}

	m.Update(teaKey("ctrl+l"))
	if !m.autoRun {
		t.Fatal("ctrl+l did not switch back to full auto")
	}
	if !strings.Contains(m.feedback, "run mode") || !strings.Contains(m.feedback, "full auto") {
		t.Fatalf("feedback = %q, want a short sentence naming full auto", m.feedback)
	}
}

// TestRunModeNarrowWidthDoesNotWrapControl: a narrow terminal must still show
// the control on one row, never wrapped, and never overflow the frame.
func TestRunModeNarrowWidthDoesNotWrapControl(t *testing.T) {
	m := newModel(t.TempDir())
	m.Update(tea.WindowSizeMsg{Width: 40, Height: 24})
	out := stripANSI(m.render())
	for i, l := range strings.Split(out, "\n") {
		if w := len([]rune(l)); w > 40 {
			t.Fatalf("row %d is %d cells wide at width 40:\n%s", i, w, out)
		}
	}
	if !strings.Contains(out, "settings ›") {
		t.Fatalf("settings link missing at narrow width:\n%s", out)
	}
}

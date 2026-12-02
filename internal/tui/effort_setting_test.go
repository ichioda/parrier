package tui

import (
	"path/filepath"
	"strings"
	"testing"
)

// /effort cycles or sets the reasoning effort, persists it, survives a model
// panel save, shows on the welcome list, and always reaches the run explicitly.
func TestEffortSettingPersistsAndReachesTheRun(t *testing.T) {
	path := filepath.Join(t.TempDir(), "providers.json")
	t.Setenv("PARRIER_PROVIDERS_PATH", path)
	t.Setenv("PARRIER_REASONING_EFFORT", "max") // a stray host value must not win
	m := newModel(t.TempDir())
	m.profiles, m.selID = roleTestProfiles(), "lead"
	if out := stripANSI(m.render()); strings.Contains(out, "effort ") {
		t.Fatalf("the default (auto) effort must not appear on home:\n%s", out)
	}
	envOf := func() string {
		cfg, err := m.runConfig(TargetResult{Target: "example.com", Mode: ModeWeb}, "")
		if err != nil {
			t.Fatal(err)
		}
		last := ""
		for _, kv := range NewSupervisor(cfg).env() {
			if v, ok := strings.CutPrefix(kv, "PARRIER_REASONING_EFFORT="); ok {
				last = v
			}
		}
		return last
	}
	if got := envOf(); got != "auto" {
		t.Fatalf("auto must be sent explicitly, got %q", got)
	}

	m.runSlash(slashCmd{name: "effort"}) // auto -> none
	if m.eng.ReasoningEffort != "none" {
		t.Fatalf("cycle from auto = %q, want none", m.eng.ReasoningEffort)
	}
	m.runSlash(slashCmd{name: "effort", args: "high"})
	m.openPanel()
	m.panel.persist() // a model-panel save must keep it
	m.closePanel()
	if m.eng.ReasoningEffort != "high" || envOf() != "high" {
		t.Fatalf("effort=%q env=%q, want high", m.eng.ReasoningEffort, envOf())
	}
	if newModel(t.TempDir()).eng.ReasoningEffort != "high" {
		t.Fatal("effort did not survive a restart")
	}
	m.runSlash(slashCmd{name: "effort", args: "turbo"})
	if m.eng.ReasoningEffort != "high" || !strings.Contains(m.feedback, "usage") {
		t.Fatalf("a bad level must be refused: effort=%q feedback=%q", m.eng.ReasoningEffort, m.feedback)
	}
}

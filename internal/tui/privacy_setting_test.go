package tui

import (
	"path/filepath"
	"strings"
	"testing"
)

// /privacy toggles the gateway, persists it, survives every other save
// (posture, the model panel), and reaches the run as an explicit
// PARRIER_PRIVACY value either way.
func TestPrivacySettingPersistsAndReachesTheRun(t *testing.T) {
	path := filepath.Join(t.TempDir(), "providers.json")
	t.Setenv("PARRIER_PROVIDERS_PATH", path)
	t.Setenv("PARRIER_PRIVACY", "mask") // a stray host value must not win
	m := newModel(t.TempDir())
	m.profiles, m.selID = roleTestProfiles(), "lead"
	if m.privacy {
		t.Fatal("privacy must default to off")
	}
	if out := stripANSI(m.render()); strings.Contains(out, "privacy on") {
		t.Fatalf("privacy off must not appear on home:\n%s", out)
	}

	m.runSlash(slashCmd{name: "privacy"})
	if !m.privacy {
		t.Fatal("/privacy did not turn it on")
	}
	m.cyclePosture() // another setting's save must not reset privacy
	m.openPanel()
	m.panel.persist() // nor may a model-panel save
	m.closePanel()
	if !m.privacy {
		t.Fatal("a posture or model-panel save reset privacy")
	}
	if f, err := (providerStore{path: path}).load(); err != nil || !f.Privacy {
		t.Fatalf("privacy not persisted: %+v err=%v", f, err)
	}
	if !newModel(t.TempDir()).privacy {
		t.Fatal("privacy did not survive a restart")
	}

	envOf := func() string {
		cfg, err := m.runConfig(TargetResult{Target: "example.com", Mode: ModeWeb}, "")
		if err != nil {
			t.Fatal(err)
		}
		env := NewSupervisor(cfg).env()
		last := ""
		for _, kv := range env { // exec uses the last value of a duplicate key
			if v, ok := strings.CutPrefix(kv, "PARRIER_PRIVACY="); ok {
				last = v
			}
		}
		return last
	}
	if got := envOf(); got != "mask" {
		t.Fatalf("on: PARRIER_PRIVACY=%q, want mask", got)
	}
	m.togglePrivacy()
	if got := envOf(); got != "off" {
		t.Fatalf("off: PARRIER_PRIVACY=%q, want off (the host's mask must not leak through)", got)
	}
}

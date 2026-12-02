package tui

import (
	"strings"
	"testing"
)

// TestCoverageProfileTUIControl: the coverage gate is selectable per launch
// from the welcome screen. The child env is always explicit (light included),
// so a stray host PARRIER_COVERAGE_PROFILE cannot gate an otherwise-light run.
func TestCoverageProfileTUIControl(t *testing.T) {
	t.Setenv("PARRIER_COVERAGE_PROFILE", "web-default") // host value must not win
	t.Setenv("PARRIER_MODEL", "fake/model")
	m := newModel(t.TempDir())
	if got := m.coverageName(); got != "light" {
		t.Fatalf("default coverage=%q, want light", got)
	}
	if out := stripANSI(m.render()); strings.Contains(out, "cov ") {
		t.Fatalf("the default (light) coverage must not appear on home:\n%s", out)
	}
	if cfg, err := m.runConfig(TargetResult{Target: "example.com", Found: true}, ""); err != nil || cfg.CoverageProfile != "light" {
		t.Fatalf("runConfig coverage=%q err=%v, want light", cfg.CoverageProfile, err)
	}
	env := strings.Join((&Supervisor{cfg: RunConfig{CoverageProfile: "web-default"}}).env(), "\n")
	if !strings.Contains(env, "PARRIER_COVERAGE_PROFILE=web-default") {
		t.Fatalf("env missing coverage profile:\n%s", env)
	}
	env = strings.Join((&Supervisor{cfg: RunConfig{CoverageProfile: ""}}).env(), "\n")
	if !strings.Contains(env, "PARRIER_COVERAGE_PROFILE=light") {
		t.Fatalf("empty profile must become explicit light:\n%s", env)
	}

	m.runSlash(slashCmd{name: "coverage"})
	if got := m.coverageName(); got != "web-default" {
		t.Fatalf("bare /coverage=%q, want web-default", got)
	}
	m.runSlash(slashCmd{name: "coverage", args: "api-default"})
	if got := m.coverageName(); got != "api-default" {
		t.Fatalf("/coverage api-default=%q, want api-default", got)
	}
	m.clickStrip("coverage")
	if got := m.coverageName(); got != "android" {
		t.Fatalf("click cycle=%q, want android", got)
	}
	m.runSlash(slashCmd{name: "coverage", args: "nonsense"})
	if got := m.coverageName(); got != "android" {
		t.Fatalf("invalid /coverage changed profile to %q", got)
	}
	if !strings.Contains(m.feedback, "use:") {
		t.Fatalf("invalid coverage feedback=%q", m.feedback)
	}
}

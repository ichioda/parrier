package tui

import (
	"testing"

	"parrier/internal/config"
)

func TestPostureCyclePersistsAndRunConfig(t *testing.T) {
	m := &model{
		providersPath: t.TempDir() + "/providers.json",
		profiles:      roleTestProfiles(), selID: "lead", posture: "balanced",
		budget: 0, runsRoot: t.TempDir(),
	}
	if err := m.cyclePosture(); err != nil {
		t.Fatal(err)
	}
	if m.posture != "loud" {
		t.Fatalf("posture=%q, want loud", m.posture)
	}
	loaded, err := (providerStore{path: m.providersPath}).load()
	if err != nil || loaded.Posture != "loud" {
		t.Fatalf("persisted posture=%q err=%v", loaded.Posture, err)
	}
	cfg, err := m.runConfig(TargetResult{Target: "https://example.com"}, "test")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Posture != "loud" {
		t.Fatalf("run posture=%q, want loud", cfg.Posture)
	}
	beforeDepth, beforeModel := m.depthStrip(), m.modelChoice()
	m.cyclePosture() // quiet
	if m.posture != "quiet" {
		t.Fatalf("posture=%q, want quiet", m.posture)
	}
	m.cyclePosture() // balanced
	if m.posture != "balanced" {
		t.Fatalf("posture=%q, want balanced", m.posture)
	}
	if got := m.depthStrip(); got != beforeDepth {
		t.Fatalf("posture changed effort/depth: %q -> %q", beforeDepth, got)
	}
	if got := m.modelChoice(); got != beforeModel {
		t.Fatalf("posture changed the model: %q -> %q", beforeModel, got)
	}
}

func TestPostureConfigDefaultsAndValidation(t *testing.T) {
	settings, err := config.Load(func(string) string { return "" })
	if err != nil || settings.OpsecPosture != "balanced" {
		t.Fatalf("default posture=%q err=%v", settings.OpsecPosture, err)
	}
	settings, err = config.Load(func(key string) string {
		if key == "PARRIER_OPSEC_POSTURE" {
			return "loud"
		}
		return ""
	})
	if err != nil || settings.OpsecPosture != "loud" {
		t.Fatalf("explicit posture=%q err=%v", settings.OpsecPosture, err)
	}
	if _, err := config.Load(func(key string) string {
		if key == "PARRIER_OPSEC_POSTURE" {
			return "reckless"
		}
		return ""
	}); err == nil {
		t.Fatal("invalid posture must be rejected")
	}
}

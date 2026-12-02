package tui

import (
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"github.com/charmbracelet/x/ansi"
)

func TestWelcomeUXNextActionAndRoleSummary(t *testing.T) {
	t.Setenv("PARRIER_MODEL", "")
	m := &model{}
	if got := m.footerText(); !strings.HasPrefix(got, "/model connect a provider") {
		t.Fatalf("no model: footer must lead with /model, got %q", got)
	}
	t.Setenv("PARRIER_MODEL", "x/y")
	if got := m.footerText(); !strings.HasPrefix(got, "paste a target") {
		t.Fatalf("no target: footer must ask for one, got %q", got)
	}
	m.target = "example.com"
	if got := m.footerText(); got != "enter launch · / commands · ? keys" {
		t.Fatalf("ready footer = %q", got)
	}
	assignments := map[string]roleModelAssignment{"recon": {ProviderID: "cheap", Model: "cheap-small"}}
	summary := roleModelSummary(assignments)
	if !strings.Contains(summary, "recon:cheap-small") || !strings.Contains(summary, "5 use lead") {
		t.Fatalf("role summary=%q", summary)
	}
	m.profiles, m.selID, m.roleModels = roleTestProfiles(), "lead", assignments
	choice := m.modelChoice()
	if strings.Contains(choice, "recon:cheap-small") {
		t.Fatalf("welcome is duplicating role configuration: %q", choice)
	}
}

func TestRoleModelsPanelUXTabsAndBreadcrumbs(t *testing.T) {
	path := filepath.Join(t.TempDir(), "providers.json")
	store := providerStore{path: path}
	if err := store.save(providerStoreFile{Selected: "lead", Profiles: roleTestProfiles()}); err != nil {
		t.Fatal(err)
	}
	p := newProvidersPanel(store, newTheme(true))
	p.setWidth(150)
	if dump := stripANSI(p.render()); !strings.Contains(dump, "model") || !strings.Contains(dump, "roles") || !strings.Contains(dump, "sandbox") {
		t.Fatalf("settings tabs are not visible:\n%s", dump)
	}
	p.click(hitSetTab + strconv.Itoa(setRoles))
	if p.stage != stageRoles {
		t.Fatalf("mouse tab click went to %v, want roles", p.stage)
	}
	p.click(hitSetTab + strconv.Itoa(setModel))
	if p.stage != stageProfiles {
		t.Fatalf("mouse provider click went to %v, want providers", p.stage)
	}
	p.handleKey(teaKey("tab"))
	if dump := stripANSI(p.render()); !strings.Contains(dump, agentRoleContracts[0].Function) {
		t.Fatalf("role tab does not explain the selected role:\n%s", dump)
	}
	p.handleRolesKey("down")
	p.handleRolesKey("enter")
	p.cursor = 1
	p.handleRoleProvidersKey("enter")
	dump := stripANSI(p.render())
	// The tab bar already says "agent roles"; the breadcrumb names the rest.
	if !strings.Contains(dump, "recon › Cheap Provider") || !strings.Contains(dump, "enter assign to recon") {
		t.Fatalf("model picker lost the assignment context:\n%s", dump)
	}
	p.handleModelKey(teaKey("esc"), "esc")
	if p.stage != stageRoleProviders {
		t.Fatalf("esc from model picker went to %v, want role providers", p.stage)
	}
	p.handleRoleProvidersKey("esc")
	if p.stage != stageRoles {
		t.Fatalf("esc from providers went to %v, want roles", p.stage)
	}
	p.handleKey(tea.KeyPressMsg{Code: tea.KeyTab, Mod: tea.ModShift})
	if p.stage != stageProfiles {
		t.Fatalf("shift+tab from roles went to %v, want providers", p.stage)
	}
	p.stage = stageRoles
	p.setWidth(48)
	for i, line := range strings.Split(p.render(), "\n") {
		if got := ansi.StringWidth(line); got > 48 {
			t.Fatalf("narrow role panel row %d is %d cells wide: %q", i, got, line)
		}
	}
}

func TestUXCopyEmptyStatesAndAssignmentFeedback(t *testing.T) {
	path := filepath.Join(t.TempDir(), "providers.json")
	store := providerStore{path: path}
	p := newProvidersPanel(store, newTheme(true))
	p.setWidth(150)
	p.stage = stageKey
	if dump := stripANSI(p.render()); !strings.Contains(dump, "saved locally (0600)") {
		t.Fatalf("key storage copy is missing:\n%s", dump)
	}
	p.stage = stageProfiles
	if dump := stripANSI(p.render()); !strings.Contains(dump, "no providers yet") {
		t.Fatalf("empty provider state has no next action:\n%s", dump)
	}
	p.profiles = roleTestProfiles()
	p.roleTarget, p.roleProvider, p.stage = "recon", "cheap", stageModels
	p.chooseModel("cheap-small")
	if !strings.Contains(p.errText, "recon · Cheap Provider · cheap-small") {
		t.Fatalf("assignment feedback=%q", p.errText)
	}
	p.handleRolesKey("i")
	if !strings.Contains(p.errText, "recon now inherits lead") {
		t.Fatalf("inherit feedback=%q", p.errText)
	}
	p.openPriceForm(p.profiles[0])
	if dump := stripANSI(p.render()); !strings.Contains(dump, "USD per 1M tokens") {
		t.Fatalf("pricing units are unclear:\n%s", dump)
	}
}

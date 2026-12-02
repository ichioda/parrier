package tui

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"parrier/internal/config"
	"parrier/internal/events"
)

func roleTestProfiles() []providerProfile {
	return []providerProfile{
		{ID: "lead", Label: "Lead Provider", Protocol: "openai", BaseURL: "https://lead.example", APIKey: "lead-secret", Models: []string{"lead-x"}, DefaultModel: "lead-x", Prices: &providerPrices{InputMtok: 1, CachedInputMtok: 0.1, OutputMtok: 2}},
		{ID: "cheap", Label: "Cheap Provider", Protocol: "anthropic", BaseURL: "https://cheap.example", APIKey: "cheap-secret", Models: []string{"cheap-x", "cheap-small"}, DefaultModel: "cheap-x", Prices: &providerPrices{InputMtok: 0.2, CachedInputMtok: 0.02, OutputMtok: 0.4}},
	}
}

func TestRoleModelsPersistAndResolve(t *testing.T) {
	path := filepath.Join(t.TempDir(), "providers.json")
	store := providerStore{path: path}
	assignments := map[string]roleModelAssignment{
		"recon":    {ProviderID: "cheap", Model: "cheap-small"},
		"reviewer": {ProviderID: "lead", Model: "lead-x"},
	}
	if err := store.save(providerStoreFile{Selected: "lead", Profiles: roleTestProfiles(), RoleModels: assignments}); err != nil {
		t.Fatal(err)
	}
	loaded, err := store.load()
	if err != nil {
		t.Fatal(err)
	}
	if got := loaded.RoleModels["recon"]; got != assignments["recon"] {
		t.Fatalf("assignment=%+v", got)
	}
	t.Setenv("PARRIER_PROVIDERS_PATH", path)
	m := newModel(t.TempDir())
	if got := m.roleModels["recon"]; got != assignments["recon"] {
		t.Fatalf("welcome did not load role assignments: %+v", got)
	}
	resolved, incomplete, err := resolveRoleModels(loaded.RoleModels, loaded.Profiles)
	if err != nil || incomplete {
		t.Fatalf("incomplete=%v err=%v", incomplete, err)
	}
	recon := resolved["recon"]
	if recon.Model != "cheap-small" || recon.APIKey != "cheap-secret" || recon.BaseURL != "https://cheap.example" || recon.Protocol != "anthropic" {
		t.Fatalf("recon connection=%+v", recon)
	}
	if recon.InputMtok != 0.2 || recon.CachedInputMtok != 0.02 || recon.OutputMtok != 0.4 {
		t.Fatalf("recon pricing=%+v", recon)
	}
	if summary := roleModelSummary(assignments); !strings.Contains(summary, "recon:cheap-small") || !strings.Contains(summary, "4 use lead") {
		t.Fatalf("summary=%q", summary)
	}
}

func TestRoleModelsRejectsBrokenReferenceAndMarksIncompletePricing(t *testing.T) {
	profiles := roleTestProfiles()
	profiles[1].Prices = nil
	assignments := map[string]roleModelAssignment{"recon": {ProviderID: "cheap", Model: "cheap-small"}}
	_, incomplete, err := resolveRoleModels(assignments, profiles)
	if err != nil || !incomplete {
		t.Fatalf("incomplete=%v err=%v", incomplete, err)
	}
	assignments["exploit"] = roleModelAssignment{ProviderID: "deleted", Model: "ghost"}
	if _, _, err := resolveRoleModels(assignments, profiles); err == nil || !strings.Contains(err.Error(), "exploit needs") {
		t.Fatalf("deleted provider must block launch: %v", err)
	}
	assignments["exploit"] = roleModelAssignment{ProviderID: "cheap", Model: ""}
	if _, _, err := resolveRoleModels(assignments, profiles); err == nil || !strings.Contains(err.Error(), "exploit needs") {
		t.Fatalf("empty model must block launch: %v", err)
	}
	assignments["exploit"] = roleModelAssignment{ProviderID: "deleted", Model: "ghost"}
	if got := roleAssignmentLabel("exploit", assignments, profiles); got != "needs assignment" {
		t.Fatalf("label=%q", got)
	}
}

func TestRoleModelsPanelAssignsWithoutChangingLead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "providers.json")
	store := providerStore{path: path}
	if err := store.save(providerStoreFile{Selected: "lead", Profiles: roleTestProfiles()}); err != nil {
		t.Fatal(err)
	}
	p := newProvidersPanel(store, newTheme(true))
	p.setWidth(160) // keep full role contracts visible for this assertion
	p.handleKey(teaKey("tab"))
	if p.stage != stageRoles {
		t.Fatalf("stage=%v", p.stage)
	}
	// Every role is listed with what it runs on; the selected role's job is
	// spelled out once under the list instead of as a column on every row.
	for i, contract := range agentRoleContracts {
		p.cursor = i
		dump := p.render()
		if !strings.Contains(dump, contract.ID) || !strings.Contains(dump, contract.Function) {
			t.Fatalf("role contract %q missing from panel:\n%s", contract.ID, dump)
		}
	}
	if dump := stripANSI(p.render()); !strings.Contains(dump, "lead      Lead Provider · lead-x") || !strings.Contains(dump, "same as lead") {
		t.Fatalf("roles must show what each runs on:\n%s", dump)
	}
	p.cursor = 0

	p.handleRolesKey("down") // recon
	p.handleRolesKey("enter")
	p.cursor = 1 // cheap provider
	p.handleRoleProvidersKey("enter")
	p.chooseModel("cheap-small")
	if p.selected != "lead" {
		t.Fatalf("non-lead assignment changed the lead provider to %q", p.selected)
	}
	if got := p.roleModels["recon"]; got.ProviderID != "cheap" || got.Model != "cheap-small" {
		t.Fatalf("recon assignment=%+v", got)
	}
	loaded, err := store.load()
	if err != nil || loaded.RoleModels["recon"].Model != "cheap-small" {
		t.Fatalf("assignment not persisted: %+v err=%v", loaded.RoleModels, err)
	}

	p.handleRolesKey("i")
	if _, ok := p.roleModels["recon"]; ok {
		t.Fatal("inherit did not clear recon")
	}
	// Lead uses the selected provider/default, not a separate override.
	p.cursor = 0
	p.handleRolesKey("enter")
	p.cursor = 1
	p.handleRoleProvidersKey("enter")
	p.chooseModel("cheap-x")
	if p.selected != "cheap" || p.profiles[1].DefaultModel != "cheap-x" {
		t.Fatalf("lead selection=%q profiles=%+v", p.selected, p.profiles)
	}
	m := &model{}
	m.panel = p
	m.closePanel()
	if m.selID != "cheap" || len(m.profiles) != 2 || m.roleModels == nil {
		t.Fatalf("panel state did not return to welcome: %+v", m)
	}
}

func TestRoleModelRailUsesAgentStartModel(t *testing.T) {
	st := NewEventState()
	applyEvents(t, st, 1, events.NewAgentStarted("lead", "lead", "lead-x"))
	applyEvents(t, st, 2, events.NewAgentStarted("recon", "recon", "cheap-small"))
	applyEvents(t, st, 3, events.NewAgentStarted("recon-2", "recon", "cheap-small"))
	snap := st.Snapshot()
	var rows []string
	for _, line := range railLines(snap, newTheme(true), renderOpts{Width: 120}) {
		rows = append(rows, line.text)
	}
	dump := strings.Join(rows, "\n")
	if strings.Count(dump, "cheap-small") < 2 || !strings.Contains(dump, "lead-x") {
		t.Fatalf("actual role models missing from rail:\n%s", dump)
	}
	for _, name := range []string{"recon", "recon-2"} {
		a := findAgent(snap, name)
		if a == nil || a.Role != "recon" || a.Model != "cheap-small" {
			t.Fatalf("agent %s state=%+v", name, a)
		}
	}
}

func TestRoleModelsRunConfigAndSupervisor(t *testing.T) {
	m := &model{
		profiles: roleTestProfiles(), selID: "lead", budget: 5, runsRoot: t.TempDir(),
		roleModels: map[string]roleModelAssignment{"recon": {ProviderID: "cheap", Model: "cheap-small"}},
	}
	cfg, err := m.runConfig(TargetResult{Target: "https://example.com"}, "map the surface")
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.RoleModels["recon"]; got.Model != "cheap-small" || got.Protocol != "anthropic" || got.APIKey != "cheap-secret" {
		t.Fatalf("run role config=%+v", got)
	}
	sup := NewSupervisor(cfg)
	if strings.Contains(strings.Join(sup.args(), " "), "ROLE_MODELS") {
		t.Fatal("role configuration must not land on argv")
	}
	var payload string
	for _, entry := range sup.env() {
		if strings.HasPrefix(entry, "PARRIER_ROLE_MODELS=") {
			payload = strings.TrimPrefix(entry, "PARRIER_ROLE_MODELS=")
		}
	}
	var decoded config.RoleModels
	if err := json.Unmarshal([]byte(payload), &decoded); err != nil {
		t.Fatalf("role payload=%q: %v", payload, err)
	}
	if decoded["recon"].APIKey != "cheap-secret" || decoded["recon"].Model != "cheap-small" {
		t.Fatalf("supervisor role payload=%+v", decoded)
	}
}

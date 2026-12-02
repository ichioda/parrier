package tui

import (
	"os"
	"strconv"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
)

func settingsModel(t *testing.T) *model {
	t.Helper()
	m := panelModel(t)
	t.Setenv("PARRIER_SANDBOX_IMAGE", "")
	press(m, "/")
	m.ta.SetValue("")
	m.openSettingsPanel()
	return m
}

func clickID(t *testing.T, m *model, id string) {
	t.Helper()
	m.render()
	for _, r := range m.hits.rects {
		if r.id == id {
			m.Update(tea.MouseClickMsg{X: r.x, Y: r.y, Button: tea.MouseLeft})
			return
		}
	}
	t.Fatalf("no hit rect %q", id)
}

func typeText(m *model, s string) {
	for _, r := range s {
		m.Update(tea.KeyPressMsg{Code: r, Text: string(r)})
	}
}

func reload(t *testing.T, m *model) providerStoreFile {
	t.Helper()
	f, err := (providerStore{path: m.providersPath}).load()
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// Every settings surface draws the whole tab bar, inside the screen.
func TestSettingsTabsRenderAndFit(t *testing.T) {
	m := settingsModel(t)
	for tab := range settingsTabs {
		m.settingsPanel, m.panel, m.proxyPanel = nil, nil, nil
		m.openSettingsAt(tab)
		box := m.render()
		for _, name := range settingsTabs {
			if !strings.Contains(box, name) {
				t.Fatalf("tab %d: label %q missing:\n%s", tab, name, stripANSI(box))
			}
		}
		for _, ln := range strings.Split(box, "\n") {
			if w := lipgloss.Width(ln); w > m.width {
				t.Fatalf("tab %d: line width %d > screen %d", tab, w, m.width)
			}
		}
	}
}

// One bar, three panels: tab keys and tab clicks cross between the settings
// panel, the model panel and the proxy panel, and esc closes for good.
func TestSettingsTabSwitchKeyAndClick(t *testing.T) {
	m := settingsModel(t)
	p := m.settingsPanel
	if p.tab != setPrivacy {
		t.Fatalf("settings panel opens on %d, want privacy", p.tab)
	}
	m.Update(tea.KeyPressMsg{Code: tea.KeyRight})
	if p.tab != setScope {
		t.Fatalf("right: tab=%d", p.tab)
	}
	m.Update(tea.KeyPressMsg{Code: tea.KeyTab, Mod: tea.ModShift})
	m.Update(tea.KeyPressMsg{Code: tea.KeyTab, Mod: tea.ModShift})
	if m.settingsPanel != nil || m.proxyPanel == nil {
		t.Fatal("shift+tab from privacy must open the proxy tab")
	}
	clickID(t, m, hitSetTab+strconv.Itoa(setModel))
	if m.proxyPanel != nil || m.panel == nil || m.panel.stage != stageProfiles {
		t.Fatal("clicking model on the proxy tab must open the model panel")
	}
	clickID(t, m, hitSetTab+strconv.Itoa(setRoles))
	if m.panel == nil || m.panel.stage != stageRoles {
		t.Fatal("clicking roles must show the role list")
	}
	clickID(t, m, hitSetTab+strconv.Itoa(setLimits))
	if m.panel != nil || m.settingsPanel == nil || m.settingsPanel.tab != setLimits {
		t.Fatal("clicking limits on the model panel must open the settings panel there")
	}
	press(m, "esc")
	if m.settingsPanel != nil || m.panel != nil || m.proxyPanel != nil {
		t.Fatal("esc must close settings, not hop to another tab")
	}
	m.openSettingsPanel()
	clickID(t, m, hitSetTab+strconv.Itoa(setScope))
	if m.settingsPanel.tab != setScope {
		t.Fatalf("click: tab=%d", m.settingsPanel.tab)
	}
}

func TestSettingsPrivacyToggleViaPanelPersists(t *testing.T) {
	m := settingsModel(t)
	m.settingsPanel.setTab(setPrivacy)
	press(m, "enter")
	if !m.privacy || !reload(t, m).Privacy {
		t.Fatalf("privacy not on/persisted: %v", m.privacy)
	}
	m.Update(tea.KeyPressMsg{Code: tea.KeySpace, Text: " "})
	if m.privacy || reload(t, m).Privacy {
		t.Fatal("privacy not toggled off")
	}
}

func TestSettingsValuesPersistSurviveProvidersAndReachEnv(t *testing.T) {
	m := settingsModel(t)
	p := m.settingsPanel
	edit := func(tab, row int, text string) {
		p.setTab(tab)
		p.row = row
		press(m, "enter")
		if !p.editing {
			t.Fatalf("tab %d row %d: not editing", tab, row)
		}
		typeText(m, text)
		press(m, "enter")
		if p.editing || p.errText != "" {
			t.Fatalf("tab %d row %d: edit failed: %q", tab, row, p.errText)
		}
	}
	edit(setScope, 0, "a.com, b.com")
	edit(setScope, 1, "evil.com")
	edit(setLimits, 0, "40")
	edit(setLimits, 1, "3")
	edit(setSandbox, 0, "img:1")

	want := engineSettings{TargetAllow: "a.com,b.com", TargetBans: "evil.com", MaxTurns: 40, MaxAgents: 3, SandboxImage: "img:1"}
	if m.eng != want || reload(t, m).engineSettings != want {
		t.Fatalf("not persisted: model=%+v file=%+v", m.eng, reload(t, m).engineSettings)
	}

	// A /model save must not wipe them.
	press(m, "esc")
	m.openPanel()
	m.panel.persist()
	m.closePanel()
	if reload(t, m).engineSettings != want || m.eng != want {
		t.Fatalf("providers persist wiped settings: %+v", reload(t, m).engineSettings)
	}

	t.Setenv("PARRIER_MODEL", "m")
	cfg, err := m.runConfig(TargetResult{Target: "example.com"}, "")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MaxTurns != 40 {
		t.Fatalf("MaxTurns=%d", cfg.MaxTurns)
	}
	env := strings.Join((&Supervisor{cfg: cfg}).env(), "\n")
	for _, w := range []string{
		"PARRIER_TARGET_ALLOW=a.com,b.com", "PARRIER_TARGET_BANS=evil.com",
		"PARRIER_MAX_CONCURRENT_AGENTS=3", "PARRIER_SANDBOX_IMAGE=img:1",
	} {
		if !strings.Contains(env, w) {
			t.Fatalf("env missing %s", w)
		}
	}
}

func TestSettingsInvalidLimitRejected(t *testing.T) {
	m := settingsModel(t)
	p := m.settingsPanel
	p.setTab(setLimits)
	press(m, "enter")
	typeText(m, "0")
	press(m, "enter")
	if !p.editing || p.errText == "" {
		t.Fatalf("invalid limit accepted: editing=%v err=%q", p.editing, p.errText)
	}
	if m.eng.MaxTurns != 0 || reload(t, m).MaxTurns != 0 {
		t.Fatal("invalid limit saved")
	}
	if box, _ := p.draw(); !strings.Contains(box, "whole number") {
		t.Fatal("error not shown inline")
	}
	press(m, "esc") // cancels the edit only
	if p.editing || p.closed {
		t.Fatalf("esc: editing=%v closed=%v", p.editing, p.closed)
	}
	press(m, "esc")
	if m.settingsPanel != nil {
		t.Fatal("second esc should close")
	}
}

func TestSettingsScopeRejectsURL(t *testing.T) {
	m := settingsModel(t)
	m.settingsPanel.setTab(setScope)
	press(m, "enter")
	typeText(m, "https://a.com/x")
	press(m, "enter")
	if m.settingsPanel.errText == "" || m.eng.TargetAllow != "" {
		t.Fatal("URL accepted as scope entry")
	}
}

// /settings and /model are one surface: both land on the model tab, under
// the full settings bar.
func TestSettingsSlashOpens(t *testing.T) {
	for _, name := range []string{"settings", "model"} {
		m := panelModel(t)
		m.runSlash(slashCmd{name: name})
		if m.panel == nil || !strings.Contains(stripANSI(m.render()), "sandbox") {
			t.Fatalf("/%s did not open the model tab of /settings", name)
		}
	}
}

func TestSettingsEnvOmittedWhenUnset(t *testing.T) {
	keys := []string{"PARRIER_TARGET_ALLOW", "PARRIER_TARGET_BANS", "PARRIER_MAX_CONCURRENT_AGENTS", "PARRIER_SANDBOX_IMAGE"}
	for _, k := range keys {
		t.Setenv(k, "x")
		os.Unsetenv(k)
	}
	env := strings.Join((&Supervisor{cfg: RunConfig{}}).env(), "\n")
	for _, k := range keys {
		if strings.Contains(env, k+"=") {
			t.Fatalf("%s sent without a value", k)
		}
	}
}

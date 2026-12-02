package tui

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
)

func summaryModel(t *testing.T, w int) *model {
	t.Helper()
	t.Setenv("PARRIER_MODEL", "test/model")
	m := newModel(t.TempDir())
	m.Update(tea.WindowSizeMsg{Width: w, Height: 40})
	m.setTargetField("example.com")
	m.render()
	return m
}

// summaryLines is the home summary: the line under the box and any amber lines.
func summaryLines(m *model) []string {
	return strings.Split(stripANSI(m.settingsPart().text), "\n")
}

func TestSummaryDefaultShowsOnlyTheFourAndSettings(t *testing.T) {
	m := summaryModel(t, 100)
	m.budget = 0
	lines := summaryLines(m)
	if len(lines) != 1 {
		t.Fatalf("default state must have no warning line:\n%s", strings.Join(lines, "\n"))
	}
	want := "env·test/model · deep · no budget · full auto"
	if got := strings.TrimSpace(lines[0]); !strings.HasPrefix(got, want) || !strings.HasSuffix(got, "settings ›") ||
		strings.Count(got, " · ") != 3 {
		t.Fatalf("summary = %q, want %q … settings ›", got, want)
	}
}

func TestSummaryShowsNonDefaults(t *testing.T) {
	for want, set := range map[string]func(m *model){
		"effort high": func(m *model) { m.eng.ReasoningEffort = "high" },
		"quiet":       func(m *model) { m.posture = "quiet" },
		"privacy on":  func(m *model) { m.privacy = true },
		"cov web":     func(m *model) { m.coverageProfile = "web-default" },
	} {
		m := summaryModel(t, 100)
		m.budget = 0
		set(m)
		if line := strings.TrimSpace(summaryLines(m)[0]); !strings.Contains(line, want) {
			t.Fatalf("summary %q missing %q", line, want)
		}
	}
}

func TestSummaryWarnings(t *testing.T) {
	m := summaryModel(t, 100)
	m.budget = 10 // env model has no prices: the cap cannot be enforced
	lines := summaryLines(m)
	if len(lines) != 2 || !strings.Contains(lines[1], "⚠ budget not enforced") {
		t.Fatalf("unenforced budget must warn:\n%s", strings.Join(lines, "\n"))
	}
	t.Setenv("PARRIER_MODEL", "")
	m.budget = 0
	lines = summaryLines(m)
	if len(lines) != 2 || !strings.Contains(lines[0], "no model") || !strings.Contains(lines[1], "⚠ no model · connect a provider") {
		t.Fatalf("no model must warn:\n%s", strings.Join(lines, "\n"))
	}
	m.Update(clickAt(hitCell(t, m, "model")))
	if m.panel == nil {
		t.Fatal("clicking the model segment did not open the provider panel")
	}
}

func hitCell(t *testing.T, m *model, id string) (int, int) {
	t.Helper()
	m.render()
	r, ok := m.hits.find(hitWelcomeStrip + id)
	if !ok {
		t.Fatalf("no hit rect for %s", id)
	}
	return r.x + 1, r.y
}

func TestSummaryHitsLandOnSegmentsAndDispatch(t *testing.T) {
	m := summaryModel(t, 100)
	m.budget = 0
	frame := m.render()
	for id, text := range map[string]string{
		"model": "env·test/model", "depth": "deep", "budget": "no budget",
		"runmode": "full auto", "settings": "settings ›",
	} {
		r, ok := m.hits.find(hitWelcomeStrip + id)
		if !ok {
			t.Fatalf("%s: no rect", id)
		}
		if got := rectText(frame, r); got != text {
			t.Fatalf("%s: cells %q, want %q", id, got, text)
		}
	}
	m.Update(clickAt(hitCell(t, m, "depth")))
	if m.depthPanel == nil {
		t.Fatal("depth click did not open the depth popup")
	}
	m.depthPanel = nil
	m.Update(clickAt(hitCell(t, m, "runmode")))
	if m.autoRun {
		t.Fatal("run mode click did not toggle")
	}
	m.Update(clickAt(hitCell(t, m, "settings")))
	if m.panel == nil {
		t.Fatal("settings › did not open the settings panel")
	}
}

func TestSummaryNeverWrapsAndKeepsSettingsLink(t *testing.T) {
	for _, w := range []int{100, 60, 50, 40, 30} {
		m := summaryModel(t, w)
		m.eng.ReasoningEffort, m.posture, m.privacy, m.coverageProfile = "high", "loud", true, "api-default"
		for i, l := range summaryLines(m) {
			if got := len([]rune(l)); got != m.contentW {
				t.Fatalf("w=%d line %d is %d cells, want contentW=%d: %q", w, i, got, m.contentW, l)
			}
		}
		if !strings.Contains(summaryLines(m)[0], "settings ›") {
			t.Fatalf("w=%d lost settings ›: %q", w, summaryLines(m)[0])
		}
	}
}

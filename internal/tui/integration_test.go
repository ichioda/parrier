package tui

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
)

// TestDepthHintsMarkDelegation: standard/deep are the partitioned efforts —
// their one-phrase read must say so, quick must not.
func TestDepthHintsMarkDelegation(t *testing.T) {
	for _, mode := range []string{"standard", "deep"} {
		if !strings.Contains(depthHints[mode], "lead delegates") {
			t.Errorf("%s hint does not mark delegation: %q", mode, depthHints[mode])
		}
	}
	if strings.Contains(depthHints["quick"], "lead delegates") {
		t.Errorf("quick hint marks delegation but quick is unpartitioned: %q", depthHints["quick"])
	}
}

// TestDepthPanelFooterRendersAndNeverWraps: the panel carries one footer line
// explaining partitioning; at a narrow width the line truncates (loses its
// tail) instead of adding rows.
func TestDepthPanelFooterRendersAndNeverWraps(t *testing.T) {
	wide := newDepthPanel(newTheme(true), "deep")
	wide.setWidth(80)
	out, _ := wide.draw()
	if !strings.Contains(out, "workers execute") {
		t.Fatalf("wide panel missing the partition footer:\n%s", out)
	}
	wideRows := len(strings.Split(out, "\n"))

	narrow := newDepthPanel(newTheme(true), "deep")
	narrow.setWidth(24)
	nout, _ := narrow.draw()
	if got := len(strings.Split(nout, "\n")); got != wideRows {
		t.Fatalf("narrow panel wrapped the footer: rows=%d, want %d\n%s", got, wideRows, nout)
	}
	if !strings.Contains(nout, "standard/deep") {
		t.Fatalf("narrow footer lost its head entirely:\n%s", nout)
	}
}

// TestDepthPanelWidthTracksResize: the popup follows the welcome screen's
// content width after open, like the other floating panels.
func TestDepthPanelWidthTracksResize(t *testing.T) {
	m := newModel(t.TempDir())
	m.Update(tea.WindowSizeMsg{Width: 140, Height: 40})
	m.openDepth()
	if m.depthPanel == nil || m.depthPanel.width != m.contentW {
		t.Fatalf("panel width=%d, want the content width %d", m.depthPanel.width, m.contentW)
	}
}

// TestLaunchTagsNameNonDefaults: interactive and a non-light coverage gate
// appear in the launch feedback and the retry line; the defaults (full auto,
// light) stay silent.
func TestLaunchTagsNameNonDefaults(t *testing.T) {
	m := newModel(t.TempDir())
	if got := m.launchTags(); got != "" {
		t.Fatalf("default launch tags=%q, want empty", got)
	}
	m.autoRun = false
	m.coverageProfile = "web-default"
	got := m.launchTags()
	if !strings.Contains(got, "interactive") || !strings.Contains(got, "cov web-default") {
		t.Fatalf("tags=%q, want interactive + cov web-default", got)
	}
	line := m.launchLine(TargetResult{Target: "example.com", Mode: "web", Found: true})
	if !strings.Contains(line, "interactive") || !strings.Contains(line, "cov web-default") {
		t.Fatalf("launch line missing tags: %s", line)
	}
	m.autoRun = true
	m.coverageProfile = "light"
	if got := m.launchTags(); got != "" {
		t.Fatalf("defaults again must be silent, got %q", got)
	}
}

// TestRenderHeaderCoverageBadge: a gating profile rides the header dim and
// leaves at the same drop tier as the tokens segment; light and empty never
// show one.
func TestRenderHeaderCoverageBadge(t *testing.T) {
	has := func(profile string, width int) string {
		return stripANSI(strings.Join(renderHeader(Snapshot{}, newTheme(true), renderOpts{
			Width: width, CoverageProfile: profile,
		}), ""))
	}
	if out := has("web-default", 120); !strings.Contains(out, "cov:web-default") {
		t.Fatalf("gating profile missing its badge:\n%s", out)
	}
	for _, profile := range []string{"light", ""} {
		if out := has(profile, 120); strings.Contains(out, "cov:") {
			t.Fatalf("profile %q must not badge the header:\n%s", profile, out)
		}
	}
	narrow := has("web-default", 34)
	if strings.Contains(narrow, "cov:") {
		t.Fatalf("narrow header kept the cov badge:\n%s", narrow)
	}
	if !strings.Contains(narrow, "●") || strings.Contains(narrow, "live") || strings.Contains(narrow, "unbudgeted") {
		t.Fatalf("narrow header wrong:\n%s", narrow)
	}
	narrowBudgeted := stripANSI(strings.Join(renderHeader(Snapshot{CapUSD: 10}, newTheme(true), renderOpts{
		Width: 42, BudgetShown: 2.0, CoverageProfile: "web-default",
	}), ""))
	if strings.Contains(narrowBudgeted, "cov:") || !strings.Contains(narrowBudgeted, "●") || !strings.Contains(narrowBudgeted, "$2.00") {
		t.Fatalf("narrow budgeted header lost status/cost before the badge:\n%s", narrowBudgeted)
	}
}

// TestKeymapListsIntegrationControls: the running group documents the worker
// controls and the decision keys; the welcome group documents depth and
// coverage.
func TestKeymapListsIntegrationControls(t *testing.T) {
	all := keymapAll()
	for _, want := range []string{
		"/steer", "/stop-agent", "/extend-worker", "y / n", "1–9",
		"/depth", "/coverage",
	} {
		if !strings.Contains(all, want) {
			t.Fatalf("keymap missing %q", want)
		}
	}
}

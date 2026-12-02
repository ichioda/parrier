package tui

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"parrier/internal/report"
)

// The status line is only the last action's result: target and model have
// their own rows, so it never repeats them, and it is absent until something
// happens. The footer wraps instead of being cut.
func TestGlobalUXStatusBarAndWrappedFooter(t *testing.T) {
	m := newModel(t.TempDir())
	m.profiles, m.selID = roleTestProfiles(), "lead"
	m.setTargetField("example.com")
	if got := m.statusArea(); got != "" {
		t.Fatalf("idle status must be empty, got %q", stripANSI(got))
	}
	m.feedback = "posture: loud"
	status := stripANSI(m.statusArea())
	if !strings.Contains(status, "posture: loud") || strings.Contains(status, "Lead Provider") || strings.Contains(status, "example.com") {
		t.Fatalf("status must be the feedback alone: %s", status)
	}
	m.contentW = 20
	footer := m.footerText()
	if footer == "" || strings.Contains(wrapLine(footer, m.contentW), "…") {
		t.Fatalf("footer was truncated: %q", wrapLine(footer, m.contentW))
	}
	wrapped := strings.Join(strings.Fields(wrapLine(footer, m.contentW)), " ")
	for _, want := range []string{"enter launch", "/ commands", "? keys"} {
		if !strings.Contains(wrapped, want) {
			t.Fatalf("wrapped footer missing %q: %s", want, wrapped)
		}
	}
}

func TestGlobalUXHomeTargetAndRunsLabels(t *testing.T) {
	m := newModel(t.TempDir())
	m.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
	out := stripANSI(m.render())
	if !strings.Contains(out, "╭─ target: none ─") {
		t.Fatalf("empty target is not explicit:\n%s", out)
	}
	if !strings.Contains(out, "paste a URL, host, android://pkg, or path") {
		t.Fatalf("ghost prompt must say what to type:\n%s", out)
	}
	m.runs = []runInfo{{Name: "a"}, {Name: "b"}, {Name: "c"}}
	m.runsLive = map[string]report.LiveState{"a": report.Live}
	out = stripANSI(m.render())
	if !strings.Contains(out, "history: 3") || !strings.Contains(out, "1 running") {
		t.Fatalf("run labels are ambiguous:\n%s", out)
	}
	m.setTargetField("example.com")
	if out := stripANSI(m.render()); !strings.Contains(out, "describe the task, or press enter") {
		t.Fatalf("ghost prompt must follow the target:\n%s", out)
	}
}

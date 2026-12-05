package tui

import (
	tea "charm.land/bubbletea/v2"
	"strings"
	"testing"
)

// Reading order is WHAT (target) → box → HOW (settings) → feedback, and every
// fact appears exactly once.
func TestWelcomeConfigurationOrderAndStyling(t *testing.T) {
	m := newModel(t.TempDir())
	m.profiles, m.selID = roleTestProfiles(), "lead"
	m.feedback = "saved settings"
	out := stripANSI(m.render())
	if strings.Contains(out, "⚙") || strings.Contains(out, "▤") {
		t.Fatalf("configuration still uses decorative glyphs:\n%s", out)
	}
	// The target is the box's title: it sits on the box's top border.
	boxAt := strings.Index(out, "┌─ target:")
	targetAt := boxAt
	// The summary is one line under the box, then settings ›.
	summaryAt := strings.Index(out, "deep")
	feedbackAt := strings.Index(out, "saved")
	if boxAt < 0 || summaryAt < 0 || feedbackAt < 0 || !(targetAt <= boxAt && boxAt < summaryAt && summaryAt < feedbackAt) {
		t.Fatalf("wrong hierarchy:\n%s", out)
	}
	for _, once := range []string{"deep", "settings ›", "lead-x"} {
		if strings.Count(out, once) != 1 {
			t.Fatalf("%q is duplicated or missing:\n%s", once, out)
		}
	}
	// /settings is where settings change: the list names no commands.
	for _, cmd := range []string{"/model", "/effort", "/depth", "/budget", "/posture", "/privacy"} {
		if strings.Contains(out, cmd) {
			t.Fatalf("welcome still lists %s:\n%s", cmd, out)
		}
	}
}

// A bare target typed into the empty box is adopted on enter — never sent as
// a task that then asks for a target.
func TestWelcomeEnterAdoptsBareTarget(t *testing.T) {
	m := newModel(t.TempDir())
	m.spawn = func(RunConfig) (*Supervisor, error) {
		t.Fatal("adopting a target must not launch")
		return nil, nil
	}
	m.ta.SetValue("https://shop.example.com")
	m.submit()
	if m.target != "https://shop.example.com" || m.ask != nil || m.ta.Value() != "" {
		t.Fatalf("target=%q ask=%v box=%q", m.target, m.ask != nil, m.ta.Value())
	}
}

// The brand is one line above the box, flush with its left edge, at every size.
func TestWelcomeBrandLine(t *testing.T) {
	m := newModel(t.TempDir())
	for _, sz := range [][2]int{{120, 50}, {80, 24}, {60, 9}} {
		m.Update(tea.WindowSizeMsg{Width: sz[0], Height: sz[1]})
		rows := strings.Split(stripANSI(m.render()), "\n")
		brand, box := -1, -1
		for i, r := range rows {
			if brand < 0 && strings.Contains(r, "╱╱ P A R R I E R") {
				brand = i
			}
			if box < 0 && strings.Contains(r, "┌─ target:") {
				box = i
			}
		}
		if brand < 0 || box < 0 || brand > box ||
			strings.Index(rows[brand], "╱") != strings.Index(rows[box], "┌") {
			t.Fatalf("%v: brand row %d, box row %d:\n%s", sz, brand, box, strings.Join(rows, "\n"))
		}
	}
}

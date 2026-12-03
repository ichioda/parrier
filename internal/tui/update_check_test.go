package tui

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
)

// installerLine is the installer's pin line, assembled so repostate's release
// pin check does not read these fixtures as release pins.
func installerLine(v string) string { return `VERSION="${PARRIER_VERSION:` + `-` + v + `}"` }

func TestNewerRelease(t *testing.T) {
	installer := installerLine("0.2.0")
	for _, c := range []struct{ installer, current, want string }{
		{installer, "0.1.1", "0.2.0"},
		{installer, "0.2.0", ""},
		{installer, "0.10.0", ""}, // numeric, not lexical
		{installer, "1.0.0", ""},
		{installerLine("0.1.10"), "0.1.9", "0.1.10"},
		{"<html>not the installer</html>", "0.1.1", ""},
		{installer, "0.1.0-dev", ""},
	} {
		if got := newerRelease(c.installer, c.current); got != c.want {
			t.Errorf("newerRelease(%q, %q) = %q, want %q", c.installer, c.current, got, c.want)
		}
	}
}

// Dev builds and the opt-out never schedule the network check, which is what
// keeps every other console test hermetic.
func TestUpdateCheckSkipped(t *testing.T) {
	if checkUpdateCmd("0.1.0-dev") != nil {
		t.Error("dev build scheduled an update check")
	}
	t.Setenv("PARRIER_NO_UPDATE_CHECK", "1")
	if checkUpdateCmd("0.1.1") != nil {
		t.Error("PARRIER_NO_UPDATE_CHECK=1 still scheduled an update check")
	}
}

func TestUpdatePopup(t *testing.T) {
	m := newModel(t.TempDir())
	m.version = "0.1.1"
	m.Update(tea.WindowSizeMsg{Width: 100, Height: 40})

	m.Update(updateMsg{})
	if strings.Contains(m.View().Content, "is available") {
		t.Fatal("popup shown with no newer release")
	}
	m.Update(updateMsg{latest: "0.2.0"})
	v := m.View()
	if !strings.Contains(v.Content, "Parrier 0.2.0 is available") || !strings.Contains(v.Content, "parrier update") {
		t.Fatalf("popup missing:\n%s", v.Content)
	}
	// The dismissing key is swallowed, not typed into the prompt.
	m.Update(tea.KeyPressMsg{Code: 'x', Text: "x"})
	if m.updateLatest != "" || strings.Contains(m.View().Content, "is available") {
		t.Fatal("key did not dismiss the popup")
	}
	if m.ta.Value() != "" {
		t.Fatalf("dismissing key reached the prompt: %q", m.ta.Value())
	}
}

package tui

import (
	"os"
	"path/filepath"
	"testing"

	tea "charm.land/bubbletea/v2"
)

// The whole welcome key switch matches on Keystroke(), so the enter mapping is
// load-bearing: if a bubbletea/uv bump ever renders Enter as "\r", every
// Enter-driven flow goes silently dead. This test is the tripwire.
func TestEnterKeystroke(t *testing.T) {
	if got := (tea.KeyPressMsg{Code: tea.KeyEnter}).Keystroke(); got != "enter" {
		t.Fatalf("KeyPressMsg{Code: KeyEnter}.Keystroke() = %q, want %q — the welcome/running switches match on it", got, "enter")
	}
}

// With the env unset, tracing must be invisible: no file, no side effects.
func TestDebugKeysNoopWhenUnset(t *testing.T) {
	if debugKeysEnabled() {
		t.Skip(debugKeysEnv + " is set in this environment")
	}
	dir := t.TempDir()
	old, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := os.Chdir(old); err != nil {
			t.Fatalf("restore cwd: %v", err)
		}
	}()

	logKeyEvent("welcome", tea.KeyPressMsg{Code: tea.KeyEnter}, true)
	logKeyEvent("running", tea.PasteMsg{Content: "example.com"}, false)
	logFlow("welcome", "submit raw=%d", 3)

	if _, err := os.Stat(filepath.Join(dir, debugKeysFile)); !os.IsNotExist(err) {
		t.Fatalf("log written while %s is unset (stat err = %v)", debugKeysEnv, err)
	}
}

package tui

import (
	"errors"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
)

// The Docker gate: a failed probe opens the modal and schedules a 1s retry;
// a successful probe closes it. Host backend never opens the gate.
func TestDockerGate(t *testing.T) {
	m := newModel(t.TempDir())
	m.Update(tea.WindowSizeMsg{Width: 100, Height: 40})

	// A dead daemon: the modal opens with the retry scheduled.
	cmd := m.dockerGateUpdate(dockerProbeMsg{err: errors.New("daemon did not answer")})
	if !m.dockerWait {
		t.Fatal("gate did not open on a failed probe")
	}
	if cmd == nil {
		t.Fatal("no 1s retry scheduled")
	}
	if v := m.View(); !strings.Contains(v.Content, "Docker is not reachable") || v.WindowTitle != "parrier · docker offline" {
		t.Fatalf("gate view missing the modal:\n%s", v.Content)
	}
	// The retry re-probes; a healthy daemon closes the gate.
	m.dockerGateUpdate(dockerProbeMsg{})
	if m.dockerWait {
		t.Fatal("gate did not close on a healthy probe")
	}
	if v := m.View(); strings.Contains(v.Content, "Docker is not reachable") {
		t.Fatal("modal still visible after the daemon recovered")
	}
}

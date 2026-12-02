package tui

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
)

// The Docker gate: every tool runs in a sandbox container through the
// docker-proxy, so a dead proxy or daemon must surface on the home screen — not
// as a config_error after a run launches. The gate probes once on Init, and
// while the docker API is unreachable a centred modal says so and re-checks
// every second. It closes by itself the moment the API answers.

// dockerProbeMsg carries one probe result back to the UI goroutine.
type dockerProbeMsg struct{ err error }

// dockerRetryMsg is the 1s re-check trigger while the gate is open.
type dockerRetryMsg struct{}

// dockerProbeTimeout bounds one probe: a wedged daemon fails fast, and the
// next 1s retry comes around anyway.
const dockerProbeTimeout = 5 * time.Second

// probeDockerCmd runs `docker version` off the UI goroutine.
func probeDockerCmd() tea.Cmd {
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), dockerProbeTimeout)
		defer cancel()
		out, err := exec.CommandContext(ctx, "docker", "version", "--format", "{{.Server.Version}}").CombinedOutput()
		if err != nil {
			if ctx.Err() != nil {
				return dockerProbeMsg{err: fmt.Errorf("daemon did not respond within %s", dockerProbeTimeout)}
			}
			msg := strings.TrimSpace(string(out))
			if msg == "" {
				msg = err.Error()
			}
			return dockerProbeMsg{err: fmt.Errorf("%s", firstLine(msg, 0))}
		}
		return dockerProbeMsg{}
	}
}

// dockerGateTick schedules the next 1s re-check while the gate is open.
func dockerGateTick() tea.Cmd {
	return tea.Tick(time.Second, func(time.Time) tea.Msg { return dockerRetryMsg{} })
}

// dockerGateView renders the centred "docker unreachable" modal over the home.
func (m *model) dockerGateView() string {
	spin := strings.TrimSpace(m.dockerSpin.View())
	body := []string{
		m.theme.selected.Render("Docker is not reachable"),
		"",
		"Every tool runs in a sandbox container through the docker-proxy.",
		"Start Docker Desktop, then run parrier.ps1 (or parrier.sh).",
		"",
		m.theme.dim.Render(fmt.Sprintf("%s checking every second… (%d)", spin, m.dockerChecks)),
		m.theme.dim.Render("logs: docker compose logs docker-proxy"),
	}
	if m.dockerErr != "" {
		body = append(body, "", m.theme.dim.Render(truncate(m.dockerErr, 56)))
	}
	box := m.theme.box.Width(60).Render(lipgloss.JoinVertical(lipgloss.Left, body...))
	return lipgloss.Place(m.width, m.height, lipgloss.Center, lipgloss.Center, box)
}

// dockerGateUpdate folds the probe results into the gate state and returns the
// follow-up command (next probe, or none once the daemon is up).
func (m *model) dockerGateUpdate(msg tea.Msg) tea.Cmd {
	switch msg.(type) {
	case dockerProbeMsg:
		err := msg.(dockerProbeMsg).err
		m.dockerChecks++
		if err == nil {
			m.dockerWait = false
			m.dockerErr = ""
			return nil
		}
		m.dockerWait = true
		m.dockerErr = err.Error()
		return tea.Batch(m.dockerSpin.Tick, dockerGateTick())
	case dockerRetryMsg:
		if !m.dockerWait {
			return nil
		}
		return probeDockerCmd()
	}
	return nil
}

package tui

import (
	"context"
	"io"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
)

// The update check: on start the console reads the published installer, whose
// pinned VERSION is exactly what `parrier update` installs, and opens a
// dismissable popup when that is newer than this build. Dev builds
// ("0.1.0-dev", tests included) and PARRIER_NO_UPDATE_CHECK=1 skip it, so it
// never leaves the machine there. Any failure is silent: offline is not an error.

const (
	updateInstallerURL = "https://parrier.udp.re/install"
	updateCheckTimeout = 5 * time.Second
)

var installerPin = regexp.MustCompile(`PARRIER_VERSION:-(\d+\.\d+\.\d+)`)

// updateMsg carries the newer release, or "" when there is none to offer.
type updateMsg struct{ latest string }

// checkUpdateCmd returns nil when the check is off for this build or setting.
func checkUpdateCmd(current string) tea.Cmd {
	if _, ok := parseVersion(current); !ok || os.Getenv("PARRIER_NO_UPDATE_CHECK") == "1" {
		return nil
	}
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), updateCheckTimeout)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, updateInstallerURL, nil)
		if err != nil {
			return updateMsg{}
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return updateMsg{}
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return updateMsg{}
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
		return updateMsg{latest: newerRelease(string(body), current)}
	}
}

// newerRelease returns the installer's pinned version when it is newer than
// current, else "".
func newerRelease(installer, current string) string {
	m := installerPin.FindStringSubmatch(installer)
	if m == nil {
		return ""
	}
	latest, ok1 := parseVersion(m[1])
	cur, ok2 := parseVersion(current)
	if !ok1 || !ok2 {
		return ""
	}
	for i := range latest {
		if latest[i] != cur[i] {
			if latest[i] > cur[i] {
				return m[1]
			}
			return ""
		}
	}
	return ""
}

// parseVersion accepts only a plain release MAJOR.MINOR.PATCH: "-dev" and
// other suffixed builds are not releases and get no check.
func parseVersion(v string) ([3]int, bool) {
	var out [3]int
	parts := strings.Split(strings.TrimPrefix(strings.TrimSpace(v), "v"), ".")
	if len(parts) != 3 {
		return out, false
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return out, false
		}
		out[i] = n
	}
	return out, true
}

// updateView renders the centred "new version" popup over the home.
func (m *model) updateView() string {
	body := []string{
		m.theme.selected.Render("Parrier " + m.updateLatest + " is available"),
		"",
		"You are running " + m.version + ". To update, quit (ctrl+c) and run:",
		"",
		"  parrier update",
		"",
		m.theme.dim.Render("any key to dismiss · PARRIER_NO_UPDATE_CHECK=1 turns this off"),
	}
	box := m.theme.box.Width(66).Render(lipgloss.JoinVertical(lipgloss.Left, body...))
	return lipgloss.Place(m.width, m.height, lipgloss.Center, lipgloss.Center, box)
}

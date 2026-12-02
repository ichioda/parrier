package tui

import (
	"strconv"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
)

// depthPanel is the scan-depth popup: the same floating-panel contract as the
// runs (recent) and devices (ctrl+d) panels — a bordered box over the welcome,
// ↑↓ cursor, enter or a row click (or 1/2/3) picks AND confirms, esc closes
// without changing anything. It quotes no pricing: what each mode spends is an
// engine fact (the configEffort presets apply unchanged at launch), not a
// selector fact.

// depthHints is the non-numeric one-phrase read on each mode. standard and
// deep pick effort levels that also strip the lead's execution tools (see
// tools.leadDrop / PARRIER_LEAD_PARTITION): the lead only orchestrates, workers
// do the executing. quick keeps the lead's own tools, so it carries no such
// marker.
var depthHints = map[string]string{
	"quick":    "fast · fewer checks",
	"standard": "balanced coverage · lead delegates",
	"deep":     "exhaustive · slower · lead delegates",
}

// depthFooter is the depth panel's one-line explanation of what the mode
// choice now also controls: whether the lead can execute directly or must
// delegate. It is informational only — truncated, never wrapped, so a narrow
// panel loses the tail of the sentence rather than a second row.
const depthFooter = "standard/deep: the lead orchestrates only — workers execute. quick: the lead may execute directly."

type depthPanel struct {
	theme  theme
	width  int
	cursor int
	closed bool
	picked int // mode index confirmed by enter/click/1-3; -1 = none
	// hover is the hit id the pointer is over; a hovered row underlines (§7).
	hover string
}

func newDepthPanel(th theme, mode string) *depthPanel {
	p := &depthPanel{theme: th, width: 40, picked: -1}
	for i, m := range depthModes {
		if m == mode {
			p.cursor = i
		}
	}
	return p
}

func (p *depthPanel) setTheme(th theme) { p.theme = th }

// setWidth matches the other floating panels (devices, proxies, settings,
// notify): the popup tracks the welcome screen's content width on resize
// instead of a width frozen at open time.
func (p *depthPanel) setWidth(w int) {
	if w > 0 {
		p.width = w
	}
}

// update owns the keys while the panel is up: ↑↓ move the cursor, enter or
// 1/2/3 pick AND confirm, esc closes without picking (ctrl+c is handled
// upstream in Update, like the other panels).
func (p *depthPanel) update(msg tea.Msg) tea.Cmd {
	if key, ok := msg.(tea.KeyPressMsg); ok {
		switch key.Keystroke() {
		case "esc":
			p.closed = true
		case "up":
			p.move(-1)
		case "down":
			p.move(1)
		case "enter":
			p.pick()
		case "1", "2", "3":
			p.cursor = int(key.Keystroke()[0] - '1')
			p.pick()
		}
	}
	return nil
}

func (p *depthPanel) move(n int) {
	p.cursor = max(0, min(p.cursor+n, len(depthModes)-1))
}

// pick confirms the cursor row: Update reads picked and applies the mode.
func (p *depthPanel) pick() {
	p.picked = p.cursor
	p.closed = true
}

// draw renders the panel and records one click band per mode row.
func (p *depthPanel) draw() (string, []hitRect) {
	st := p.theme
	innerW := max(p.width-4, 1)
	lines := []string{st.wordmark.Render("scan depth"), ""}
	var hits []hitRect
	for i, mode := range depthModes {
		item := padRight(mode, len("standard")) + "  " + st.muted.Render(depthHints[mode])
		switch {
		case p.cursor == i:
			lines = append(lines, truncate(st.selected.Render("› "+item), innerW))
		case p.hover == hitDepthRow+strconv.Itoa(i):
			lines = append(lines, truncate("  "+st.base.Underline(true).Render(item), innerW))
		default:
			lines = append(lines, truncate("  "+item, innerW))
		}
		hits = append(hits, boxRow(hitDepthRow+strconv.Itoa(i), len(lines)-1, p.width-4))
	}
	lines = append(lines, "", st.muted.Render(truncate("enter choose · esc close", innerW)))
	// One compact, truncate-only footer: never a second row, so a narrow panel
	// loses the sentence's tail instead of wrapping (§ visual style).
	lines = append(lines, st.muted.Render(truncate(depthFooter, innerW)))
	box := st.box.Width(p.width).Render(lipgloss.JoinVertical(lipgloss.Left, lines...))
	return box, hits
}

// click picks the row under the pointer (single click: the cursor already
// disambiguates which mode is meant).
func (p *depthPanel) click(id string) tea.Cmd {
	if i, ok := hitIndex(id, hitDepthRow); ok && i < len(depthModes) {
		p.cursor = i
		p.pick()
	}
	return nil
}

func (p *depthPanel) wheel(delta int) {
	if delta < 0 {
		p.move(1)
	} else {
		p.move(-1)
	}
}

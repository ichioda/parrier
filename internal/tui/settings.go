package tui

import (
	"fmt"
	"os"
	"strconv"
	"strings"

	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
)

// settingsTabs are the /settings surfaces, in bar order. model, roles and
// proxy are their own panels drawn under the same bar; the rest live here.
var settingsTabs = []string{"model", "roles", "proxy", "privacy", "scope", "limits", "sandbox"}

const (
	setModel = iota
	setRoles
	setProxy
	setPrivacy
	setScope
	setLimits
	setSandbox
)

const settingsLabelW = 16

// settingsPanel is the privacy/scope/limits/sandbox tabs of /settings.
// A tab owned by another panel closes this one with goTab set, and the welcome
// screen opens that panel. Values live on the model (m.eng, m.privacy) and
// are saved through m.saveSettings, like posture and privacy.
type settingsPanel struct {
	m       *model
	theme   theme
	width   int
	tab     int
	row     int
	editing bool
	input   textinput.Model
	errText string
	closed  bool
	goTab   int // the settings tab to open once this panel closes; -1 none
	hover   string
}

// settingsHeader is the tab bar every /settings surface draws on its first
// two rows, with the labels' click cells.
func settingsHeader(th theme, width, active int) (bar, rule string, hits []hitRect) {
	labels := settingsTabs
	bar, rule = tabBar(th, width, labels, active)
	ids := make([]string, len(labels))
	for i := range ids {
		ids[i] = hitSetTab + strconv.Itoa(i)
	}
	return bar, rule, tabRects(ids, labels)
}

func newSettingsPanel(m *model) *settingsPanel {
	p := &settingsPanel{m: m, theme: m.theme, width: 64, tab: setPrivacy, goTab: -1}
	p.input = textinput.New()
	p.input.SetStyles(textinputStyles(m.theme))
	p.setWidth(m.contentW)
	return p
}

func (p *settingsPanel) setWidth(w int) {
	if w > 0 {
		p.width = w
	}
	p.input.SetWidth(max(p.width-6-settingsLabelW, 10))
}

func (p *settingsPanel) setTheme(th theme) {
	p.theme = th
	p.input.SetStyles(textinputStyles(th))
}

type settingsRow struct{ label, value string }

func (p *settingsPanel) rows() []settingsRow {
	m := p.m
	switch p.tab {
	case setPrivacy:
		return []settingsRow{{"model privacy", privacyLine(m.privacy)}}
	case setScope:
		return []settingsRow{
			{"allow", orDefault(m.eng.TargetAllow, "any target")},
			{"ban", orDefault(m.eng.TargetBans, "none")},
		}
	case setLimits:
		return []settingsRow{
			{"max turns", intOrDefault(m.eng.MaxTurns)},
			{"parallel agents", intOrDefault(m.eng.MaxAgents)},
		}
	default:
		img := m.eng.SandboxImage
		if img == "" {
			if env := strings.TrimSpace(os.Getenv("PARRIER_SANDBOX_IMAGE")); env != "" {
				img = env + " (env)"
			} else {
				img = "engine default"
			}
		}
		return []settingsRow{{"image", img}}
	}
}

func orDefault(v, def string) string {
	if v == "" {
		return def
	}
	return v
}

func intOrDefault(n int) string {
	if n <= 0 {
		return "engine default"
	}
	return strconv.Itoa(n)
}

func intRaw(n int) string {
	if n <= 0 {
		return ""
	}
	return strconv.Itoa(n)
}

// current is the editable raw value behind the selected row.
func (p *settingsPanel) current() string {
	e := p.m.eng
	switch {
	case p.tab == setScope && p.row == 0:
		return e.TargetAllow
	case p.tab == setScope:
		return e.TargetBans
	case p.tab == setLimits && p.row == 0:
		return intRaw(e.MaxTurns)
	case p.tab == setLimits:
		return intRaw(e.MaxAgents)
	}
	return e.SandboxImage
}

func (p *settingsPanel) setTab(i int) {
	i = wrapIndex(i, len(settingsTabs))
	if i == setModel || i == setRoles || i == setProxy {
		p.goTab, p.closed = i, true
		return
	}
	p.tab = i
	p.row, p.errText, p.editing = 0, "", false
	p.input.Blur()
}

func (p *settingsPanel) update(msg tea.Msg) tea.Cmd {
	switch msg := msg.(type) {
	case tea.PasteMsg:
		if p.editing {
			var cmd tea.Cmd
			p.input, cmd = p.input.Update(msg)
			return cmd
		}
	case tea.KeyPressMsg:
		return p.handleKey(msg)
	}
	return nil
}

func (p *settingsPanel) handleKey(msg tea.KeyPressMsg) tea.Cmd {
	key := msg.Keystroke()
	if p.editing {
		switch key {
		case "enter":
			p.commit()
			return nil
		case "esc":
			p.editing, p.errText = false, ""
			p.input.Blur()
			return nil
		}
		var cmd tea.Cmd
		p.input, cmd = p.input.Update(msg)
		return cmd
	}
	switch key {
	case "esc":
		p.closed = true
	case "tab", "right":
		p.setTab(p.tab + 1)
	case "shift+tab", "left":
		p.setTab(p.tab - 1)
	case "up":
		p.row = wrapIndex(p.row-1, len(p.rows()))
	case "down":
		p.row = wrapIndex(p.row+1, len(p.rows()))
	case "enter", "space", " ":
		return p.activate()
	}
	return nil
}

// activate is enter on the selected row: open the owning panel, toggle, or edit.
func (p *settingsPanel) activate() tea.Cmd {
	p.errText = ""
	switch p.tab {
	case setPrivacy:
		p.m.togglePrivacy()
		if strings.Contains(p.m.feedback, "save failed") {
			p.errText = p.m.feedback
		}
	default:
		p.editing = true
		p.input.SetValue(p.current())
		p.input.CursorEnd()
		return tea.Batch(p.input.Focus(), textinput.Blink)
	}
	return nil
}

// commit validates the typed value at the edge and saves it; an invalid value
// stays in the input with the reason shown and nothing is written.
func (p *settingsPanel) commit() {
	raw := strings.TrimSpace(p.input.Value())
	next := p.m.eng
	var err error
	switch {
	case p.tab == setScope && p.row == 0:
		next.TargetAllow, err = normalizeScopeList(raw)
	case p.tab == setScope:
		next.TargetBans, err = normalizeScopeList(raw)
	case p.tab == setLimits && p.row == 0:
		next.MaxTurns, err = parsePositive(raw, "max turns")
	case p.tab == setLimits:
		next.MaxAgents, err = parsePositive(raw, "parallel agents")
	default:
		if strings.ContainsAny(raw, " \t") {
			err = fmt.Errorf("image names cannot contain spaces")
		}
		next.SandboxImage = raw
	}
	if err != nil {
		p.errText = err.Error()
		return
	}
	prev := p.m.eng
	p.m.eng = next
	if err := p.m.saveSettings(); err != nil {
		p.m.eng = prev
		p.errText = "save failed: " + err.Error()
		return
	}
	p.editing, p.errText = false, ""
	p.input.Blur()
}

// parsePositive accepts blank (engine default) or an integer >= 1.
func parsePositive(raw, what string) (int, error) {
	if raw == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("%s must be a whole number above zero", what)
	}
	return n, nil
}

// normalizeScopeList turns a comma/space separated host list into the comma
// form the engine reads. Entries are domains, never URLs.
func normalizeScopeList(raw string) (string, error) {
	var out []string
	for _, f := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
		if strings.Contains(f, "/") || strings.Contains(f, ":") {
			return "", fmt.Errorf("%q is not a bare domain · use example.com, not a URL", f)
		}
		out = append(out, f)
	}
	return strings.Join(out, ","), nil
}

func (p *settingsPanel) hint() string {
	if p.editing {
		return "enter save · esc cancel · blank = engine default"
	}
	nav := "←→ tab · ↑↓ row · "
	switch p.tab {
	case setPrivacy:
		return nav + "enter toggle · esc close"
	}
	return nav + "enter edit · esc close"
}

func (p *settingsPanel) click(id string) tea.Cmd {
	if n, ok := hitIndex(id, hitSetTab); ok && n < len(settingsTabs) {
		p.setTab(n)
		return nil
	}
	if p.editing {
		return nil
	}
	if n, ok := hitIndex(id, hitSetRow); ok && n < len(p.rows()) {
		p.row = n
		return p.activate()
	}
	return nil
}

func (p *settingsPanel) wheel(delta int) {
	if !p.editing {
		p.row = min(max(p.row+delta, 0), len(p.rows())-1)
	}
}

func (p *settingsPanel) draw() (string, []hitRect) {
	st := p.theme
	inner := p.width - 4
	bar, rule, hits := settingsHeader(st, p.width, p.tab)
	lines := []string{bar, rule, ""}
	valueW := max(p.width-6-settingsLabelW, 10)
	for i, r := range p.rows() {
		sel := i == p.row
		label := padRight(r.label, settingsLabelW)
		var line string
		switch {
		case sel && p.editing:
			line = st.selected.Render("› "+label) + p.input.View()
		case sel:
			line = st.selected.Render("› " + label + truncate(r.value, valueW))
		default:
			val := st.base
			if p.hover == hitSetRow+strconv.Itoa(i) {
				val = val.Underline(true)
			}
			line = "  " + st.dim.Render(label) + val.Render(truncate(r.value, valueW))
		}
		lines = append(lines, line)
		hits = append(hits, boxRow(hitSetRow+strconv.Itoa(i), len(lines)-1, inner))
	}
	if p.errText != "" {
		lines = append(lines, "")
		for _, ln := range strings.Split(wrapLine(p.errText, max(inner, 16)), "\n") {
			lines = append(lines, st.styleWarn.Render(ln))
		}
	}
	lines = append(lines, "", st.muted.Render(wrapLine(p.hint(), max(inner, 16))))
	return st.box.Width(p.width).Render(lipgloss.JoinVertical(lipgloss.Left, lines...)), hits
}

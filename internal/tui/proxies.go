package tui

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"charm.land/bubbles/v2/spinner"
	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"parrier/internal/proxy"
)

// proxyTestsDoneMsg carries the pool-wide health check outcome.
type proxyTestsDoneMsg struct{ err error }

// proxyRowWindow caps how many pool rows render; a longer pool scrolls.
const proxyRowWindow = 8

// proxyPanel is the proxy pool editor. One input is always live: typing goes
// there, enter adds what was typed. While the input is empty the single-letter
// keys act on the pool (the welcome screen's `?` rule), so there are no focus
// zones to tab between and nothing on screen is said twice.
type proxyPanel struct {
	pool   *proxy.Pool
	theme  theme
	width  int
	input  textinput.Model // proxy URL(s), split on whitespace
	target textinput.Model // health-check URL, swapped in while editing

	editingTarget bool
	targetSaved   string // the test URL before editing; esc restores it
	cursor        int
	windowTop     int

	spin spinner.Model
	busy bool

	note    string // last action's result
	noteBad bool

	confirm string // entry ID awaiting delete confirmation

	closed bool
	goTab  int // the /settings tab to open once this panel closes; -1 none
	hover  string
}

func newProxyPanel(pool *proxy.Pool, th theme) *proxyPanel {
	p := &proxyPanel{pool: pool, theme: th, width: 64, goTab: -1, spin: spinner.New(spinner.WithSpinner(spinner.MiniDot))}
	p.input = textinput.New()
	p.input.Placeholder = "paste proxy URLs · http://host:port, socks5://…"
	p.input.SetStyles(textinputStyles(th))
	p.input.Focus()
	p.target = textinput.New()
	p.target.SetValue(proxy.DefaultTestURL)
	p.target.SetStyles(textinputStyles(th))
	p.setWidth(p.width)
	return p
}

func (p *proxyPanel) setWidth(w int) {
	p.width = w
	p.input.SetWidth(max(w-6, 20))
	p.target.SetWidth(max(w-6, 20))
}

func (p *proxyPanel) setTheme(th theme) {
	p.theme = th
	p.input.SetStyles(textinputStyles(th))
	p.target.SetStyles(textinputStyles(th))
}

func (p *proxyPanel) update(msg tea.Msg) tea.Cmd {
	switch msg := msg.(type) {
	case spinner.TickMsg:
		if !p.busy {
			return nil
		}
		var cmd tea.Cmd
		p.spin, cmd = p.spin.Update(msg)
		return cmd
	case proxyTestsDoneMsg:
		p.busy = false
		p.note, p.noteBad = p.testSummary()
		if msg.err != nil {
			p.note, p.noteBad = p.note+" · "+msg.err.Error(), true
		}
		p.followWindow()
		return nil
	case tea.PasteMsg:
		return p.forwardText(msg)
	case tea.KeyPressMsg:
		return p.handleKey(msg)
	}
	return nil
}

func (p *proxyPanel) forwardText(msg tea.Msg) tea.Cmd {
	var cmd tea.Cmd
	if p.editingTarget {
		p.target, cmd = p.target.Update(msg)
	} else {
		p.input, cmd = p.input.Update(msg)
	}
	return cmd
}

func (p *proxyPanel) handleKey(msg tea.KeyPressMsg) tea.Cmd {
	key := msg.Keystroke()
	if p.confirm != "" {
		switch key {
		case "y":
			id := p.confirm
			p.confirm = ""
			if err := p.pool.Delete(id); err != nil {
				p.note, p.noteBad = err.Error(), true
			} else {
				p.note, p.noteBad = "deleted", false
			}
			p.followWindow()
		case "n", "esc":
			p.confirm = ""
		}
		return nil
	}
	if p.editingTarget {
		switch key {
		case "enter":
			return p.commitTarget()
		case "esc":
			p.target.SetValue(p.targetSaved)
			p.editingTarget = false
			p.target.Blur()
			return p.input.Focus()
		}
		return p.forwardText(msg)
	}

	typed := strings.TrimSpace(p.input.Value()) != ""
	switch key {
	case "tab":
		p.goTab, p.closed = setProxy+1, true
		return nil
	case "shift+tab":
		p.goTab, p.closed = setProxy-1, true
		return nil
	case "esc":
		if typed {
			p.input.SetValue("")
			return nil
		}
		p.closed = true
		return nil
	case "enter":
		if typed {
			return p.addAndTest()
		}
		return p.startTests()
	case "up":
		p.moveCursor(-1)
		return nil
	case "down":
		p.moveCursor(1)
		return nil
	}
	if !typed {
		switch key {
		case "right":
			p.goTab, p.closed = setProxy+1, true
			return nil
		case "left":
			p.goTab, p.closed = setProxy-1, true
			return nil
		case "d":
			p.askDelete()
			return nil
		case "m":
			p.toggleMode()
			return nil
		case "t":
			return p.editTarget()
		}
	}
	return p.forwardText(msg)
}

func (p *proxyPanel) askDelete() {
	if entries := p.pool.Entries(); len(entries) > 0 {
		p.confirm = entries[p.cursor].ID
	}
}

func (p *proxyPanel) editTarget() tea.Cmd {
	p.editingTarget = true
	p.targetSaved = p.target.Value()
	p.input.Blur()
	p.target.CursorEnd()
	return tea.Batch(p.target.Focus(), textinput.Blink)
}

func (p *proxyPanel) moveCursor(d int) {
	n := len(p.pool.Entries())
	if n == 0 {
		return
	}
	p.cursor = wrapIndex(p.cursor+d, n)
	p.followWindow()
}

// followWindow keeps the cursor inside the visible window and the window
// inside the pool — moving, deleting and testing all reshape it.
func (p *proxyPanel) followWindow() {
	n := len(p.pool.Entries())
	vis := min(proxyRowWindow, n)
	if vis <= 0 {
		p.cursor, p.windowTop = 0, 0
		return
	}
	p.cursor = min(max(p.cursor, 0), n-1)
	if p.cursor < p.windowTop {
		p.windowTop = p.cursor
	}
	if p.cursor >= p.windowTop+vis {
		p.windowTop = p.cursor - vis + 1
	}
	if top := n - vis; p.windowTop > top {
		p.windowTop = max(top, 0)
	}
}

// addAndTest is the primary action: paste, enter, done. Several addresses at
// once are fine — the pool splits on whitespace and reports the skipped ones.
func (p *proxyPanel) addAndTest() tea.Cmd {
	raw := strings.TrimSpace(p.input.Value())
	if raw == "" {
		p.note, p.noteBad = "paste a proxy address first", true
		return nil
	}
	added, invalid, err := p.pool.Add(strings.Fields(raw))
	if err != nil {
		p.note, p.noteBad = err.Error(), true
		return nil
	}
	p.input.SetValue("")
	p.note = fmt.Sprintf("added %d", added)
	if len(invalid) > 0 {
		p.note += fmt.Sprintf(" · skipped %d invalid", len(invalid))
	}
	p.noteBad = len(invalid) > 0
	p.followWindow()
	return p.startTests()
}

func (p *proxyPanel) startTests() tea.Cmd {
	if p.busy {
		return nil
	}
	if len(p.pool.Entries()) == 0 {
		p.note, p.noteBad = "nothing to test · add a proxy first", false
		return nil
	}
	target := strings.TrimSpace(p.target.Value())
	if target == "" {
		p.note, p.noteBad = "test URL is empty · press t to set it", true
		return nil
	}
	p.busy = true
	pool, t := p.pool, target
	return tea.Batch(p.spin.Tick, func() tea.Msg {
		return proxyTestsDoneMsg{err: pool.TestAll(context.Background(), t)}
	})
}

// commitTarget saves the test URL and runs the check right away: nobody edits
// it for any other reason.
func (p *proxyPanel) commitTarget() tea.Cmd {
	if strings.TrimSpace(p.target.Value()) == "" {
		p.note, p.noteBad = "test URL is empty · press t to set it", true
		return nil
	}
	p.editingTarget = false
	p.target.Blur()
	return tea.Batch(p.input.Focus(), p.startTests())
}

func (p *proxyPanel) toggleMode() {
	next := "single"
	if p.pool.Mode() == "single" {
		next = "pool"
	}
	if err := p.pool.SetMode(next); err != nil {
		p.note, p.noteBad = err.Error(), true
		return
	}
	p.note, p.noteBad = "mode: "+proxyModeLabel(next), false
}

// proxyModeLabel is the mode in the operator's words.
func proxyModeLabel(mode string) string {
	if mode == "single" {
		return "sticky"
	}
	return "rotate"
}

// proxyModeHint says what the mode does with the pool.
func proxyModeHint(mode string) string {
	if mode == "single" {
		return "one proxy until it fails"
	}
	return "next healthy proxy per request"
}

func (p *proxyPanel) testSummary() (string, bool) {
	entries := p.pool.Entries()
	if len(entries) == 0 {
		return "no proxies", false
	}
	healthy := 0
	for _, e := range entries {
		if e.Tested && e.Healthy {
			healthy++
		}
	}
	if healthy == len(entries) {
		return fmt.Sprintf("all %d healthy", healthy), false
	}
	return fmt.Sprintf("%d of %d healthy", healthy, len(entries)), healthy == 0
}

// entryRow is one pool line: verdict, masked address, then latency and
// location when it works, or why it does not.
func (p *proxyPanel) entryRow(i int, e proxy.Entry, inner int) string {
	st := p.theme
	glyph, glyphSt := "○", st.dim
	switch {
	case p.busy:
		glyph, glyphSt = strings.TrimSpace(p.spin.View()), st.dim
	case e.Tested && e.Healthy:
		glyph, glyphSt = "✓", st.styleOK
	case e.Tested:
		glyph, glyphSt = "✗", st.styleErr
	}
	caret, hostSt := "  ", st.base
	if i == p.cursor {
		caret, hostSt = st.selected.Render("› "), st.selected
	} else if p.hover == hitProxyRow+strconv.Itoa(i) {
		hostSt = hostSt.Underline(true) // hover: foreground-only (§7)
	}
	if p.confirm != "" && p.confirm == e.ID {
		return st.styleWarn.Render(truncate("› delete "+proxy.Mask(e.URL)+"? y / n", inner))
	}

	detail, detailSt := "untested", st.dimItalic
	switch {
	case p.busy:
		detail = "testing…"
	case e.Tested && e.Healthy:
		detail = fmt.Sprintf("%dms", e.LatencyMS)
		if e.Geo != "" {
			detail += "  " + e.Geo
		}
		detailSt = st.dim
	case e.Tested:
		detail, detailSt = e.LastError, st.styleErr
	}
	hostW := min(max(inner/2, 16), inner-8)
	host := padRight(proxy.Mask(e.URL), hostW)
	room := max(inner-2-2-hostW-2, 4)
	return caret + glyphSt.Render(glyph) + " " + hostSt.Render(host) + "  " + detailSt.Render(truncate(detail, room))
}

// proxyAction is one footer verb: its key, its word, its click id.
type proxyAction struct{ key, word, id string }

func (p *proxyPanel) draw() (string, []hitRect) {
	st := p.theme
	inner := max(p.width-4, 12)
	entries := p.pool.Entries()
	var hits []hitRect

	// The /settings bar, then the pool's two settings as labelled rows, the
	// home screen's layout — read here, changed with m / t (or a click).
	bar, rule, hits := settingsHeader(st, p.width, setProxy)
	target := strings.TrimSpace(p.target.Value())
	if target == "" {
		target = "not set"
	}
	const labelW = 10
	modeText := proxyModeLabel(p.pool.Mode()) + " · " + proxyModeHint(p.pool.Mode())
	testText := endpointHost(target)
	setting := func(label, value string) string {
		return st.dim.Render(padRight(label, labelW)) + st.body.Render(truncate(value, max(inner-labelW, 4)))
	}
	lines := []string{bar, rule, "", setting("mode", modeText), setting("test URL", testText), ""}
	hits = append(hits,
		hitRect{id: hitProxyMode, x: 2 + labelW, y: 4, w: lipgloss.Width(modeText), h: 1},
		hitRect{id: hitProxyTarget, x: 2 + labelW, y: 5, w: lipgloss.Width(testText), h: 1},
	)

	if p.editingTarget {
		lines = append(lines, st.muted.Render("test URL · every proxy fetches it"), p.target.View())
	} else {
		lines = append(lines, p.input.View())
	}
	if p.note != "" {
		noteSt := st.muted
		if p.noteBad {
			noteSt = st.styleWarn
		}
		lines = append(lines, noteSt.Render(truncate(p.note, inner)))
	}
	lines = append(lines, "")

	if len(entries) == 0 {
		lines = append(lines, st.dimItalic.Render("  no proxies yet · traffic goes out directly"))
	} else {
		vis := min(proxyRowWindow, len(entries))
		for i := p.windowTop; i < p.windowTop+vis; i++ {
			lines = append(lines, p.entryRow(i, entries[i], inner))
			hits = append(hits, boxRow(hitProxyRow+strconv.Itoa(i), len(lines)-1, inner))
		}
		if more := len(entries) - (p.windowTop + vis); more > 0 {
			lines = append(lines, st.muted.Render(fmt.Sprintf("  ↓ %d more", more)))
		}
	}
	lines = append(lines, "")

	// One footer, every word clickable. It changes with what enter would do.
	var actions []proxyAction
	switch {
	case p.editingTarget:
		actions = []proxyAction{{"enter", "save & test", hitProxyTest}, {"esc", "cancel", ""}}
	case strings.TrimSpace(p.input.Value()) != "":
		actions = []proxyAction{{"enter", "add & test", hitProxyAdd}, {"esc", "clear", ""}}
	case len(entries) == 0:
		actions = []proxyAction{{"t", "test URL", hitProxyTarget}, {"←→", "tab", ""}, {"esc", "close", ""}}
	default:
		actions = []proxyAction{
			{"enter", "test all", hitProxyTest}, {"d", "delete", hitProxyDelete},
			{"m", "mode", hitProxyMode}, {"t", "test URL", hitProxyTarget}, {"esc", "close", ""},
		}
	}
	var foot strings.Builder
	x, y := 2, 1+len(lines)
	for i, a := range actions {
		if i > 0 {
			foot.WriteString(st.dim.Render(" · "))
			x += 3
		}
		text := a.key + " " + a.word
		wordSt := st.muted
		if a.id != "" && p.hover == a.id {
			wordSt = wordSt.Underline(true)
		}
		foot.WriteString(st.base.Render(a.key) + " " + wordSt.Render(a.word))
		if a.id != "" && x+lipgloss.Width(text) <= 2+inner {
			hits = append(hits, hitRect{id: a.id, x: x, y: y, w: lipgloss.Width(text), h: 1})
		}
		x += lipgloss.Width(text)
	}
	lines = append(lines, truncate(foot.String(), inner))

	box := st.box.Width(p.width).Render(lipgloss.JoinVertical(lipgloss.Left, lines...))
	return box, hits
}

func (p *proxyPanel) click(id string) tea.Cmd {
	if n, ok := hitIndex(id, hitSetTab); ok {
		if n != setProxy && !p.editingTarget && p.confirm == "" {
			p.goTab, p.closed = n, true
		}
		return nil
	}
	switch id {
	case hitProxyAdd:
		return p.addAndTest()
	case hitProxyTest:
		if p.editingTarget {
			return p.commitTarget()
		}
		return p.startTests()
	case hitProxyDelete:
		p.askDelete()
		return nil
	case hitProxyMode:
		p.toggleMode()
		return nil
	case hitProxyTarget:
		return p.editTarget()
	}
	if n, ok := hitIndex(id, hitProxyRow); ok && n < len(p.pool.Entries()) {
		p.cursor = n
		p.followWindow()
	}
	return nil
}

func (p *proxyPanel) wheel(delta int) {
	p.moveCursor(delta)
}

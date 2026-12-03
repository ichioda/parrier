package tui

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"parrier/internal/events"
)

// typeKey is a printable key press: bubbletea hands text to a widget through
// Key.Text, so a filter only sees what a real terminal would send.
func typeKey(s string) tea.KeyPressMsg {
	r := []rune(s)
	return tea.KeyPressMsg{Code: r[0], Text: s}
}

// keymapAll flattens the table into one string so a test can assert that a key
// exists somewhere in the overlay.
func keymapAll() string {
	var b strings.Builder
	for _, g := range keymapGroups {
		b.WriteString(g.name + " ")
		for _, r := range g.rows {
			b.WriteString(r.keys + " " + r.what + " ")
		}
	}
	return b.String()
}

// Every binding the console advertises lives in one table, grouped, and a key
// that is not in it does not exist. A footer-chord regression shows up here.
func TestKeymapListsEveryBinding(t *testing.T) {
	all := keymapAll()
	for _, key := range []string{
		"ctrl+p", "ctrl+s", "ctrl+a", "ctrl+c", "tab", "pgup", "home", "esc", "?", "enter",
		"e / n / v / q", "ctrl+w", "ctrl+r", "/extend", "/pause", "click rail row", "click group row",
	} {
		if !strings.Contains(all, key) {
			t.Fatalf("keymap has no row for %q", key)
		}
	}
	names := make([]string, len(keymapGroups))
	for i, g := range keymapGroups {
		names[i] = g.name
	}
	for _, want := range []string{"global", "welcome", "running", "replay", "panels", "mouse"} {
		if !strings.Contains(strings.Join(names, " "), want) {
			t.Fatalf("keymap group %q missing — got %v", want, names)
		}
	}
}

// The overlay opens from every screen, filters instantly on substrings, folds a
// group on a click, and closes on esc (or `?`, which toggles).
func TestKeymapOverlayOpenFilterFoldClose(t *testing.T) {
	r := runningFixture(t, 120, 40, liveEvents()...)
	r.skipReveal()
	r.render()

	r.Update(teaKey("?"))
	if !r.km.open {
		t.Fatal("? did not open the keymap on the running screen")
	}
	out := stripANSI(r.render())
	if !strings.Contains(out, "keys") || !strings.Contains(out, "running") || !strings.Contains(out, "ctrl+s") {
		t.Fatalf("overlay is not the keymap:\n%s", out)
	}
	// The panes behind it are gone: the overlay is the whole frame.
	if strings.Contains(out, "agents") || strings.Contains(out, "enter send") {
		t.Fatalf("the running screen is still drawn behind the overlay:\n%s", out)
	}

	// Typing filters instantly: "ctrl" leaves the rows that have it.
	for _, k := range []string{"c", "t", "r", "l"} {
		r.Update(typeKey(k))
	}
	if r.km.filter != "ctrl" {
		t.Fatalf("filter = %q, want ctrl", r.km.filter)
	}
	out = stripANSI(r.render())
	if !strings.Contains(out, "ctrl+s") || strings.Contains(out, "welcome strip") {
		t.Fatalf("filter did not narrow the list:\n%s", out)
	}
	r.Update(tea.KeyPressMsg{Code: tea.KeyBackspace})
	if r.km.filter != "ctr" {
		t.Fatalf("backspace left filter %q", r.km.filter)
	}
	r.Update(teaKey("esc"))
	if r.km.open {
		t.Fatal("esc did not close the overlay")
	}
	// Re-opening starts clean: a stale filter would hide rows the operator asked
	// for and read as a bug.
	r.Update(teaKey("?"))
	if r.km.filter != "" {
		t.Fatalf("re-opened with filter %q", r.km.filter)
	}
	r.Update(teaKey("esc"))

	// `?` toggles: it closes what it opened.
	r.Update(teaKey("?"))
	r.Update(teaKey("?"))
	if r.km.open {
		t.Fatal("? did not close the overlay it opened")
	}

	// A group header click folds the group; a click on a row body does nothing.
	r.Update(teaKey("?"))
	r.render()
	head, ok := r.hits.find(hitKeyGroup + "1")
	if !ok {
		t.Fatal("no hit rect on a group header row")
	}
	before := len(r.km.items())
	r.Update(clickAt(head.x+1, head.y))
	if !r.km.collapsed[keymapGroups[1].name] || len(r.km.items()) >= before {
		t.Fatalf("group click folded=%v items %d → %d", r.km.collapsed[keymapGroups[1].name], before, len(r.km.items()))
	}
	if out := stripANSI(r.render()); strings.Contains(out, "command palette") {
		t.Fatalf("the folded group still shows its rows:\n%s", out)
	}
	r.Update(clickAt(head.x+1, head.y))
	if r.km.collapsed[keymapGroups[1].name] || len(r.km.items()) != before {
		t.Fatalf("second click did not unfold: items %d, want %d", len(r.km.items()), before)
	}

	// A filter reaches rows of a folded group: typing is how you get there.
	r.km.collapsed[keymapGroups[1].name] = true
	r.Update(typeKey("f"))
	if got := stripANSI(r.render()); !strings.Contains(got, "filter: f") {
		t.Fatalf("filter line missing:\n%s", got)
	}
}

// With a draft typed, `?` is a character, not a mode switch: an instruction may
// legitimately contain a question mark.
func TestKeymapQuestionMarkIsTextWithADraft(t *testing.T) {
	r := runningFixture(t, 120, 30, liveEvents()...)
	r.skipReveal()
	r.ta.SetValue("why")
	r.ta.CursorEnd()
	r.Update(typeKey("?"))
	if r.km.open {
		t.Fatal("? opened the keymap over a draft")
	}
	if !strings.HasSuffix(r.ta.Value(), "?") {
		t.Fatalf("draft = %q, want the ? typed", r.ta.Value())
	}
}

// The overlay pages its own list instead of scrolling the transcript behind it.
func TestKeymapOverlayScrollsItsOwnList(t *testing.T) {
	r := runningFixture(t, 120, 14, liveEvents()...)
	r.skipReveal()
	r.render()
	off := r.vp.YOffset()
	r.Update(teaKey("?"))
	r.render()
	r.Update(teaKey("pgdown"))
	if r.km.scroll == 0 {
		t.Fatal("pgdn did not page the overlay")
	}
	if r.vp.YOffset() != off {
		t.Fatalf("the transcript moved behind the overlay: %d → %d", off, r.vp.YOffset())
	}
	r.Update(teaKey("home"))
	if r.km.scroll != 0 {
		t.Fatalf("home left the overlay at %d", r.km.scroll)
	}
}

// The overlay fits any terminal: the frame is exactly the screen, and the box
// never overflows it.
func TestKeymapOverlayFits(t *testing.T) {
	for _, size := range [][2]int{{100, 30}, {80, 24}, {40, 12}, {200, 60}} {
		r := runningFixture(t, size[0], size[1], liveEvents()...)
		r.skipReveal()
		r.Update(teaKey("?"))
		out := r.render()
		lines := strings.Split(stripANSI(out), "\n")
		if len(lines) != size[1] {
			t.Fatalf("%v: overlay renders %d rows, want %d", size, len(lines), size[1])
		}
		for i, ln := range lines {
			if w := len([]rune(ln)); w > size[0] {
				t.Fatalf("%v: row %d is %d cells wide", size, i, w)
			}
		}
	}
}

// The welcome screen routes `?` to the same overlay instead of printing a hint
// line, and esc hands the keys back to the box.
func TestWelcomeQuestionMarkOpensKeymap(t *testing.T) {
	m := newModel(t.TempDir())
	m.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
	m.Update(tea.KeyPressMsg{Code: '?', Text: "?"})
	if !m.km.open {
		t.Fatal("? did not open the keymap on welcome")
	}
	if m.feedback != "" {
		t.Fatalf("feedback = %q, want no inline help line any more", m.feedback)
	}
	out := stripANSI(m.render())
	if !strings.Contains(out, "welcome") || !strings.Contains(out, "ctrl+s") {
		t.Fatalf("overlay is not the keymap:\n%s", out)
	}
	// The mouse group is one screenful down (the panel scrolls), so it is
	// reached by filter on a short terminal.
	for _, k := range []string{"r", "a", "i", "l"} {
		m.Update(typeKey(k))
	}
	if out := stripANSI(m.render()); !strings.Contains(out, "click rail row") {
		t.Fatalf("filtering does not reach the mouse group:\n%s", out)
	}
	m.Update(tea.KeyPressMsg{Code: tea.KeyEscape})
	if m.km.open {
		t.Fatal("esc did not close the keymap")
	}
}

// keymapHas reports whether the running group has a row with exactly these keys.
func keymapHas(group, keys string) bool {
	for _, g := range keymapGroups {
		if g.name != group {
			continue
		}
		for _, r := range g.rows {
			if r.keys == keys {
				return true
			}
		}
	}
	return false
}

// The keys a new operator reaches for first are each one row in the table.
func TestKeymapListsEveryKey(t *testing.T) {
	for _, keys := range []string{"x", "space (rail)", "enter (rail row)", "/btw @agent text"} {
		if !keymapHas("running", keys) {
			t.Fatalf("running group has no row %q", keys)
		}
	}
}

// One word per action: x pauses, /stop-agent cancels, ctrl+s stops the run.
func TestStopVocabulary(t *testing.T) {
	sup, _ := pipeSupervisor(t)
	r := runningFixture(t, 120, 30,
		events.NewAgentStarted("lead", "lead", "m"),
		events.NewAgentStarted("recon", "recon", "m"))
	r.sup = sup
	r.poll(true)
	r.selectRail("recon")
	r.Update(teaKey("x"))
	if hint := r.hint(); hint != "pause recon · enter confirms" {
		t.Fatalf("x hint = %q", hint)
	}

	fresh := func() *runScreen {
		r := runningFixture(t, 120, 30,
			events.NewAgentStarted("lead", "lead", "m"),
			events.NewAgentStarted("recon", "recon", "m"))
		r.sup = sup
		r.poll(true)
		return r
	}
	r = fresh()
	r.Update(teaKey("ctrl+s"))
	if hint := r.hint(); !strings.Contains(hint, "stop the run") {
		t.Fatalf("ctrl+s hint = %q", hint)
	}

	r = fresh()
	r.ta.SetValue("/stop-agent recon")
	r.Update(teaKey("enter"))
	if len(r.notices) == 0 || !strings.Contains(r.notices[len(r.notices)-1].Text, "cancel") {
		t.Fatalf("/stop-agent notice = %+v", r.notices)
	}

	if strings.Contains(keymapAll(), "stop agent") || strings.Contains(runFooter, "stop agent") {
		t.Fatal("a keymap or footer still says 'stop agent'")
	}
}

// Command descriptions say what the command does, not what it is called.
func TestCommandDescriptionsTruthful(t *testing.T) {
	want := map[string]string{
		"report":   "show the artifacts path",
		"findings": "count recorded findings",
		"btw":      "message one agent · /btw @agent text",
	}
	for _, c := range runCommands {
		if w, ok := want[c.name]; ok && c.desc != w {
			t.Fatalf("/%s description = %q, want %q", c.name, c.desc, w)
		}
	}
}

// Paused is one glyph: the runs list and the rail both draw ❚❚.
func TestPausedGlyphEverywhere(t *testing.T) {
	th := newTheme(true)
	if g, _ := runGlyph("paused", th); g != "❚❚" {
		t.Fatalf("runs list paused glyph = %q", g)
	}
	r := runningFixture(t, 120, 30, events.NewAgentStarted("lead", "lead", "m"))
	r.poll(true)
	snap := r.snapshot()
	snap.Status = events.StatusPaused
	if rail := ansi.Strip(strings.Join(renderRail(snap, th, renderOpts{Width: 120}), "\n")); !strings.Contains(rail, "❚❚") {
		t.Fatalf("rail does not show ❚❚ when paused:\n%s", rail)
	}
}

// ctrl+p cancels the in-flight call, and says so the way esc does.
func TestCtrlPNotice(t *testing.T) {
	sup, _ := pipeSupervisor(t)
	r := runningFixture(t, 120, 30, events.NewAgentStarted("lead", "lead", "m"))
	r.sup = sup
	r.poll(true)
	r.Update(teaKey("ctrl+p"))
	if len(r.notices) == 0 || !strings.Contains(r.notices[len(r.notices)-1].Text, "in-flight call is cancelled") {
		t.Fatalf("ctrl+p notice = %+v", r.notices)
	}
}

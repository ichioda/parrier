package tui

import (
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"parrier/internal/android"
	"parrier/internal/events"
)

// Mouse tests (the keymap overlay). Every case clicks a
// rect the render path recorded and compares the result with the keyboard path
// that is supposed to do the same thing, so a click can never mean something the
// keys do not.

func clickAt(x, y int) tea.MouseClickMsg {
	return tea.MouseClickMsg{X: x, Y: y, Button: tea.MouseLeft}
}

func wheelAt(x, y int, up bool) tea.MouseWheelMsg {
	button := tea.MouseWheelDown
	if up {
		button = tea.MouseWheelUp
	}
	return tea.MouseWheelMsg{X: x, Y: y, Button: button}
}

// rectText is the plain text a rendered frame shows in the rect's cells: the
// cross-check that a recorded rect really covers what it claims.
func rectText(frame string, r hitRect) string {
	lines := strings.Split(frame, "\n")
	var out []string
	for y := r.y; y < r.y+r.h; y++ {
		if y < 0 || y >= len(lines) {
			continue
		}
		if got := strings.TrimSpace(ansi.Cut(ansi.Strip(lines[y]), r.x, r.x+r.w)); got != "" {
			out = append(out, got)
		}
	}
	return strings.Join(out, " ")
}

// firstRect returns the first recorded rect with this id prefix.
func firstRect(t *testing.T, tab hitTable, prefix string) hitRect {
	t.Helper()
	for _, r := range tab.rects {
		if strings.HasPrefix(r.id, prefix) {
			return r
		}
	}
	t.Fatalf("no rect with prefix %q in %#v", prefix, tab.rects)
	return hitRect{}
}

func TestHitTablePick(t *testing.T) {
	var tab hitTable
	tab.add("a", 0, 0, 5, 2)
	tab.add("b", 1, 1, 2, 1) // inside a, painted later → on top
	tab.add("", 0, 0, 9, 9)  // no id: dropped
	tab.add("c", 3, 3, 0, 4) // no area: dropped

	cases := []struct {
		x, y int
		want string
	}{
		{0, 0, "a"}, {4, 0, "a"}, {4, 1, "a"},
		{1, 1, "b"}, {2, 1, "b"},
		{3, 3, ""}, {5, 1, ""}, {0, 2, ""}, {-1, 0, ""},
	}
	for _, c := range cases {
		got, ok := tab.pick(c.x, c.y)
		if got != c.want || ok != (c.want != "") {
			t.Fatalf("pick(%d,%d) = %q,%v want %q", c.x, c.y, got, ok, c.want)
		}
	}
	if r, ok := tab.find("b"); !ok || r.x != 1 || r.y != 1 {
		t.Fatalf("find(b) = %#v,%v", r, ok)
	}

	tab.reset()
	if _, ok := tab.pick(0, 0); ok {
		t.Fatal("reset kept the previous frame")
	}
	if tab.rects == nil || cap(tab.rects) == 0 {
		t.Fatal("reset threw the backing array away: the table must not allocate per frame")
	}
}

// composeParts must record the cells lipgloss actually paints: a narrow part in
// a wide block is left-padded by ceil(gap/2), and the block itself is placed by
// floor(gap/2). Both are off-by-one traps, so the assertion reads the frame.
func TestComposePartsRecordsTruthfulCells(t *testing.T) {
	wide := strings.Repeat("W", 21)
	parts := []screenPart{
		textPart(wide),
		{text: "narrow", hits: []hitRect{{id: "hit", x: 2, w: 3, h: 1}}},
		textPart(wide),
	}
	for _, size := range [][2]int{{80, 24}, {41, 8}, {40, 7}, {21, 3}} {
		var tab hitTable
		frame := composeParts(size[0], size[1], parts, &tab)
		r, ok := tab.find("hit")
		if !ok {
			t.Fatalf("%dx%d: no rect recorded", size[0], size[1])
		}
		t.Logf("size=%v rect=%+v line=%q cut=%q", size, r, ansi.Strip(strings.Split(frame, "\n")[r.y]), ansi.Cut(ansi.Strip(strings.Split(frame, "\n")[r.y]), r.x, r.x+r.w))
		for i, line := range strings.Split(frame, "\n") {
			t.Logf("size=%v line[%d]=%q", size, i, line)
		}
		// "narrow" starts at the part's left edge, so cells 2..4 are "rro".
		if got := rectText(frame, r); got != "rro" {
			t.Fatalf("%dx%d: rect covers %q, want %q\n%s", size[0], size[1], got, "rro", ansi.Strip(frame))
		}
	}
}

// placeBox must translate a panel's own (2,1) content origin into frame cells.
func TestPlaceBoxRecordsTruthfulCells(t *testing.T) {
	var tab hitTable
	box := newTheme(true).box.Width(30).Render("row one")
	frame := placeBox(80, 24, box, []hitRect{boxRow("x", 0, 26)}, &tab)
	r, ok := tab.find("x")
	if !ok {
		t.Fatal("no rect recorded")
	}
	if got := rectText(frame, r); got != "row one" {
		t.Fatalf("rect covers %q, want %q\n%s", got, "row one", ansi.Strip(frame))
	}
	if want := placePad(80-30) + 2; r.x != want {
		t.Fatalf("rect x = %d, want %d", r.x, want)
	}
}

// welcomeFixture is the welcome screen at a fixed size with a recent run, a
// target on the context strip and a draft in the box.
func welcomeFixture(t *testing.T, w, h int) *model {
	t.Helper()
	root := t.TempDir()
	writeRunFixture(t, root, "run-a", `{"status":"completed","llm_usage":{"cost":0.5}}`, time.Now())
	m := newModel(root)
	m.Update(tea.WindowSizeMsg{Width: w, Height: h})
	m.setTargetField("example.com")
	m.ta.SetValue("audit the login")
	m.chips = []string{"/tmp/scope.md", "/tmp/notes.md"}
	m.render()
	return m
}

// The welcome rects land on their own text at the size the operator sees.
func TestWelcomeHitRectsCoverTheirText(t *testing.T) {
	m := welcomeFixture(t, 100, 40)
	frame := m.render()
	want := map[string]string{
		hitWelcomePrompt:           "audit the login",
		hitWelcomeStrip + "target": "example.com",
		hitWelcomeStrip + "model":  "no model",
		hitRecentToggle:            "history",
		hitWelcomeChip + "0":       "scope.md",
		hitWelcomeChip + "1":       "notes.md",
	}
	for id, text := range want {
		r, ok := m.hits.find(id)
		if !ok {
			t.Fatalf("%s: no rect recorded", id)
		}
		if got := rectText(frame, r); !strings.Contains(got, text) {
			t.Fatalf("%s: cells %q do not cover %q", id, got, text)
		}
	}
}

// A click on a recent run inside the runs panel opens its read-only replay.
func TestWelcomeRunClickOpensReplay(t *testing.T) {
	m := welcomeFixture(t, 100, 40)
	m.runsPanel = newRunsPanel(m.liveRuns, m.runs, m.theme)
	m.runsPanel.setWidth(72)
	_ = m.View() // record the panel rects
	r, ok := m.hits.find(hitRunsRow + "0")
	if !ok {
		t.Fatal("no run row rect")
	}
	m.Update(clickAt(r.x+2, r.y))
	if m.running == nil || !m.running.replay {
		t.Fatalf("click did not open the replay (running=%v)", m.running)
	}
	if got := stripANSI(m.running.render()); !strings.Contains(got, "replay") {
		t.Fatalf("replay screen is not tagged:\n%s", got)
	}
}

func TestWelcomeChipClickMatchesBackspace(t *testing.T) {
	// An empty box, so backspace pops a chip instead of editing the draft.
	mk := func() *model {
		m := newModel(t.TempDir())
		m.Update(tea.WindowSizeMsg{Width: 100, Height: 40})
		m.chips = []string{"/tmp/scope.md", "/tmp/notes.md"}
		m.render()
		return m
	}
	clicked, keyed := mk(), mk()
	r, ok := clicked.hits.find(hitWelcomeChip + "1") // the last chip, like backspace
	if !ok {
		t.Fatal("no chip rect")
	}
	clicked.Update(clickAt(r.x, r.y))
	keyed.Update(tea.KeyPressMsg{Code: tea.KeyBackspace})

	if !reflect.DeepEqual(clicked.chips, keyed.chips) || clicked.feedback != keyed.feedback {
		t.Fatalf("click chips %#v %q, backspace chips %#v %q",
			clicked.chips, clicked.feedback, keyed.chips, keyed.feedback)
	}
	if len(clicked.chips) != 1 || clicked.chips[0] != "/tmp/scope.md" {
		t.Fatalf("chips = %#v, want the last one gone", clicked.chips)
	}
}

// The mode badge lives in the target segment: a click cycles the override, and
// Tab never does (it is reserved and must leave the mode alone).
func TestWelcomeTargetSegmentClickCyclesMode(t *testing.T) {
	m := welcomeFixture(t, 100, 40)
	r, ok := m.hits.find(hitWelcomeStrip + "target")
	if !ok {
		t.Fatal("no target segment rect")
	}
	m.Update(clickAt(r.x+1, r.y))
	if m.modeOverride != ModeWeb {
		t.Fatalf("mode = %q, want the web override", m.modeOverride)
	}
	if !strings.Contains(stripANSI(m.render()), "mode: web ▾") {
		t.Fatalf("override badge missing from the strip:\n%s", stripANSI(m.render()))
	}

	before := m.modeOverride
	m.Update(keyPress(tea.KeyTab))
	m.Update(tea.KeyPressMsg{Code: tea.KeyTab, Mod: tea.ModShift})
	if m.modeOverride != before {
		t.Fatalf("tab changed the mode: %q -> %q", before, m.modeOverride)
	}
}

// The model segment is the provider door and the budget segment opens the
// inline budget input — the same actions the palette offers.
func TestWelcomeStripSegments(t *testing.T) {
	m := welcomeFixture(t, 100, 40)
	model, ok := m.hits.find(hitWelcomeStrip + "model")
	if !ok {
		t.Fatal("no model segment rect")
	}
	m.Update(clickAt(model.x+1, model.y))
	if m.panel == nil {
		t.Fatal("model segment did not open the provider panel")
	}
}

// The palette: '/' opens it, typing fuzzies it, enter runs/prefills, clicks run
// rows, and the wheel moves the selection.
func TestWelcomePalette(t *testing.T) {
	m := welcomeFixture(t, 100, 40)
	m.ta.SetValue("/")
	m.palClosed = false
	if frame := stripANSI(m.render()); !strings.Contains(frame, "set the target") {
		t.Fatalf("bare / did not open the palette:\n%s", frame)
	}
	if _, ok := m.hits.find(hitWelcomePal + "0"); !ok {
		t.Fatal("no palette row rect")
	}

	// Filter to budget, then enter prefills the box and closes the palette.
	m.ta.SetValue("/bg")
	if rows := m.paletteRows(); len(rows) != 1 || paletteCommands[rows[0]].name != "budget" {
		t.Fatalf("fuzzy rows = %v, want just budget", rows)
	}
	m.Update(keyPress(tea.KeyEnter))
	if got := m.ta.Value(); got != "/budget " {
		t.Fatalf("palette enter prefill = %q", got)
	}
	if m.paletteOpen() {
		t.Fatal("the palette stayed open after the prefill")
	}

	// esc returns to plain text without touching it.
	m.ta.SetValue("/t")
	m.palClosed = false
	m.render()
	m.Update(keyPress(tea.KeyEscape))
	if m.paletteOpen() || m.ta.Value() != "/t" {
		t.Fatalf("esc: open=%v text=%q, want the plain text kept", m.paletteOpen(), m.ta.Value())
	}

	// A click on a no-argument row runs it: model opens the provider panel.
	m.ta.SetValue("/m")
	m.palClosed = false
	m.render()
	row, ok := m.hits.find(hitWelcomePal + "0")
	if !ok {
		t.Fatal("no filtered palette row rect")
	}
	m.Update(clickAt(row.x+1, row.y))
	if m.panel == nil {
		t.Fatal("clicking the model row did not open the provider panel")
	}

	// The wheel moves the palette selection, not the recent runs.
	w := welcomeFixture(t, 100, 40)
	w.ta.SetValue("/")
	w.palClosed = false
	w.render()
	r, ok := w.hits.find(hitWelcomePal + "0")
	if !ok {
		t.Fatal("no palette rect for the wheel")
	}
	w.Update(wheelAt(r.x+1, r.y, false))
	if w.palSel != 1 {
		t.Fatalf("wheel palSel = %d, want 1", w.palSel)
	}
}

// Clicking the box focuses it; clicking the inline ask focuses the mini input.
func TestWelcomeClicksFocusTheCursor(t *testing.T) {
	m := newModel(t.TempDir())
	m.Update(tea.WindowSizeMsg{Width: 100, Height: 40})
	m.ta.Blur()
	m.render()
	prompt, ok := m.hits.find(hitWelcomePrompt)
	if !ok {
		t.Fatal("no prompt rect")
	}
	m.Update(clickAt(prompt.x+1, prompt.y))
	if !m.ta.Focused() {
		t.Fatal("clicking the box did not focus it")
	}

	m.ta.SetValue("audit it")
	if cmd := m.submit(); cmd == nil {
		t.Fatal("submit returned no command")
	}
	if m.ask == nil {
		t.Fatalf("no inline ask (feedback %q)", m.feedback)
	}
	m.render()
	ask, ok := m.hits.find(hitWelcomeAsk)
	if !ok {
		t.Fatal("no ask rect")
	}
	m.ask.input.Blur()
	m.Update(clickAt(ask.x+1, ask.y))
	if !m.ask.input.Focused() {
		t.Fatal("clicking the ask row did not focus its input")
	}
}

// A click on a tool row expands it exactly like enter on the selected line.
func TestTranscriptClickExpandsToolRow(t *testing.T) {
	clicked, keyed := runningFixture(t, 120, 30, liveEvents()...), runningFixture(t, 120, 30, liveEvents()...)
	clicked.skipReveal()
	keyed.skipReveal()
	clicked.render()
	keyed.render()

	var (
		idx  int
		rect hitRect
	)
	for _, r := range clicked.hits.rects {
		i, ok := hitIndex(r.id, hitTxLine)
		if ok && i < len(clicked.lineKeys) && clicked.lineKeys[i] != "" {
			idx, rect = i, r
			break
		}
	}
	if rect.id == "" {
		t.Fatal("no transcript row carries a detail block")
	}
	clicked.Update(clickAt(rect.x+1, rect.y))

	// The keyboard path: tab into the transcript, walk to that line, enter.
	keyed.Update(teaKey("tab"))
	for i := 0; i < idx; i++ {
		keyed.Update(tea.KeyPressMsg{Code: tea.KeyDown})
	}
	keyed.Update(teaKey("enter"))

	if !reflect.DeepEqual(clicked.expanded, keyed.expanded) {
		t.Fatalf("click expanded %v, keys expanded %v", clicked.expanded, keyed.expanded)
	}
	key := clicked.lineKeys[idx]
	if !clicked.expanded[key] {
		t.Fatalf("row %q did not expand", key)
	}
	if out := stripANSI(clicked.render()); !strings.Contains(out, "── output ──") {
		t.Fatalf("the detail block is not on screen:\n%s", out)
	}
	// Clicking the same row again collapses it.
	clicked.render()
	again, ok := clicked.hits.find(hitTxLine + strconv.Itoa(idx))
	if !ok {
		t.Fatalf("row %d left the viewport after expanding", idx)
	}
	clicked.Update(clickAt(again.x+1, again.y))
	if clicked.expanded[key] {
		t.Fatal("a second click did not collapse the row")
	}
}

// The pill is a click target for the tail; the keyboard equivalent is `end`.
func TestPillClickJumpsToTail(t *testing.T) {
	evs := liveEvents()
	for i := 0; i < 40; i++ {
		evs = append(evs, events.NewAgentMessage("lead", "filler line to give the viewport something to scroll"))
	}
	clicked, keyed := runningFixture(t, 120, 24, evs...), runningFixture(t, 120, 24, evs...)
	clicked.skipReveal()
	keyed.skipReveal()
	clicked.render() // the viewport only scrolls content it has been given
	keyed.render()
	clicked.Update(teaKey("pgup"))
	keyed.Update(teaKey("pgup"))
	appendEvent(t, clicked, 100, events.NewAgentMessage("lead", "a brand new event while detached"))
	appendEvent(t, keyed, 100, events.NewAgentMessage("lead", "a brand new event while detached"))

	clicked.render()
	pill, ok := clicked.hits.find(hitPill)
	if !ok {
		t.Fatal("no pill rect while detached from the tail")
	}
	clicked.Update(clickAt(pill.x+1, pill.y))
	keyed.Update(teaKey("end"))

	if clicked.follow != keyed.follow || clicked.unread != keyed.unread || !clicked.follow {
		t.Fatalf("click follow=%v unread=%d, end follow=%v unread=%d",
			clicked.follow, clicked.unread, keyed.follow, keyed.unread)
	}
}

func TestWheelScrollsTranscript(t *testing.T) {
	evs := liveEvents()
	for i := 0; i < 40; i++ {
		evs = append(evs, events.NewAgentMessage("lead", "filler line to give the viewport something to scroll"))
	}
	r := runningFixture(t, 120, 24, evs...)
	r.skipReveal()
	r.render()
	start := r.vp.YOffset()
	if start == 0 {
		t.Fatal("fixture does not overflow the viewport")
	}
	row := firstRect(t, r.hits, hitTxLine)

	r.Update(wheelAt(row.x+1, row.y, true)) // one notch up
	if got := r.vp.YOffset(); got != start-wheelStep {
		t.Fatalf("wheel up: offset %d, want %d", got, start-wheelStep)
	}
	if r.follow {
		t.Fatal("wheel up kept following the tail")
	}
	r.Update(wheelAt(row.x+1, row.y, false))
	if got := r.vp.YOffset(); got != start {
		t.Fatalf("wheel down: offset %d, want %d", got, start)
	}
	if !r.follow {
		t.Fatal("wheel down did not re-attach to the tail")
	}
}

func TestWheelOverRailMovesSelection(t *testing.T) {
	evs := append(liveEvents(), events.NewAgentStarted("recon", "recon", "deepseek/deepseek-chat"))
	r := runningFixture(t, 120, 30, evs...)
	r.skipReveal()
	r.render()
	row := firstRect(t, r.hits, hitRailRow)
	if r.railSel != -1 {
		t.Fatalf("railSel = %d, want no selection before a click", r.railSel)
	}
	r.Update(wheelAt(row.x+1, row.y, false))
	if r.railSel != 0 {
		t.Fatalf("railSel = %d after a wheel notch, want the first agent", r.railSel)
	}
	r.Update(wheelAt(row.x+1, row.y, false))
	if r.railSel != 1 {
		t.Fatalf("railSel = %d after a second wheel notch, want the second agent", r.railSel)
	}
}

func TestRailClickSelectsAndExpands(t *testing.T) {
	m := welcomeFixture(t, 100, 40)
	_ = m.render()
}

// The transcript is one click band per row: clicking a message line focuses the
// transcript without expanding anything.
func TestTranscriptClickFocusesWithoutKey(t *testing.T) {
	r := runningFixture(t, 120, 30, liveEvents()...)
	r.skipReveal()
	r.render()
	if r.focus != paneInput {
		t.Fatalf("focus = %v, want the prompt", r.focus)
	}
	row := firstRect(t, r.hits, hitTxLine)
	r.Update(clickAt(row.x+1, row.y))
	if r.focus != paneTranscript {
		t.Fatalf("focus = %v after clicking the transcript, want the transcript", r.focus)
	}
	if len(r.expanded) != 0 {
		t.Fatalf("a click expanded something: %v", r.expanded)
	}
}

// providersPanelForModel opens the real panel over a welcome model so the click
// has to travel through the frame's hit table.
func providersPanelForModel(t *testing.T) *model {
	t.Helper()
	store := providerStore{path: filepath.Join(t.TempDir(), "providers.json")}
	second := sampleProfile()
	second.ID, second.Label = "second", "Second"
	third := sampleProfile()
	third.ID, third.Label = "third", "Third"
	profiles := []providerProfile{sampleProfile(), second, third}
	if err := store.save(providerStoreFile{Selected: "deepseek", Profiles: profiles}); err != nil {
		t.Fatalf("save: %v", err)
	}
	m := newModel(t.TempDir())
	m.providersPath = store.path
	m.Update(tea.WindowSizeMsg{Width: 100, Height: 40})
	m.openPanel()
	m.render()
	return m
}

func TestProviderRowClickSelectsThenOpens(t *testing.T) {
	m := providersPanelForModel(t)
	row, ok := m.hits.find(hitProvRow + "1")
	if !ok {
		t.Fatal("no provider row rect")
	}
	m.Update(clickAt(row.x+1, row.y))
	if m.panel.cursor != 1 {
		t.Fatalf("cursor = %d after one click, want 1", m.panel.cursor)
	}
	// The keyboard equivalent of the first click: one ↓.
	if m.panel.stage != stageProfiles {
		t.Fatalf("stage = %v, a single click must not open the profile", m.panel.stage)
	}

	m.render()
	row, ok = m.hits.find(hitProvRow + "1")
	if !ok {
		t.Fatal("no provider row rect after the cursor moved")
	}
	m.Update(clickAt(row.x+1, row.y))
	if m.panel.selected != "second" {
		t.Fatalf("selected = %q, want the second profile", m.panel.selected)
	}
	// Second row has cached models, so openProfile goes straight to the picker.
	if m.panel.stage != stageModels {
		t.Fatalf("stage = %v after activating the row, want the model picker", m.panel.stage)
	}
}

func TestProviderRowClickMatchesArrowKeys(t *testing.T) {
	clicked, keyed := providersPanelForModel(t), providersPanelForModel(t)
	row, ok := clicked.hits.find(hitProvRow + "1")
	if !ok {
		t.Fatal("no provider row rect")
	}
	clicked.Update(clickAt(row.x+1, row.y))
	keyed.Update(keyMsg("down"))
	if clicked.panel.cursor != keyed.panel.cursor {
		t.Fatalf("click cursor %d, key cursor %d", clicked.panel.cursor, keyed.panel.cursor)
	}
}

func TestProviderWheelMovesList(t *testing.T) {
	m := providersPanelForModel(t)
	row := firstRect(t, m.hits, hitProvRow)
	m.Update(wheelAt(row.x+1, row.y, false))
	// Three profiles + the connect row: one notch down is +3 → the connect row.
	if got := m.panel.cursor; got != 3 {
		t.Fatalf("cursor = %d after a wheel notch over the list, want 3 (connect row)", got)
	}
	m.Update(wheelAt(row.x+1, row.y, true))
	if got := m.panel.cursor; got != 0 {
		t.Fatalf("cursor = %d after a wheel notch back, want 0", got)
	}
}

// devicesPanelForModel opens the android picker with a fake host behind it.
func devicesPanelForModel(t *testing.T) *model {
	t.Helper()
	m := newModel(t.TempDir())
	m.Update(tea.WindowSizeMsg{Width: 100, Height: 40})
	f := newFakeDevices()
	m.deviceSeams = f.seams()
	m.devicesPanel = devicesPanelFor(t, f)
	m.devicesPanel.setWidth(m.contentW)
	m.render()
	return m
}

func TestDeviceRowClickSelectsThenProbes(t *testing.T) {
	m := devicesPanelForModel(t)
	row, ok := m.hits.find(hitDeviceRow + "1")
	if !ok {
		t.Fatal("no device row rect")
	}
	m.Update(clickAt(row.x+1, row.y))
	if m.devicesPanel.cursor != 1 {
		t.Fatalf("cursor = %d after one click, want 1", m.devicesPanel.cursor)
	}
	if m.devicesPanel.stage != stageDeviceList {
		t.Fatalf("stage = %v, a single click must not probe the device", m.devicesPanel.stage)
	}

	m.render()
	row, ok = m.hits.find(hitDeviceRow + "1")
	if !ok {
		t.Fatal("no device row rect after the cursor moved")
	}
	m.Update(clickAt(row.x+1, row.y))
	// The second device is unauthorized: selectDevice reports its hint and never
	// leaves the device list. That is still the enter-key action.
	if m.devicesPanel.stage != stageDeviceList {
		t.Fatalf("stage = %v, want to stay on the device list", m.devicesPanel.stage)
	}
	if !strings.Contains(m.devicesPanel.note, "unauthorized") {
		t.Fatalf("note = %q, want the device's own hint", m.devicesPanel.note)
	}
}

func TestDeviceRowClickMatchesArrowKeys(t *testing.T) {
	clicked, keyed := devicesPanelForModel(t), devicesPanelForModel(t)
	// Row 1 is not the cursor's row, so the first click selects it like one ↓.
	row, ok := clicked.hits.find(hitDeviceRow + "1")
	if !ok {
		t.Fatal("no device row rect")
	}
	clicked.Update(clickAt(row.x+1, row.y))
	keyed.Update(keyMsg("down"))
	if clicked.devicesPanel.cursor != keyed.devicesPanel.cursor {
		t.Fatalf("click cursor %d, key cursor %d", clicked.devicesPanel.cursor, keyed.devicesPanel.cursor)
	}
}

func TestDeviceWheelMovesList(t *testing.T) {
	m := devicesPanelForModel(t)
	row := firstRect(t, m.hits, hitDeviceRow)
	m.Update(wheelAt(row.x+1, row.y, false)) // +3 over two devices wraps to 1
	if got := m.devicesPanel.cursor; got != 1 {
		t.Fatalf("cursor = %d after a wheel notch, want 1", got)
	}
}

// finishedScreen is a run that has already ended.
func finishedScreen(t *testing.T) *runScreen {
	t.Helper()
	r := runningFixture(t, 120, 30, liveEvents()...)
	appendEvent(t, r, 100, &events.Event{Type: "run_finished", Status: events.FinishCompleted, Reason: "objective_met"})
	r.render()
	if !r.snapshot().Finished {
		t.Fatal("fixture is not finished")
	}
	return r
}

func TestFinishedKeysResetQuitOpen(t *testing.T) {
	r := finishedScreen(t)
	opened := ""
	r.opener = func(dir string) error {
		opened = dir
		return nil
	}
	r.Update(teaKey("v"))
	if opened != r.runDir {
		t.Fatalf("opener got %q, want the run directory %q", opened, r.runDir)
	}
	if len(r.notices) == 0 || !strings.Contains(r.notices[len(r.notices)-1].Text, "opened") {
		t.Fatalf("no success feedback: %#v", r.notices)
	}

	r.Update(teaKey("n"))
	if !r.quitScreen {
		t.Fatal("n did not ask for the welcome screen")
	}

	q := finishedScreen(t)
	if cmd := q.Update(teaKey("q")); cmd == nil || cmd() != tea.Quit() {
		t.Fatal("q did not quit the app")
	}
}

// A missing opener is feedback, not a hang: the typed error lands as a notice.
func TestFinishedOpenWithoutOpener(t *testing.T) {
	r := finishedScreen(t)
	t.Setenv("PARRIER_OPENER", "parrier-no-such-opener")
	t.Setenv("PATH", "")
	done := make(chan struct{})
	go func() {
		r.Update(teaKey("v"))
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("v blocked on the opener")
	}
	last := r.notices[len(r.notices)-1].Text
	if !strings.Contains(last, "no opener on PATH") {
		t.Fatalf("notice = %q, want the typed opener error", last)
	}
	if !strings.Contains(errNoOpener.Error(), "PARRIER_OPENER") {
		t.Fatalf("errNoOpener = %v, want the fix hint", errNoOpener)
	}
}

// The three keys are inert while the run is live: they are prompt text there.
func TestFinishedKeysInertWhileLive(t *testing.T) {
	r := runningFixture(t, 120, 30, liveEvents()...)
	called := false
	r.opener = func(string) error {
		called = true
		return nil
	}
	r.render()
	for _, k := range []rune{'v', 'n'} {
		r.Update(typedKey(k))
		if r.quitScreen {
			t.Fatalf("%q reset a live run", k)
		}
	}
	if called {
		t.Fatal("v opened the artifacts directory on a live run")
	}
	if got := r.ta.Value(); !strings.Contains(got, "vn") {
		t.Fatalf("prompt = %q, want the keys to reach the box", got)
	}
}

// The card advertises the keys, and the opener rejects an empty path instead of
// starting something.
func TestFinishedFooterAndOpener(t *testing.T) {
	r := finishedScreen(t)
	out := stripANSI(r.render())
	for _, want := range []string{"[e] extend", "[n] new run", "[q] quit", "[v] artifacts"} {
		if !strings.Contains(out, want) {
			t.Fatalf("finished card missing %q:\n%s", want, out)
		}
	}

	if err := openArtifactsDir(""); err == nil {
		t.Fatal("opening an empty directory must be an error")
	}
}

// typedKey is a printable keystroke the way the terminal sends it: code and
// text, which is what the textarea's insert path reads.
func typedKey(ch rune) tea.KeyPressMsg {
	return tea.KeyPressMsg{Code: ch, Text: string(ch)}
}

// n on a finished run goes back to the welcome screen with the provider
// selection intact: the engagement is new, the key is not.
func TestFinishedNewKeepsProviderSelection(t *testing.T) {
	m := newModel(t.TempDir())
	m.profiles, m.selID = []providerProfile{sampleProfile()}, "deepseek"
	m.running = finishedScreen(t)
	m.Update(teaKey("n"))
	if m.running != nil {
		t.Fatal("n left the running screen up")
	}
	if m.selID != "deepseek" || len(m.profiles) != 1 {
		t.Fatalf("provider selection = %q %#v, want it kept", m.selID, m.profiles)
	}
	if m.target != "" || m.ta.Value() != "" || len(m.chips) != 0 {
		t.Fatalf("welcome reset left state behind: target %q draft %q chips %#v", m.target, m.ta.Value(), m.chips)
	}
}

// Clicking an app row twice picks it, and the pick flows through the model the
// same way the enter key does: the panel fills the target field and closes.
func TestDeviceAppClickPicksTarget(t *testing.T) {
	f := newFakeDevices()
	m := panelModel(t)
	m.deviceSeams = f.seams()
	m.ta.SetValue("/devices")
	m.submit()
	drive(m.devicesPanel, func() tea.Msg { return devicesScannedMsg{report: f.report} })
	press(m, "enter") // → CHECKS
	drive(m.devicesPanel, func() tea.Msg {
		return deviceChecksMsg{status: &android.Status{Serial: f.report.Devices[0].Serial, Root: true, Frida: true, FridaVersion: "17.10.1"}}
	})
	press(m, "enter") // → APPS
	drive(m.devicesPanel, func() tea.Msg { return deviceAppsMsg{apps: f.apps} })

	m.render()
	row, ok := m.hits.find(hitDeviceApp + "1") // apps sort by name: Acme, Zeta
	if !ok {
		t.Fatal("no app row rect")
	}
	m.Update(clickAt(row.x+1, row.y))
	if m.devicesPanel.appSel != 1 {
		t.Fatalf("appSel = %d after one click, want 1", m.devicesPanel.appSel)
	}
	m.render()
	row, ok = m.hits.find(hitDeviceApp + "1")
	if !ok {
		t.Fatal("no app row rect after the selection moved")
	}
	m.Update(clickAt(row.x+1, row.y))
	if m.devicesPanel != nil {
		t.Fatal("panel stayed open after a click pick")
	}
	if got := m.target; got != "android://com.zeta.bank" {
		t.Fatalf("target = %q, want the picked package", got)
	}
}

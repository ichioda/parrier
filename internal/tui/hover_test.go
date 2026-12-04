package tui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"parrier/internal/events"
)

// underline detection: lipgloss v2 composes SGR params, so match the
// underline code (4) as a param rather than a literal sequence.
func hasUnderline(s string) bool {
	for _, m := range sgrSeq.FindAllStringSubmatch(s, -1) {
		for _, p := range strings.Split(m[1], ";") {
			if p == "4" {
				return true
			}
		}
	}
	return false
}

// TestHoverRailRowUnderlines pins the rail hover: the hovered agent row
// underlines, the others do not, and the frame stays foreground-only.
func TestHoverRailRowUnderlines(t *testing.T) {
	snap := Snapshot{
		Agents: []AgentState{
			{Name: "lead", Role: "lead", Kind: KindLead, Label: "lead", State: AgentWorking},
			{Name: "recon", Role: "recon", Kind: KindWorker, Label: "recon", State: AgentWorking},
		},
		Status: events.StatusLive,
	}
	plain := strings.Join(renderRail(snap, newTheme(true), renderOpts{}), "\n")
	hot := strings.Join(renderRail(snap, newTheme(true), renderOpts{Hover: hitRailRow + "1"}), "\n")
	if hasUnderline(plain) {
		t.Fatalf("no hover, no underline:\n%s", plain)
	}
	if !hasUnderline(hot) {
		t.Fatal("hovered rail row must underline")
	}
	n := 0
	for _, l := range strings.Split(hot, "\n") {
		if hasUnderline(l) {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("exactly one row underlines, got %d:\n%s", n, hot)
	}
	if bg := backgroundSGR(hot); len(bg) != 0 {
		t.Fatalf("hover must stay foreground-only (§7): %v", bg)
	}
}

// TestMouseMotionTracksHover pins the running-screen motion path: the pointer
// picks the last frame's rect, and moving off everything clears the id.
func TestMouseMotionTracksHover(t *testing.T) {
	r := runningFixture(t, 120, 34,
		events.NewRunStarted("run-x", "example.com", "m", "high", 0),
		events.NewAgentStarted("lead", "lead", "m"),
	)
	r.render()
	rect, ok := r.hits.find(hitTicker)
	if !ok {
		t.Fatal("ticker rect missing")
	}
	r.Update(tea.MouseMotionMsg{X: rect.x, Y: rect.y})
	if r.hoverID != hitTicker {
		t.Fatalf("hover over ticker = %q, want %q", r.hoverID, hitTicker)
	}
	// The hint row at the bottom carries no rect: hover clears.
	r.Update(tea.MouseMotionMsg{X: 0, Y: r.h - 1})
	if r.hoverID != "" {
		t.Fatalf("hover off every rect must clear, got %q", r.hoverID)
	}
	// A rail row rect resolves to its agent id.
	rail, ok := r.hits.find(hitRailRow + "0")
	if !ok {
		t.Fatal("rail rect missing")
	}
	r.Update(tea.MouseMotionMsg{X: rail.x, Y: rail.y})
	if r.hoverID != hitRailRow+"0" {
		t.Fatalf("hover over rail row = %q, want %q", r.hoverID, hitRailRow+"0")
	}
}

// TestWelcomeHoverSkipsInputs pins the welcome hover: clickables underline,
// the prompt box (an input) never does.
func TestWelcomeHoverSkipsInputs(t *testing.T) {
	m := newModel(t.TempDir())
	m.runs = []runInfo{{Name: "run-x"}} // the recent trigger needs a run
	m.hoverID = hitRecentToggle
	if out := m.render(); !hasUnderline(out) {
		t.Fatal("hovered recent trigger must underline")
	}
	m.hoverID = hitWelcomePrompt // an input: no hover treatment anywhere
	if out := m.render(); hasUnderline(out) {
		t.Fatal("the prompt box is an input and must not underline")
	}
}

// The to-do tab reads as a plan: active first, then pending, then done; the
// tab wears done/total; rows fit the rail; overflow says how much is hidden;
// the caret only shows while the panel owns the keys — and enter opens the
// row that is drawn selected.
func TestTodoTabOrderProgressAndOverflow(t *testing.T) {
	r := runningFixture(t, 120, 34, events.NewAgentStarted("lead", "lead", "m"))
	dir := filepath.Join(r.runDir, "workspace", ".todos")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	long := "probe the auth boundary beyond the first gate and keep going well past the rail width"
	items := `{"id":"t0","content":"finished first","status":"done","priority":"high"},` +
		`{"id":"t1","content":"` + long + `","status":"in_progress","priority":"high"}`
	for i := 2; i <= 9; i++ {
		items += `,{"id":"t` + string(rune('0'+i)) + `","content":"short item ` + string(rune('0'+i)) + `","status":"pending","priority":"low"}`
	}
	if err := os.WriteFile(filepath.Join(dir, "lead.json"), []byte("["+items+"]"), 0o644); err != nil {
		t.Fatal(err)
	}

	got := detailItems(r.snapshot(), r.runDir, "", detailTodos)
	if got[0].Tag != "in_progress" || got[len(got)-1].Tag != "done" {
		t.Fatalf("order = %q … %q, want in_progress first, done last", got[0].Tag, got[len(got)-1].Tag)
	}

	menu := renderDetailMenu(nil, r.snapshot(), r.runDir, "", detailTodos, 0, false, 8, newTheme(true), false, railWidth)
	var dump []string
	for _, l := range menu {
		if w := ansi.StringWidth(l.text); w > railWidth {
			t.Fatalf("row exceeds the rail: %d cells: %q", w, l.text)
		}
		dump = append(dump, ansi.Strip(l.text))
	}
	text := strings.Join(dump, "\n")
	if !strings.Contains(dump[0], "to-do 1/10") {
		t.Fatalf("tab must show done/total progress: %q", dump[0])
	}
	// At index=0 (start==0), the active item leads directly under the rule
	// without repeating a duplicate "▶ now:" banner.
	if strings.Contains(text, "▶ now:") {
		t.Fatalf("duplicate pinned now line shown at top of list:\n%s", text)
	}
	if !strings.Contains(dump[2], "▶") || !strings.Contains(dump[2], "probe the auth") {
		t.Fatalf("active item must lead: %q", dump[2])
	}
	if !strings.Contains(text, "more") {
		t.Fatalf("overflow must say how much is hidden:\n%s", text)
	}
	if strings.Contains(text, "›") {
		t.Fatalf("an unfocused panel must not draw a selection:\n%s", text)
	}
	focused := renderDetailMenu(nil, r.snapshot(), r.runDir, "", detailTodos, 0, true, 8, newTheme(true), false, railWidth)
	if !strings.Contains(ansi.Strip(focused[2].text), "›") {
		t.Fatalf("a focused panel must mark the selected row: %q", ansi.Strip(focused[2].text))
	}
	// Once scrolled past the active item (start > 0), the pinned "▶ now:" line
	// appears so the active step remains visible.
	scrolled := renderDetailMenu(nil, r.snapshot(), r.runDir, "", detailTodos, 6, true, 8, newTheme(true), false, railWidth)
	if got := ansi.Strip(scrolled[2].text); !strings.Contains(got, "▶ now: probe the auth") {
		t.Fatalf("scrolled panel must pin active step: %q", got)
	}
	r.detailTab, r.detailIndex = detailTodos, 0
	r.openDetail()
	if !strings.Contains(r.detail.body, "probe the auth boundary") {
		t.Fatalf("enter must open the row drawn first, got:\n%s", r.detail.body)
	}
}

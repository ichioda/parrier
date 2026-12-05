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

func TestDetailMenuTabsScopesAndModalCopy(t *testing.T) {
	r := runningFixture(t, 120, 34,
		events.NewFinding(events.FindingRecorded{
			ID: "v1", Title: "SQL injection", Severity: "critical", AgentName: "recon",
			Description: "boolean bypass", Evidence: "id=1 returns users", POC: "' OR 1=1--",
			CVSSVector: "CVSS:3.1/AV:N/AC:L", Endpoints: []string{"POST /login"},
			Remediation: "parameterize", Counterevidence: "no WAF observed",
			SeverityChangeConditions: "requires valid session",
			ConfidenceRationale:      "directly reproduced",
		}),
		events.NewFinding(events.FindingRecorded{ID: "v2", Title: "Other issue", Severity: "low", AgentName: "lead"}),
	)
	r.poll(true)
	writeTodoFixture(t, r.runDir, "lead", "coordinate")
	writeTodoFixture(t, r.runDir, "recon", "map endpoints")
	if err := os.MkdirAll(filepath.Join(r.runDir, "workspace"), 0o755); err != nil {
		t.Fatal(err)
	}
	notes := "- [lead] general observation (2026-01-01T00:00:00Z)\n- [recon] endpoint observation (2026-01-01T00:00:01Z)\n"
	if err := os.WriteFile(filepath.Join(r.runDir, "workspace", "notes.md"), []byte(notes), 0o600); err != nil {
		t.Fatal(err)
	}

	leadMenu := renderDetailMenu(nil, r.snapshot(), r.runDir, "", detailVulns, 0, false, 20, r.th, false, railWidth)
	if got := len(detailItems(r.snapshot(), r.runDir, "", detailVulns)); got != 2 {
		t.Fatalf("lead vulns=%d, want all findings", got)
	}
	if got := len(detailItems(r.snapshot(), r.runDir, "", detailNotes)); got != 2 {
		t.Fatalf("lead notes=%d, want all notes", got)
	}
	if got := len(detailItems(r.snapshot(), r.runDir, "recon", detailVulns)); got != 1 {
		t.Fatalf("recon vulns=%d, want only its finding", got)
	}
	if got := len(detailItems(r.snapshot(), r.runDir, "recon", detailNotes)); got != 1 {
		t.Fatalf("recon notes=%d, want only its note", got)
	}
	if len(leadMenu) == 0 {
		t.Fatal("detail menu did not render")
	}

	r.detailTab, r.detailIndex = detailVulns, 0
	r.openDetail()
	if !r.detail.open || !strings.Contains(r.detail.body, "boolean bypass") || !strings.Contains(r.detail.body, "id=1 returns users") || !strings.Contains(r.detail.body, "' OR 1=1--") || !strings.Contains(r.detail.body, "parameterize") {
		t.Fatalf("finding context is incomplete:\n%s", r.detail.body)
	}
	copied := ""
	oldClipboard := writeClipboard
	writeClipboard = func(text string) error { copied = text; return nil }
	defer func() { writeClipboard = oldClipboard }()
	r.detail.handleKey(tea.KeyPressMsg{Code: 'y'}, writeClipboard)
	if copied != r.detail.body || r.detail.notice != "copied" {
		t.Fatalf("copy notice/body=%q/%q", r.detail.notice, copied)
	}
}

func TestDetailTabBarIsHorizontalAndClickLands(t *testing.T) {
	r := runningFixture(t, 120, 34,
		events.NewAgentStarted("lead", "", ""),
		events.NewAgentStarted("recon", "recon", "m", "lead"),
		events.NewFinding(events.FindingRecorded{ID: "v1", Title: "XSS", Severity: "high", AgentName: "recon"}),
	)
	r.poll(true)

	// The tab bar is ONE line: all three tabs side by side.
	menu := renderDetailMenu(nil, r.snapshot(), r.runDir, r.agentFilter, r.detailTab, r.detailIndex, r.detailFocus, 20, r.th, false, railWidth)
	if len(menu) == 0 || len(stripANSI(menu[0].text)) == 0 {
		t.Fatal("tab bar did not render")
	}
	bar := stripANSI(menu[0].text)
	for _, want := range []string{"findings 1", "to-do 0", "notes 0"} {
		if !strings.Contains(bar, want) {
			t.Fatalf("tab bar is not horizontal (missing %q): %q", want, bar)
		}
	}

	// Clicking a tab at its rendered cells must switch the tab — the old
	// zero-value railLine painted lead-row rects over the menu, so a tab click
	// opened the lead's chat instead.
	r.render()
	rect, ok := r.hits.find(hitDetailTab + string(detailNotes))
	if !ok {
		t.Fatal("no hit rect for the notes tab — segments were not recorded")
	}
	r.onClick(tea.MouseClickMsg{X: rect.x + 1, Y: rect.y, Button: tea.MouseLeft})
	if r.detailTab != detailNotes {
		t.Fatalf("tab click landed elsewhere: detailTab=%q agentFilter=%q", r.detailTab, r.agentFilter)
	}
	if r.agentFilter != "" {
		t.Fatalf("tab click leaked into the rail: agentFilter=%q", r.agentFilter)
	}

	// The item rows still open the modal, from their real rendered cells.
	rect, _ = r.hits.find(hitDetailTab + string(detailVulns))
	r.onClick(tea.MouseClickMsg{X: rect.x + 1, Y: rect.y, Button: tea.MouseLeft})
	r.render() // the item rows exist only in the freshly selected tab's frame
	item, ok := r.hits.find(hitDetailItem + "0")
	if !ok {
		t.Fatal("no hit rect for the vulns item")
	}
	r.onClick(tea.MouseClickMsg{X: item.x + 2, Y: item.y, Button: tea.MouseLeft})
	if !r.detail.open {
		t.Fatal("item click at rendered coordinates did not open the modal")
	}
}

// Clicking the prompt box after selecting a rail-menu tab drops the stale
// menu selection: with detailFocus left armed, enter on the input opened the
// selected to-do instead of sending the message.
func TestPromptClickDropsStaleDetailSelection(t *testing.T) {
	r := runningFixture(t, 120, 34, events.NewFinding(events.FindingRecorded{ID: "v1", Title: "XSS", Severity: "high", AgentName: "recon"}))
	r.poll(true)
	writeTodoFixture(t, r.runDir, "recon", "inspect forms")
	r.render() // the hit table is rebuilt per render; find needs this frame
	rect, ok := r.hits.find(hitDetailTab + string(detailTodos))
	if !ok {
		t.Fatal("no hit rect for the todos tab")
	}
	r.onClick(tea.MouseClickMsg{X: rect.x + 1, Y: rect.y, Button: tea.MouseLeft})
	if !r.detailFocus {
		t.Fatal("tab click did not select the rail menu")
	}
	prect, ok := r.hits.find(hitPrompt)
	if !ok {
		t.Fatal("no hit rect for the prompt box")
	}
	r.onClick(tea.MouseClickMsg{X: prect.x + 2, Y: prect.y, Button: tea.MouseLeft})
	if r.detailFocus {
		t.Fatal("prompt click left the rail-menu selection armed: enter would open the to-do, not send")
	}
	if r.focus != paneInput {
		t.Fatalf("prompt click did not focus the input: focus=%v", r.focus)
	}
}

// Typing after picking a context tab hands the keys back to the box: enter
// sends the instruction instead of opening the selected item.
func TestTypedDraftDisarmsContextPanel(t *testing.T) {
	r := runningFixture(t, 120, 34, events.NewFinding(events.FindingRecorded{ID: "v1", Title: "XSS", Severity: "high", AgentName: "recon"}))
	r.poll(true)
	r.cycleDetailTab(1)
	if !r.detailFocus {
		t.Fatal("tab cycle did not focus the panel")
	}
	r.ta.SetValue("check the admin panel")
	r.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	if r.detail.open {
		t.Fatal("enter with a typed draft opened the context modal instead of sending")
	}
	if r.detailFocus {
		t.Fatal("a typed draft left the context panel armed")
	}
}

// A click anywhere but the modal's own copy button dismisses the open modal:
// the modal owns the keyboard while up, so a stuck one swallows typing.
func TestClickOutsideDetailModalClosesIt(t *testing.T) {
	r := runningFixture(t, 120, 34, events.NewFinding(events.FindingRecorded{ID: "v1", Title: "XSS", Severity: "high", AgentName: "recon"}))
	r.poll(true)
	writeTodoFixture(t, r.runDir, "recon", "inspect forms")
	r.agentFilter = "recon" // the todos tab lists the open chat's agent items
	r.detailTab = detailVulns
	r.cycleDetailTab(1) // land on todos so an item exists to open
	r.render()
	item, ok := r.hits.find(hitDetailItem + "0")
	if !ok {
		t.Fatal("no hit rect for the todo item")
	}
	r.onClick(tea.MouseClickMsg{X: item.x + 2, Y: item.y, Button: tea.MouseLeft})
	if !r.detail.open {
		t.Fatal("item click did not open the modal")
	}
	// A click on a control underneath: dismiss, then run that control's action.
	prect, ok := r.hits.find(hitPrompt)
	if !ok {
		t.Fatal("no hit rect for the prompt box")
	}
	r.onClick(tea.MouseClickMsg{X: prect.x + 2, Y: prect.y, Button: tea.MouseLeft})
	if r.detail.open {
		t.Fatal("clicking the prompt under an open modal did not dismiss it")
	}
	if r.focus != paneInput {
		t.Fatalf("prompt click after dismissal did not focus the input: focus=%v", r.focus)
	}
	// A click on bare chrome dismisses without needing a control underneath.
	r.onClick(tea.MouseClickMsg{X: item.x + 2, Y: item.y, Button: tea.MouseLeft})
	if !r.detail.open {
		t.Fatal("item click did not re-open the modal")
	}
	r.onClick(tea.MouseClickMsg{X: 119, Y: 33, Button: tea.MouseLeft})
	if r.detail.open {
		t.Fatal("click on bare chrome did not dismiss the modal")
	}
}

func TestDetailMenuKeyboardAndMousePaths(t *testing.T) {
	r := runningFixture(t, 120, 34, events.NewFinding(events.FindingRecorded{ID: "v1", Title: "XSS", Severity: "high", AgentName: "recon"}))
	r.agentFilter = "recon"
	r.poll(true)
	writeTodoFixture(t, r.runDir, "recon", "inspect forms")
	r.detailTab = detailVulns
	r.cycleDetailTab(1)
	if r.detailTab != detailTodos || !r.detailFocus {
		t.Fatalf("tab cycle=%q focus=%v", r.detailTab, r.detailFocus)
	}
	r.openDetail()
	if !r.detail.open || !strings.Contains(r.detail.body, "inspect forms") {
		t.Fatalf("to-do detail did not open: %+v", r.detail)
	}

	// The item click and the copy button use the same modal state.
	r.detail.open = false
	r.hits.add(hitDetailItem+"0", 0, 0, 10, 1)
	r.onClick(tea.MouseClickMsg{X: 1, Y: 0, Button: tea.MouseLeft})
	if !r.detail.open {
		t.Fatal("item click did not open the modal")
	}
	copied := ""
	oldClipboard := writeClipboard
	writeClipboard = func(text string) error { copied = text; return nil }
	defer func() { writeClipboard = oldClipboard }()
	r.hits.add(hitDetailCopy, 0, 0, 10, 1)
	r.onClick(tea.MouseClickMsg{X: 1, Y: 0, Button: tea.MouseLeft})
	if copied == "" {
		t.Fatal("copy button did not copy the open context")
	}
}

func TestDetailEnterOpensAndCopies(t *testing.T) {
	r := runningFixture(t, 120, 34, events.NewFinding(events.FindingRecorded{ID: "v1", Title: "XSS", Severity: "high", AgentName: "recon"}))
	r.poll(true)
	r.ta.SetValue("")
	r.focus = paneTranscript // with the prompt focused, o is text
	r.detailTab, r.detailIndex, r.detailFocus = detailVulns, 0, false
	r.Update(tea.KeyPressMsg{Code: 'o'})
	if !r.detail.open {
		t.Fatal("enter on an empty input did not open the detail modal")
	}
	copied := ""
	oldClipboard := writeClipboard
	writeClipboard = func(text string) error { copied = text; return nil }
	defer func() { writeClipboard = oldClipboard }()
	r.detail.handleKey(tea.KeyPressMsg{Code: tea.KeyEnter}, writeClipboard)
	if copied == "" {
		t.Fatal("enter inside the modal did not copy the context")
	}
}

func TestDetailTabBarFitsAt34ColsAndPinsNowOnlyWhenScrolled(t *testing.T) {
	r := runningFixture(t, 120, 34,
		events.NewAgentStarted("lead", "lead", "m"),
		events.NewFinding(events.FindingRecorded{ID: "v1", Title: "XSS", Severity: "high", AgentName: "lead"}),
	)
	r.poll(true)
	dir := filepath.Join(r.runDir, "workspace", ".todos")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	todos := `[{"id":"t0","content":"active step one","status":"in_progress","priority":"high"},` +
		`{"id":"t1","content":"pending two","status":"pending","priority":"low"},` +
		`{"id":"t2","content":"pending three","status":"pending","priority":"low"},` +
		`{"id":"t3","content":"pending four","status":"pending","priority":"low"},` +
		`{"id":"t4","content":"pending five","status":"pending","priority":"low"},` +
		`{"id":"t5","content":"pending six","status":"pending","priority":"low"},` +
		`{"id":"t6","content":"done seven","status":"done","priority":"low"}]`
	if err := os.WriteFile(filepath.Join(dir, "lead.json"), []byte(todos), 0o600); err != nil {
		t.Fatal(err)
	}

	topMenu := renderDetailMenu(nil, r.snapshot(), r.runDir, "", detailTodos, 0, true, 7, r.th, false, 34)
	bar := ansi.Strip(topMenu[0].text)
	if bar != "findings 1  to-do 1/7  notes 0" {
		t.Fatalf("34-col tab bar = %q, want unclipped 2-space tabs", bar)
	}
	for _, l := range topMenu {
		if w := ansi.StringWidth(l.text); w > 34 {
			t.Fatalf("34-col detail row exceeded width (%d): %q", w, ansi.Strip(l.text))
		}
	}
	if strings.Contains(ansi.Strip(topMenu[2].text), "▶ now:") {
		t.Fatalf("unscrolled menu must not duplicate active todo with ▶ now: %q", ansi.Strip(topMenu[2].text))
	}

	scrolledMenu := renderDetailMenu(nil, r.snapshot(), r.runDir, "", detailTodos, 5, true, 7, r.th, false, 34)
	if !strings.Contains(ansi.Strip(scrolledMenu[2].text), "▶ now: active step one") {
		t.Fatalf("scrolled menu must pin ▶ now: %q", ansi.Strip(scrolledMenu[2].text))
	}
	for _, menu := range [][]railLine{topMenu, scrolledMenu} {
		for _, l := range menu {
			s := ansi.Strip(l.text)
			if strings.Contains(s, "tab ·") || strings.Contains(s, "[ ] tabs") || strings.Contains(s, "o open") || strings.Contains(s, "↑↓ move") {
				t.Fatalf("detail menu must not draw floating key hints: %q", s)
			}
		}
	}
	if bg := backgroundSGR(topMenu[0].text + topMenu[1].text); len(bg) != 0 {
		t.Fatalf("detail tab bar emitted background SGR: %v", bg)
	}
	if !strings.Contains(topMenu[0].text, "\x1b[") || !strings.Contains(topMenu[0].text, "4") {
		t.Fatalf("active detail tab missing underline SGR: %q", topMenu[0].text)
	}
	rule := ansi.Strip(topMenu[1].text)
	if rule != strings.Repeat("─", 34) {
		t.Fatalf("detail tab separator = %q, want clean dim rule", rule)
	}
}

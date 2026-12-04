package tui

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"
)

// detailTab is the rail menu's three context families.
type detailTab string

const (
	detailVulns detailTab = "vulns"
	detailTodos detailTab = "todos"
	detailNotes detailTab = "notes"
)

var detailTabs = []detailTab{detailVulns, detailTodos, detailNotes}

// detailItem is one row of a context tab. Tag is the row's state word — the
// severity for a vuln, the status for a to-do, the author for a note — which
// the rail turns into its glyph and color.
type detailItem struct {
	Title string
	Body  string
	Tag   string
}

// tabLabel is the tab's display word; the ids stay stable for hits and tests.
func tabLabel(t detailTab) string {
	switch t {
	case detailTodos:
		return "to-do"
	case detailVulns:
		return "findings"
	}
	return string(t)
}

var sevOrder = map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "informational": 4}

// todoOrder puts the plan in reading order: what is happening now, what is
// stuck, what is next, then what is finished.
var todoOrder = map[string]int{"in_progress": 0, "blocked": 1, "pending": 2, "done": 3}

func normTodoStatus(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	switch s {
	case "in progress":
		return "in_progress"
	case "":
		return "pending"
	}
	return s
}

type detailModal struct {
	open   bool
	title  string
	body   string
	scroll int
	pageH  int
	notice string
}

func (d *detailModal) handleKey(msg tea.KeyPressMsg, write func(string) error) {
	switch scrollKeyName(msg.Keystroke()) {
	case "esc":
		d.open = false
	case "up":
		d.scroll = max(d.scroll-1, 0)
	case "down":
		d.scroll++
	case "pgup":
		d.scroll = max(d.scroll-d.pageH, 0)
	case "pgdown":
		d.scroll += d.pageH
	case "home":
		d.scroll = 0
	case "end":
		d.scroll = 1 << 20
	case "y", "enter":
		if err := write(d.body); err != nil {
			d.notice = "copy failed: " + err.Error()
		} else {
			d.notice = "copied"
		}
	}
}

func (d *detailModal) draw(w, h int, th theme, table *hitTable) string {
	bw := max(min(w-4, 100), 24)
	if bw > w {
		bw = max(w, 16)
	}
	inner := max(bw-4, 12)
	lines := []string{th.wordmark.Render(truncate(d.title, inner)), ""}
	// Wrap, never truncate: a truncated line is text the reader can NEVER see
	// — wrapping keeps every character reachable by scrolling.
	body := make([]string, 0, 64)
	for _, line := range strings.Split(d.body, "\n") {
		body = append(body, strings.Split(wrapLine(line, inner), "\n")...)
	}
	window := max(max(h, 12)-8, 3)
	d.pageH = window
	d.scroll = min(max(d.scroll, 0), max(len(body)-window, 0))
	end := min(d.scroll+window, len(body))
	for _, line := range body[d.scroll:end] {
		lines = append(lines, line)
	}
	// The position line is the affordance that scrolling exists at all.
	if len(body) > window {
		lines = append(lines, th.dim.Render(fmt.Sprintf("%d–%d of %d · ↑↓ or wheel scrolls", d.scroll+1, end, len(body))))
	}
	lines = append(lines, "", th.selected.Render("[y/enter] copy"))
	copyRow := len(lines) - 1
	if d.notice != "" {
		lines = append(lines, th.dim.Render(truncate(d.notice, inner)))
	}
	lines = append(lines, th.dim.Render(truncate("esc close · pgup/pgdn scroll", inner)))
	box := th.box.Width(bw).Render(lipgloss.JoinVertical(lipgloss.Left, lines...))
	local := []hitRect{boxRow(hitDetailCopy, copyRow, inner)}
	return placeBox(w, h, box, local, table)
}

// todoFilePath is the to-do file of one agent; "" agent is the lead.
func todoFilePath(runDir, agent string) string {
	name := strings.TrimSpace(agent)
	if name == "" {
		name = "lead"
	}
	name = strings.NewReplacer("/", "_", "\\", "_").Replace(name)
	return filepath.Join(runDir, "workspace", ".todos", name+".json")
}

func notesFilePath(runDir string) string {
	return filepath.Join(runDir, "workspace", "notes.md")
}

// detailMemo memoizes the context tabs the rail draws every frame. Vulns are a
// function of the engine state; to-dos and notes are one file each. Each tab is
// rebuilt only when its input changes. Before this, every frame re-read
// notes.md and the to-do file and rebuilt every finding card, so the cost grew
// with the run. A nil *detailMemo computes every time (tests, the modal).
type detailMemo struct {
	entries map[detailMemoKey]detailMemoEntry
}

type detailMemoKey struct {
	runDir, agent string
	tab           detailTab
}

type detailMemoEntry struct {
	stateID, ver uint64
	stamp        string
	items        []detailItem
}

func (m *detailMemo) items(snap Snapshot, runDir, agent string, tab detailTab) []detailItem {
	if m == nil {
		return detailItems(snap, runDir, agent, tab)
	}
	var id, ver uint64
	if tab == detailVulns {
		id, ver = snap.StateID, snap.Ver
	}
	stamp := detailStamp(runDir, agent, tab)
	k := detailMemoKey{runDir: runDir, agent: agent, tab: tab}
	if e, ok := m.entries[k]; ok && e.stateID == id && e.ver == ver && e.stamp == stamp {
		return e.items
	}
	items := detailItems(snap, runDir, agent, tab)
	if m.entries == nil {
		m.entries = map[detailMemoKey]detailMemoEntry{}
	}
	m.entries[k] = detailMemoEntry{stateID: id, ver: ver, stamp: stamp, items: items}
	return items
}

// detailStamp fingerprints the file behind a tab (mtime and size). A stat per
// frame is far cheaper than a read and parse. Vulns read no file, so "".
func detailStamp(runDir, agent string, tab detailTab) string {
	var path string
	switch tab {
	case detailTodos:
		path = todoFilePath(runDir, agent)
	case detailNotes:
		path = notesFilePath(runDir)
	default:
		return ""
	}
	fi, err := os.Stat(path)
	if err != nil {
		return "" // missing: the tab is empty until the file appears
	}
	return strconv.FormatInt(fi.ModTime().UnixNano(), 10) + ":" + strconv.FormatInt(fi.Size(), 10)
}

// loadTodoItems is the shared source for the rail and the detail modal.
func loadTodoItems(runDir, agent string) []todoFile {
	raw, err := os.ReadFile(todoFilePath(runDir, agent))
	if err != nil {
		return nil
	}
	var items []todoFile
	_ = json.Unmarshal(raw, &items)
	return items
}

// findingDetail is the modal's vuln card: id and severity shouted, the title
// as its own line, the metadata the reader scans (agent, cvss), then every
// long field under its own ── header ── so the sections stay navigable after
// wrapping.
func findingDetail(f Finding) detailItem {
	var b strings.Builder
	sev := strings.ToUpper(f.Severity)
	if sev == "" {
		sev = "?"
	}
	fmt.Fprintf(&b, "%s · %s\n%s\n", f.ID, sev, f.Title)
	var meta []string
	if f.Agent != "" {
		meta = append(meta, "agent "+f.Agent)
	}
	if f.CVSSScore != nil {
		cvss := fmt.Sprintf("cvss %.1f", *f.CVSSScore)
		if f.CVSSVector != "" {
			cvss += " · " + f.CVSSVector
		}
		meta = append(meta, cvss)
	}
	if len(meta) > 0 {
		fmt.Fprintf(&b, "%s\n", strings.Join(meta, " · "))
	}
	section := func(name, body string) {
		if strings.TrimSpace(body) != "" {
			fmt.Fprintf(&b, "\n── %s ──\n%s\n", name, body)
		}
	}
	section("description", f.Description)
	section("evidence", f.Evidence)
	section("poc", f.POC)
	if len(f.Endpoints) > 0 {
		section("endpoints", strings.Join(f.Endpoints, "\n"))
	}
	section("remediation", f.Remediation)
	section("counterevidence", f.Counterevidence)
	section("severity change conditions", f.SeverityChangeConditions)
	section("confidence rationale", f.ConfidenceRationale)
	if f.DetectedAt != "" {
		fmt.Fprintf(&b, "\ndetected %s\n", f.DetectedAt)
	}
	return detailItem{Title: f.Title, Body: strings.TrimSpace(b.String()), Tag: strings.ToLower(f.Severity)}
}

// todoStatus maps the engine's status word to the modal's glyph line.
func todoStatus(status string) string {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "done":
		return "✓ done"
	case "in_progress", "in progress":
		return "● in progress"
	case "blocked":
		return "⊘ blocked"
	case "pending":
		return "○ pending"
	}
	if status == "" {
		return "○ pending"
	}
	return status
}

// todoDetail is the modal's to-do card: status line, the content as prose,
// the created stamp. The id rides in the title bar, not the body.
func todoDetail(it todoFile) detailItem {
	priority := it.Priority
	if strings.TrimSpace(priority) == "" {
		priority = "—"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s · priority %s\n\n", todoStatus(it.Status), priority)
	if strings.TrimSpace(it.Content) != "" {
		fmt.Fprintf(&b, "%s\n", it.Content)
	}
	if it.CreatedAt != "" {
		fmt.Fprintf(&b, "\ncreated %s\n", it.CreatedAt)
	}
	title := it.Content
	if title == "" {
		title = it.ID
	}
	return detailItem{Title: title, Body: strings.TrimSpace(b.String()), Tag: normTodoStatus(it.Status)}
}

// noteDetail is the modal's note card. notes.md lines are
// "- [agent] text (timestamp)": the text leads, the attribution (agent ·
// time) trails under an em dash instead of drowning the prose in brackets.
func noteDetail(line string) detailItem {
	text, attribution, agent := line, "", ""
	if strings.HasPrefix(line, "- [") {
		if end := strings.Index(line, "] "); end > 0 {
			var rest string
			agent, rest = line[3:end], line[end+2:]
			attribution = agent
			if i := strings.LastIndex(rest, " ("); i > 0 && strings.HasSuffix(rest, ")") {
				attribution = agent + " · " + rest[i+2:len(rest)-1]
				rest = rest[:i]
			}
			text = rest
		}
	}
	body := text
	if attribution != "" {
		body += "\n\nby " + attribution
	}
	return detailItem{Title: text, Body: body, Tag: agent}
}

// detailItems applies the same agent scoping as the rail: lead sees the whole
// engagement; a worker sees only its own findings, plan and notes.
func detailItems(snap Snapshot, runDir, agent string, tab detailTab) []detailItem {
	var out []detailItem
	switch tab {
	case detailVulns:
		for _, f := range snap.Findings {
			if agent != "" && f.Agent != agent {
				continue
			}
			out = append(out, findingDetail(f))
		}
		// Worst first. Unknown severities sink to the bottom.
		sort.SliceStable(out, func(i, j int) bool { return rankOr(sevOrder, out[i].Tag) < rankOr(sevOrder, out[j].Tag) })
	case detailTodos:
		for _, it := range loadTodoItems(runDir, agent) {
			out = append(out, todoDetail(it))
		}
		sort.SliceStable(out, func(i, j int) bool { return rankOr(todoOrder, out[i].Tag) < rankOr(todoOrder, out[j].Tag) })
	case detailNotes:
		raw, err := os.ReadFile(notesFilePath(runDir))
		if err != nil {
			return nil
		}
		for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
			if strings.TrimSpace(line) == "" {
				continue
			}
			if agent != "" && !strings.HasPrefix(line, "- ["+agent+"] ") {
				continue
			}
			out = append(out, noteDetail(line))
		}
	}
	return out
}

func detailTabIndex(tab detailTab) int {
	for i, t := range detailTabs {
		if t == tab {
			return i
		}
	}
	return 0
}

func rankOr(rank map[string]int, k string) int {
	if r, ok := rank[k]; ok {
		return r
	}
	return len(rank) + 1
}

// tabCount is the number the tab wears: to-do reads as progress (done/total),
// the others as a plain count.
func tabCount(t detailTab, items []detailItem) string {
	if t != detailTodos || len(items) == 0 {
		return strconv.Itoa(len(items))
	}
	done := 0
	for _, it := range items {
		if it.Tag == "done" {
			done++
		}
	}
	return fmt.Sprintf("%d/%d", done, len(items))
}

// sevShort is the fixed-width severity word a vuln row leads with.
func sevShort(sev string) string {
	switch sev {
	case "critical":
		return "CRIT"
	case "high":
		return "HIGH"
	case "medium":
		return "MED "
	case "low":
		return "LOW "
	case "info", "informational":
		return "INFO"
	}
	return "  ? "
}

// detailRow draws one item: a state mark (severity, status, author) and the
// title. The selection caret only shows while the panel owns the keys, so a
// highlighted row always means "enter opens this".
func detailRow(tab detailTab, it detailItem, selected bool, th theme, railW int) string {
	if railW <= 0 {
		railW = railWidth
	}
	caret := "  "
	if selected {
		caret = th.selected.Render("› ")
	}
	titleSt := th.body
	var mark string
	switch tab {
	case detailVulns:
		sev := severityStyle(th, it.Tag)
		mark = sev.Render("●") + " " + sev.Bold(true).Render(sevShort(it.Tag)) + " "
	case detailTodos:
		switch it.Tag {
		case "done":
			mark = th.styleOK.Render("✓") + " "
			titleSt = th.dim.Strikethrough(true)
		case "in_progress":
			// The active step: amber ▶ and bold, so it is the one row that
			// reads as "the agent is here" at a glance.
			mark = th.styleWarn.Bold(true).Render("▶") + " "
			titleSt = th.styleWarn.Bold(true)
		case "blocked":
			// A track that cannot proceed: warn colour, not bold, so it reads
			// as stuck without competing with the active step.
			mark = th.styleWarn.Render("⊘") + " "
			titleSt = th.styleWarn
		default:
			mark = th.dim.Render("○") + " "
		}
	default:
		mark = th.dim.Render("·") + " "
	}
	// The cursor must not hide the active step: a selected in-progress to-do
	// keeps its amber style and only gains the caret.
	if selected && !(tab == detailTodos && it.Tag == "in_progress") {
		titleSt = th.selected
	}
	room := max(railW-ansi.StringWidth(caret)-ansi.StringWidth(mark), 6)
	return caret + mark + titleSt.Render(ansi.Truncate(it.Title, room, "…"))
}

// renderDetailMenu is the rail's context panel: a two-row tab bar (labels,
// then a rule whose heavy segment sits under the active tab) and the active
// tab's items, as many as maxRows allows, with the one hint that matters now.
// Every line is inert rail chrome: agent/disc stay -1 so no menu row can
// masquerade as a clickable agent row — the old zero-value bug painted
// lead-row rects over the tabs, so clicking a tab opened the lead's chat.
func renderDetailMenu(memo *detailMemo, snap Snapshot, runDir, agent string, tab detailTab, index int, focused bool, maxRows int, th theme, replay bool, railW int) []railLine {
	if railW <= 0 {
		railW = railWidth
	}
	var bar, rule strings.Builder
	var segs []hitSeg
	var items []detailItem
	x := 0
	const gap = "  "
	for i, t := range detailTabs {
		its := memo.items(snap, runDir, agent, t)
		if t == tab {
			items = its
		}
		label := tabLabel(t) + " " + tabCount(t, its)
		w := lipgloss.Width(label)
		if i > 0 {
			bar.WriteString(gap)
			rule.WriteString(th.border.Render(strings.Repeat("─", len(gap))))
			x += len(gap)
		}
		if t == tab {
			bar.WriteString(th.selected.Render(label))
			rule.WriteString(th.selected.Render(strings.Repeat("━", w)))
		} else {
			bar.WriteString(th.dim.Render(label))
			rule.WriteString(th.border.Render(strings.Repeat("─", w)))
		}
		segs = append(segs, hitSeg{id: hitDetailTab + string(t), x: x, w: w})
		x += w
	}
	if x < railW {
		rule.WriteString(th.border.Render(strings.Repeat("─", railW-x)))
	}
	lines := []railLine{
		{text: ansi.Truncate(bar.String(), railW, "…"), agent: -1, disc: -1, segs: segs},
		{text: ansi.Truncate(rule.String(), railW, ""), agent: -1, disc: -1},
	}
	if len(items) == 0 {
		empty := map[detailTab]string{
			detailVulns: "no findings yet",
			detailTodos: "nothing to do yet",
			detailNotes: "no notes yet",
		}[tab]
		return append(lines, railLine{text: th.dimItalic.Render("  " + empty), agent: -1, disc: -1})
	}
	nowIdx := -1
	if tab == detailTodos {
		for i, it := range items {
			if it.Tag == "in_progress" {
				nowIdx = i
				break
			}
		}
	}
	index = max(0, min(index, len(items)-1))
	visible := max(maxRows-len(lines)-1, 3) // the last row is the hint
	start := 0
	if index >= visible {
		start = index - visible + 1
	}
	// Pin the active in-progress step only once it scrolls past the top so it
	// is never printed twice in a row.
	if nowIdx >= 0 && start > nowIdx {
		lines = append(lines, railLine{
			text:  th.styleWarn.Render(ansi.Truncate("▶ now: "+items[nowIdx].Title, railW, "…")),
			agent: -1, disc: -1,
		})
		visible = max(maxRows-len(lines)-1, 3)
		start = max(index-visible+1, nowIdx+1)
	}
	end := min(start+visible, len(items))
	for i := start; i < end; i++ {
		lines = append(lines, railLine{
			text:  detailRow(tab, items[i], focused && i == index, th, railW),
			agent: -1, disc: -1, id: hitDetailItem + strconv.Itoa(i),
		})
	}
	hint := "tab · [ ] tabs · o open"
	if replay {
		// Replay swallows every one of those keys; the arrows still move.
		hint = "↑↓ move"
	} else if focused {
		hint = "↑↓ move · enter open · esc back"
	}
	if more := len(items) - end; more > 0 {
		hint = fmt.Sprintf("↓ %d more · ", more) + hint
	}
	return append(lines, railLine{text: th.dim.Render(ansi.Truncate("  "+hint, railW, "…")), agent: -1, disc: -1})
}

func (r *runScreen) cycleDetailTab(delta int) {
	idx := (detailTabIndex(r.detailTab) + delta + len(detailTabs)) % len(detailTabs)
	r.detailTab = detailTabs[idx]
	r.detailIndex = 0
	r.detailFocus = true
}

func (r *runScreen) moveDetailSelection(delta int) {
	items := detailItems(r.snapshot(), r.runDir, r.agentFilter, r.detailTab)
	if len(items) == 0 {
		r.detailIndex = 0
		return
	}
	r.detailIndex = max(0, min(r.detailIndex+delta, len(items)-1))
	r.detailFocus = true
}

func (r *runScreen) openDetail() {
	items := detailItems(r.snapshot(), r.runDir, r.agentFilter, r.detailTab)
	if len(items) == 0 || r.detailIndex < 0 || r.detailIndex >= len(items) {
		return
	}
	it := items[r.detailIndex]
	r.detail.open = true
	r.detail.title = tabLabel(r.detailTab) + " · " + it.Title
	r.detail.body = it.Body
	r.detail.scroll = 0
	r.detail.notice = ""
}

// openFinding opens the findings-tab card for one finding id.
func (r *runScreen) openFinding(id string) {
	for _, f := range r.snapshot().Findings {
		if f.ID == id {
			it := findingDetail(f)
			r.detail.open = true
			r.detail.title = tabLabel(detailVulns) + " · " + it.Title
			r.detail.body = it.Body
			r.detail.scroll = 0
			r.detail.notice = ""
			return
		}
	}
}

func (d *detailModal) scrollBy(n int) { d.scroll += n }

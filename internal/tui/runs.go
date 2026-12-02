package tui

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"parrier/internal/events"
	"parrier/internal/report"
)

// runInfo is the slice of run.json the runs panel shows. A datum the manifest
// does not carry (exit code, model) renders as nothing — never faked.
type runInfo struct {
	Name     string
	Status   string
	Cost     float64
	Dir      string
	Findings int
	BySev    map[string]int // findings by severity, the row's "1c 2h" tail
	Mod      time.Time      // run.json mtime, the "newest first" order
	Mode     string         // scan_mode
	Target   string         // first targets_info original
	// state is the sweep's liveness verdict (report.Terminal zero value = the
	// pre-sweep rendering); idle is a display-only silence hint for Live rows.
	state report.LiveState
	idle  time.Duration
}

type runJSON struct {
	Status   string `json:"status"`
	ScanMode string `json:"scan_mode"`
	Targets  []struct {
		Original string `json:"original"`
	} `json:"targets_info"`
	LLMUsage struct {
		Cost float64 `json:"cost"`
	} `json:"llm_usage"`
}

// readRecentRuns lists run directories under root, newest first, at most limit
// of them. Directories without a readable run.json are skipped.
func readRecentRuns(root string, limit int) []runInfo {
	if limit <= 0 {
		limit = recentRunsLimit
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil
	}

	type dated struct {
		info runInfo
		mod  int64
	}
	var all []dated
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		dir := filepath.Join(root, e.Name())
		manifest := filepath.Join(dir, "run.json")
		raw, err := os.ReadFile(manifest)
		if err != nil {
			continue
		}
		var rj runJSON
		if json.Unmarshal(raw, &rj) != nil {
			continue
		}
		fi, err := os.Stat(manifest)
		if err != nil {
			continue
		}
		info := runInfo{
			Name:   e.Name(),
			Status: rj.Status,
			Cost:   rj.LLMUsage.Cost,
			Dir:    dir,
			Mod:    fi.ModTime(),
			Mode:   rj.ScanMode,
		}
		if len(rj.Targets) > 0 {
			info.Target = rj.Targets[0].Original
		}
		info.BySev = findingSevs(dir)
		for _, n := range info.BySev {
			info.Findings += n
		}
		all = append(all, dated{info: info, mod: fi.ModTime().UnixNano()})
	}
	sort.SliceStable(all, func(i, j int) bool { return all[i].mod > all[j].mod })
	if len(all) > limit {
		all = all[:limit]
	}

	out := make([]runInfo, len(all))
	for i, d := range all {
		out[i] = d.info
	}
	return out
}

// findingSevs reads the run's vulnerabilities.json and counts findings by
// severity; a missing or unreadable one counts as nothing (an honest zero,
// not a guess).
func findingSevs(dir string) map[string]int {
	raw, err := os.ReadFile(filepath.Join(dir, "vulnerabilities.json"))
	if err != nil {
		return nil
	}
	var arr []struct {
		Severity string `json:"severity"`
	}
	if json.Unmarshal(raw, &arr) != nil {
		return nil
	}
	bySev := map[string]int{}
	for _, f := range arr {
		bySev[strings.ToLower(strings.TrimSpace(f.Severity))]++
	}
	return bySev
}

// sevTail renders the severity breakdown "2c 1h 3m", colored like the rail
// footer — the runs row's honest outcome at a glance.
func sevTail(th theme, counts []SeverityCount) string {
	if len(counts) == 0 {
		return ""
	}
	parts := make([]string, 0, len(counts))
	for _, c := range counts {
		parts = append(parts, severityStyle(th, c.Severity).Render(fmt.Sprintf("%d%s", c.Count, sevAbbrev(c.Severity))))
	}
	return strings.Join(parts, " ")
}

// idleAfter is how long a Live run may stay silent (no run.json or
// events.ndjson write) before its row appends the idle hint. Display-only:
// it never feeds classification.
const idleAfter = 120 * time.Second

// annotateLiveness attaches the sweep's verdicts to the recent runs and
// partitions zombies below finished ones: a stale run must not outrank a
// finished run it happens to sit next to. A nil map (unreadable root) leaves
// the rows exactly as the manifest read them.
func annotateLiveness(runs []runInfo, states map[string]report.LiveState) {
	if states == nil {
		return
	}
	now := time.Now()
	for i := range runs {
		runs[i].state = states[runs[i].Name]
		if runs[i].state != report.Live {
			continue
		}
		newest := runs[i].Mod // run.json mtime, already read
		if fi, err := os.Stat(filepath.Join(runs[i].Dir, "events.ndjson")); err == nil && fi.ModTime().After(newest) {
			newest = fi.ModTime()
		}
		if d := now.Sub(newest); d > idleAfter {
			runs[i].idle = d
		}
	}
	sort.SliceStable(runs, func(i, j int) bool {
		return runs[i].state != report.Zombie && runs[j].state == report.Zombie
	})
}

// runItem is one row of the runs panel: a live screen or a run directory. It
// carries everything enter/e/d need, so acting never re-looks anything up.
type runItem struct {
	live    *runScreen // nil for a run known only by its directory
	info    runInfo    // directory data (zero for a screen-only row)
	runsIdx int        // index into the welcome model's runs; -1 for a screen-only row
	hitID   string     // the row's click/hover id (hits.go ids)
}

// name is the run's directory name.
func (it runItem) name() string {
	if it.live != nil {
		return liveRunName(it.live)
	}
	return it.info.Name
}

// target is what the row shows: the scan target, falling back to the name.
func (it runItem) target() string {
	t := it.info.Target
	if it.live != nil {
		t = it.live.cfg.Target
	}
	if strings.TrimSpace(t) == "" {
		return it.name()
	}
	return t
}

// matches is the filter: case-insensitive substring of the name or target.
func (it runItem) matches(q string) bool {
	q = strings.ToLower(q)
	return strings.Contains(strings.ToLower(it.name()), q) || strings.Contains(strings.ToLower(it.target()), q)
}

const (
	runsTabRunning = 0
	runsTabHistory = 1
	hitRunsTab     = "r:tab:" // + tab index
	runsPanelRows  = 10       // visible rows before the list scrolls
)

// runsPanel is the runs popup: the same floating-panel contract as the other
// overlays — a bordered box over the welcome with two tabs ("running" and
// "history"), a type-to-filter line, one row per run and ONE hint line.
//
// Key rule: typing filters. The single-letter commands (e extend, d artifacts)
// act only while the filter is EMPTY and only on the history tab; once the
// operator has typed a character, every letter goes into the filter, so a
// filter can never trigger an action by accident. (Ceiling: a filter cannot
// start with "e" or "d"; start with another character of the name.)
type runsPanel struct {
	theme theme
	width int

	running, history []runItem
	tab              int
	filter           string
	sel, top         int // selection and window start, into the filtered active list

	// spinFrame is the welcome model's live spinner frame source (set by the
	// model on open); nil in tests, which renders the static dot.
	spinFrame func() string

	// openDir is openArtifactsDir in production; tests swap it (the seam
	// pattern runScreen.opener uses).
	openDir func(string) error
	note    string // inline feedback (e.g. an artifacts-open failure)

	closed    bool
	picked    int    // index into m.runs chosen by enter/click; -1 = none
	pickedDir string // that run's directory: the replay opens by this, never by index
	extendIdx int    // index into m.runs chosen by e (extend); -1 = none
	switchTo  *runScreen
	hover     string
}

// newRunsPanel splits the runs: running = this session's run screens plus any
// directory the liveness sweep found Live; history = everything else.
func newRunsPanel(live []*runScreen, runs []runInfo, th theme) *runsPanel {
	p := &runsPanel{theme: th, width: 72, picked: -1, extendIdx: -1}
	seen := map[string]bool{}
	for i, r := range live {
		seen[liveRunName(r)] = true
		p.running = append(p.running, runItem{live: r, runsIdx: -1, hitID: hitRunsLive + strconv.Itoa(i)})
	}
	for i, r := range runs {
		it := runItem{info: r, runsIdx: i, hitID: hitRunsRow + strconv.Itoa(i)}
		switch {
		case seen[r.Name]:
			// already a running row with its screen
		case r.state == report.Live:
			p.running = append(p.running, it)
		default:
			p.history = append(p.history, it)
		}
	}
	if len(p.running) == 0 {
		p.tab = runsTabHistory
	}
	return p
}

func (p *runsPanel) setTheme(th theme) { p.theme = th }

func (p *runsPanel) setWidth(w int) {
	if w >= 40 {
		p.width = min(w, 72)
	}
}

// items is the active tab's list after the filter.
func (p *runsPanel) items() []runItem {
	src := p.running
	if p.tab == runsTabHistory {
		src = p.history
	}
	if p.filter == "" {
		return src
	}
	var out []runItem
	for _, it := range src {
		if it.matches(p.filter) {
			out = append(out, it)
		}
	}
	return out
}

// clamp keeps the selection in range and the window around it.
func (p *runsPanel) clamp() []runItem {
	its := p.items()
	p.sel = max(0, min(p.sel, len(its)-1))
	if p.sel < p.top {
		p.top = p.sel
	}
	if p.sel >= p.top+runsPanelRows {
		p.top = p.sel - runsPanelRows + 1
	}
	p.top = max(0, min(p.top, max(0, len(its)-runsPanelRows)))
	return its
}

func (p *runsPanel) setTab(t int) {
	p.tab = (t + 2) % 2
	p.sel, p.top = 0, 0
}

func (p *runsPanel) setFilter(f string) {
	p.filter = f
	p.sel, p.top = 0, 0
}

func (p *runsPanel) selected() (runItem, bool) {
	its := p.clamp()
	if p.sel < 0 || p.sel >= len(its) {
		return runItem{}, false
	}
	return its[p.sel], true
}

// update owns the keys while the panel is up.
func (p *runsPanel) update(msg tea.Msg) tea.Cmd {
	k, ok := msg.(tea.KeyPressMsg)
	if !ok {
		return nil
	}
	ks := k.Keystroke()
	n := len(p.items())
	switch ks {
	case "esc":
		if p.filter != "" {
			p.setFilter("") // first esc clears the filter, the second closes
			return nil
		}
		p.closed = true
	case "tab", "right":
		p.setTab(p.tab + 1)
	case "shift+tab", "left":
		p.setTab(p.tab - 1)
	case "up":
		p.sel = max(0, p.sel-1)
	case "down":
		p.sel = min(max(0, n-1), p.sel+1)
	case "pgup":
		p.sel = max(0, p.sel-runsPanelRows)
	case "pgdown":
		p.sel = min(max(0, n-1), p.sel+runsPanelRows)
	case "home":
		p.sel = 0
	case "end":
		p.sel = max(0, n-1)
	case "enter":
		p.activate()
	case "backspace":
		if p.filter != "" {
			_, sz := utf8.DecodeLastRuneInString(p.filter)
			p.setFilter(p.filter[:len(p.filter)-sz])
		}
	default:
		if p.filter == "" && p.tab == runsTabHistory {
			switch ks {
			case "e":
				return p.extend()
			case "d":
				return p.openSelectedDir()
			}
		}
		text := k.Text
		if text == "" && utf8.RuneCountInString(ks) == 1 {
			text = ks
		}
		if text != "" && k.Mod&(tea.ModCtrl|tea.ModAlt) == 0 {
			p.setFilter(p.filter + text)
		}
	}
	p.clamp()
	return nil
}

// activate is enter: switch to a live screen, else open the run's replay.
func (p *runsPanel) activate() {
	it, ok := p.selected()
	if !ok {
		return
	}
	if it.live != nil {
		p.switchTo = it.live
	} else {
		p.picked = it.runsIdx
		p.pickedDir = it.info.Dir
	}
	p.closed = true
}

// extend arms an extension of the selected finished run (live runs are still
// writing their own history, so they are not extendable).
func (p *runsPanel) extend() tea.Cmd {
	if it, ok := p.selected(); ok && it.live == nil && it.runsIdx >= 0 {
		p.extendIdx = it.runsIdx
		p.closed = true
	}
	return nil
}

// openSelectedDir opens the selected run's artifacts directory.
func (p *runsPanel) openSelectedDir() tea.Cmd {
	it, ok := p.selected()
	if !ok {
		return nil
	}
	dir := it.info.Dir
	if it.live != nil {
		dir = it.live.runDir
	}
	open := p.openDir
	if open == nil {
		open = openArtifactsDir
	}
	if err := open(dir); err != nil {
		p.note = err.Error()
	}
	return nil
}

// row is one run line: caret, status glyph, target (truncated, never
// wrapped), then a right-aligned tail (time, cost, findings by severity).
// Hover composes Underline into the target's own style — never a second
// Render around an already-styled row.
func (p *runsPanel) row(it runItem, selected, hover bool) string {
	th := p.theme
	inner := p.width - 4
	var glyph string
	var gst lipgloss.Style
	var tail []string
	var sev string
	if it.live != nil {
		snap := it.live.snapshot()
		switch {
		case snap.Finished:
			glyph, gst = runGlyph("completed", th)
		case snap.Status == events.StatusPaused:
			glyph, gst = runGlyph("paused", th)
		default:
			glyph, gst = "●", th.styleLead
			if p.spinFrame != nil {
				glyph = strings.TrimSpace(p.spinFrame())
			}
		}
		if snap.Elapsed > 0 {
			tail = append(tail, elapsedWord(snap.Elapsed))
		}
		if snap.Cost > 0 {
			tail = append(tail, formatCost(snap.Cost))
		}
		if len(snap.Findings) > 0 {
			sev = sevTail(th, snap.FindingCounts())
		}
	} else {
		glyph, gst = runGlyph(it.info.Status, th)
		if it.info.state == report.Zombie {
			glyph, gst = "⊘", th.styleWarn
		}
		switch {
		case it.info.idle > 0:
			tail = append(tail, "idle "+elapsedWord(it.info.idle))
		case relTime(it.info.Mod) != "":
			tail = append(tail, relTime(it.info.Mod))
		}
		if it.info.Cost > 0 {
			tail = append(tail, formatCost(it.info.Cost))
		}
		if it.info.Findings > 0 {
			sev = sevTail(th, sortSevCounts(it.info.BySev))
		}
	}
	// time and cost are dim; the severity summary keeps its own colors.
	var parts []string
	for _, t := range tail {
		parts = append(parts, th.dim.Render(t))
	}
	if sev != "" {
		parts = append(parts, sev)
	}
	tailStr := strings.Join(parts, "  ")
	tailW := lipgloss.Width(tailStr)

	const lead = 4 // caret(2) + glyph + space
	avail := inner - lead
	if tailW > 0 {
		avail -= tailW + 2
	}
	target := truncate(it.target(), max(avail, 4))
	tst := th.base
	caret := "  "
	if selected {
		tst, caret = th.selected, th.selected.Render("› ")
	}
	if hover {
		tst = tst.Underline(true)
	}
	gap := max(inner-lead-lipgloss.Width(target)-tailW, 2)
	row := caret + gst.Render(glyph) + " " + tst.Render(target)
	if tailW > 0 {
		row += strings.Repeat(" ", gap) + tailStr
	}
	return truncate(row, inner)
}

// hint names only the keys valid in the current tab and state.
func (p *runsPanel) hint() string {
	var ks []string
	has := len(p.items()) > 0
	if has { // ↑↓ is implied: every list in the app moves with the arrows
		if p.tab == runsTabRunning {
			ks = append(ks, "enter open")
		} else {
			ks = append(ks, "enter replay")
			if p.filter == "" { // letters are filter text once typing starts
				ks = append(ks, "e extend", "d artifacts")
			}
		}
	}
	ks = append(ks, "tab switch")
	if p.filter != "" {
		ks = append(ks, "esc clear")
	} else {
		ks = append(ks, "esc close")
	}
	return strings.Join(ks, " · ")
}

// draw renders the panel and records the tab and per-row click bands. Content
// lines: 0 tab bar, 1 rule, 2 filter, then one line per visible row.
func (p *runsPanel) draw() (string, []hitRect) {
	st := p.theme
	inner := p.width - 4
	its := p.clamp()

	labels := []string{
		"running " + strconv.Itoa(len(p.running)),
		"history " + strconv.Itoa(len(p.history)),
	}
	bar, rule, xs := tabStrip(st, labels, p.tab, inner)
	var hits []hitRect
	for i, l := range labels {
		hits = append(hits, hitRect{id: hitRunsTab + strconv.Itoa(i), x: 2 + xs[i], y: 1, w: len(l), h: 1})
	}
	lines := []string{bar, rule}
	if p.filter != "" {
		lines = append(lines, truncate(st.base.Render("/ "+p.filter), inner))
	} else {
		lines = append(lines, st.dim.Render("type to filter"))
	}

	if len(its) == 0 {
		msg := "no live runs"
		switch {
		case p.filter != "":
			msg = "no matches"
		case p.tab == runsTabHistory:
			msg = "no runs yet"
		}
		lines = append(lines, st.dim.Italic(true).Render(msg))
	}
	end := min(len(its), p.top+runsPanelRows)
	for i := p.top; i < end; i++ {
		it := its[i]
		hits = append(hits, boxRow(it.hitID, len(lines), inner))
		lines = append(lines, p.row(it, i == p.sel, p.hover != "" && p.hover == it.hitID))
	}
	if more := len(its) - end; more > 0 {
		lines = append(lines, st.dim.Render(fmt.Sprintf("↓ %d more", more)))
	}
	if p.note != "" {
		lines = append(lines, st.muted.Render(truncate(p.note, inner)))
	}
	lines = append(lines, "", st.dim.Render(truncate(p.hint(), inner)))

	box := st.box.Width(p.width).Render(lipgloss.JoinVertical(lipgloss.Left, lines...))
	return box, hits
}

// click: tabs switch; a row's first click selects it, a click on the already
// selected row activates it (like enter).
func (p *runsPanel) click(id string) tea.Cmd {
	if t, ok := hitIndex(id, hitRunsTab); ok {
		p.setTab(t)
		return nil
	}
	for i, it := range p.clamp() {
		if it.hitID != id {
			continue
		}
		if i == p.sel {
			p.activate()
		} else {
			p.sel = i
			p.clamp()
		}
		return nil
	}
	return nil
}

// wheel moves the selection (negative delta = wheel up).
func (p *runsPanel) wheel(delta int) {
	n := len(p.items())
	p.sel = max(0, min(max(0, n-1), p.sel+delta))
	p.clamp()
}

// plural is "N word": singular for one, the plural form otherwise.
func plural(n int, one, many string) string {
	if n == 1 {
		return fmt.Sprintf("%d %s", n, one)
	}
	return fmt.Sprintf("%d %s", n, many)
}

// relTime is the recent row's relative clock.
func relTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	d := time.Since(t)
	switch {
	case d < time.Minute:
		return "now"
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	case d < 24*time.Hour:
		return fmt.Sprintf("%dh ago", int(d.Hours()))
	}
	return fmt.Sprintf("%dd ago", int(d.Hours()/24))
}

// liveRunName is the run name a live screen tracks (run dir base name).
func liveRunName(r *runScreen) string {
	if r == nil {
		return "?"
	}
	return filepath.Base(r.runDir)
}

// elapsedWord is the row's compact clock: 42s, 14m, 2h05m.
func elapsedWord(d time.Duration) string {
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%.0fs", d.Seconds())
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	default:
		return fmt.Sprintf("%dh%02dm", int(d.Hours()), int(d.Minutes())%60)
	}
}

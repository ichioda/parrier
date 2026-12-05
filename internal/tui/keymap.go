package tui

import (
	"fmt"
	"strconv"
	"strings"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
)

// The keymap overlay (the keymap overlay "UI v2 brief", principle 6): ONE table lists
// every binding the console has, grouped by where it lives. It is opened with
// `?` on the welcome, running and replay screens, filtered by typing, and a
// click folds a group. The footers stay short because this is where the rest of
// the key surface lives — a chord that is not in this table does not exist.
type keymapRow struct{ keys, what string }

type keymapGroup struct {
	name string
	rows []keymapRow
}

var keymapGroups = []keymapGroup{
	{"global", []keymapRow{
		{"?", "open or close this keymap"},
		{"esc", "close the keymap or the panel below it"},
		{"ctrl+c", "quit the console · ends live runs"},
		{"pgup / pgdn", "page the transcript"},
		{"home / end", "jump to the first line or back to the tail"},
	}},
	{"welcome", []keymapRow{
		{"enter", "send · starts the run"},
		{"↑ (first line)", "previous prompt · ↓ moves forward"},
		{"ctrl+l", "toggle run mode: full auto ⇄ interactive · also /runmode or click the row"},
		{"ctrl+y", "copy the draft"},
		{"/", "command palette · ↑↓ select · enter run · esc hide"},
		{"esc", "dismiss the palette or target prompt"},
		{"backspace", "remove the last attachment from an empty box"},
		{"ctrl+r · click runs", "runs panel · switch to a live run · e extends a past one"},
		{"/model", "providers and per-role models"},
		{"/depth", "scan depth · standard/deep: the lead only orchestrates"},
		{"/coverage", "class-coverage gate · click the settings row to cycle"},
		{"/proxy", "add and test outbound proxies"},
		{"/posture", "traffic posture: quiet · balanced · loud"},
		{"/stop-when-done", "end the run when the task is accomplished"},
		{"? (empty box)", "this keymap · with a draft, ? is text"},
	}},
	{"running", []keymapRow{
		{"enter", "send the draft as an instruction"},
		{"esc", "interrupt · cancels the current call, the run continues"},
		{"ctrl+s", "stop the run · then y / n"},
		{"ctrl+w · /new", "start another run · this one keeps running"},
		{"ctrl+r", "switch to another run · this one keeps running"},
		{"ctrl+p", "pause or resume · pausing cancels the in-flight call"},
		{"ctrl+t", "density: compact ⇄ comfortable (this session)"},
		{"ctrl+y", "copy selected lines or latest message/finding"},
		{"m (transcript) · /mouse", "toggle mouse capture · allows native Shift/Option+drag"},
		{"!", "system log · every notice with sequence numbers"},
		{"tab", "prompt ↔ transcript"},
		{"↑ / ↓", "transcript cursor (transcript) · draft cursor (prompt)"},
		{"enter (transcript)", "expand the tool row under the cursor"},
		{"ctrl+a", "expand the rail or return it to the side"},
		{"[ / ]", "context tabs: findings ↔ to-do ↔ notes · after tab, not while typing"},
		{"o", "open the selected item · after tab · enter opens it too"},
		{"↑ / ↓ (menu)", "select an item · enter opens details"},
		{"y / enter (details)", "copy the open item"},
		{"e / n / v / q", "finished: extend · new run · artifacts · quit"},
		{"/extend <text>", "finished: continue with what the run found"},
		{"/steer [!] <agent> <text>", "steer one worker · ! interrupts its current call"},
		{"/stop-agent <agent>", "cancel one worker's in-flight call"},
		{"/btw @agent text", "message one agent · the run keeps going"},
		{"x", "pause the selected agent · enter confirms"},
		{"space (rail)", "fold or unfold the selected agent's tree"},
		{"enter (rail row)", "fold or unfold the selected agent's tree · empty draft only"},
		{"/extend-worker <agent> <turns> [usd]", "raise a live worker's turn or budget cap"},
		{"y / n", "approve or deny the pending request"},
		{"1–9 / type + enter", "answer a decision · pick an option or type free text"},
		{"/pause ~", "local commands: pause resume seize findings report new"},
		{"tab (typing /…)", "insert the selected completion · ↑↓ select · esc hide"},
		{"? (empty box)", "this keymap"},
	}},
	{"replay", []keymapRow{
		{"esc / n", "back to welcome"},
		{"q", "quit the console"},
		{"v", "open the artifacts directory"},
		{"!", "system log · every notice with sequence numbers"},
		{"enter", "expand the tool row (transcript focus)"},
		{"ctrl+y", "copy selected lines or latest message/finding"},
		{"m", "toggle mouse capture · allows native Shift/Option+drag"},
		{"↑ / ↓", "move the transcript cursor"},
		{"ctrl+a", "expand the rail"},
	}},
	{"panels", []keymapRow{
		{"↑ / ↓", "select a row"},
		{"enter", "open the selected row"},
		{"tab (providers)", "providers ↔ agent roles"},
		{"i (agent roles)", "role inherits the lead model"},
		{"p / d / r (providers)", "prices · delete · refresh models"},
		{"esc", "back one step or close the panel"},
		{"type to filter", "narrow the list (providers, models, apps)"},
	}},
	{"mouse", []keymapRow{
		{"click box", "focus the prompt"},
		{"click transcript line", "focus the transcript and expand its tool row"},
		{"click rail row", "select the agent and expand its last tool"},
		{"click ↓ N new events", "jump back to the tail"},
		{"click the ⌁ ticker", "open the system log"},
		{"wheel transcript / rail", "scroll · change the selected agent"},
		{"click group row", "fold or unfold this group"},
		{"drag transcript", "select and copy lines (Shift/Option+drag for native)"},
		{"welcome strip", "click target, model, or budget to edit"},
		{"welcome chip / runs pill", "click a chip to remove it · the pill opens runs"},
	}},
}

// keymapState is the overlay's whole state: it exists on every screen, and only
// open decides whether it owns the keys and the frame.
type keymapState struct {
	open      bool
	filter    string
	collapsed map[string]bool
	scroll    int
	pageH     int // body rows of the last drawn frame (pgup/pgdn step)
}

func (k *keymapState) show() {
	k.open = true
	k.filter = ""
	k.scroll = 0
}

func (k *keymapState) hide() { k.open = false }

// toggle is the `?` key: it closes what it opened.
func (k *keymapState) toggle() {
	if k.open {
		k.hide()
		return
	}
	k.show()
}

// fold flips one group and keeps the scroll inside the new list.
func (k *keymapState) fold(name string) {
	if k.collapsed == nil {
		k.collapsed = map[string]bool{}
	}
	k.collapsed[name] = !k.collapsed[name]
}

func (k *keymapState) scrollBy(n int) { k.scroll = max(k.scroll+n, 0) }

// handleKey is the overlay's modal key map: esc closes, `?` closes, everything
// that is not a navigation key is filter text. Keys never leak to the screen
// underneath — the overlay is up, so there is nothing else to type into.
func (k *keymapState) handleKey(msg tea.KeyPressMsg) {
	switch scrollKeyName(msg.Keystroke()) {
	case "esc", "?":
		k.hide()
	case "backspace":
		if r := []rune(k.filter); len(r) > 0 {
			k.filter = string(r[:len(r)-1])
		}
		k.scroll = 0
	case "up":
		k.scrollBy(-1)
	case "down":
		k.scrollBy(1)
	case "pgup":
		k.scrollBy(-max(k.pageH, 1))
	case "pgdown":
		k.scrollBy(max(k.pageH, 1))
	case "home":
		k.scroll = 0
	case "end":
		k.scroll = 1 << 20 // clamped against the list in draw
	default:
		if t := msg.Text; t != "" && !strings.ContainsAny(t, "\r\n\t") {
			k.filter += t
			k.scroll = 0
		}
	}
}

// click folds the group whose header row was clicked. Ids come from the table
// the last draw recorded, so the index is validated against that frame.
func (k *keymapState) click(id string) {
	if i, ok := hitIndex(id, hitKeyGroup); ok && i < len(keymapGroups) {
		k.fold(keymapGroups[i].name)
	}
}

// kmItem is one drawn row: a group header (head) or one binding.
type kmItem struct {
	group int
	head  bool
	count int // header: how many rows the group shows
	keys  string
	what  string
}

// items is the filtered, folded list the overlay draws. A filter always expands
// the groups it matched: typing is how the operator reaches a row.
func (k *keymapState) items() []kmItem {
	q := strings.ToLower(strings.TrimSpace(k.filter))
	out := make([]kmItem, 0, 64)
	for gi, g := range keymapGroups {
		matched := make([]keymapRow, 0, len(g.rows))
		for _, r := range g.rows {
			if q == "" || strings.Contains(strings.ToLower(g.name+" "+r.keys+" "+r.what), q) {
				matched = append(matched, r)
			}
		}
		if len(matched) == 0 {
			continue
		}
		out = append(out, kmItem{group: gi, head: true, count: len(matched)})
		if q == "" && k.collapsed[g.name] {
			continue
		}
		for _, r := range matched {
			out = append(out, kmItem{group: gi, keys: r.keys, what: r.what})
		}
	}
	return out
}

// draw renders the panel and records the clickable group rows exactly where they
// land. It is the whole frame: the screen underneath is not drawn at all.
func (k *keymapState) draw(w, h int, th theme, table *hitTable) string {
	if k.collapsed == nil {
		k.collapsed = map[string]bool{}
	}
	bw := max(min(w-4, 96), 24)
	if bw > w {
		bw = max(w, 16)
	}
	inner := max(bw-4, 12)

	items := k.items()
	window := max(max(h, 12)-8, 3)
	k.pageH = window
	k.scroll = min(max(k.scroll, 0), max(len(items)-window, 0))
	end := min(k.scroll+window, len(items))

	keyW := 0
	for _, it := range items {
		if !it.head {
			keyW = max(keyW, lipgloss.Width(it.keys))
		}
	}
	keyW = min(keyW, min(22, max(inner-14, 8)))

	lines := []string{th.wordmark.Render("keys")}
	filter := "filter: "
	if k.filter == "" {
		filter = th.dim.Render("filter: ") + th.muted.Render("type to narrow…")
	} else {
		filter += k.filter
	}
	lines = append(lines, truncate(filter+"▏", inner), "")
	hits := make([]hitRect, 0, len(items))
	if len(items) == 0 {
		lines = append(lines, th.dim.Render(truncate("no binding matches "+strings.TrimSpace(k.filter), inner)))
	}
	for _, it := range items[k.scroll:end] {
		if it.head {
			name := keymapGroups[it.group].name
			mark, style := "▾ ", th.selected
			if k.collapsed[name] && strings.TrimSpace(k.filter) == "" {
				mark = "▸ "
			}
			lines = append(lines, style.Render(truncate(mark+name+fmt.Sprintf(" (%d)", it.count), inner)))
			hits = append(hits, boxRow(hitKeyGroup+strconv.Itoa(it.group), len(lines)-1, inner))
			continue
		}
		pad := strings.Repeat(" ", max(keyW-lipgloss.Width(it.keys), 0))
		row := "  " + it.keys + pad + "  " + truncate(it.what, max(inner-keyW-4, 8))
		lines = append(lines, th.dim.Render(row))
	}

	tail := "esc close · type to filter · click a group to fold"
	if len(items) > window {
		tail = fmt.Sprintf("%d–%d of %d · pgup/pgdn", k.scroll+1, end, len(items))
	}
	lines = append(lines, th.dim.Render(truncate(tail, inner)))

	box := th.box.Width(bw).Render(lipgloss.JoinVertical(lipgloss.Left, lines...))
	return placeBox(w, h, box, hits, table)
}

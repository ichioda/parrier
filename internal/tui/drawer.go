package tui

import (
	"fmt"
	"sort"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
)

// The system drawer (`!`, or a click on the ticker glyph): every machinery
// message of the run — control notices, engine noise, pause/resume/seize acks,
// sandbox swaps, pricing warnings, launch lines, sequence gaps — in order, with
// sequence numbers. It is the ONLY place that content renders: the chat stream
// never carries it (docs/TRANSCRIPT.md section 1, the binding rule).
//
// Built on the keymap panel pattern (a placeBox overlay owning its own scroll
// state), not on bubbles list.Model: list paints its selection with reverse
// video, which section 7 forbids, and the two things this panel actually needs —
// seq-numbered rows and the screen's single hit table — are four lines here.
// ponytail: no per-row hit rects; the drawer has nothing to click but the wheel.

// tickerFade is how long the latest system message stays spelled out above the
// rule before the ticker drops back to its bare glyph.
const tickerFade = 10 * time.Second

// sysMsg is one machinery message: the seq it arrived at and its text.
type sysMsg struct {
	Seq  uint64
	Text string
	OK   bool // a success line (e.g. the task is done): drawn in the success colour
}

// systemItem reports whether one timeline entry is machinery rather than speech.
// This predicate is the single definition of "system/notice nature": the render
// walk evicts on it and the feed below collects on it.
func systemItem(it TimelineItem, kind AgentKind) bool {
	switch it.Kind {
	case ItemNotice:
		return true
	case ItemMessage:
		return isSystemAgent(it.Agent) || kind == KindSystem
	}
	return false
}

// systemFeed is every system message of the snapshot, chronologically, plus the
// screen's own notices (which carry the seq they were raised at). Sorted by seq
// so the drawer is a log and the ticker's last row is really the latest news.
// sysFeedMemo holds the last systemFeed result. The feed is a pure function of
// the engine state (StateID, Ver) and the screen's notices (gen), so a frame
// with no new event or notice reuses it instead of rescanning the timeline.
type sysFeedMemo struct {
	ok      bool
	stateID uint64
	ver     uint64
	gen     uint64
	out     []sysMsg
}

func (m *sysFeedMemo) get(snap Snapshot, notices []sysMsg, gen uint64) []sysMsg {
	if m.ok && m.stateID == snap.StateID && m.ver == snap.Ver && m.gen == gen {
		return m.out
	}
	m.out = systemFeed(snap, notices)
	m.stateID, m.ver, m.gen, m.ok = snap.StateID, snap.Ver, gen, true
	return m.out
}

func systemFeed(snap Snapshot, extra []sysMsg) []sysMsg {
	// One name→kind map for the whole pass: agentKindOf scans the agent list,
	// which made this O(timeline × agents) on every call.
	kinds := make(map[string]AgentKind, len(snap.Agents))
	for _, a := range snap.Agents {
		if _, ok := kinds[a.Name]; !ok {
			kinds[a.Name] = a.Kind
		}
	}
	out := make([]sysMsg, 0, 16)
	for _, it := range snap.Timeline {
		kind, ok := kinds[it.Agent]
		if !ok {
			kind, _ = agentIdentity(it.Agent, "")
		}
		if systemItem(it, kind) {
			out = append(out, sysMsg{Seq: it.Seq, Text: it.Text, OK: it.OK && it.Kind == ItemNotice})
		}
	}
	out = append(out, extra...)
	sort.SliceStable(out, func(i, j int) bool { return out[i].Seq < out[j].Seq })
	return out
}

// drawerState is the overlay's whole state: it exists on every run screen, and
// only open decides whether it owns the keys and the frame.
type drawerState struct {
	open   bool
	scroll int
	pageH  int // body rows of the last drawn frame (pgup/pgdn step)
}

func (d *drawerState) toggle() {
	d.open = !d.open
	d.scroll = 0
}

func (d *drawerState) scrollBy(n int) { d.scroll = max(d.scroll+n, 0) }

// handleKey is the drawer's modal key map: esc and `!` close it, the rest is
// navigation. Nothing leaks to the screen underneath.
func (d *drawerState) handleKey(msg tea.KeyPressMsg) {
	switch scrollKeyName(msg.Keystroke()) {
	case "esc", "!":
		d.open = false
	case "up":
		d.scrollBy(-1)
	case "down":
		d.scrollBy(1)
	case "pgup":
		d.scrollBy(-max(d.pageH, 1))
	case "pgdown":
		d.scrollBy(max(d.pageH, 1))
	case "home":
		d.scroll = 0
	case "end":
		d.scroll = 1 << 20 // clamped against the list in draw
	}
}

// draw renders the panel and is the whole frame while it is open, like the
// keymap overlay: the screen underneath is not drawn at all.
func (d *drawerState) draw(feed []sysMsg, w, h int, th theme, table *hitTable) string {
	bw := max(min(w-4, 96), 24)
	if bw > w {
		bw = max(w, 16)
	}
	inner := max(bw-4, 12)

	window := max(max(h, 12)-8, 3)
	d.pageH = window
	d.scroll = min(max(d.scroll, 0), max(len(feed)-window, 0))
	end := min(d.scroll+window, len(feed))

	lines := []string{th.wordmark.Render("system") +
		th.dim.Render(fmt.Sprintf(" · %s · hidden from the chat", plural(len(feed), "message", "messages")))}
	if len(feed) == 0 {
		lines = append(lines, th.dim.Render(truncate("no system messages yet", inner)))
	}
	for _, m := range feed[d.scroll:end] {
		text := strings.Join(strings.Fields(m.Text), " ") // one row per message
		text = truncate(text, max(inner-6, 8))
		if m.OK {
			text = th.styleOK.Render(text)
		}
		lines = append(lines, th.dim.Render(fmt.Sprintf("%5d ", m.Seq))+text)
	}

	tail := "esc / ! close"
	if len(feed) > window {
		tail = fmt.Sprintf("%d–%d of %d · pgup/pgdn · esc / ! close", d.scroll+1, end, len(feed))
	}
	lines = append(lines, th.dim.Render(truncate(tail, inner)))

	box := th.box.Width(bw).Render(lipgloss.JoinVertical(lipgloss.Left, lines...))
	return placeBox(w, h, box, nil, table)
}

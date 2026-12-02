package tui

import (
	"strconv"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"parrier/internal/events"
)

// TestSelDragCopiesPlainText pins the whole drag → clipboard path end to end
// (frame-cell → content-line mapping included): press anchors, motion
// extends, release copies the joined ANSI-stripped text through the seam and
// lands the copied notice; a same-cell release stays a normal click, and a
// press elsewhere clears the highlight.
func TestSelDragCopiesPlainText(t *testing.T) {
	r := runningFixture(t, 120, 34, events.NewRunStarted("run-x", "example.com", "m", "high", 0))
	r.lineMeta = []Line{
		{Text: "\x1b[31mred op\x1b[0m tail "},
		{Text: "plain middle"},
		{Text: "  \x1b[1mbold\x1b[0m end"},
	}
	r.rowLine = []int{0, 1, 2}
	r.hits.reset()
	for i := range r.rowLine {
		r.hits.add(hitTxLine+strconv.Itoa(i), 0, 5+i, 100, 1)
	}

	var got string
	restore := writeClipboard
	writeClipboard = func(text string) error { got = text; return nil }
	defer func() { writeClipboard = restore }()

	// Press on the first row, drag to the third, release: three lines copy.
	r.Update(tea.MouseClickMsg{X: 10, Y: 5, Button: tea.MouseLeft})
	if !r.sel.active || !r.sel.dragging || r.sel.from != 0 {
		t.Fatalf("press must anchor the selection: %+v", r.sel)
	}
	r.Update(tea.MouseMotionMsg{X: 10, Y: 7})
	if r.sel.to != 2 {
		t.Fatalf("motion must extend the head to line 2, got %d", r.sel.to)
	}
	cmd := r.Update(tea.MouseReleaseMsg{X: 10, Y: 7, Button: tea.MouseLeft})
	if cmd == nil {
		t.Fatal("release must return the copy command")
	}
	if !r.sel.active || r.sel.dragging {
		t.Fatalf("the highlight must survive the release until the next press: %+v", r.sel)
	}
	// Route the copy result back: the seam records the text, the notice the feed.
	if msg := cmd(); msg == nil {
		t.Fatal("the copy command must produce a result message")
	} else {
		r.Update(msg)
	}
	want := "red op tail\nplain middle\n  bold end"
	if got != want {
		t.Fatalf("copied %q, want %q", got, want)
	}
	if n := len(r.notices); n == 0 || !strings.Contains(r.notices[n-1].Text, "copied 3 lines") {
		t.Fatalf("copied notice missing, notices = %v", r.notices)
	}

	// A press outside the transcript body clears the highlight.
	r.Update(tea.MouseClickMsg{X: 0, Y: 0, Button: tea.MouseLeft})
	if r.sel.active {
		t.Fatal("a press elsewhere must clear the selection")
	}

	// Press and release on the same cell: a click, not a selection — the
	// normal click path runs at press time (focus + expand) and the release
	// only drops the highlight; no clipboard write.
	r.lineKeys = []string{"", "k1", ""}
	got = ""
	r.Update(tea.MouseClickMsg{X: 10, Y: 6, Button: tea.MouseLeft})
	if r.focus != paneTranscript || r.focusLine != 1 || !r.expanded["k1"] {
		t.Fatalf("press must run the normal click path: focus=%v line=%d expanded=%v",
			r.focus, r.focusLine, r.expanded["k1"])
	}
	r.Update(tea.MouseReleaseMsg{X: 10, Y: 6, Button: tea.MouseLeft})
	if r.sel.active {
		t.Fatal("the release of a plain click must clear the selection")
	}
	if got != "" {
		t.Fatalf("a plain click must not copy, copied %q", got)
	}
}

package tui

import (
	"fmt"
	"os/exec"
	"reflect"
	"strconv"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"parrier/internal/events"
)

// drainCopyCmd executes a copy command (which may batch tea.SetClipboard and
// writeClipboard -> selCopiedMsg), asserts that OSC 52 SetClipboard was emitted
// for wantOSC52, and routes selCopiedMsg back into r.Update.
func drainCopyCmd(t *testing.T, r *runScreen, cmd tea.Cmd, wantOSC52 string) {
	t.Helper()
	if cmd == nil {
		t.Fatal("expected non-nil copy command")
	}
	var sawOSC52 bool
	var sawCopied bool
	wantClipMsg := tea.SetClipboard(wantOSC52)()
	var run func(c tea.Cmd)
	run = func(c tea.Cmd) {
		if c == nil {
			return
		}
		msg := c()
		if msg == nil {
			return
		}
		switch m := msg.(type) {
		case tea.BatchMsg:
			for _, sub := range m {
				run(sub)
			}
		case selCopiedMsg:
			sawCopied = true
			r.Update(m)
		default:
			if reflect.DeepEqual(msg, wantClipMsg) {
				sawOSC52 = true
			}
		}
	}
	run(cmd)
	if !sawOSC52 {
		t.Fatalf("copy command did not emit tea.SetClipboard(%q)", wantOSC52)
	}
	if !sawCopied {
		t.Fatal("copy command did not emit selCopiedMsg")
	}
}

// TestSelDragCopiesPlainText pins the whole drag → clipboard path end to end
// (frame-cell → content-line mapping included): press anchors, motion
// extends, release copies the joined ANSI-stripped text through the seam and
// OSC 52 and lands the copied notice; a same-cell release stays a normal click,
// and a press elsewhere clears the highlight.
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
	want := "red op tail\nplain middle\n  bold end"
	drainCopyCmd(t, r, cmd, want)
	if !r.sel.active || r.sel.dragging {
		t.Fatalf("the highlight must survive the release until the next press: %+v", r.sel)
	}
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

// Dragging horizontally on a single line copies that line via OSC 52 even when
// local clipboard binaries (wl-copy/pbcopy/clip) are missing inside a container.
func TestSelSingleLineDragAndOSC52WithoutLocalBinary(t *testing.T) {
	r := runningFixture(t, 120, 34, events.NewRunStarted("run-x", "example.com", "m", "high", 0))
	r.lineMeta = []Line{
		{Text: "  \x1b[32m✓\x1b[0m \x1b[1mGET\x1b[0m  https://api.example.com/secret"},
	}
	r.rowLine = []int{0}
	r.hits.reset()
	r.hits.add(hitTxLine+"0", 0, 5, 100, 1)

	restore := writeClipboard
	writeClipboard = func(text string) error {
		return fmt.Errorf("missing clipboard binary: %w", exec.ErrNotFound)
	}
	defer func() { writeClipboard = restore }()

	r.Update(tea.MouseClickMsg{X: 4, Y: 5, Button: tea.MouseLeft})
	r.Update(tea.MouseMotionMsg{X: 35, Y: 5})
	cmd := r.Update(tea.MouseReleaseMsg{X: 35, Y: 5, Button: tea.MouseLeft})
	want := "  ✓ GET  https://api.example.com/secret"
	drainCopyCmd(t, r, cmd, want)

	if !r.sel.active || r.sel.from != 0 || r.sel.to != 0 {
		t.Fatalf("single-line selection state = %+v, want active 0..0", r.sel)
	}
	if n := len(r.notices); n == 0 || r.notices[n-1].Text != "copied 1 line" {
		t.Fatalf("expected clean 'copied 1 line' notice without wl-copy error, got %+v", r.notices)
	}
	out := stripANSI(r.render())
	if !strings.Contains(out, "copied 1 line") {
		t.Fatalf("status row missing 'copied 1 line' confirmation:\n%s", out)
	}
}

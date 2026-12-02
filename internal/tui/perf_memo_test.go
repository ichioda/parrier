package tui

import (
	"os"
	"path/filepath"
	"testing"

	tea "charm.land/bubbletea/v2"

	"parrier/internal/events"
)

// The rail's context tabs are rebuilt only when their input changes: a notes
// edit must show up, and an unchanged file must not be re-read into new items.
func TestDetailMemoFollowsNotesFile(t *testing.T) {
	r := runningFixture(t, 120, 34, events.NewFinding(events.FindingRecorded{ID: "v1", Title: "x", Severity: "low", AgentName: "lead"}))
	r.poll(true)
	if err := os.MkdirAll(filepath.Join(r.runDir, "workspace"), 0o755); err != nil {
		t.Fatal(err)
	}
	notesPath := filepath.Join(r.runDir, "workspace", "notes.md")
	write := func(s string) {
		if err := os.WriteFile(notesPath, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var memo detailMemo
	write("- [lead] one (2026-01-01T00:00:00Z)\n")
	if got := len(memo.items(r.snapshot(), r.runDir, "", detailNotes)); got != 1 {
		t.Fatalf("notes=%d, want 1", got)
	}
	write("- [lead] one (2026-01-01T00:00:00Z)\n- [lead] two (2026-01-01T00:00:01Z)\n")
	if got := len(memo.items(r.snapshot(), r.runDir, "", detailNotes)); got != 2 {
		t.Fatalf("after edit notes=%d, want 2 (memo must notice the file change)", got)
	}
	if err := os.Remove(notesPath); err != nil {
		t.Fatal(err)
	}
	if got := len(memo.items(r.snapshot(), r.runDir, "", detailNotes)); got != 0 {
		t.Fatalf("after delete notes=%d, want 0", got)
	}
}

// A nil memo is the uncached path and must agree with the memoized one.
func TestDetailMenuMemoMatchesUncached(t *testing.T) {
	r := runningFixture(t, 120, 34, events.NewFinding(events.FindingRecorded{ID: "v1", Title: "x", Severity: "low", AgentName: "lead"}))
	r.poll(true)
	var memo detailMemo
	snap := r.snapshot()
	for _, tab := range detailTabs {
		want := detailItems(snap, r.runDir, "", tab)
		got := memo.items(snap, r.runDir, "", tab)
		if len(got) != len(want) {
			t.Fatalf("tab %s: memo=%d uncached=%d", tab, len(got), len(want))
		}
	}
}

// The machinery feed is rebuilt when a notice lands, not only on new events.
func TestSysFeedMemoRebuildsOnNotice(t *testing.T) {
	r := runningFixture(t, 120, 34)
	r.poll(true)
	before := len(r.feed(r.snapshot()))
	r.notice("hello from the operator")
	after := len(r.feed(r.snapshot()))
	if after != before+1 {
		t.Fatalf("feed after notice=%d, want %d", after, before+1)
	}
}

// A hover that stays on the same hit reuses the last frame instead of redrawing.
func TestHoverOnSameHitReusesFrame(t *testing.T) {
	r := runningFixture(t, 120, 34)
	r.poll(true)
	r.lastView, r.lastValid = tea.View{WindowTitle: "sentinel"}, true
	r.hoverID = ""
	r.viewReuse = false
	r.Update(tea.MouseMotionMsg{X: 500, Y: 500}) // no hit there: id "" == hoverID
	if got := r.View().WindowTitle; got != "sentinel" {
		t.Fatalf("same-hit hover redrew the frame (title %q)", got)
	}
	r.Update(tea.MouseMotionMsg{X: 500, Y: 500})
	r.hoverID = "changed"
	r.Update(tea.MouseMotionMsg{X: 500, Y: 500}) // id "" != "changed": must redraw
	if got := r.View().WindowTitle; got == "sentinel" {
		t.Fatal("hover change did not redraw")
	}
}

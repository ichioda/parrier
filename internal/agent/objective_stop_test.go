package agent

import (
	"strings"
	"testing"
)

// With stop-on-objective set, a finding that matches the objective ends the
// run: Finished() is true and a scan_completed event fires, with no coverage
// rows, no review, and no finish_scan call.
func TestObjectiveStopFinishesOnMatch(t *testing.T) {
	h := newHarness(t, `FLAG\{[^}]+\}`)
	h.lc.SetObjectiveStop(true)
	if h.lc.Finished() {
		t.Fatal("finished before any finding")
	}
	_, err := h.lc.RecordFinding("lead", recordFindingArgs{
		Title:       "Flag recovered",
		Severity:    "high",
		Description: "the page returned FLAG{abc123}",
		Evidence:    "FLAG{abc123}",
	})
	if err != nil {
		t.Fatalf("record: %v", err)
	}
	if !h.lc.Finished() {
		t.Fatal("stop-on-objective did not finish the run on a match")
	}
	if h.lastEvent("objective_met") == nil {
		t.Fatal("objective_met not emitted")
	}
	done := h.lastEvent("scan_completed")
	if done == nil {
		t.Fatal("scan_completed not emitted on objective stop")
	}
	if !strings.Contains(done.ExecutiveSummary, "Objective met") {
		t.Fatalf("summary=%q", done.ExecutiveSummary)
	}
}

// A non-matching finding does not stop the run even with the flag on.
func TestObjectiveStopIgnoresNonMatch(t *testing.T) {
	h := newHarness(t, `FLAG\{[^}]+\}`)
	h.lc.SetObjectiveStop(true)
	if _, err := h.lc.RecordFinding("lead", recordFindingArgs{Title: "Unrelated", Severity: "low", Description: "nothing here"}); err != nil {
		t.Fatalf("record: %v", err)
	}
	if h.lc.Finished() {
		t.Fatal("a non-matching finding finished the run")
	}
}

// Without the flag, a match still gates finish but does not auto-stop: the
// pre-existing objective-as-precondition behavior is unchanged.
func TestObjectiveMatchWithoutStopDoesNotFinish(t *testing.T) {
	h := newHarness(t, `FLAG\{[^}]+\}`)
	if _, err := h.lc.RecordFinding("lead", recordFindingArgs{Title: "Flag", Severity: "high", Description: "FLAG{xyz}", Evidence: "FLAG{xyz}"}); err != nil {
		t.Fatalf("record: %v", err)
	}
	if h.lc.Finished() {
		t.Fatal("match finished the run without stop-on-objective set")
	}
	if h.lastEvent("objective_met") == nil {
		t.Fatal("objective_met should still fire")
	}
}

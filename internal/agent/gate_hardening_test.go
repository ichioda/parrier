package agent

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/cloudwego/eino/components/tool"
)

func lifecycleToolMap(t *testing.T, h *lifecycleHarness) map[string]tool.InvokableTool {
	t.Helper()
	tls, err := LifecycleTools(h.lc)
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]tool.InvokableTool{}
	for _, tl := range tls {
		info, err := tl.Info(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		by[info.Name] = tl
	}
	return by
}

func TestFollowUpClosedAsReportedNeedsAFinding(t *testing.T) {
	h := newHarness(t, "")
	if _, err := h.lc.RecordCoverage("lead", recordCoverageArgs{Surface: "GET /a", RiskArea: "sqli", Outcome: "needs_follow_up", Evidence: "error-based signal, not confirmed"}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.lc.RecordCoverage("lead", recordCoverageArgs{Surface: "GET /a", RiskArea: "sqli", Outcome: "reported", Evidence: "confirmed"}); err == nil {
		t.Fatal("closing a follow-up as reported with zero findings must be refused")
	}
}

func TestFollowUpRecloseIgnoresPunctuationAndNeedsEvidence(t *testing.T) {
	h := newHarness(t, "")
	open := recordCoverageArgs{Surface: "GET /a", RiskArea: "idor", Outcome: "needs_follow_up", Evidence: "Token reuse not yet tested"}
	if _, err := h.lc.RecordCoverage("lead", open); err != nil {
		t.Fatal(err)
	}
	for _, ev := range []string{"token reuse not yet tested.", "  Token  reuse, not yet tested!  "} {
		if _, err := h.lc.RecordCoverage("lead", recordCoverageArgs{Surface: "GET /a", RiskArea: "idor", Outcome: "no_issue_found", Evidence: ev}); err == nil {
			t.Fatalf("re-close with cosmetically changed evidence %q must be refused", ev)
		}
	}
	if _, err := h.lc.RecordCoverage("lead", recordCoverageArgs{Surface: "GET /a", RiskArea: "idor", Outcome: "no_issue_found", Evidence: "replayed token of user B on /a: 403 for every id"}); err != nil {
		t.Fatalf("re-close with new evidence: %v", err)
	}
}

func TestOpenItemsAreCapped(t *testing.T) {
	h := newHarness(t, "")
	items := make([]string, 40)
	for i := range items {
		items[i] = fmt.Sprintf("item %d", i)
	}
	if err := h.lc.RecordOpenItems("w1", "exploit", items); err != nil {
		t.Fatal(err)
	}
	if n := len(h.lc.CoverageEntries()); n != maxOpenItemRows {
		t.Fatalf("rows = %d, want %d", n, maxOpenItemRows)
	}
	last := h.lc.CoverageEntries()[maxOpenItemRows-1]
	if !strings.Contains(last.Evidence, "item 39") {
		t.Fatalf("folded row must list the rest: %q", last.Evidence)
	}
}

func TestReviewGateWaivedAfterRepeatedRejects(t *testing.T) {
	h := newHarness(t, "")
	h.lc.SetRequireReview(true)
	by := lifecycleToolMap(t, h)
	ctx := context.Background()
	if _, err := by["record_finding"].InvokableRun(ctx, `{"title":"x","severity":"high","cvss_score":8.0}`); err != nil {
		t.Fatal(err)
	}
	if _, err := h.lc.RecordCoverage("lead", recordCoverageArgs{Surface: "GET /", RiskArea: "x", Outcome: "reported"}); err != nil {
		t.Fatal(err)
	}
	// Rule out impact so this test exercises only the review gate, not the
	// unproven-impact gate (recall v1) that also blocks a medium+ finding.
	if _, err := h.lc.RecordImpact("lead", recordImpactArgs{FindingID: "vuln-0001", Status: "not_exploitable", Evidence: "no escalation path found"}); err != nil {
		t.Fatal(err)
	}
	finish := `{"executive_summary":"s","methodology":"m","technical_analysis":"t"}`
	if _, err := by["finish_scan"].InvokableRun(ctx, finish); err == nil {
		t.Fatal("finish without review must be refused")
	}
	for i := 0; i < maxReviewRejects; i++ {
		if err := h.lc.RecordReview(ReviewVerdict{Verdict: "needs_changes"}); err != nil {
			t.Fatal(err)
		}
	}
	if !strings.Contains(h.lc.StateBlock(), "waived") {
		t.Fatalf("state block should show the waiver:\n%s", h.lc.StateBlock())
	}
	if _, err := by["finish_scan"].InvokableRun(ctx, finish); err != nil {
		t.Fatalf("finish after %d rejects: %v", maxReviewRejects, err)
	}
}

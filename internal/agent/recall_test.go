package agent

import (
	"strings"
	"testing"
)

// TestRecallMediumUnprovenImpactBlocksFinishThenRecordImpactAllows is the
// vertical-slice scenario from the plan: a confirmed medium+ finding starts
// with ImpactStatus unproven, finish_scan refuses and names the finding, and
// record_impact(not_exploitable, evidence) clears the gate.
func TestRecallMediumUnprovenImpactBlocksFinishThenRecordImpactAllows(t *testing.T) {
	h := newHarness(t, "")
	if _, err := h.lc.RecordCoverage("lead", recordCoverageArgs{Surface: "GET /", RiskArea: "auth", Outcome: "no_issue_found", Evidence: "checked"}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.lc.RecordFinding("lead", recordFindingArgs{Title: "IDOR", Severity: "medium", Evidence: "swap id, see other user's order"}); err != nil {
		t.Fatal(err)
	}
	fin := finishScanArgs{ExecutiveSummary: "e", Methodology: "m", TechnicalAnalysis: "t"}
	_, err := h.lc.Finish(fin)
	if err == nil {
		t.Fatal("finish with unproven impact must be refused")
	}
	if !strings.Contains(err.Error(), "unproven impact") || !strings.Contains(err.Error(), "vuln-0001") {
		t.Fatalf("refusal must name the finding: %v", err)
	}

	// record_impact without evidence is refused for not_exploitable.
	if _, err := h.lc.RecordImpact("lead", recordImpactArgs{FindingID: "vuln-0001", Status: "not_exploitable"}); err == nil {
		t.Fatal("not_exploitable without evidence must be refused")
	}
	if _, err := h.lc.RecordImpact("lead", recordImpactArgs{FindingID: "vuln-0001", Status: "not_exploitable", Evidence: "tested every adjacent id, all 403"}); err != nil {
		t.Fatal(err)
	}
	if got := h.lc.Findings()[0].ImpactStatus; got != "not_exploitable" {
		t.Fatalf("impact_status=%q", got)
	}
	if _, err := h.lc.Finish(fin); err != nil {
		t.Fatalf("finish after record_impact: %v", err)
	}
}

// TestRecallRecordImpactProvenRequiresEvidence: "proven" means a reproduction
// exists; without evidence it is the unsupported severity claim the finish gate
// exists to stop. not_exploitable also needs the ruled-out attempt.
func TestRecallRecordImpactProvenRequiresEvidence(t *testing.T) {
	h := newHarness(t, "")
	if _, err := h.lc.RecordFinding("lead", recordFindingArgs{Title: "IDOR", Severity: "high", Evidence: "e"}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.lc.RecordImpact("lead", recordImpactArgs{FindingID: "vuln-0001", Status: "proven"}); err == nil {
		t.Fatal("proven without evidence must be refused")
	}
	if _, err := h.lc.RecordImpact("lead", recordImpactArgs{FindingID: "vuln-0001", Status: "proven", Evidence: "dumped admin creds and authenticated as admin"}); err != nil {
		t.Fatalf("proven with evidence should be accepted: %v", err)
	}
	if got := h.lc.Findings()[0].ImpactStatus; got != "proven" {
		t.Fatalf("impact_status=%q", got)
	}
	if _, err := h.lc.RecordImpact("lead", recordImpactArgs{FindingID: "unknown-id", Status: "proven", Evidence: "e"}); err == nil {
		t.Fatal("unknown finding id must be refused")
	}
	if _, err := h.lc.RecordImpact("lead", recordImpactArgs{FindingID: "vuln-0001", Status: "sideways", Evidence: "e"}); err == nil {
		t.Fatal("invalid status must be refused")
	}
}

// TestRecallLowSeverityNeverBlocksOnImpact: the floor is medium — a low or
// informational confirmed finding never needs record_impact.
func TestRecallLowSeverityNeverBlocksOnImpact(t *testing.T) {
	h := newHarness(t, "")
	if _, err := h.lc.RecordCoverage("lead", recordCoverageArgs{Surface: "GET /", RiskArea: "info", Outcome: "reported"}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.lc.RecordFinding("lead", recordFindingArgs{Title: "Verbose error", Severity: "low", Evidence: "stack trace leaked"}); err != nil {
		t.Fatal(err)
	}
	fin := finishScanArgs{ExecutiveSummary: "e", Methodology: "m", TechnicalAnalysis: "t"}
	if _, err := h.lc.Finish(fin); err != nil {
		t.Fatalf("low severity finding must not block finish: %v", err)
	}
}

// TestRecallLeadVsConfirmed is the second vertical-slice scenario: record_lead
// creates a lead absent from ConfirmedFindings (the customer-facing set),
// confirm_finding promotes it, and the promoted finding is confirmed with the
// supplied evidence/validated_by/repro_transcript.
func TestRecallLeadVsConfirmed(t *testing.T) {
	h := newHarness(t, "")
	msg, err := h.lc.RecordLead("recon", recordFindingArgs{Title: "Possible SQLi", Severity: "high", Evidence: "500 on ' input, unconfirmed"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(msg, "recorded finding vuln-0001") {
		t.Fatalf("record_lead message=%q", msg)
	}
	if len(h.lc.ConfirmedFindings()) != 0 {
		t.Fatalf("a lead must not be in ConfirmedFindings: %+v", h.lc.ConfirmedFindings())
	}
	leads := h.lc.LeadFindings()
	if len(leads) != 1 || leads[0].ID != "vuln-0001" || leads[0].EffectiveStatus() != "lead" {
		t.Fatalf("leads=%+v", leads)
	}
	if ev := h.lastEvent("finding_lead_recorded"); ev == nil || ev.ID != "vuln-0001" {
		t.Fatalf("finding_lead_recorded event missing: %+v", ev)
	}
	if ev := h.lastEvent("finding_recorded"); ev != nil {
		t.Fatalf("a lead must not emit finding_recorded: %+v", ev)
	}

	// confirm_finding refuses empty evidence and an unknown id.
	if _, err := h.lc.ConfirmFinding("validate", confirmFindingArgs{ID: "vuln-0001"}); err == nil {
		t.Fatal("empty evidence must be refused")
	}
	if _, err := h.lc.ConfirmFinding("validate", confirmFindingArgs{ID: "vuln-9999", Evidence: "e"}); err == nil {
		t.Fatal("unknown id must be refused")
	}
	if _, err := h.lc.ConfirmFinding("validate", confirmFindingArgs{
		ID: "vuln-0001", Evidence: "reproduced: ' OR 1=1 -- returns every row",
		ValidatedBy: "validate-worker", ReproTranscript: "see transcript.json",
	}); err != nil {
		t.Fatal(err)
	}

	confirmed := h.lc.ConfirmedFindings()
	if len(confirmed) != 1 || confirmed[0].ID != "vuln-0001" || confirmed[0].EffectiveStatus() != "confirmed" {
		t.Fatalf("confirmed=%+v", confirmed)
	}
	if confirmed[0].ValidatedBy != "validate-worker" || confirmed[0].ReproTranscript != "see transcript.json" {
		t.Fatalf("confirm metadata missing: %+v", confirmed[0])
	}
	if len(h.lc.LeadFindings()) != 0 {
		t.Fatalf("promoted lead must leave LeadFindings: %+v", h.lc.LeadFindings())
	}
	if ev := h.lastEvent("finding_status_changed"); ev == nil || ev.ID != "vuln-0001" || ev.FromStatus != "lead" || ev.ToStatus != "confirmed" {
		t.Fatalf("finding_status_changed event missing/wrong: %+v", ev)
	}

	// Confirming an already-confirmed finding again is refused.
	if _, err := h.lc.ConfirmFinding("validate", confirmFindingArgs{ID: "vuln-0001", Evidence: "e2"}); err == nil {
		t.Fatal("confirming a non-lead must be refused")
	}
}

// TestRecallDuplicateLeadMergesIntoExistingFinding: a second record_lead with
// the same identity merges into the surviving finding instead of creating a
// new one, whatever that finding's current status.
func TestRecallDuplicateLeadMergesIntoExistingFinding(t *testing.T) {
	h := newHarness(t, "")
	if _, err := h.lc.RecordFinding("lead", recordFindingArgs{
		Title: "SQL injection in login", Severity: "high", Endpoint: "/login", Evidence: "first evidence",
	}); err != nil {
		t.Fatal(err)
	}
	msg, err := h.lc.RecordLead("recon", recordFindingArgs{
		Title: "SQL injection in login", Severity: "high", Endpoint: "/login", Evidence: "second evidence",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(msg, "merged duplicate into finding vuln-0001") {
		t.Fatalf("merge message=%q", msg)
	}
	if len(h.lc.Findings()) != 1 {
		t.Fatalf("duplicate must not create a second finding: %+v", h.lc.Findings())
	}
	// The surviving finding stays confirmed: a duplicate lead does not demote it.
	if got := h.lc.Findings()[0].EffectiveStatus(); got != "confirmed" {
		t.Fatalf("merge must not change survivor status: %q", got)
	}
}

// TestRecallOpenLeadBlocksFinishThenDropLeadAllows is the fourth vertical-slice
// scenario: finish_scan refuses while any lead is open, naming it, and
// drop_lead (with a reason) clears the gate.
func TestRecallOpenLeadBlocksFinishThenDropLeadAllows(t *testing.T) {
	h := newHarness(t, "")
	if _, err := h.lc.RecordCoverage("lead", recordCoverageArgs{Surface: "GET /", RiskArea: "auth", Outcome: "no_issue_found", Evidence: "checked"}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.lc.RecordLead("recon", recordFindingArgs{Title: "Maybe SSRF", Severity: "medium", Evidence: "slow response, unconfirmed"}); err != nil {
		t.Fatal(err)
	}
	fin := finishScanArgs{ExecutiveSummary: "e", Methodology: "m", TechnicalAnalysis: "t"}
	_, err := h.lc.Finish(fin)
	if err == nil {
		t.Fatal("finish with an open lead must be refused")
	}
	if !strings.Contains(err.Error(), "lead(s) are still open") || !strings.Contains(err.Error(), "vuln-0001") {
		t.Fatalf("refusal must name the open lead: %v", err)
	}

	if _, err := h.lc.DropLead("lead", "vuln-0001", ""); err == nil {
		t.Fatal("drop_lead without a reason must be refused")
	}
	if _, err := h.lc.DropLead("lead", "vuln-9999", "not real"); err == nil {
		t.Fatal("drop_lead on an unknown id must be refused")
	}
	if _, err := h.lc.DropLead("lead", "vuln-0001", "retested, SSRF not reproducible"); err != nil {
		t.Fatal(err)
	}
	if got := h.lc.Findings()[0].EffectiveStatus(); got != "rejected" {
		t.Fatalf("dropped lead status=%q", got)
	}
	if ev := h.lastEvent("finding_status_changed"); ev == nil || ev.FromStatus != "lead" || ev.ToStatus != "rejected" {
		t.Fatalf("finding_status_changed event missing/wrong: %+v", ev)
	}
	if _, err := h.lc.Finish(fin); err != nil {
		t.Fatalf("finish after drop_lead: %v", err)
	}
	// A rejected lead is neither confirmed nor an open lead.
	if len(h.lc.ConfirmedFindings()) != 0 || len(h.lc.LeadFindings()) != 0 {
		t.Fatalf("rejected lead must be in neither set: confirmed=%+v leads=%+v", h.lc.ConfirmedFindings(), h.lc.LeadFindings())
	}
	// drop_lead on an already-rejected (non-open) lead is refused.
	if _, err := h.lc.DropLead("lead", "vuln-0001", "again"); err == nil {
		t.Fatal("dropping a non-open lead must be refused")
	}
}

// TestRecallOwnerOfFindingFindsWorkerNotLead backs pursue_finding's routing:
// a finding touched only by the lead has no owner (pursue_finding falls back
// to spawning a validate worker); one touched by a worker resolves to it.
func TestRecallOwnerOfFindingFindsWorkerNotLead(t *testing.T) {
	h := newHarness(t, "")
	if _, err := h.lc.RecordFinding("lead", recordFindingArgs{Title: "Lead-filed", Severity: "high", Evidence: "e"}); err != nil {
		t.Fatal(err)
	}
	if _, ok := h.lc.OwnerOfFinding("vuln-0001"); ok {
		t.Fatal("a lead-only touch must not resolve to an owner")
	}
	if _, err := h.lc.RecordFinding("exploit", recordFindingArgs{Title: "Worker-filed", Severity: "high", Evidence: "e"}); err != nil {
		t.Fatal(err)
	}
	owner, ok := h.lc.OwnerOfFinding("vuln-0002")
	if !ok || owner != "exploit" {
		t.Fatalf("owner=%q ok=%v, want exploit", owner, ok)
	}
}

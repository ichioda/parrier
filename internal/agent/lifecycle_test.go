package agent

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cloudwego/eino/components/tool"

	"parrier/internal/events"
	"parrier/internal/report"
)

type lifecycleHarness struct {
	lc       *lifecycle
	mu       sync.Mutex
	events   []*events.Event
	findings []report.Finding
	entries  []report.CoverageEntry
	persists int
	failNext bool
}

func fixedNow() time.Time { return time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC) }

func newHarness(t *testing.T, objective string) *lifecycleHarness {
	t.Helper()
	h := &lifecycleHarness{}
	rec := report.NewRunRecord("run-1", "run-1", []report.TargetInfo{{
		Type: "web_application", Details: map[string]any{"target_url": "https://example.com/"}, Original: "https://example.com/",
	}}, "quick", "", true, fixedNow())
	emit := func(ev *events.Event) {
		h.mu.Lock()
		defer h.mu.Unlock()
		h.events = append(h.events, ev)
	}
	persist := func(findings []report.Finding, entries []report.CoverageEntry, nextFinding int) error {
		h.mu.Lock()
		defer h.mu.Unlock()
		h.persists++
		if h.failNext {
			h.failNext = false
			return fmt.Errorf("disk full")
		}
		h.findings = append([]report.Finding(nil), findings...)
		h.entries = append([]report.CoverageEntry(nil), entries...)
		return nil
	}
	lc, err := newLifecycle(rec, "https://example.com/", fixedNow, emit, persist, objective)
	if err != nil {
		t.Fatal(err)
	}
	h.lc = lc
	return h
}

func (h *lifecycleHarness) eventTypes() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]string, 0, len(h.events))
	for _, ev := range h.events {
		out = append(out, ev.Type)
	}
	return out
}

func (h *lifecycleHarness) lastEvent(typ string) *events.Event {
	h.mu.Lock()
	defer h.mu.Unlock()
	for i := len(h.events) - 1; i >= 0; i-- {
		if h.events[i].Type == typ {
			return h.events[i]
		}
	}
	return nil
}

func (h *lifecycleHarness) persistedCounts() (int, int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.findings), len(h.entries)
}

func TestRecordFindingDurableIDsAndArtifacts(t *testing.T) {
	h := newHarness(t, "")
	score := 9.8
	msg, err := h.lc.RecordFinding("lead", recordFindingArgs{
		Title: "SQL injection", Severity: "critical", Description: "login is injectable",
		Evidence: "POST /login -> 500", POC: "curl ...", CVSSScore: &score,
		CVSSVector: "CVSS:3.1/AV:N", Endpoints: []string{"https://example.com/login"},
		Remediation: "parameterize", ConfidenceRationale: "reproduced twice",
	})
	if err != nil {
		t.Fatal(err)
	}
	if msg != "recorded finding vuln-0001" {
		t.Fatalf("msg=%q", msg)
	}
	if findings, entries := h.persistedCounts(); findings != 1 || entries != 0 {
		t.Fatalf("persisted findings=%d entries=%d", findings, entries)
	}
	ev := h.lastEvent("finding_recorded")
	if ev == nil || ev.ID != "vuln-0001" || ev.Title != "SQL injection" ||
		ev.Severity != "critical" || ev.CVSSScore == nil || *ev.CVSSScore != 9.8 ||
		ev.AgentName != "lead" || ev.DetectedAt != "2026-02-03T04:05:06Z" ||
		len(ev.Endpoints) != 1 || ev.Remediation != "parameterize" {
		t.Fatalf("event=%+v", ev)
	}

	// A second finding gets the next id, not a caller-chosen one.
	if _, err := h.lc.RecordFinding("lead", recordFindingArgs{Title: "IDOR", Severity: "high"}); err != nil {
		t.Fatal(err)
	}
	// Update keeps the id and changes only provided fields.
	score = 7.5
	msg, err = h.lc.RecordFinding("lead", recordFindingArgs{ID: "vuln-0001", CVSSScore: &score, Evidence: "new evidence"})
	if err != nil {
		t.Fatal(err)
	}
	if msg != "updated finding vuln-0001" {
		t.Fatalf("msg=%q", msg)
	}
	findings := h.lc.Findings()
	if len(findings) != 2 || findings[0].ID != "vuln-0001" || *findings[0].CVSS != 7.5 ||
		findings[0].Evidence != "new evidence" || findings[0].Title != "SQL injection" {
		t.Fatalf("findings=%+v", findings)
	}
	if findings[1].ID != "vuln-0002" {
		t.Fatalf("second id=%q", findings[1].ID)
	}
}

func TestRecordFindingValidation(t *testing.T) {
	h := newHarness(t, "")
	bad := []recordFindingArgs{
		{Title: "x", Severity: "severe"},
		{Title: "", Severity: "high"},
		{Title: "x", Severity: ""},
		{Title: "x", Severity: "high", CVSSScore: ptrF(10.1)},
		{Title: "x", Severity: "high", CVSSScore: ptrF(-0.1)},
		{Title: "x", Severity: "high", DetectedAt: "yesterday"},
	}
	for _, args := range bad {
		if _, err := h.lc.RecordFinding("lead", args); err == nil {
			t.Errorf("want error for %+v", args)
		}
	}
	if findings, _ := h.persistedCounts(); findings != 0 {
		t.Fatalf("invalid finding persisted: %d", findings)
	}
	if _, err := h.lc.RecordFinding("lead", recordFindingArgs{ID: "vuln-9999", Title: "x", Severity: "high"}); err == nil {
		t.Fatal("update of unknown id accepted")
	}
}

func ptrF(v float64) *float64 { return &v }

func TestFindingUpdateDeleteAndPersistRollback(t *testing.T) {
	h := newHarness(t, "")
	if _, err := h.lc.RecordFinding("lead", recordFindingArgs{Title: "XSS", Severity: "medium"}); err != nil {
		t.Fatal(err)
	}
	h.mu.Lock()
	h.failNext = true
	h.mu.Unlock()
	if _, err := h.lc.DeleteFinding("lead", "vuln-0001", "test"); err == nil {
		t.Fatal("persist failure not returned")
	}
	if len(h.lc.Findings()) != 1 {
		t.Fatal("delete was not rolled back")
	}
	if _, err := h.lc.DeleteFinding("lead", "vuln-0001", "test"); err != nil {
		t.Fatal(err)
	}
	if len(h.lc.Findings()) != 0 {
		t.Fatal("finding not deleted")
	}
	if _, err := h.lc.RecordFinding("lead", recordFindingArgs{Title: "new", Severity: "low"}); err != nil {
		t.Fatal(err)
	}
	if got := h.lc.Findings()[0].ID; got != "vuln-0002" {
		t.Fatalf("deleted id was reused: %s", got)
	}
}

func TestCoverageAllOutcomesAndUpsert(t *testing.T) {
	h := newHarness(t, "")
	outcomes := []string{"reported", "no_issue_found", "ruled_out", "not_applicable", "needs_follow_up"}
	for i, outcome := range outcomes {
		evidence := ""
		if coverageEvidenceRequired[outcome] {
			evidence = "control evidence"
		}
		msg, err := h.lc.RecordCoverage("lead", recordCoverageArgs{
			Surface: fmt.Sprintf("surface-%d", i), RiskArea: "SQL injection",
			Outcome: outcome, Evidence: evidence,
		})
		if err != nil {
			t.Fatalf("%s: %v", outcome, err)
		}
		if !strings.Contains(msg, outcome) {
			t.Fatalf("msg=%q", msg)
		}
	}
	entries := h.lc.CoverageEntries()
	if len(entries) != 5 {
		t.Fatalf("entries=%d", len(entries))
	}
	for i, outcome := range outcomes {
		if entries[i].Outcome != outcome || entries[i].OutcomeLabel == "" || entries[i].Source != "agent_reported" {
			t.Fatalf("entry %d=%+v", i, entries[i])
		}
	}
	ev := h.lastEvent("coverage_recorded")
	if ev == nil || ev.Outcome != "needs_follow_up" || ev.NeedsFollowUp == nil || !*ev.NeedsFollowUp {
		t.Fatalf("event=%+v", ev)
	}

	// Re-recording the same surface/risk updates the row and keeps history.
	if _, err := h.lc.RecordCoverage("lead", recordCoverageArgs{
		Surface: "surface-0", RiskArea: "SQL injection", Outcome: "ruled_out", Evidence: "parameterized",
	}); err != nil {
		t.Fatal(err)
	}
	entries = h.lc.CoverageEntries()
	if len(entries) != 5 {
		t.Fatalf("duplicate row added: %d", len(entries))
	}
	if entries[0].Outcome != "ruled_out" || len(entries[0].PreviousOutcomes) != 1 || entries[0].PreviousOutcomes[0] != "reported" {
		t.Fatalf("updated entry=%+v", entries[0])
	}
}

func TestCoverageValidationAndAliases(t *testing.T) {
	h := newHarness(t, "")
	bad := []recordCoverageArgs{
		{Surface: "", RiskArea: "x", Outcome: "reported"},
		{Surface: "x", RiskArea: "", Outcome: "reported"},
		{Surface: "x", RiskArea: "y", Outcome: "maybe"},
		{Surface: "x", RiskArea: "y", Outcome: "ruled_out"},
		{Surface: "x", RiskArea: "y", Outcome: "not_applicable"},
		{Surface: "x", RiskArea: "y", Outcome: "needs_follow_up"},
		{Surface: "x", RiskArea: "y", Outcome: "no_issue_found"},
	}
	for _, args := range bad {
		if _, err := h.lc.RecordCoverage("lead", args); err == nil {
			t.Errorf("want error for %+v", args)
		}
	}
	if _, err := h.lc.RecordCoverage("lead", recordCoverageArgs{Surface: "x", RiskArea: "y", Outcome: "validated"}); err != nil {
		t.Fatal(err)
	}
	if got := h.lc.CoverageEntries()[0].Outcome; got != "reported" {
		t.Fatalf("alias outcome=%q", got)
	}
	flag := true
	if _, err := h.lc.RecordCoverage("lead", recordCoverageArgs{Surface: "z", RiskArea: "r", Outcome: "reported", NeedsFollowUp: &flag}); err == nil {
		t.Fatal("mismatched needs_follow_up accepted")
	}
}

func TestFinishPreconditionOrder(t *testing.T) {
	h := newHarness(t, "flag\\{[^}]+\\}")
	h.lc.activeChildren = func() []string { return []string{"worker-1"} }
	if _, err := h.lc.Finish(finishScanArgs{}); err == nil || !strings.Contains(err.Error(), "child agent(s) are active: worker-1") {
		t.Fatalf("active child error=%v", err)
	}
	h.lc.activeChildren = func() []string { return nil }
	if _, err := h.lc.Finish(finishScanArgs{}); err == nil || !strings.Contains(err.Error(), "no coverage recorded") {
		t.Fatalf("coverage error=%v", err)
	}
	if _, err := h.lc.RecordCoverage("lead", recordCoverageArgs{Surface: "GET /", RiskArea: "auth", Outcome: "no_issue_found", Evidence: "checked"}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.lc.Finish(finishScanArgs{}); err == nil || !strings.Contains(err.Error(), "objective not met yet") {
		t.Fatalf("objective error=%v", err)
	}
	if _, err := h.lc.RecordFinding("lead", recordFindingArgs{Title: "flag", Severity: "high", Evidence: "flag{abc}"}); err != nil {
		t.Fatal(err)
	}
	ev := h.lastEvent("objective_met")
	if ev == nil || ev.Pattern != "flag\\{[^}]+\\}" || ev.FindingID != "vuln-0001" {
		t.Fatalf("objective event=%+v", ev)
	}
	if _, err := h.lc.Finish(finishScanArgs{}); err == nil || !strings.Contains(err.Error(), "executive_summary cannot be empty") {
		t.Fatalf("prose error=%v", err)
	}
}

func TestFinishSuccessIsVerbatimAndComplete(t *testing.T) {
	h := newHarness(t, "")
	if _, err := h.lc.RecordCoverage("lead", recordCoverageArgs{Surface: "GET /", RiskArea: "auth", Outcome: "no_issue_found", Evidence: "checked"}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.lc.RecordFinding("lead", recordFindingArgs{Title: "XSS", Severity: "high", Evidence: "alert(1)"}); err != nil {
		t.Fatal(err)
	}
	// A confirmed medium+ finding starts with ImpactStatus unproven (recall v1)
	// and blocks Finish until pursued or ruled out.
	if _, err := h.lc.RecordImpact("lead", recordImpactArgs{FindingID: "vuln-0001", Status: "not_exploitable", Evidence: "no escalation path found"}); err != nil {
		t.Fatal(err)
	}
	exec := "  Executive verdict.\n\nSecond paragraph.  "
	method := "## Phases\n- recon"
	technical := "## Detail\n\npayload `\n```\nverbatim"
	msg, err := h.lc.Finish(finishScanArgs{ExecutiveSummary: exec, Methodology: method, TechnicalAnalysis: technical})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(msg, "scan completed") || !strings.Contains(msg, "1 no_issue_found") {
		t.Fatalf("msg=%q", msg)
	}
	body := h.lc.ReportBody()
	want := report.ComposeBody(exec, method, technical)
	if body != want {
		t.Fatalf("report not verbatim:\n%q\nwant\n%q", body, want)
	}
	ev := h.lastEvent("scan_completed")
	if ev == nil || ev.ExecutiveSummary != exec || ev.Methodology != method || ev.TechnicalAnalysis != technical {
		t.Fatalf("scan_completed=%+v", ev)
	}
	if !h.lc.Finished() {
		t.Fatal("not finished")
	}
	if _, err := h.lc.Finish(finishScanArgs{ExecutiveSummary: "x", Methodology: "y", TechnicalAnalysis: "z"}); err == nil {
		t.Fatal("second finish accepted")
	}
}

func TestFinishRefusedAfterObjectiveFindingDeleted(t *testing.T) {
	h := newHarness(t, "flag\\{[^}]+\\}")
	if _, err := h.lc.RecordCoverage("lead", recordCoverageArgs{Surface: "GET /", RiskArea: "auth", Outcome: "reported"}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.lc.RecordFinding("lead", recordFindingArgs{Title: "flag", Severity: "high", Evidence: "flag{x}"}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.lc.DeleteFinding("lead", "vuln-0001", "test"); err != nil {
		t.Fatal(err)
	}
	_, err := h.lc.Finish(finishScanArgs{ExecutiveSummary: "x", Methodology: "y", TechnicalAnalysis: "z"})
	if err == nil || !strings.Contains(err.Error(), "objective not met yet") {
		t.Fatalf("finish after delete: %v", err)
	}
}

func TestFindingAndCoveragePersistRollback(t *testing.T) {
	h := newHarness(t, "")
	h.mu.Lock()
	h.failNext = true
	h.mu.Unlock()
	if _, err := h.lc.RecordFinding("lead", recordFindingArgs{Title: "x", Severity: "high"}); err == nil {
		t.Fatal("want persist error")
	}
	if len(h.lc.Findings()) != 0 {
		t.Fatal("finding not rolled back")
	}
	h.mu.Lock()
	h.failNext = true
	h.mu.Unlock()
	if _, err := h.lc.RecordCoverage("lead", recordCoverageArgs{Surface: "x", RiskArea: "y", Outcome: "reported"}); err == nil {
		t.Fatal("want persist error")
	}
	if len(h.lc.CoverageEntries()) != 0 {
		t.Fatal("coverage not rolled back")
	}
}

func TestLifecycleToolsExposeModelVisibleErrors(t *testing.T) {
	h := newHarness(t, "")
	tools, err := LifecycleTools(h.lc)
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]tool.InvokableTool{}
	for _, tl := range tools {
		info, err := tl.Info(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		byName[info.Name] = softenToolError(tl)
	}
	out, err := byName["record_finding"].InvokableRun(context.Background(),
		`{"title":"bad cvss","severity":"high","cvss_score":12}`)
	if err != nil || !strings.HasPrefix(out, "ERROR:") || !strings.Contains(out, "cvss_score") {
		t.Fatalf("invalid finding: out=%q err=%v", out, err)
	}
	out, err = byName["record_finding"].InvokableRun(context.Background(),
		`{"title":"good","severity":"high","cvss_score":8.0}`)
	if err != nil || !strings.Contains(out, "recorded finding vuln-0001") {
		t.Fatalf("record finding: out=%q err=%v", out, err)
	}
	out, err = byName["record_coverage"].InvokableRun(context.Background(),
		`{"surface":"GET /","risk_area":"auth","outcome":"no_issue_found","evidence":"checked"}`)
	if err != nil || !strings.Contains(out, "coverage recorded") {
		t.Fatalf("record coverage: out=%q err=%v", out, err)
	}
	// A confirmed medium+ finding starts with ImpactStatus unproven (recall v1)
	// and blocks finish_scan until pursued or ruled out.
	out, err = byName["record_impact"].InvokableRun(context.Background(),
		`{"finding_id":"vuln-0001","status":"not_exploitable","evidence":"no escalation path found"}`)
	if err != nil || !strings.Contains(out, "recorded impact not_exploitable") {
		t.Fatalf("record impact: out=%q err=%v", out, err)
	}
	out, err = byName["finish_scan"].InvokableRun(context.Background(),
		`{"executive_summary":"","methodology":"m","technical_analysis":"t"}`)
	if err != nil || !strings.HasPrefix(out, "ERROR:") || !strings.Contains(out, "executive_summary") {
		t.Fatalf("refused finish: out=%q err=%v", out, err)
	}
	out, err = byName["finish_scan"].InvokableRun(context.Background(),
		`{"executive_summary":"e","methodology":"m","technical_analysis":"t"}`)
	if err != nil || !strings.Contains(out, "scan completed") {
		t.Fatalf("finish: out=%q err=%v", out, err)
	}
	out, err = byName["delete_finding"].InvokableRun(context.Background(), `{"id":"vuln-0001"}`)
	if err != nil || !strings.Contains(out, "deleted finding") {
		t.Fatalf("delete: out=%q err=%v", out, err)
	}
}

func TestDuplicateFindingMergesWithoutNewID(t *testing.T) {
	h := newHarness(t, "")
	first, err := h.lc.RecordFinding("lead", recordFindingArgs{
		Title: "SQL Injection", Severity: "high", Evidence: "request A",
		Endpoints: []string{"https://example.com/login"}, CWE: "CWE-89",
	})
	if err != nil || !strings.Contains(first, "vuln-0001") {
		t.Fatalf("first=%q err=%v", first, err)
	}
	second, err := h.lc.RecordFinding("worker-1", recordFindingArgs{
		Title: "SQL injection", Severity: "critical", Evidence: "request B",
		Endpoints: []string{"https://example.com/login/"}, CWE: "89", CVSSScore: ptrF(9.8),
	})
	if err != nil || !strings.Contains(second, "merged duplicate into finding vuln-0001") {
		t.Fatalf("second=%q err=%v", second, err)
	}
	findings := h.lc.Findings()
	if len(findings) != 1 || findings[0].ID != "vuln-0001" || findings[0].Severity != "critical" {
		t.Fatalf("findings=%+v", findings)
	}
	if len(findings[0].UpdateHistory) != 1 || findings[0].UpdateHistory[0].MergedID != "" {
		t.Fatalf("merge history=%+v", findings[0].UpdateHistory)
	}
	if got, _ := h.lc.RecordFinding("lead", recordFindingArgs{Title: "Different", Severity: "low"}); !strings.Contains(got, "vuln-0002") {
		t.Fatalf("next id churned: %q", got)
	}
}

func TestUpdateHistoryAndDependentDrops(t *testing.T) {
	h := newHarness(t, "")
	if _, err := h.lc.RecordFinding("lead", recordFindingArgs{
		Title: "XSS", Severity: "low", Confidence: "high", ConfidenceRationale: "old rationale",
		SeverityChangeConditions: "if auth required", CVSSScore: ptrF(3.0),
		CVSSBreakdown: map[string]string{"attack_vector": "N"},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.lc.RecordFinding("lead", recordFindingArgs{
		ID: "vuln-0001", Severity: "critical", UpdateReason: "validated impact",
	}); err != nil {
		t.Fatal(err)
	}
	f := h.lc.Findings()[0]
	if f.Severity != "critical" || f.UpdatedAt == "" || len(f.UpdateHistory) != 1 {
		t.Fatalf("finding=%+v", f)
	}
	entry := f.UpdateHistory[0]
	if entry.PreviousSeverity != "low" || entry.Reason != "validated impact" {
		t.Fatalf("entry=%+v", entry)
	}
	if len(entry.Fields) != 1 || entry.Fields[0] != "severity" {
		t.Fatalf("fields=%+v", entry.Fields)
	}
	if len(entry.DroppedFields) != 1 || entry.DroppedFields[0] != "severity_change_conditions" {
		t.Fatalf("dropped=%+v", entry.DroppedFields)
	}
	if f.SeverityChangeConditions != "" {
		t.Fatalf("dependent field survived: %+v", f)
	}
}

func TestDeleteFindingRecordsWithdrawal(t *testing.T) {
	h := newHarness(t, "")
	if _, err := h.lc.RecordFinding("lead", recordFindingArgs{Title: "XSS", Severity: "high"}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.lc.DeleteFinding("lead", "vuln-0001", "duplicate of manual test"); err != nil {
		t.Fatal(err)
	}
	rec := h.lc.record
	if len(rec.DeletedVulnerabilityReports) != 1 {
		t.Fatalf("deleted=%+v", rec.DeletedVulnerabilityReports)
	}
	entry := rec.DeletedVulnerabilityReports[0]
	if entry.ID != "vuln-0001" || entry.Reason != "duplicate of manual test" || entry.AgentName != "lead" {
		t.Fatalf("entry=%+v", entry)
	}
	// Deleted ids are never reissued.
	if got, _ := h.lc.RecordFinding("lead", recordFindingArgs{Title: "New", Severity: "low"}); !strings.Contains(got, "vuln-0002") {
		t.Fatalf("id reused: %q", got)
	}
}

// The follow-up gate is ABSOLUTE: every finish_scan with needs_follow_up
// coverage is refused with a concrete TODO — no second-call override. The
// run only finishes once each surface is re-closed with a final outcome.
func TestFinishScanFollowUpGate(t *testing.T) {
	h := newHarness(t, "")
	tls, err := LifecycleTools(h.lc)
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]tool.InvokableTool{}
	for _, tl := range tls {
		info, infoErr := tl.Info(context.Background())
		if infoErr != nil {
			t.Fatal(infoErr)
		}
		byName[info.Name] = tl
	}
	run := func(name, args string) string {
		out, rerr := byName[name].InvokableRun(context.Background(), args)
		if rerr != nil {
			t.Fatalf("%s: %v", name, rerr)
		}
		return out
	}
	runErr := func(name, args string) string {
		_, rerr := byName[name].InvokableRun(context.Background(), args)
		if rerr == nil {
			t.Fatalf("%s: want refusal error", name)
		}
		return rerr.Error()
	}
	run("record_coverage", `{"surface":"GET /admin","risk_area":"authz","outcome":"needs_follow_up","evidence":"no credentials yet"}`)
	out := runErr("finish_scan", `{"executive_summary":"e","methodology":"m","technical_analysis":"t"}`)
	if !strings.Contains(out, "refused: 1 surface(s)") {
		t.Fatalf("first finish must refuse: %q", out)
	}
	if !strings.Contains(out, "GET /admin") || !strings.Contains(out, "no credentials yet") {
		t.Fatalf("refusal must carry the TODO (surface + evidence): %q", out)
	}
	if h.lc.Finished() {
		t.Fatal("refused finish must not mark the scan finished")
	}
	// Insisting does NOT force the end: a second identical finish_scan is
	// refused again. Only real work (re-closing the surface) opens the gate.
	out = runErr("finish_scan", `{"executive_summary":"e","methodology":"m","technical_analysis":"t"}`)
	if !strings.Contains(out, "refused") {
		t.Fatalf("second finish must ALSO refuse: %q", out)
	}
	run("record_coverage", `{"surface":"GET /admin","risk_area":"authz","outcome":"no_issue_found","evidence":"admin requires SSO, no session fixation"}`)
	out = run("finish_scan", `{"executive_summary":"e","methodology":"m","technical_analysis":"t"}`)
	if !strings.Contains(out, "scan completed") {
		t.Fatalf("finish after re-close must succeed: %q", out)
	}
}

func TestCoverageNoSilentReclose(t *testing.T) {
	h := newHarness(t, "")
	rec := func(outcome, ev string) error {
		_, err := h.lc.RecordCoverage("lead", recordCoverageArgs{Surface: "GET /a", RiskArea: "authz", Outcome: outcome, Evidence: ev})
		return err
	}
	if err := rec("needs_follow_up", "no creds yet"); err != nil {
		t.Fatal(err)
	}
	if err := rec("ruled_out", "  NO CREDS yet "); err == nil || !strings.Contains(err.Error(), "unchanged") {
		t.Fatalf("same-evidence re-close accepted: %v", err)
	}
	if err := rec("ruled_out", "login page has no authz surface"); err != nil {
		t.Fatal(err)
	}
	e := h.lc.CoverageEntries()[0]
	if len(e.PreviousEvidence) != 1 || e.PreviousEvidence[0] != "no creds yet" {
		t.Fatalf("history=%+v", e.PreviousEvidence)
	}
}

func TestOpenItemsBecomeFollowUpRows(t *testing.T) {
	h := newHarness(t, "")
	long := strings.Repeat("x", 300)
	if err := h.lc.RecordOpenItems("recon-1", "recon", []string{" test /admin ", "", long}); err != nil {
		t.Fatal(err)
	}
	es := h.lc.CoverageEntries()
	if len(es) != 2 || es[0].Surface != "test /admin" || es[0].Outcome != "needs_follow_up" ||
		es[0].RiskArea != "worker open item (recon)" || es[0].Evidence != "open item reported by recon-1: test /admin" ||
		len([]rune(es[1].Surface)) != 200 {
		t.Fatalf("entries=%+v", es)
	}
	if _, err := h.lc.Finish(finishScanArgs{ExecutiveSummary: "e", Methodology: "m", TechnicalAnalysis: "t"}); err == nil || !strings.Contains(err.Error(), "test /admin") {
		t.Fatalf("finish must be refused with TODO as error: %v", err)
	}
}

func TestFinishRequiresReview(t *testing.T) {
	h := newHarness(t, "")
	h.lc.SetRequireReview(true)
	if _, err := h.lc.RecordCoverage("lead", recordCoverageArgs{Surface: "s", RiskArea: "r", Outcome: "reported"}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.lc.RecordFinding("lead", recordFindingArgs{Title: "XSS", Severity: "high"}); err != nil {
		t.Fatal(err)
	}
	// Rule out impact so this test exercises only the review gate, not the
	// unproven-impact gate (recall v1) that also blocks a medium+ finding.
	if _, err := h.lc.RecordImpact("lead", recordImpactArgs{FindingID: "vuln-0001", Status: "not_exploitable", Evidence: "no escalation path found"}); err != nil {
		t.Fatal(err)
	}
	fin := finishScanArgs{ExecutiveSummary: "e", Methodology: "m", TechnicalAnalysis: "t"}
	if _, err := h.lc.Finish(fin); err == nil || !strings.Contains(err.Error(), "review required") {
		t.Fatalf("finish without review: %v", err)
	}
	if err := h.lc.RecordReview(ReviewVerdict{Verdict: "needs_changes", Issues: []string{"no repro"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.lc.Finish(fin); err == nil || !strings.Contains(err.Error(), "no repro") {
		t.Fatalf("needs_changes issue must block as follow-up: %v", err)
	}
	if _, err := h.lc.RecordCoverage("lead", recordCoverageArgs{Surface: "no repro", RiskArea: "worker open item (reviewer)", Outcome: "ruled_out", Evidence: "reproduced, see vuln-0001"}); err != nil {
		t.Fatal(err)
	}
	if err := h.lc.RecordReview(ReviewVerdict{Verdict: "pass"}); err != nil {
		t.Fatal(err)
	}
	if !h.lc.Findings()[0].Reviewed {
		t.Fatal("pass must verify findings")
	}
	// A later finding change invalidates the pass.
	if _, err := h.lc.RecordFinding("lead", recordFindingArgs{ID: "vuln-0001", Severity: "critical"}); err != nil {
		t.Fatal(err)
	}
	if h.lc.Findings()[0].Reviewed {
		t.Fatal("revised finding still reviewed")
	}
	if _, err := h.lc.Finish(fin); err == nil || !strings.Contains(err.Error(), "review required") {
		t.Fatalf("stale review accepted: %v", err)
	}
	if err := h.lc.RecordReview(ReviewVerdict{Verdict: "pass"}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.lc.Finish(fin); err != nil {
		t.Fatalf("finish after fresh pass: %v", err)
	}
}

func TestStateBlockDeterministicAndCapped(t *testing.T) {
	h := newHarness(t, "flag")
	h.lc.SetRequireReview(true)
	for i := 0; i < 30; i++ {
		if _, err := h.lc.RecordCoverage("lead", recordCoverageArgs{Surface: fmt.Sprintf("surface-%02d", i), RiskArea: "risk", Outcome: "needs_follow_up", Evidence: "todo"}); err != nil {
			t.Fatal(err)
		}
		if _, err := h.lc.RecordFinding("lead", recordFindingArgs{Title: fmt.Sprintf("finding %02d", i), Severity: "low", Evidence: fmt.Sprintf("e%d", i)}); err != nil {
			t.Fatal(err)
		}
	}
	a, b := h.lc.StateBlock(), h.lc.StateBlock()
	if a != b {
		t.Fatal("StateBlock not deterministic")
	}
	for _, want := range []string{"unmet", "needs_follow_up=30", "…and 15 more", "…and 10 more", "PENDING", "unreviewed"} {
		if !strings.Contains(a, want) {
			t.Fatalf("missing %q in:\n%s", want, a)
		}
	}
	if n := len([]rune(a)); n > 2500 {
		t.Fatalf("len=%d", n)
	}
}

func TestMergedDuplicateIsReportedToTheWorkerThatFiledIt(t *testing.T) {
	h := newHarness(t, "")
	if _, err := h.lc.RecordFinding("lead", recordFindingArgs{
		Title: "SQL Injection", Severity: "high", Endpoints: []string{"https://example.com/login"}, CWE: "CWE-89",
	}); err != nil {
		t.Fatal(err)
	}
	msg, err := h.lc.RecordFinding("worker-1", recordFindingArgs{
		Title: "SQL injection", Severity: "critical", CWE: "89",
	})
	if err != nil || !strings.Contains(msg, "merged duplicate into finding vuln-0001") {
		t.Fatalf("merge=%q err=%v", msg, err)
	}
	ids := h.lc.FindingIDsForAgent("worker-1")
	if len(ids) != 1 || ids[0] != "vuln-0001" {
		t.Fatalf("worker completion ids=%v", ids)
	}
	if got := h.lc.FindingIDsForAgent("lead"); len(got) != 1 || got[0] != "vuln-0001" {
		t.Fatalf("lead completion ids=%v", got)
	}
	if _, err := h.lc.DeleteFinding("lead", "vuln-0001", "done"); err != nil {
		t.Fatal(err)
	}
	if ids := h.lc.FindingIDsForAgent("worker-1"); len(ids) != 0 {
		t.Fatalf("deleted finding still attributed: %v", ids)
	}
}

// A worker open item has a long surface and a role-derived risk area the lead
// would never retype; the StateBlock id closes it, still requiring new evidence.
func TestCloseOpenItemByID(t *testing.T) {
	h := newHarness(t, "")
	if err := h.lc.RecordOpenItems("recon", "recon", []string{"login rate limit untested"}); err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`- \[([0-9a-f]{8})\] login rate limit untested`).FindStringSubmatch(h.lc.StateBlock())
	if m == nil {
		t.Fatalf("no id in StateBlock:\n%s", h.lc.StateBlock())
	}
	id := m[1]
	fin := finishScanArgs{ExecutiveSummary: "e", Methodology: "m", TechnicalAnalysis: "t"}
	if _, err := h.lc.Finish(fin); err == nil || !strings.Contains(err.Error(), "["+id+"]") {
		t.Fatalf("refusal must echo id: %v", err)
	}
	if _, err := h.lc.RecordCoverage("lead", recordCoverageArgs{ID: "deadbeef", Outcome: "no_issue_found", Evidence: "x"}); err == nil {
		t.Fatal("unknown id accepted")
	}
	if _, err := h.lc.RecordCoverage("lead", recordCoverageArgs{ID: id, Outcome: "no_issue_found", Evidence: "open item reported by recon: login rate limit untested"}); err == nil {
		t.Fatal("unchanged evidence accepted by id")
	}
	if _, err := h.lc.RecordCoverage("lead", recordCoverageArgs{ID: id, Outcome: "no_issue_found", Evidence: "429 after 5 attempts"}); err != nil {
		t.Fatal(err)
	}
	if len(h.lc.CoverageEntries()) != 1 {
		t.Fatalf("id close must update, not add a row: %+v", h.lc.CoverageEntries())
	}
	if _, err := h.lc.Finish(fin); err != nil {
		t.Fatalf("finish after id close: %v", err)
	}
}

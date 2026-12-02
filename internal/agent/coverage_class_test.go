package agent

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestCoverageClassIdentityDepthPersist is WS6's coverage-matrix addition:
// record_coverage accepts optional vuln_class/identity/depth, normalizes and
// stores them, and they are visible on the persisted (and in-memory) row.
func TestCoverageClassIdentityDepthPersist(t *testing.T) {
	h := newHarness(t, "")
	if _, err := h.lc.RecordCoverage("lead", recordCoverageArgs{
		Surface: "GET /api/users/{id}", RiskArea: "authz", Outcome: "reported",
		VulnClass: "  CWE-89   injection  ", Identity: "user-a", Depth: "exploit",
	}); err != nil {
		t.Fatal(err)
	}
	entries := h.lc.CoverageEntries()
	if len(entries) != 1 {
		t.Fatalf("entries=%+v", entries)
	}
	e := entries[0]
	if e.VulnClass != "CWE-89 injection" {
		t.Fatalf("vuln_class not normalized: %q", e.VulnClass)
	}
	if e.Identity != "user-a" {
		t.Fatalf("identity=%q", e.Identity)
	}
	if e.Depth != "exploit" {
		t.Fatalf("depth=%q", e.Depth)
	}
	// The persist callback (what becomes coverage.json) must see the same
	// fields, not just the in-memory copy.
	if _, persisted := h.persistedCounts(); persisted != 1 {
		t.Fatalf("persisted entries=%d", persisted)
	}
	h.mu.Lock()
	got := append([]byte(nil), mustMarshal(t, h.entries[0])...)
	h.mu.Unlock()
	if !strings.Contains(string(got), `"vuln_class":"CWE-89 injection"`) {
		t.Fatalf("persisted entry missing vuln_class: %s", got)
	}
}

// TestCoverageDepthDefaultsToProbe: omitting depth must default to "probe",
// not leave it empty — the StateBlock/reviewer gap-finder treat an absent
// depth as "unknown", not "shallow by default".
func TestCoverageDepthDefaultsToProbe(t *testing.T) {
	h := newHarness(t, "")
	if _, err := h.lc.RecordCoverage("lead", recordCoverageArgs{
		Surface: "GET /", RiskArea: "xss", Outcome: "no_issue_found", Evidence: "checked",
	}); err != nil {
		t.Fatal(err)
	}
	if got := h.lc.CoverageEntries()[0].Depth; got != "probe" {
		t.Fatalf("default depth=%q", got)
	}
}

// TestCoverageDepthRejectsUnknown: an unrecognized depth is refused outright
// (no row created), same posture as an invalid outcome.
func TestCoverageDepthRejectsUnknown(t *testing.T) {
	h := newHarness(t, "")
	if _, err := h.lc.RecordCoverage("lead", recordCoverageArgs{
		Surface: "GET /", RiskArea: "xss", Outcome: "no_issue_found", Evidence: "checked", Depth: "thorough",
	}); err == nil || !strings.Contains(err.Error(), "invalid depth") {
		t.Fatalf("want invalid depth error, got %v", err)
	}
	if len(h.lc.CoverageEntries()) != 0 {
		t.Fatal("rejected depth must not create a row")
	}
}

// TestReviewerGapIssueBecomesFollowUpRowThenClosed is the mission's second
// test scenario: a reviewer needs_changes issue phrased as a coverage-class
// gap ("surface X — class injection not tested") becomes a needs_follow_up
// row through the existing RecordOpenItems path, blocks Finish, and closing
// it with fresh evidence un-blocks it. No new hard gate is introduced — this
// is the same mechanism record_follow_up rows already use.
func TestReviewerGapIssueBecomesFollowUpRowThenClosed(t *testing.T) {
	h := newHarness(t, "")
	h.lc.SetRequireReview(true)
	if _, err := h.lc.RecordCoverage("lead", recordCoverageArgs{
		Surface: "/login", RiskArea: "auth", Outcome: "reported", VulnClass: "authn",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.lc.RecordFinding("lead", recordFindingArgs{Title: "Weak auth", Severity: "low"}); err != nil {
		t.Fatal(err)
	}
	gapIssue := "surface /login — class injection not tested"
	if err := h.lc.RecordReview(ReviewVerdict{Verdict: "needs_changes", Summary: "coverage gaps found", Issues: []string{gapIssue}}); err != nil {
		t.Fatal(err)
	}
	entries := h.lc.CoverageEntries()
	gapIdx := -1
	for i, e := range entries {
		if e.Outcome == "needs_follow_up" && strings.Contains(e.Evidence, gapIssue) {
			gapIdx = i
		}
	}
	if gapIdx < 0 {
		t.Fatalf("gap issue did not become a needs_follow_up row: %+v", entries)
	}
	fin := finishScanArgs{ExecutiveSummary: "e", Methodology: "m", TechnicalAnalysis: "t"}
	if _, err := h.lc.Finish(fin); err == nil || !strings.Contains(err.Error(), "class injection not tested") {
		t.Fatalf("finish must refuse while the gap row is open, naming it: %v", err)
	}
	// Close it with fresh evidence (SQLi/injection actually probed) — the
	// existing needs_follow_up "no silent reclose" rule still applies, but
	// new evidence satisfies it just like any other open row.
	gapRow := entries[gapIdx]
	if _, err := h.lc.RecordCoverage("lead", recordCoverageArgs{
		Surface: gapRow.Surface, RiskArea: gapRow.RiskArea, Outcome: "no_issue_found",
		Evidence: "tested injection on /login: parameterized queries, no injectable input", VulnClass: "injection",
	}); err != nil {
		t.Fatal(err)
	}
	if err := h.lc.RecordReview(ReviewVerdict{Verdict: "pass", Summary: "resolved"}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.lc.Finish(fin); err != nil {
		t.Fatalf("finish after closing the gap: %v", err)
	}
}

// TestReviewEvidenceIncludesCoverageClassFields: the reviewer's evidence
// (what reviewEvidence feeds into the prompt) must carry vuln_class/identity
// so the gap-finder instruction can check "does this surface already have a
// row for this class" instead of guessing.
func TestReviewEvidenceIncludesCoverageClassFields(t *testing.T) {
	h := newHarness(t, "")
	if _, err := h.lc.RecordCoverage("lead", recordCoverageArgs{
		Surface: "GET /api/users/{id}", RiskArea: "authz", Outcome: "reported",
		VulnClass: "authz/IDOR", Identity: "user-a", Depth: "exploit",
	}); err != nil {
		t.Fatal(err)
	}
	_, coverage := reviewEvidence(h.lc)
	for _, want := range []string{`"vuln_class":"authz/IDOR"`, `"identity":"user-a"`, `"depth":"exploit"`} {
		if !strings.Contains(string(coverage), want) {
			t.Fatalf("reviewer coverage evidence missing %q: %s", want, coverage)
		}
	}
}

// TestReviewerInstructionIncludesGapFinderAndCoverageClasses is a direct unit
// test of the reviewer's system instruction (reviewer_eino.go): it must
// carry the canonical vuln-class taxonomy, the three gap-issue phrasings the
// lifecycle test above checks for, the "already covered" check, and the
// supplied coverage JSON (so the model sees the vuln_class it must not
// re-flag).
func TestReviewerInstructionIncludesGapFinderAndCoverageClasses(t *testing.T) {
	coverage := []byte(`[{"surface":"GET /api/users/{id}","risk_area":"authz","outcome":"reported","vuln_class":"authz/IDOR","identity":"user-a","depth":"probe"}]`)
	instr := reviewerInstruction("https://example.com", []byte(`[]`), coverage, "")
	for _, want := range []string{
		"injection", "authz/IDOR", "SSRF", "XSS", "upload", "deserialization",
		"JWT/session", "GraphQL", "race", "business logic", "info leak",
		"not tested", "not compared", "not attempted",
		"Do NOT raise a gap for a class that already has a coverage row",
	} {
		if !strings.Contains(instr, want) {
			t.Fatalf("reviewer instruction missing %q:\n%s", want, instr)
		}
	}
	if !strings.Contains(instr, string(coverage)) {
		t.Fatal("reviewer instruction does not embed the coverage JSON (with vuln_class/identity)")
	}
}

// TestStateBlockShowsCoverageClassIdentityDepth is the first requirement's
// StateBlock half: once any coverage row records a class/identity/non-probe
// depth, StateBlock surfaces a class-count summary and tags the row.
func TestStateBlockShowsCoverageClassIdentityDepth(t *testing.T) {
	h := newHarness(t, "")
	if _, err := h.lc.RecordCoverage("lead", recordCoverageArgs{
		Surface: "GET /api/users/{id}", RiskArea: "authz", Outcome: "needs_follow_up",
		Evidence: "todo", VulnClass: "authz/IDOR", Identity: "user-a", Depth: "exploit",
	}); err != nil {
		t.Fatal(err)
	}
	block := h.lc.StateBlock()
	for _, want := range []string{"coverage classes seen: authz/IDOR=1", "class=authz/IDOR", "identity=user-a", "depth=exploit"} {
		if !strings.Contains(block, want) {
			t.Fatalf("StateBlock missing %q:\n%s", want, block)
		}
	}
}

// TestStateBlockOmitsClassSectionWhenUnused: a run that never records
// vuln_class/identity/depth (every existing run, pre-WS6) must see the same
// StateBlock shape as before — the new section is additive, not default-on.
func TestStateBlockOmitsClassSectionWhenUnused(t *testing.T) {
	h := newHarness(t, "")
	if _, err := h.lc.RecordCoverage("lead", recordCoverageArgs{
		Surface: "GET /", RiskArea: "auth", Outcome: "no_issue_found", Evidence: "checked",
	}); err != nil {
		t.Fatal(err)
	}
	block := h.lc.StateBlock()
	for _, unwanted := range []string{"coverage classes seen", "recent coverage rows", "class=", "identity=", "depth=exploit", "depth=chain"} {
		if strings.Contains(block, unwanted) {
			t.Fatalf("StateBlock should omit %q when no row used the coverage matrix:\n%s", unwanted, block)
		}
	}
}

// TestCoverageMatrixRowsAreIndependent: one surface/risk_area can carry several
// classes (and identities) as separate rows, and a legacy update that omits the
// matrix fields must not erase them.
func TestCoverageMatrixRowsAreIndependent(t *testing.T) {
	h := newHarness(t, "")
	if _, err := h.lc.RecordCoverage("lead", recordCoverageArgs{
		Surface: "GET /api/users/{id}", RiskArea: "api", Outcome: "reported",
		VulnClass: "injection", Identity: "user-a", Depth: "exploit",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.lc.RecordCoverage("lead", recordCoverageArgs{
		Surface: "GET /api/users/{id}", RiskArea: "api", Outcome: "no_issue_found",
		Evidence: "tested xss payload, output encoded", VulnClass: "xss", Identity: "user-a",
	}); err != nil {
		t.Fatal(err)
	}
	entries := h.lc.CoverageEntries()
	if len(entries) != 2 {
		t.Fatalf("same surface/risk with two classes must be two rows, got %+v", entries)
	}
	// A legacy-style re-close (no matrix fields) targets the matching row and
	// preserves its class/identity/depth.
	if _, err := h.lc.RecordCoverage("lead", recordCoverageArgs{
		Surface: "GET /api/users/{id}", RiskArea: "api", Outcome: "no_issue_found",
		Evidence: "retested injection, parameterized", VulnClass: "injection",
	}); err != nil {
		t.Fatal(err)
	}
	entries = h.lc.CoverageEntries()
	if len(entries) != 2 {
		t.Fatalf("update created a third row: %+v", entries)
	}
	for _, e := range entries {
		if e.VulnClass == "injection" {
			if e.Identity != "user-a" || e.Depth != "exploit" {
				t.Fatalf("legacy update erased matrix fields: %+v", e)
			}
		}
	}
}

func mustMarshal(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

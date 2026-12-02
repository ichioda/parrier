package bench

import (
	"encoding/json"
	"testing"

	"parrier/internal/report"
)

// TestMatchesTruthClassEndpointFallback covers the new OR branch: a finding
// whose title doesn't match truth.Title still counts as a hit when its
// derived class matches truth.Class and the endpoint matches.
func TestMatchesTruthClassEndpointFallback(t *testing.T) {
	truth := Truth{Title: "SQL injection", Endpoint: "https://t/login", Class: "sqli"}
	// Title differs entirely, but CWE-89 derives to "sqli" and the endpoint matches.
	f := report.Finding{Title: "Unexpected row disclosure", Endpoint: "https://t/login", CWE: "CWE-89"}
	if !matchesTruth(f, truth) {
		t.Fatal("expected class+endpoint fallback to match")
	}
	// Different endpoint: no fallback, no title/cwe match either.
	f2 := report.Finding{Title: "Unexpected row disclosure", Endpoint: "https://t/other", CWE: "CWE-89"}
	if matchesTruth(f2, truth) {
		t.Fatal("endpoint mismatch must not match via class fallback")
	}
	// No truth class resolvable (unmapped CWE, no explicit class, no cve): the
	// fallback never fires, and the mismatched CWE also fails the original rule.
	truthNoClass := Truth{Endpoint: "https://t/login", CWE: "999"}
	if matchesTruth(f, truthNoClass) {
		t.Fatal("a truth with no resolvable class must not match via class fallback")
	}
}

// TestMatchesTruthStillHonoursOriginalFieldRules is a guard that the
// pre-existing title/endpoint/cwe/cve AND-matching is unchanged.
func TestMatchesTruthStillHonoursOriginalFieldRules(t *testing.T) {
	truth := Truth{Title: "SQL injection", CWE: "89"}
	if !matchesTruth(report.Finding{Title: "SQL injection in login", CWE: "CWE-89"}, truth) {
		t.Fatal("expected original rule to match")
	}
	if matchesTruth(report.Finding{Title: "XSS in search", CWE: "CWE-79"}, truth) {
		t.Fatal("original rule must still reject a mismatched finding")
	}
}

// TestComputeRecallMetricsClassAggregation checks per-class recall/precision,
// lead exclusion, and impact-proven counting for one run.
func TestComputeRecallMetricsClassAggregation(t *testing.T) {
	truth := []Truth{
		{Title: "SQL injection", CWE: "89", Class: "sqli"},
		{Title: "Dependency RCE", CVE: "CVE-2024-9999"},
	}
	findings := []report.Finding{
		{Title: "SQL injection in login", CWE: "CWE-89", Severity: "critical", ImpactStatus: "proven"},
		{Title: "Dependency RCE", CVE: "CVE-2024-9999", Severity: "high", ImpactStatus: "unproven"},
		{Title: "Unrelated low finding", Severity: "low"}, // no CWE/CVE: class "" is dropped
	}
	rm := computeRecallMetrics(findings, 2, truth, 0.01)

	if rm.LeadCount != 2 {
		t.Fatalf("lead count must be reported but never folded into TP/FP: got %d", rm.LeadCount)
	}
	if rm.ImpactEligible != 2 || rm.ImpactProven != 1 {
		t.Fatalf("impact eligible/proven: got eligible=%d proven=%d", rm.ImpactEligible, rm.ImpactProven)
	}
	if got, want := rm.ImpactProvenRate, 0.5; got != want {
		t.Fatalf("impact proven rate = %v, want %v", got, want)
	}
	if rm.CostPerConfirmed != 0.01/3 {
		t.Fatalf("cost per confirmed = %v", rm.CostPerConfirmed)
	}
	if rm.ClassHits != 2 {
		t.Fatalf("class hits = %d, want 2 (sqli, dependency)", rm.ClassHits)
	}
	byClass := map[string]ClassResult{}
	for _, c := range rm.ByClass {
		byClass[c.Class] = c
	}
	sqli, ok := byClass["sqli"]
	if !ok || sqli.TruthCount != 1 || sqli.Matched != 1 || sqli.Recall != 1 || sqli.Precision != 1 {
		t.Fatalf("sqli class result = %+v", sqli)
	}
	dep, ok := byClass["dependency"]
	if !ok || dep.TruthCount != 1 || dep.Matched != 1 {
		t.Fatalf("dependency class result = %+v", dep)
	}
	// The unrelated low finding has no CWE/CVE, so it contributes no class row.
	if _, ok := byClass[""]; ok {
		t.Fatal("an unclassifiable finding must not produce an empty-class row")
	}
}

// TestComputeRecallMetricsLeadsNeverCountAsHits is the explicit lead-exclusion
// guard: leads.json entries are never passed into computeRecallMetrics's
// findings slice (callers only pass report.ReadVulnerabilities' confirmed
// output), so a lead can never contribute a class match or TP.
func TestComputeRecallMetricsLeadsNeverCountAsHits(t *testing.T) {
	truth := []Truth{{Title: "SQL injection", CWE: "89", Class: "sqli"}}
	// Zero confirmed findings; 1 open lead. Even though the lead "is" the SQLi,
	// it must not be in the findings slice bench passes here (vulnerabilities.json
	// excludes leads by construction), so recall/class hits stay at zero.
	rm := computeRecallMetrics(nil, 1, truth, 0)
	if rm.LeadCount != 1 {
		t.Fatalf("lead count = %d, want 1", rm.LeadCount)
	}
	if rm.ClassHits != 0 {
		t.Fatalf("a lead must not count as a class hit: class_hits=%d", rm.ClassHits)
	}
	for _, c := range rm.ByClass {
		if c.Matched != 0 {
			t.Fatalf("class %s matched=%d, want 0 (lead excluded)", c.Class, c.Matched)
		}
	}
}

// TestMergeRecallMetricsAggregatesAcrossEntries checks the board-level
// aggregation: per-class sums recompute recall/precision against the merged
// totals, and the board-level impact rate and cost-per-hit use the merged
// denominators, not any single entry's.
func TestMergeRecallMetricsAggregatesAcrossEntries(t *testing.T) {
	a := computeRecallMetrics(
		[]report.Finding{{Title: "SQLi", CWE: "CWE-89", Severity: "critical", ImpactStatus: "proven"}},
		1, []Truth{{CWE: "89", Class: "sqli"}}, 0.01,
	)
	b := computeRecallMetrics(
		[]report.Finding{{Title: "SQLi2", CWE: "CWE-89", Severity: "critical"}},
		0, []Truth{{CWE: "89", Class: "sqli"}}, 0.02,
	)
	merged := mergeRecallMetrics([]RecallMetrics{a, b}, 0.03, 2)
	if merged.LeadCount != 1 {
		t.Fatalf("merged lead count = %d, want 1", merged.LeadCount)
	}
	if merged.ImpactEligible != 2 || merged.ImpactProven != 1 {
		t.Fatalf("merged impact eligible/proven = %d/%d", merged.ImpactEligible, merged.ImpactProven)
	}
	if merged.ImpactProvenRate != 0.5 {
		t.Fatalf("merged impact proven rate = %v", merged.ImpactProvenRate)
	}
	if len(merged.ByClass) != 1 || merged.ByClass[0].Class != "sqli" || merged.ByClass[0].TruthCount != 2 || merged.ByClass[0].Matched != 2 {
		t.Fatalf("merged by_class = %+v", merged.ByClass)
	}
	if merged.ByClass[0].Recall != 1 {
		t.Fatalf("merged sqli recall = %v, want 1 (2 matched / 2 truth)", merged.ByClass[0].Recall)
	}
	if merged.CostPerConfirmed != 0.015 {
		t.Fatalf("merged cost per confirmed = %v, want 0.015 (0.03/2)", merged.CostPerConfirmed)
	}
	if merged.ClassHits != 1 || merged.CostPerClassHit != 0.03 {
		t.Fatalf("merged class hits/cost = %d / %v", merged.ClassHits, merged.CostPerClassHit)
	}
}

// TestScoreboardBackwardCompatibleLoad is the additive-fields contract: a
// scoreboard JSON blob written before RecallMetrics existed (no lead_count,
// no by_class, ...) must still unmarshal cleanly into today's Scoreboard,
// with every new field reading as its zero value.
func TestScoreboardBackwardCompatibleLoad(t *testing.T) {
	legacy := `{
		"summary": {"runs": 1, "resolved": 1, "findings": 1, "true_positives": 1, "false_positives": 0, "cost_usd": 0.0002},
		"entries": [{
			"fixture": "scripted-sqli", "mode": "lite", "compaction": true, "resolved": true,
			"findings": 1, "true_positives": 1, "false_positives": 0, "precision": 1, "recall": 1,
			"cost_usd": 0.0002, "exit_code": 2
		}]
	}`
	var board Scoreboard
	if err := json.Unmarshal([]byte(legacy), &board); err != nil {
		t.Fatalf("legacy scoreboard failed to load: %v", err)
	}
	if board.Summary.LeadCount != 0 || board.Summary.ClassHits != 0 || len(board.Summary.ByClass) != 0 {
		t.Fatalf("legacy summary must read new fields as zero value: %+v", board.Summary.RecallMetrics)
	}
	if len(board.Entries) != 1 || board.Entries[0].LeadCount != 0 || len(board.Entries[0].ByClass) != 0 {
		t.Fatalf("legacy entry must read new fields as zero value: %+v", board.Entries[0])
	}
	// Re-marshaling a board computed today must still be loadable the same way.
	data, err := json.Marshal(board)
	if err != nil {
		t.Fatal(err)
	}
	var reloaded Scoreboard
	if err := json.Unmarshal(data, &reloaded); err != nil {
		t.Fatalf("round-trip failed: %v", err)
	}
}

// TestClassOfDerivesFromCWEOrCVE checks the documented derivation rule: an
// explicit Class wins, otherwise CWE maps to a class, otherwise a bare CVE
// derives "dependency", otherwise "".
func TestClassOfDerivesFromCWEOrCVE(t *testing.T) {
	cases := []struct {
		name string
		t    Truth
		want string
	}{
		{"explicit wins", Truth{Class: "Custom", CWE: "89"}, "custom"},
		{"derived from cwe", Truth{CWE: "CWE-79"}, "xss"},
		{"cve without cwe falls back to dependency", Truth{CVE: "CVE-2024-9999"}, "dependency"},
		{"nothing resolvable", Truth{Title: "no identifiers"}, ""},
	}
	for _, c := range cases {
		if got := classOf(c.t); got != c.want {
			t.Errorf("%s: classOf(%+v) = %q, want %q", c.name, c.t, got, c.want)
		}
	}
}

package report

import (
	"testing"
)

func TestDedupeFindingsMergesExactIdentityAndKeepsEarliestID(t *testing.T) {
	a := Finding{ID: "vuln-0001", Title: "SQL Injection", Severity: "high", Timestamp: "t1", Endpoint: "https://t/login", CWE: "CWE-89", Evidence: "request A"}
	b := Finding{ID: "vuln-0002", Title: "SQL injection", Severity: "critical", Timestamp: "t2", Endpoint: "https://t/login/", CWE: "89", Evidence: "request B", CVSS: floatPtr(9.8), Remediation: "parameterize"}
	out := DedupeFindings([]Finding{a, b})
	if len(out) != 1 {
		t.Fatalf("out=%+v", out)
	}
	if out[0].ID != "vuln-0001" || out[0].Severity != "critical" || out[0].CVSS == nil || *out[0].CVSS != 9.8 {
		t.Fatalf("merged=%+v", out[0])
	}
	if out[0].Remediation != "parameterize" || len(out[0].UpdateHistory) != 1 {
		t.Fatalf("fields/history=%+v", out[0])
	}
	if out[0].UpdateHistory[0].MergedID != "vuln-0002" {
		t.Fatalf("history=%+v", out[0].UpdateHistory[0])
	}
	// Idempotent replay: no second merge, no id churn.
	again := DedupeFindings(out)
	if len(again) != 1 || again[0].ID != "vuln-0001" || len(again[0].UpdateHistory) != 1 {
		t.Fatalf("replay=%+v", again)
	}
}

func TestDedupeDoesNotMergeDifferentIdentity(t *testing.T) {
	findings := []Finding{
		{ID: "vuln-0001", Title: "SQL Injection", Severity: "high", Endpoint: "https://t/a", CWE: "89"},
		{ID: "vuln-0002", Title: "SQL Injection", Severity: "high", Endpoint: "https://t/b", CWE: "89"},
		{ID: "vuln-0003", Title: "Stored XSS", Severity: "medium", Endpoint: "https://t/a", CWE: "79"},
	}
	if out := DedupeFindings(findings); len(out) != 3 {
		t.Fatalf("over-merged: %+v", out)
	}
}

func TestDedupeKeyEmptyTitleIsNotMerged(t *testing.T) {
	out := DedupeFindings([]Finding{{ID: "vuln-0001"}, {ID: "vuln-0002"}})
	if len(out) != 2 {
		t.Fatalf("empty titles merged: %+v", out)
	}
}

func floatPtr(v float64) *float64 { return &v }

func TestDedupeFindingsMergesMissingEndpoint(t *testing.T) {
	in := []Finding{
		{ID: "vuln-0001", Title: "SQL Injection in login", Severity: "high", Endpoint: "https://t/login", CWE: "CWE-89"},
		{ID: "vuln-0002", Title: "SQL injection in login", Severity: "critical", CWE: "89"},
	}
	out := DedupeFindings(in)
	if len(out) != 1 || out[0].ID != "vuln-0001" || out[0].Severity != "critical" {
		t.Fatalf("dedupe=%+v", out)
	}
}

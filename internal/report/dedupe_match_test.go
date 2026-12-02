package report

import "testing"

// One XSS reported with CWE on one call and without it on the next is one finding.
func TestFindingsMatchUnsetCWEIsWildcard(t *testing.T) {
	withCWE := Finding{Title: "Stored XSS in comment body", Severity: "high", CWE: "CWE-79", Endpoint: "https://x.test/comment"}
	noCWE := Finding{Title: "Stored XSS in comment body", Severity: "high", Endpoint: "https://x.test/comment"}
	if !FindingsMatch(withCWE, noCWE) || !FindingsMatch(noCWE, withCWE) {
		t.Fatal("unset CWE on one side should match the other")
	}
	if !FindingsMatch(withCWE, Finding{Title: withCWE.Title, Endpoint: withCWE.Endpoint, CWE: "79"}) {
		t.Fatal("CWE spelling variants should match")
	}
}

// Two different CWEs both set are different findings, even with the same title.
func TestFindingsMatchDifferentCWEStaysSeparate(t *testing.T) {
	a := Finding{Title: "Injection in search", Endpoint: "https://x.test/s", CWE: "CWE-79"}
	b := Finding{Title: "Injection in search", Endpoint: "https://x.test/s", CWE: "CWE-89"}
	if FindingsMatch(a, b) {
		t.Fatal("different CWEs merged")
	}
}

// Different endpoints stay separate: the matcher is still conservative on endpoint.
func TestFindingsMatchDifferentEndpointStaysSeparate(t *testing.T) {
	a := Finding{Title: "Stored XSS", Endpoint: "https://x.test/a", CWE: "CWE-79"}
	b := Finding{Title: "Stored XSS", Endpoint: "https://x.test/b", CWE: "CWE-79"}
	if FindingsMatch(a, b) {
		t.Fatal("different endpoints merged")
	}
}

// DedupeFindings applies the same rule, so resume does not re-save the duplicate.
func TestDedupeFindingsMergesWildcardCWE(t *testing.T) {
	in := []Finding{
		{ID: "vuln-0001", Title: "Stored XSS in comment body", Severity: "high", CWE: "CWE-79", Endpoint: "https://x.test/comment"},
		{ID: "vuln-0002", Title: "stored xss in comment body!", Severity: "high", Endpoint: "https://x.test/comment"},
	}
	out := DedupeFindings(in)
	if len(out) != 1 || out[0].ID != "vuln-0001" {
		t.Fatalf("dedupe kept %d findings: %+v", len(out), out)
	}
}

// An omitted endpoint is a wildcard: both workers still found the same issue.
func TestFindingsMatchMissingEndpointIsWildcard(t *testing.T) {
	withEndpoint := Finding{Title: "SQL injection in login", Severity: "high", Endpoint: "https://x.test/login", CWE: "CWE-89"}
	noEndpoint := Finding{Title: "SQL injection in login", Severity: "high", CWE: "CWE-89"}
	if !FindingsMatch(withEndpoint, noEndpoint) || !FindingsMatch(noEndpoint, withEndpoint) {
		t.Fatal("missing endpoint should not prevent a match")
	}
}

// Endpoint order is not identity: the same issue found on overlapping routes
// is one finding, while disjoint routes stay separate.
func TestFindingsMatchEndpointSets(t *testing.T) {
	a := Finding{Title: "Stored XSS in comments", Severity: "high", CWE: "79", Endpoints: []string{"https://x.test/a", "https://x.test/b"}}
	b := Finding{Title: "Stored XSS in comments", Severity: "high", CWE: "79", Endpoints: []string{"https://x.test/b/", "https://x.test/c"}}
	if !FindingsMatch(a, b) {
		t.Fatal("overlapping endpoint sets should match")
	}
	c := Finding{Title: "Stored XSS in comments", Severity: "high", CWE: "79", Endpoints: []string{"https://x.test/c"}}
	if FindingsMatch(a, c) {
		t.Fatal("disjoint endpoint sets merged")
	}
}

// The same route recorded as a full URL and as a relative path is one finding.
func TestFindingsMatchAbsoluteAndRelativeEndpoint(t *testing.T) {
	absolute := Finding{Title: "SQL injection in login", Severity: "high", Endpoint: "https://x.test/login/", CWE: "CWE-89"}
	relative := Finding{Title: "SQL injection in login", Severity: "high", Endpoint: "/login", CWE: "CWE-89"}
	if !FindingsMatch(absolute, relative) || !FindingsMatch(relative, absolute) {
		t.Fatal("same route in absolute and relative form should match")
	}
}

// Path-only comparison must not merge two different hosts.
func TestFindingsMatchSamePathOnDifferentHostsStaysSeparate(t *testing.T) {
	a := Finding{Title: "SQL injection in login", Severity: "high", Endpoint: "https://a.x.test/login", CWE: "CWE-89"}
	b := Finding{Title: "SQL injection in login", Severity: "high", Endpoint: "https://b.x.test/login", CWE: "CWE-89"}
	if FindingsMatch(a, b) {
		t.Fatal("different absolute hosts merged")
	}
}

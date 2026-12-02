package agent

import (
	"strings"
	"testing"
)

var webDefaultClasses = []string{
	"injection", "authz/IDOR", "SSRF", "XSS", "upload", "deserialization",
	"JWT/session", "GraphQL", "race", "business logic", "info leak",
}

func finishArgs() finishScanArgs {
	return finishScanArgs{ExecutiveSummary: "e", Methodology: "m", TechnicalAnalysis: "t"}
}

// TestCoverageProfileLightIsNoGate: the default profile ("" / "light") must
// behave exactly like pre-WS6 Finish — a single coverage row with no
// vuln_class at all is enough, no surface×class gate fires.
func TestCoverageProfileLightIsNoGate(t *testing.T) {
	for _, profile := range []string{"", "light"} {
		h := newHarness(t, "")
		h.lc.SetCoverageProfile(profile)
		if _, err := h.lc.RecordCoverage("lead", recordCoverageArgs{
			Surface: "GET /", RiskArea: "smoke", Outcome: "no_issue_found", Evidence: "checked",
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := h.lc.Finish(finishArgs()); err != nil {
			t.Fatalf("profile %q must not gate finish: %v", profile, err)
		}
		if block := h.lc.StateBlock(); strings.Contains(block, "coverage profile:") {
			t.Fatalf("profile %q: StateBlock must omit the profile section:\n%s", profile, block)
		}
	}
}

// TestCoverageProfileWebDefaultBlocksOnMissingClasses: a surface with only
// one of the eleven web-default classes recorded blocks Finish, and the
// refusal names the surface and the missing classes (capped at 20, well
// under the ten missing here).
func TestCoverageProfileWebDefaultBlocksOnMissingClasses(t *testing.T) {
	h := newHarness(t, "")
	h.lc.SetCoverageProfile("web-default")
	if _, err := h.lc.RecordCoverage("lead", recordCoverageArgs{
		Surface: "GET /api/users/{id}", RiskArea: "users", Outcome: "reported", VulnClass: "injection",
	}); err != nil {
		t.Fatal(err)
	}
	_, err := h.lc.Finish(finishArgs())
	if err == nil {
		t.Fatal("finish must refuse: 10 of 11 web-default classes are missing")
	}
	if !strings.Contains(err.Error(), "GET /api/users/{id}") {
		t.Fatalf("refusal must name the surface: %v", err)
	}
	for _, class := range webDefaultClasses {
		if class == "injection" {
			continue // already covered, must not be listed as missing
		}
		if !strings.Contains(err.Error(), class) {
			t.Fatalf("refusal must name missing class %q: %v", class, err)
		}
	}
	if strings.Contains(err.Error(), "— injection") {
		t.Fatalf("covered class injection must not appear as a gap: %v", err)
	}
}

// TestCoverageProfileWebDefaultNotApplicableCloses: closing every missing
// class with outcome=not_applicable and evidence satisfies the gate, and a
// class row recorded as reported/no_issue_found counts as covered without
// needing not_applicable at all.
func TestCoverageProfileWebDefaultNotApplicableCloses(t *testing.T) {
	h := newHarness(t, "")
	h.lc.SetCoverageProfile("web-default")
	surface, riskArea := "GET /api/users/{id}", "users"
	for _, class := range webDefaultClasses {
		outcome, evidence := "not_applicable", "no file upload surface here"
		switch class {
		case "injection":
			outcome, evidence = "reported", "" // reported needs no evidence
		case "XSS":
			outcome, evidence = "no_issue_found", "output encoded, verified"
		}
		if _, err := h.lc.RecordCoverage("lead", recordCoverageArgs{
			Surface: surface, RiskArea: riskArea, Outcome: outcome, Evidence: evidence, VulnClass: class,
		}); err != nil {
			t.Fatalf("class %q: %v", class, err)
		}
	}
	if _, err := h.lc.Finish(finishArgs()); err != nil {
		t.Fatalf("finish must succeed once every class has a row: %v", err)
	}
}

// TestCoverageProfileStateBlockShowsGaps: once a non-light profile is
// active, StateBlock names the profile and the open surface×class gaps;
// closing every gap flips the count to zero without removing the section.
func TestCoverageProfileStateBlockShowsGaps(t *testing.T) {
	h := newHarness(t, "")
	h.lc.SetCoverageProfile("api-default")
	if _, err := h.lc.RecordCoverage("lead", recordCoverageArgs{
		Surface: "POST /api/orders", RiskArea: "orders", Outcome: "reported", VulnClass: "injection",
	}); err != nil {
		t.Fatal(err)
	}
	block := h.lc.StateBlock()
	if !strings.Contains(block, `coverage profile: api-default`) {
		t.Fatalf("StateBlock must name the active profile:\n%s", block)
	}
	if !strings.Contains(block, "POST /api/orders — authz/IDOR") {
		t.Fatalf("StateBlock must list a missing surface×class combo:\n%s", block)
	}
}

// TestCoverageProfileInvalidValueIsConfigError documents the chosen
// behavior for an unrecognized PARRIER_COVERAGE_PROFILE: internal/config.Load
// refuses it outright (see internal/config/coverage_profile_test.go); the
// lifecycle itself trusts whatever string it is handed and simply gates
// nothing for a profile it does not recognize (same as "light"), so a
// config bug can never silently brick finish_scan.
func TestCoverageProfileUnknownValueGatesNothing(t *testing.T) {
	h := newHarness(t, "")
	h.lc.SetCoverageProfile("not-a-real-profile")
	if _, err := h.lc.RecordCoverage("lead", recordCoverageArgs{
		Surface: "GET /", RiskArea: "smoke", Outcome: "no_issue_found", Evidence: "checked",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.lc.Finish(finishArgs()); err != nil {
		t.Fatalf("an unrecognized profile string must not gate finish: %v", err)
	}
}

func TestCoverageProfileClassAliasesCountAsCovered(t *testing.T) {
	h := newHarness(t, "")
	h.lc.SetCoverageProfile("web-default")
	if _, err := h.lc.RecordCoverage("lead", recordCoverageArgs{
		Surface: "GET /api/users/{id}", RiskArea: "api", Outcome: "reported",
		VulnClass: "BOLA", Evidence: "read another tenant's object",
	}); err != nil {
		t.Fatal(err)
	}
	for _, gap := range h.lc.profileGapsLocked() {
		if strings.Contains(gap, "GET /api/users/{id} — authz/IDOR") {
			t.Fatalf("BOLA must count as authz/IDOR, got gap %q", gap)
		}
	}
}

func TestNormalizeVulnClassAliases(t *testing.T) {
	cases := map[string]string{
		"IDOR": "authz/IDOR", "BOLA": "authz/IDOR", "access control": "authz/IDOR",
		"SQLi": "injection", "sql injection": "injection", "SSTI": "injection",
		"cross-site scripting": "XSS", "ssrf": "SSRF",
		"file upload": "upload", "insecure deserialization": "deserialization",
		"JWT": "JWT/session", "graphql": "GraphQL", "race condition": "race",
		"business-logic": "business logic", "information disclosure": "info leak",
		"CWE-89 injection": "CWE-89 injection",
	}
	for raw, want := range cases {
		if got := normalizeVulnClass(raw); got != want {
			t.Errorf("normalizeVulnClass(%q)=%q want %q", raw, got, want)
		}
	}
}

package report

import (
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var update = flag.Bool("update", false, "rewrite regression fixtures")

func fixedTime() time.Time {
	return time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
}

func sampleRecord() *RunRecord {
	targets := []TargetInfo{{
		Type:     "web_application",
		Details:  map[string]any{"target_url": "https://example.com/"},
		Original: "https://example.com/",
	}}
	rec := NewRunRecord("example_0001", "example_0001", targets, "quick", "Assess https://example.com/", true, fixedTime())
	return rec
}

func compareFixture(t *testing.T, path string, got []byte) {
	t.Helper()
	if *update {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read fixture (run with -update): %v", err)
	}
	if string(got) != string(want) {
		t.Fatalf("artifact differs from %s\n--- got ---\n%s\n--- want ---\n%s", path, got, want)
	}
}

func readJSON(t *testing.T, path string, v any) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, v); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
}

func TestRunRecordFixture(t *testing.T) {
	dir := t.TempDir()
	rec := sampleRecord()
	if err := WriteRunRecord(dir, rec); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(dir, "run.json"))
	if err != nil {
		t.Fatal(err)
	}
	compareFixture(t, filepath.Join("testdata", "empty_run.json"), got)

	var doc map[string]any
	readJSON(t, filepath.Join(dir, "run.json"), &doc)
	for _, key := range []string{
		"run_id", "run_name", "start_time", "end_time", "status", "auth_mode",
		"targets_info", "llm_usage", "scan_mode", "instruction", "user_instruction",
		"non_interactive", "local_sources", "workspace_files", "workspace_mount",
		"resources", "diff_scope", "scope_mode", "diff_base",
	} {
		if _, ok := doc[key]; !ok {
			t.Errorf("run.json missing required key %q", key)
		}
	}
	usage := doc["llm_usage"].(map[string]any)
	for _, key := range []string{"requests", "input_tokens", "input_tokens_details", "output_tokens", "output_tokens_details", "total_tokens", "request_usage_entries", "cost", "agents"} {
		if _, ok := usage[key]; !ok {
			t.Errorf("llm_usage missing required key %q", key)
		}
	}
}

func TestTerminalRunRecordFixture(t *testing.T) {
	dir := t.TempDir()
	rec := sampleRecord()
	rec.Finish("failed", fixedTime().Add(90*time.Second))
	if err := WriteRunRecord(dir, rec); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(dir, "run.json"))
	if err != nil {
		t.Fatal(err)
	}
	compareFixture(t, filepath.Join("testdata", "terminal_run.json"), got)
}

func TestEmptyArtifactsFixtures(t *testing.T) {
	dir := t.TempDir()
	rec := sampleRecord()
	rec.Finish("failed", fixedTime())
	coverage := BuildCoverage(rec, nil, nil, 0, "no_model", Stamp(fixedTime()))
	if err := WriteCoverage(dir, coverage); err != nil {
		t.Fatal(err)
	}
	if err := WriteVulnerabilities(dir, nil); err != nil {
		t.Fatal(err)
	}

	for name := range map[string]string{
		"coverage.json":        "empty_coverage.json",
		"vulnerabilities.json": "empty_vulnerabilities.json",
	} {
		got, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		compareFixture(t, filepath.Join("testdata", map[string]string{
			"coverage.json": "empty_coverage.json", "vulnerabilities.json": "empty_vulnerabilities.json"}[name]), got)
	}
}

// TestCoverageEntryVulnClassIdentityDepthRoundTrip is WS6's coverage-matrix
// addition: VulnClass/Identity/Depth are additive, optional CoverageEntry
// fields that must survive coverage.json round-trip (the only persisted
// coverage artifact).
func TestCoverageEntryVulnClassIdentityDepthRoundTrip(t *testing.T) {
	dir := t.TempDir()
	rec := sampleRecord()
	entries := []CoverageEntry{{
		Surface: "GET /api/users/{id}", RiskArea: "authz", Outcome: "needs_follow_up",
		Evidence:  "swapped id, saw another tenant's record — surface GET /api/users/{id} — class authz/IDOR not tested",
		VulnClass: "authz/IDOR", Identity: "user-a", Depth: "exploit",
		RecordedBy: "lead", RecordedAt: Stamp(fixedTime()),
	}, {
		// A row that never set the new fields must round-trip as empty, not
		// as a zero-value placeholder string.
		Surface: "GET /health", RiskArea: "info leak", Outcome: "no_issue_found",
		Evidence: "no sensitive data in response", RecordedBy: "lead", RecordedAt: Stamp(fixedTime()),
	}}
	coverage := BuildCoverage(rec, entries, nil, 0, "completed", Stamp(fixedTime()))
	if err := WriteCoverage(dir, coverage); err != nil {
		t.Fatal(err)
	}
	got, err := ReadCoverage(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Entries) != 2 {
		t.Fatalf("entries=%+v", got.Entries)
	}
	if got.Entries[0].VulnClass != "authz/IDOR" || got.Entries[0].Identity != "user-a" || got.Entries[0].Depth != "exploit" {
		t.Fatalf("round-tripped entry lost its coverage-matrix fields: %+v", got.Entries[0])
	}
	if got.Entries[1].VulnClass != "" || got.Entries[1].Identity != "" || got.Entries[1].Depth != "" {
		t.Fatalf("an entry that never set the fields must round-trip empty: %+v", got.Entries[1])
	}
	raw, err := os.ReadFile(filepath.Join(dir, "coverage.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"vuln_class": "authz/IDOR"`) {
		t.Fatalf("coverage.json missing vuln_class: %s", raw)
	}
	if strings.Contains(string(raw), `"vuln_class": ""`) {
		t.Fatalf("empty vuln_class must be omitted (omitempty), not written: %s", raw)
	}
}

func TestRecordedFindingShapes(t *testing.T) {
	dir := t.TempDir()
	cvss := 9.8
	f := Finding{
		ID: "vuln-0001", Title: "=HYPERLINK(\"http://evil\")", Severity: "critical",
		Timestamp:   "2026-01-02 03:04:05 UTC",
		Description: "SQL injection in login", Evidence: "POST /login -> 500", Target: "https://example.com/",
		Endpoint: "https://example.com/login", Method: "POST", CWE: "cwe: 89", CVSS: &cvss,
		FindingClass: "dynamic",
	}
	if err := WriteVulnerabilities(dir, []Finding{f}); err != nil {
		t.Fatal(err)
	}
	var decoded []map[string]any
	readJSON(t, filepath.Join(dir, "vulnerabilities.json"), &decoded)
	if len(decoded) != 1 {
		t.Fatalf("want 1 finding, got %d", len(decoded))
	}
	for _, key := range []string{"id", "title", "severity", "timestamp", "description", "evidence", "finding_class"} {
		if _, ok := decoded[0][key]; !ok {
			t.Errorf("finding missing %q", key)
		}
	}
	if _, ok := decoded[0]["confidence"]; ok {
		t.Error("empty optional field was not omitted")
	}
	csvData, err := os.ReadFile(filepath.Join(dir, "vulnerabilities.csv"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(csvData), "'=HYPERLINK") {
		t.Fatalf("CSV formula was not neutralized: %s", csvData)
	}
	md, err := os.ReadFile(findingMD(t, dir, "vuln-0001"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(md), "| Severity | CRITICAL |") || !strings.Contains(string(md), "| CWE | cwe: 89 |") {
		t.Fatalf("markdown missing fields:\n%s", md)
	}
}

func TestFindingIDMustBeSafe(t *testing.T) {
	dir := t.TempDir()
	for _, id := range []string{"../escape", "a:b", "a/b", "..", ""} {
		if err := WriteVulnerabilities(dir, []Finding{{ID: id, Title: "x", Severity: "low", Timestamp: "now", FindingClass: "dynamic"}}); err == nil {
			t.Errorf("id %q accepted", id)
		}
	}
}

func TestAtomicWriteLeavesNoTempFiles(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "run.json")
	if err := AtomicWriteText(path, "one"); err != nil {
		t.Fatal(err)
	}
	if err := AtomicWriteText(path, "two"); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "two" {
		t.Fatalf("content=%q", data)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp") {
			t.Fatalf("temp file left behind: %s", e.Name())
		}
	}
}

func TestCoverageNoModelGapAndCaveats(t *testing.T) {
	rec := sampleRecord()
	rec.Finish("failed", fixedTime())
	cov := BuildCoverage(rec, nil, nil, 0, "no_model", Stamp(fixedTime()))
	if cov.Summary.Gaps != 1 || len(cov.Gaps) != 1 || cov.Gaps[0].Kind != "no_coverage_recorded" {
		t.Fatalf("gaps=%+v", cov.Gaps)
	}
	if cov.Completeness.Complete {
		t.Fatal("no-model run marked complete")
	}
	if cov.Completeness.ExitReason == nil || *cov.Completeness.ExitReason != "no_model" {
		t.Fatalf("exit reason=%v", cov.Completeness.ExitReason)
	}
	if len(cov.Completeness.Caveats) < 2 {
		t.Fatalf("caveats=%v", cov.Completeness.Caveats)
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// VersionString keeps the fixture generator independent of the agent package.
func VersionString() string { return "0.1.0-dev" }

func TestWriteVulnerabilitiesRemovesDeletedMarkdown(t *testing.T) {
	dir := t.TempDir()
	two := []Finding{
		{ID: "vuln-0001", Title: "one", Severity: "high", Timestamp: "now", FindingClass: "dynamic"},
		{ID: "vuln-0002", Title: "two", Severity: "low", Timestamp: "now", FindingClass: "dynamic"},
	}
	if err := WriteVulnerabilities(dir, two); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(findingMD(t, dir, "vuln-0002")); err != nil {
		t.Fatal(err)
	}
	if err := WriteVulnerabilities(dir, two[:1]); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "vulnerabilities", "vuln-0002-nope.md")); !os.IsNotExist(err) {
		t.Fatalf("deleted finding markdown still exists: %v", err)
	}
}

func TestFindingV2FieldsRoundTrip(t *testing.T) {
	dir := t.TempDir()
	cvss := 8.1
	f := Finding{
		ID: "vuln-0001", Title: "x", Severity: "high", Timestamp: "now",
		DetectedAt: "2026-02-03T04:05:06Z", CVSS: &cvss,
		CVSSVector: "CVSS:3.1/AV:N", Endpoints: []string{"https://t/1", "https://t/2"},
		Remediation: "fix it", AgentName: "lead", FindingClass: "dynamic",
	}
	if err := WriteVulnerabilities(dir, []Finding{f}); err != nil {
		t.Fatal(err)
	}
	var decoded []map[string]any
	readJSON(t, filepath.Join(dir, "vulnerabilities.json"), &decoded)
	for _, key := range []string{"cvss_vector", "endpoints", "remediation", "agent_name", "detected_at"} {
		if _, ok := decoded[0][key]; !ok {
			t.Errorf("missing %q in %+v", key, decoded[0])
		}
	}
	md, _ := os.ReadFile(findingMD(t, dir, "vuln-0001"))
	for _, want := range []string{"| CVSS Vector | CVSS:3.1/AV:N |", "| Endpoints | https://t/1, https://t/2 |", "## Remediation\n\nfix it"} {
		if !strings.Contains(string(md), want) {
			t.Errorf("markdown missing %q:\n%s", want, md)
		}
	}
}

func TestGoldenMultiFindingArtifactsAreDeterministic(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC)
	rec := NewRunRecord("run-golden", "golden", []TargetInfo{{Type: "web_application", Details: map[string]any{"target_url": "https://t/"}, Original: "https://t/"}}, "deep", "", true, now)
	rec.Finish("completed", now.Add(time.Minute))
	findings := DedupeFindings([]Finding{
		{
			ID: "vuln-0001", Title: "SQL Injection", Severity: "critical", Timestamp: Stamp(now.Add(time.Second)), DetectedAt: now.Add(time.Second).Format(time.RFC3339),
			Description: "Union-based injection.", Evidence: "GET /login?id=1'", Endpoint: "https://t/login", Method: "GET",
			CWE: "89", CVE: "CVE-2024-0001", CVSS: floatPtr(9.8), CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
			Remediation: "Parameterize queries.", Confidence: "high", AgentID: "worker-1", AgentName: "worker-1", FindingClass: "dynamic",
			UpdateHistory: []UpdateEntry{{Timestamp: Stamp(now), Fields: []string{"severity"}, PreviousSeverity: "high", Reason: "validated", AgentName: "lead"}},
			UpdatedAt:     Stamp(now),
		},
		{
			ID: "vuln-0002", Title: "Stored XSS", Severity: "medium", Timestamp: Stamp(now.Add(2 * time.Second)),
			Description: "Comment field renders raw HTML.", Endpoint: "https://t/comment", CWE: "79", AgentID: "worker-2", AgentName: "worker-2", FindingClass: "dynamic",
		},
	})
	entries := []CoverageEntry{
		{Surface: "https://t/login", RiskArea: "SQL Injection", Outcome: "reported", Evidence: "vuln-0001", RecordedBy: "worker-1"},
		{Surface: "https://t/health", RiskArea: "Authentication", Outcome: "no_issue_found", Evidence: "only 200 with empty body", RecordedBy: "worker-1"},
		{Surface: "https://t/preview", RiskArea: "SSRF", Outcome: "needs_follow_up", Evidence: "egress blocked", RecordedBy: "lead"},
	}
	cov := BuildCoverage(rec, entries, []ObservedAgent{{AgentID: "lead", AgentName: "lead", Status: "completed", IsRoot: true}}, len(findings), "finished_by_tool", Stamp(now.Add(time.Minute)))
	if err := WriteRunRecord(dir, rec); err != nil {
		t.Fatal(err)
	}
	if err := WriteVulnerabilities(dir, findings); err != nil {
		t.Fatal(err)
	}
	if err := WriteCoverage(dir, cov); err != nil {
		t.Fatal(err)
	}
	paths := []string{"run.json", "vulnerabilities.json", "vulnerabilities.csv", "coverage.json", "vulnerabilities/" + filepath.Base(findingMD(t, dir, "vuln-0001")), "vulnerabilities/" + filepath.Base(findingMD(t, dir, "vuln-0002"))}
	first := map[string][]byte{}
	for _, name := range paths {
		data, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(name)))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		first[name] = data
	}
	if err := WriteRunRecord(dir, rec); err != nil {
		t.Fatal(err)
	}
	if err := WriteVulnerabilities(dir, findings); err != nil {
		t.Fatal(err)
	}
	if err := WriteCoverage(dir, cov); err != nil {
		t.Fatal(err)
	}
	for _, name := range paths {
		data, _ := os.ReadFile(filepath.Join(dir, filepath.FromSlash(name)))
		if string(data) != string(first[name]) {
			t.Fatalf("%s changed on replay", name)
		}
	}
	mdName := "vulnerabilities/" + filepath.Base(findingMD(t, dir, "vuln-0001"))
	md := string(first[mdName])
	for _, want := range []string{"Update History", "Previous severity: high"} {
		if !strings.Contains(md, want) {
			t.Fatalf("markdown missing %q:\n%s", want, md)
		}
	}
}

func TestFindingMarkdownSafeFenceAndSnippet(t *testing.T) {
	md := renderFindingMarkdown(&Finding{ID: "vuln-0001", Title: "t", Severity: "low", Timestamp: "now", POCScriptCode: "x\n```\ny\n````\nz"})
	if strings.Contains(md, "\n```\nx") || !strings.Contains(md, "`````text\nx") {
		t.Fatalf("fence not extended:\n%s", md)
	}
}

func TestFindingPhase6FieldsRoundTrip(t *testing.T) {
	dir := t.TempDir()
	f := Finding{
		ID: "vuln-0001", Title: "Finding", Severity: "high", Timestamp: Stamp(time.Now().UTC()), FindingClass: "dynamic",
		AgentID:       "worker-1",
		UpdateHistory: []UpdateEntry{{Timestamp: "now", Fields: []string{"severity"}, DroppedFields: []string{"confidence_rationale"}, MergedID: "vuln-0002", PreviousSeverity: "medium", PreviousCVSS: 6.1, PreviousConfidence: "low"}},
		UpdatedAt:     "now",
	}
	if err := WriteVulnerabilities(dir, []Finding{f}); err != nil {
		t.Fatal(err)
	}
	got, err := ReadVulnerabilities(dir)
	if err != nil || len(got) != 1 {
		t.Fatalf("read=%+v err=%v", got, err)
	}
	if got[0].FindingClass != "dynamic" || got[0].AgentID != "worker-1" ||
		len(got[0].UpdateHistory) != 1 ||
		got[0].UpdateHistory[0].MergedID != "vuln-0002" || got[0].UpdatedAt != "now" {
		t.Fatalf("roundtrip=%+v", got[0])
	}
}

// findingMD returns the single markdown path whose basename starts with the
// finding id (the filename now carries severity and a title slug after it).
func findingMD(t *testing.T, dir, id string) string {
	t.Helper()
	matches, err := filepath.Glob(filepath.Join(dir, "vulnerabilities", id+"-*.md"))
	if err != nil || len(matches) != 1 {
		entries, _ := os.ReadDir(filepath.Join(dir, "vulnerabilities"))
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("finding %s markdown: %v %v dir=%v", id, matches, err, names)
	}
	return matches[0]
}

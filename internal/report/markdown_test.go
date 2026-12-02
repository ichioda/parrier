package report

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSniffLang(t *testing.T) {
	for _, c := range []struct{ name, in, want string }{
		{"http request", "GET /a HTTP/1.1\nHost: x", "http"},
		{"http response", "HTTP/1.1 200 OK\nServer: x", "http"},
		{"bare request line plus header", "POST /login\nHost: x", "http"},
		{"json object", "{\"a\": 1}", "json"},
		{"json array", "[1, 2]", "json"},
		{"shell prompt", "$ id\nuid=0(root)", "bash"},
		{"root prompt", "# whoami\nroot", "bash"},
		{"curl", "curl -sk https://t/x", "bash"},
		{"python shebang", "#!/usr/bin/env python3\nprint(1)", "python"},
		{"bash shebang", "#!/bin/bash\nid", "bash"},
		{"sh shebang", "#!/bin/sh\nid", "sh"},
		{"node shebang", "#!/usr/bin/env node\nx", "node"},
		{"python shape", "import requests\nrequests.get('x')", "python"},
		{"node shape", "const x = require('y')", "node"},
		{"scan tag is not json", "[+] found admin panel", "text"},
		{"prose", "The server leaks the version.", "text"},
		{"empty", "  ", "text"},
	} {
		if got := sniffLang(c.in); got != c.want {
			t.Errorf("%s: sniffLang(%q)=%q want %q", c.name, c.in, got, c.want)
		}
	}
}

func TestFenceEvidence(t *testing.T) {
	for _, c := range []struct{ name, in, want string }{
		{"http", "GET /a HTTP/1.1\nHost: x", "```http\nGET /a HTTP/1.1\nHost: x\n```"},
		{"json", "{\"a\":1}", "```json\n{\"a\":1}\n```"},
		{"bash", "$ id\nuid=0(root)", "```bash\n$ id\nuid=0(root)\n```"},
		{"raw output as text", "uid=0(root) gid=0(root)\nLinux box 5.4 x86_64", "```text\nuid=0(root) gid=0(root)\nLinux box 5.4 x86_64\n```"},
		{"prose stays", "The login form accepts any password. Verified twice.", "The login form accepts any password. Verified twice."},
		{"multi-line prose stays", "The server answered 500.\nThe body leaked a stack trace.", "The server answered 500.\nThe body leaked a stack trace."},
		{"already fenced", "see:\n```http\nGET / HTTP/1.1\n```", "see:\n```http\nGET / HTTP/1.1\n```"},
		{"backticks widen fence", "$ echo ```\nx", "````bash\n$ echo ```\nx\n````"},
	} {
		if got := fenceEvidence(c.in); got != c.want {
			t.Errorf("%s:\n got %q\nwant %q", c.name, got, c.want)
		}
	}
}

func TestFindingMetadataTable(t *testing.T) {
	md := renderFindingMarkdown(&Finding{
		ID: "vuln-0001", Title: "t", Severity: "high", Timestamp: "now",
		Endpoint: "https://t/a|b", Target: "line1\nline2", Remediation: "Patch it.",
		POCScriptCode: "#!/usr/bin/env python3\nprint(1)",
	})
	for _, want := range []string{
		"| Field | Value |\n| --- | --- |\n| ID | vuln-0001 |\n| Severity | HIGH |\n| Found | now |\n| Target | line1 line2 |\n| Endpoint | https://t/a\\|b |\n",
		"## Remediation\n\nPatch it.\n",
		"```python\n#!/usr/bin/env python3",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("missing %q in:\n%s", want, md)
		}
	}
	if strings.Contains(md, "| Method |") {
		t.Errorf("empty field rendered:\n%s", md)
	}
}

func TestNormalizeProse(t *testing.T) {
	for _, c := range []struct{ name, in, want string }{
		{"strip markdown fence", "```markdown\n# Title\ntext\n```", "### Title\ntext"},
		{"strip md fence", "```md\nhello\n```", "hello"},
		{"strip bare fence", "```\nhello\n```", "hello"},
		{"keep code-only fence with lang", "```go\nx := 1\n```", "```go\nx := 1\n```"},
		{"keep fence that closes early", "```\na\n```\n\ntext\n\n```\nb\n```", "```\na\n```\n\ntext\n\n```\nb\n```"},
		{"demote keeps relative order", "# A\n## B\n### C", "### A\n#### B\n##### C"},
		{"already deep", "### A\n#### B", "### A\n#### B"},
		{"cap at six", "# A\n#### B", "### A\n###### B"},
		{"code untouched", "# A\n```bash\n# comment\n```\n## B", "### A\n```bash\n# comment\n```\n#### B"},
		{"hashtag is not a heading", "#hashtag and # not-heading-in-text", "#hashtag and # not-heading-in-text"},
	} {
		if got := normalizeProse(c.in); got != c.want {
			t.Errorf("%s:\n got %q\nwant %q", c.name, got, c.want)
		}
	}
}

func TestFindingsSummary(t *testing.T) {
	if got := FindingsSummary(nil); !strings.Contains(got, "No confirmed findings.") || strings.Contains(got, "|") {
		t.Fatalf("empty: %q", got)
	}
	got := FindingsSummary([]Finding{
		{ID: "vuln-0003", Title: "Low one", Severity: "low"},
		{ID: "vuln-0002", Title: "A|B", Severity: "critical", CVSS: floatPtr(9.8), Endpoints: []string{"/x", "/y"}},
		{ID: "vuln-0001", Title: "Crit first", Severity: "critical", Endpoint: "https://t/a"},
		{ID: "vuln-0009", Title: "Lead", Severity: "critical", Status: "lead"},
		{ID: "vuln-0004", Title: "Info", Severity: "info"},
	})
	want := "| ID | Title | Severity | CVSS | Endpoint |\n| --- | --- | --- | --- | --- |\n" +
		"| vuln-0001 | Crit first | CRITICAL | — | https://t/a |\n" +
		"| vuln-0002 | A\\|B | CRITICAL | 9.8 | /x, /y |\n" +
		"| vuln-0003 | Low one | LOW | — | — |\n" +
		"| vuln-0004 | Info | INFO | — | — |\n"
	if !strings.Contains(got, want) || strings.Contains(got, "Lead") {
		t.Fatalf("got:\n%s", got)
	}
}

func TestLintFixAppliesAndFallsBack(t *testing.T) {
	in := "# T\n\ntext\n- a\n- b\n\n\n\nend   \n"
	got := lintFix(in)
	if !strings.Contains(got, "text\n\n- a") || strings.Contains(got, "\n\n\n") || strings.Contains(got, "end   ") {
		t.Fatalf("not fixed:\n%q", got)
	}
	if lintFix(in) != got {
		t.Fatal("not deterministic")
	}
	if out := lintFixWith(func([]byte) []byte { panic("boom") }, in); out != in {
		t.Fatalf("fallback should return the original, got %q", out)
	}
	// Bare URLs are left alone (MD034 fixer would wrap them and eat commas).
	if u := "# T\n\nsee https://a/1, https://b/2\n"; lintFix(u) != u {
		t.Fatalf("url mangled: %q", lintFix(u))
	}
}

func TestWriteExecutiveReportStructure(t *testing.T) {
	dir := t.TempDir()
	body := ComposeBody("```markdown\n# Verdict\nbad\n```", "m", "t")
	if err := WriteExecutiveReport(dir, body, "now", []Finding{{ID: "vuln-0001", Title: "X", Severity: "high"}}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "penetration_test_report.md"))
	s := string(b)
	order := []string{"# Security Penetration Test Report", "## Executive Summary", "### Verdict", "## Findings Summary", "| vuln-0001 | X | HIGH | — | — |", "## Methodology", "## Technical Analysis"}
	last := -1
	for _, w := range order {
		i := strings.Index(s, w)
		if i <= last {
			t.Fatalf("%q out of order or missing in:\n%s", w, s)
		}
		last = i
	}
	// No-analysis body: summary appended, still lint-clean.
	if err := WriteExecutiveReport(dir, "No analysis has been performed yet.", "now", nil); err != nil {
		t.Fatal(err)
	}
	b, _ = os.ReadFile(filepath.Join(dir, "penetration_test_report.md"))
	if !strings.Contains(string(b), "No analysis has been performed yet.\n\n## Findings Summary\n\nNo confirmed findings.\n") {
		t.Fatalf("got:\n%s", b)
	}
}

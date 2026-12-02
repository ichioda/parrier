package tools

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const cveFixture = `{
  "total_count": 1,
  "results": {
    "cvelistv5": [
      ["CVE-2021-44228", {
        "cveMetadata": {"cveId":"CVE-2021-44228","datePublished":"2021-12-10T10:15:00.000Z"},
        "containers": {"cna": {
          "title": "Apache Log4j2 JNDI features do not protect against attacker controlled LDAP",
          "descriptions": [{"lang":"en","value":"JNDI lookup vulnerability leading to remote code execution."}],
          "metrics": [{"cvssV3_1":{"baseScore":10.0,"vectorString":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"}}],
          "affected": [{"vendor":"apache","product":"log4j","versions":[{"version":"2.0","lessThan":"2.15.0"}]}]
        }}
      }]
    ]
  }
}`

func cveToolFor(t *testing.T, base string, enabled bool) string {
	t.Helper()
	tl, err := newCVETool(CVEConfig{Enabled: enabled, BaseURL: base, Client: http.DefaultClient})
	if err != nil {
		t.Fatal(err)
	}
	out, err := tl.InvokableRun(context.Background(), mustJSON(t, map[string]any{
		"product": "Apache Log4j", "version": "2.14.1", "limit": 5,
	}))
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestCVESearchParsesAdvisoryAndVersionMatch(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/search/apache/log4j" {
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(cveFixture))
	}))
	defer server.Close()
	out := cveToolFor(t, server.URL, true)
	var doc struct {
		Success bool `json:"success"`
		Results []struct {
			CVE          string         `json:"cve"`
			Severity     map[string]any `json:"severity"`
			VersionMatch string         `json:"version_match"`
		} `json:"results"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("bad json %s: %v", out, err)
	}
	if !doc.Success || len(doc.Results) != 1 {
		t.Fatalf("doc=%+v", doc)
	}
	if doc.Results[0].CVE != "CVE-2021-44228" || doc.Results[0].VersionMatch != "affected" {
		t.Fatalf("result=%+v", doc.Results[0])
	}
	if doc.Results[0].Severity["score"] != 10.0 {
		t.Fatalf("severity=%+v", doc.Results[0].Severity)
	}
}

func TestCVEDisabledAndHTTPFailureAreHonest(t *testing.T) {
	out := cveToolFor(t, "https://unused", false)
	if !strings.Contains(out, `"success": false`) || !strings.Contains(out, "disabled") {
		t.Fatalf("disabled output=%s", out)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer server.Close()
	out = cveToolFor(t, server.URL, true)
	if !strings.Contains(out, `"success": false`) || !strings.Contains(out, "HTTP 500") {
		t.Fatalf("http failure output=%s", out)
	}
}

func TestCVENotFoundIsEmptySuccess(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	defer server.Close()
	out := cveToolFor(t, server.URL, true)
	if !strings.Contains(out, `"success": true`) || !strings.Contains(out, `"results": []`) {
		t.Fatalf("not found output=%s", out)
	}
}

func TestCVEUserAgentIsBrowserNotTool(t *testing.T) {
	var gotUA string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUA = r.Header.Get("User-Agent")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"total_count":0,"results":{}}`))
	}))
	defer server.Close()
	_ = cveToolFor(t, server.URL, true)
	if !strings.HasPrefix(gotUA, "Mozilla/5.0 (") || strings.Contains(strings.ToLower(gotUA), "parrier") {
		t.Fatalf("CVE request UA must be a browser UA without the tool name, got %q", gotUA)
	}
}

// cveAdvisory builds a minimal CVE 5.x record around one versions[] entry, so
// the matching tests exercise the same parsing path production uses.
func cveAdvisory(entry map[string]any) map[string]any {
	return map[string]any{
		"cveMetadata": map[string]any{"cveId": "CVE-2021-44228", "datePublished": "2021-12-10T10:15:00.000Z"},
		"containers": map[string]any{"cna": map[string]any{
			"affected": []any{map[string]any{
				"vendor": "apache", "product": "log4j",
				"versions": []any{entry},
			}},
		}},
	}
}

// TestCVEVersionMatchHonoursLowerBound is the regression test for the false
// positive: {"version":"2.0","lessThan":"2.15.0"} is the range [2.0, 2.15.0).
// The old code treated "version" as equality-only and ignored it, so every
// 1.x build was reported affected by a 2.x advisory.
func TestCVEVersionMatchHonoursLowerBound(t *testing.T) {
	rec := cveAdvisory(map[string]any{"version": "2.0", "lessThan": "2.15.0"})
	cases := []struct{ target, want string }{
		{"1.2.17", "unknown"}, // below the range: the bug reported "affected"
		{"1.9", "unknown"},
		{"2.0", "affected"}, // inclusive lower bound
		{"2.9.1", "affected"},
		{"2.14.1", "affected"},
		{"2.15.0", "unknown"}, // exclusive upper bound
		{"2.16.0", "unknown"},
	}
	for _, c := range cases {
		if got := cveVersionMatch(rec, c.target); got != c.want {
			t.Errorf("target %s: got %q, want %q", c.target, got, c.want)
		}
	}
}

// TestCVEVersionMatchLessThanOrEqual covers the inclusive upper bound and the
// range whose lower bound is below every plausible target.
func TestCVEVersionMatchLessThanOrEqual(t *testing.T) {
	rec := cveAdvisory(map[string]any{"version": "1.0", "lessThanOrEqual": "1.4"})
	for target, want := range map[string]string{
		"0.9": "unknown", "1.0": "affected", "1.4": "affected", "1.4.1": "unknown",
	} {
		if got := cveVersionMatch(rec, target); got != want {
			t.Errorf("target %s: got %q, want %q", target, got, want)
		}
	}
}

// TestCVEVersionMatchPointForm: an entry with no upper bound names one exact
// affected version, so only that version matches.
func TestCVEVersionMatchPointForm(t *testing.T) {
	rec := cveAdvisory(map[string]any{"version": "3.1.4"})
	for target, want := range map[string]string{
		"3.1.4": "affected", "3.1.3": "unknown", "3.1.5": "unknown",
	} {
		if got := cveVersionMatch(rec, target); got != want {
			t.Errorf("target %s: got %q, want %q", target, got, want)
		}
	}
}

// TestCVEVersionMatchUnparseableIsUnknown: a git hash or text version cannot
// be compared, and "cannot decide" must never be reported as affected.
func TestCVEVersionMatchUnparseableIsUnknown(t *testing.T) {
	rec := cveAdvisory(map[string]any{"version": "abc1234", "lessThan": "def5678"})
	if got := cveVersionMatch(rec, "2.0"); got != "unknown" {
		t.Fatalf("unparseable range reported %q, want unknown", got)
	}
	rec = cveAdvisory(map[string]any{"version": "2.0", "lessThan": "unspecified"})
	if got := cveVersionMatch(rec, "2.1"); got != "unknown" {
		t.Fatalf("unspecified bound reported %q, want unknown", got)
	}
}

// TestCVEVersionMatchHonoursStatus: CVE 5.1 marks ranges affected/unaffected,
// and a product-wide defaultStatus=unaffected must not be overridden by a
// range that says nothing itself.
func TestCVEVersionMatchHonoursStatus(t *testing.T) {
	unaffected := cveAdvisory(map[string]any{"version": "2.0", "lessThan": "2.15.0", "status": "unaffected"})
	if got := cveVersionMatch(unaffected, "2.10"); got != "unknown" {
		t.Fatalf("status=unaffected reported %q, want unknown", got)
	}
	withDefault := map[string]any{
		"cveMetadata": map[string]any{"cveId": "CVE-2024-0001"},
		"containers": map[string]any{"cna": map[string]any{
			"affected": []any{map[string]any{
				"vendor": "acme", "product": "widget", "defaultStatus": "unaffected",
				"versions": []any{map[string]any{"version": "1.0", "lessThan": "1.5"}},
			}},
		}},
	}
	if got := cveVersionMatch(withDefault, "1.2"); got != "unknown" {
		t.Fatalf("defaultStatus=unaffected reported %q, want unknown", got)
	}
	// An explicit affected status overrides the product-wide default.
	withDefault["containers"].(map[string]any)["cna"].(map[string]any)["affected"].([]any)[0].(map[string]any)["versions"] = []any{map[string]any{"version": "1.0", "lessThan": "1.5", "status": "affected"}}
	if got := cveVersionMatch(withDefault, "1.2"); got != "affected" {
		t.Fatalf("explicit affected status reported %q, want affected", got)
	}
}

// TestCVEAffectedRangesShowLowerBound pins the rendering: the lower bound is
// printed with ">=" so a reader cannot mistake it for one exact affected
// version.
func TestCVEAffectedRangesShowLowerBound(t *testing.T) {
	rec := cveAdvisory(map[string]any{"version": "2.0", "lessThan": "2.15.0"})
	ranges := cnaRanges(rec)
	if len(ranges) != 1 {
		t.Fatalf("ranges=%v", ranges)
	}
	if want := "apache / log4j: >= 2.0 < 2.15.0"; ranges[0] != want {
		t.Fatalf("range=%q, want %q", ranges[0], want)
	}
}

// TestCVESearchReportsRangeNotAffected is the end-to-end version of the bug:
// a target below the advisory's range must come back with version_match
// "unknown" and a range that shows the lower bound.
func TestCVESearchReportsRangeNotAffected(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(cveFixture))
	}))
	defer server.Close()
	tl, err := newCVETool(CVEConfig{Enabled: true, BaseURL: server.URL, Client: http.DefaultClient})
	if err != nil {
		t.Fatal(err)
	}
	out, err := tl.InvokableRun(context.Background(), mustJSON(t, map[string]any{
		"product": "Apache Log4j", "version": "1.2.17",
	}))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Results []struct {
			VersionMatch  string   `json:"version_match"`
			AffectedRange []string `json:"affected_ranges"`
		} `json:"results"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("bad json %s: %v", out, err)
	}
	if len(doc.Results) != 1 {
		t.Fatalf("results=%+v", doc.Results)
	}
	if doc.Results[0].VersionMatch != "unknown" {
		t.Fatalf("1.2.17 reported %q, want unknown", doc.Results[0].VersionMatch)
	}
	if len(doc.Results[0].AffectedRange) != 1 || !strings.Contains(doc.Results[0].AffectedRange[0], ">= 2.0") {
		t.Fatalf("affected_ranges=%v, want a >= lower bound", doc.Results[0].AffectedRange)
	}
}

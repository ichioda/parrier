package tools

import (
	"strings"
	"testing"
)

// The ranking contract against the LIVE catalog: every one of these queries
// must return its dedicated skill as the top hit. These are the exact false
// positives the operator reported — "sql injection" ranking nosql-injection,
// "nginx misconfiguration" ranking cloud skills, generic words like
// "confusion" dragging unrelated playbooks to the top.
func TestRankQualityTopHits(t *testing.T) {
	c, err := LoadCatalog("../../skills")
	if err != nil || len(c.skills) == 0 {
		t.Skipf("no catalog: %v", err)
	}
	want := map[string]string{
		"ssrf":                "ssrf",
		"jwt key confusion":   "authentication-jwt",
		"idor":                "idor",
		"xss":                 "xss",
		"sql injection":       "sql-injection",
		"subdomain takeover":  "subdomain-takeover",
		"websocket":           "websocket",
		"android ssl pinning": "android_app_testing",
		"web cache poisoning": "web_cache_poisoning",
	}
	for q, top := range want {
		hits := c.rankSkills(strings.Fields(strings.ToLower(q)))
		if len(hits) == 0 {
			t.Errorf("%q: no hits, want %s", q, top)
			continue
		}
		if hits[0].name != top {
			t.Errorf("%q: top = %s, want %s", q, hits[0].name, top)
		}
	}
	// nginx has no dedicated skill; the hits must at least be web/server
	// skills that actually discuss nginx, never cloud-account playbooks.
	hits := c.rankSkills(strings.Fields("nginx misconfiguration"))
	if len(hits) == 0 {
		t.Fatal("nginx: no hits")
	}
	for _, h := range hits[:3] {
		if h.name == "aws" || h.name == "gcp" || h.name == "host_privilege_escalation" {
			t.Errorf("nginx: irrelevant cloud hit %s in the top 3", h.name)
		}
	}
}

// A generic filler query must NOT inline a body: confidence requires both a
// rare term and a clear margin over the runner-up.
func TestRankConfidenceGate(t *testing.T) {
	c, err := LoadCatalog("../../skills")
	if err != nil || len(c.skills) == 0 {
		t.Skipf("no catalog: %v", err)
	}
	out := c.RankSkills("security testing", 5)
	if strings.Contains(out, "Loaded skill") {
		t.Fatalf("a filler query inlined a body:\n%s", out)
	}
}

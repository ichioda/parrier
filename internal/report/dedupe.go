package report

import (
	"net/url"
	"reflect"
	"sort"
	"strings"
)

var severityRank = map[string]int{
	"informational": 0, "info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4,
}

// FindingDedupeKey is a conservative identity for deterministic dedupe. It
// merges only when title, endpoint/target, CWE and CVE all agree; differing
// prose or a different affected endpoint stays a separate finding.
func FindingDedupeKey(f Finding) string {
	title := normalizeKeyText(f.Title)
	if title == "" {
		return ""
	}
	endpoint := firstEndpoint(f)
	cwe := normalizeCWE(f.CWE)
	cve := strings.ToLower(strings.TrimSpace(f.CVE))
	return title + "|" + endpoint + "|" + cwe + "|" + cve
}

// FindingsMatch reports whether two findings are the same finding. It needs the
// same normalized title and at least one shared endpoint (or a missing endpoint
// on one side), while an unset CWE or CVE on either side is compatible with any
// value on the other. Models fill
// those optional fields inconsistently across calls; an exact-key match saved the
// same XSS twice when one call carried CWE-79 and the next omitted it. Two
// different CWEs (or CVEs) both set still stay separate findings.
func FindingsMatch(a, b Finding) bool {
	title := normalizeKeyText(a.Title)
	if title == "" || title != normalizeKeyText(b.Title) {
		return false
	}
	if !endpointsMatch(a, b) {
		return false
	}
	return optionalMatch(normalizeCWE(a.CWE), normalizeCWE(b.CWE)) &&
		optionalMatch(strings.ToLower(strings.TrimSpace(a.CVE)), strings.ToLower(strings.TrimSpace(b.CVE)))
}

// endpointsMatch requires at least one shared endpoint when both sides name
// endpoints, and treats a side with none as a wildcard. The old rule compared
// only the first endpoint, so [/a, /b] and [/b, /a] stayed separate, and an
// omitted endpoint prevented a duplicate from merging at all. Target is not an
// endpoint: it is the run-level fallback, and including it here would make
// every finding on the same target share an identity.
func endpointsMatch(a, b Finding) bool {
	left, right := findingEndpoints(a), findingEndpoints(b)
	if left.empty() || right.empty() {
		return true
	}
	for endpoint := range left.keys {
		if right.keys[endpoint] {
			return true
		}
	}
	// A worker often names a relative route while another records the full
	// URL. Compare paths only when one side is relative and the other is not,
	// so two absolute URLs on different hosts stay separate.
	if (left.relative && !right.relative && right.absolute) ||
		(right.relative && !left.relative && left.absolute) {
		for path := range left.paths {
			if right.paths[path] {
				return true
			}
		}
	}
	return false
}

type endpointIndex struct {
	keys     map[string]bool
	paths    map[string]bool
	relative bool
	absolute bool
}

func (e endpointIndex) empty() bool { return len(e.keys) == 0 }

func findingEndpoints(f Finding) endpointIndex {
	out := endpointIndex{keys: map[string]bool{}, paths: map[string]bool{}}
	add := func(raw string) {
		key := normalizeEndpoint(raw)
		if key == "" {
			return
		}
		out.keys[key] = true
		path := key
		if strings.Contains(key, "://") {
			if u, err := url.Parse(key); err == nil && u.Host != "" {
				out.absolute = true
				path = strings.TrimRight(u.Path, "/")
				if path == "" {
					path = "/"
				}
				out.paths[path] = true
				return
			}
		}
		out.relative = true
		if i := strings.IndexAny(path, "?#"); i >= 0 {
			path = path[:i]
		}
		out.paths[path] = true
	}
	for _, endpoint := range f.Endpoints {
		add(endpoint)
	}
	add(f.Endpoint)
	return out
}

// optionalMatch treats an empty value as a wildcard that matches anything.
func optionalMatch(x, y string) bool {
	return x == "" || y == "" || x == y
}

func normalizeCWE(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return strings.ToLower(strings.TrimSpace(s))
	}
	return "cwe-" + b.String()
}

func firstEndpoint(f Finding) string {
	if len(f.Endpoints) > 0 && f.Endpoints[0] != "" {
		return normalizeEndpoint(f.Endpoints[0])
	}
	if f.Endpoint != "" {
		return normalizeEndpoint(f.Endpoint)
	}
	return normalizeEndpoint(f.Target)
}

func normalizeEndpoint(s string) string {
	return strings.ToLower(strings.TrimRight(strings.TrimSpace(s), "/"))
}

func normalizeKeyText(s string) string {
	var b strings.Builder
	lastSpace := true
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			lastSpace = false
		} else if !lastSpace {
			b.WriteByte(' ')
			lastSpace = true
		}
	}
	return strings.TrimSpace(b.String())
}

// DedupeFindings merges exact-identity duplicates in stable input order. The
// earliest finding keeps its id and timestamp, so replay is idempotent and ids
// never churn.
func DedupeFindings(findings []Finding) []Finding {
	out := make([]Finding, 0, len(findings))
	for _, f := range findings {
		if FindingDedupeKey(f) == "" {
			out = append(out, f)
			continue
		}
		merged := false
		for i := range out {
			if FindingsMatch(out[i], f) {
				MergeFinding(&out[i], f, f.Timestamp)
				merged = true
				break
			}
		}
		if !merged {
			out = append(out, f)
		}
	}
	return out
}

// MergeFinding folds a duplicate into the surviving finding. It returns the
// names of fields that changed. The survivor's id/timestamp/finding class and
// original author are preserved.
func MergeFinding(existing *Finding, incoming Finding, at string) []string {
	changed := []string{}
	setString := func(dst *string, value string, name string) {
		if *dst == "" && strings.TrimSpace(value) != "" {
			*dst = value
			changed = append(changed, name)
		}
	}
	if severityRank[incoming.Severity] > severityRank[existing.Severity] {
		changed = append(changed, "severity")
		existing.Severity = incoming.Severity
	}
	if incoming.CVSS != nil && (existing.CVSS == nil || *incoming.CVSS > *existing.CVSS) {
		v := *incoming.CVSS
		existing.CVSS = &v
		changed = append(changed, "cvss")
		if incoming.CVSSVector != "" {
			existing.CVSSVector = incoming.CVSSVector
		}
		if incoming.CVSSBreakdown != nil {
			existing.CVSSBreakdown = incoming.CVSSBreakdown
		}
	}
	setString(&existing.Description, incoming.Description, "description")
	setString(&existing.Impact, incoming.Impact, "impact")
	setString(&existing.Target, incoming.Target, "target")
	setString(&existing.TechnicalAnalysis, incoming.TechnicalAnalysis, "technical_analysis")
	setString(&existing.POCDescription, incoming.POCDescription, "poc_description")
	setString(&existing.POCScriptCode, incoming.POCScriptCode, "poc_script_code")
	setString(&existing.Assumptions, incoming.Assumptions, "assumptions")
	setString(&existing.Counterevidence, incoming.Counterevidence, "counterevidence")
	setString(&existing.Confidence, incoming.Confidence, "confidence")
	setString(&existing.ConfidenceRationale, incoming.ConfidenceRationale, "confidence_rationale")
	setString(&existing.SeverityChangeConditions, incoming.SeverityChangeConditions, "severity_change_conditions")
	setString(&existing.Endpoint, incoming.Endpoint, "endpoint")
	setString(&existing.Method, incoming.Method, "method")
	setString(&existing.CVE, incoming.CVE, "cve")
	setString(&existing.CWE, incoming.CWE, "cwe")
	setString(&existing.Remediation, incoming.Remediation, "remediation")
	setString(&existing.AgentID, incoming.AgentID, "agent_id")
	setString(&existing.AgentName, incoming.AgentName, "agent_name")
	setString(&existing.CVSSVector, incoming.CVSSVector, "cvss_vector")
	if existing.CVSSBreakdown == nil && incoming.CVSSBreakdown != nil {
		existing.CVSSBreakdown = incoming.CVSSBreakdown
		changed = append(changed, "cvss_breakdown")
	}
	if existing.Evidence == "" {
		existing.Evidence = incoming.Evidence
		changed = append(changed, "evidence")
	} else if incoming.Evidence != "" && !strings.Contains(existing.Evidence, incoming.Evidence) {
		existing.Evidence = strings.TrimRight(existing.Evidence, "\n") + "\n\n" + incoming.Evidence
		changed = append(changed, "evidence")
	}
	if merged := mergeStrings(existing.Endpoints, incoming.Endpoints); !reflect.DeepEqual(merged, existing.Endpoints) {
		existing.Endpoints = merged
		changed = append(changed, "endpoints")
	}
	if merged := mergeStrings(existing.HTTPExchangeIDs, incoming.HTTPExchangeIDs); !reflect.DeepEqual(merged, existing.HTTPExchangeIDs) {
		existing.HTTPExchangeIDs = merged
		changed = append(changed, "http_exchange_ids")
	}
	changed = uniqueStrings(changed)
	existing.UpdateHistory = append(existing.UpdateHistory, incoming.UpdateHistory...)
	existing.UpdateHistory = append(existing.UpdateHistory, UpdateEntry{
		Timestamp: at, Fields: changed, MergedID: incoming.ID,
		Reason:    "deterministic dedupe merged duplicate finding " + incoming.ID,
		AgentName: incoming.AgentName,
	})
	if at != "" {
		existing.UpdatedAt = at
	}
	return changed
}

func mergeStrings(a, b []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(a)+len(b))
	for _, v := range append(append([]string(nil), a...), b...) {
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	sort.Strings(out)
	if len(out) == 0 {
		return nil
	}
	return out
}

func uniqueStrings(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

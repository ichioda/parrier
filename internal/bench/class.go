package bench

import (
	"fmt"
	"sort"
	"strings"

	"parrier/internal/report"
)

// cweClass maps a CWE number to a short, stable vulnerability-class label.
// It is a convenience default for fixtures that don't set Truth.Class
// explicitly; it is deliberately small and may not cover every CWE.
var cweClass = map[string]string{
	"20":   "input-validation",
	"22":   "path-traversal",
	"77":   "command-injection",
	"78":   "command-injection",
	"79":   "xss",
	"89":   "sqli",
	"1104": "dependency",
	"200":  "info-disclosure",
	"209":  "info-disclosure",
	"269":  "privilege-escalation",
	"284":  "access-control",
	"287":  "broken-auth",
	"306":  "broken-auth",
	"326":  "weak-crypto",
	"327":  "weak-crypto",
	"352":  "csrf",
	"400":  "resource-exhaustion",
	"434":  "unrestricted-upload",
	"502":  "insecure-deserialization",
	"522":  "credential-exposure",
	"601":  "open-redirect",
	"611":  "xxe",
	"639":  "broken-authz",
	"798":  "hardcoded-credentials",
	"862":  "broken-authz",
	"863":  "broken-authz",
	"918":  "ssrf",
	"1236": "formula-injection",
}

// classOf resolves a Truth entry's vulnerability class: an explicit Class
// wins; otherwise it's derived from CWE, falling back to "dependency" when
// only a CVE is set.
func classOf(t Truth) string {
	if c := strings.ToLower(strings.TrimSpace(t.Class)); c != "" {
		return c
	}
	if c, ok := cweClass[digits(t.CWE)]; ok {
		return c
	}
	if strings.TrimSpace(t.CVE) != "" {
		return "dependency"
	}
	return ""
}

// findingClass derives the same class label for a confirmed Finding, so it
// can be compared against classOf(truth) for the class+endpoint match rule.
func findingClass(f report.Finding) string {
	if c, ok := cweClass[digits(f.CWE)]; ok {
		return c
	}
	if strings.TrimSpace(f.CVE) != "" {
		return "dependency"
	}
	return ""
}

// matchesClassEndpoint is the class+endpoint fallback hit rule: a finding
// counts as a truth hit when its derived class matches the truth's class AND
// the endpoint matches (same rule matchesTruth already uses for Endpoint).
// It never fires for a truth entry with no resolvable class or no endpoint.
func matchesClassEndpoint(f report.Finding, truth Truth) bool {
	class := classOf(truth)
	if class == "" || truth.Endpoint == "" || class != findingClass(f) {
		return false
	}
	if normalizeEndpoint(f.Endpoint) == normalizeEndpoint(truth.Endpoint) {
		return true
	}
	for _, endpoint := range f.Endpoints {
		if normalizeEndpoint(endpoint) == normalizeEndpoint(truth.Endpoint) {
			return true
		}
	}
	return false
}

// ClassResult is one vulnerability class's recall/precision for a run (or the
// aggregate scoreboard). Matched/FindingsInClass use the same finding-count
// convention as the existing overall Precision/Recall (a count of confirmed
// findings that hit truth, not a count of truth entries) — so, like the
// overall figures, recall can exceed 1.0 if more than one finding matches the
// same truth entry.
type ClassResult struct {
	Class           string  `json:"class"`
	TruthCount      int     `json:"truth_count"`
	Matched         int     `json:"matched"`
	FindingsInClass int     `json:"findings_in_class"`
	Recall          float64 `json:"recall"`
	Precision       float64 `json:"precision"`
}

// RecallMetrics are the additive lead/impact/class metrics layered on top of
// the existing resolved/findings/TP/FP scoreboard. All fields are omitempty
// so a scoreboard written before this feature existed loads with zero values
// — nothing here changes how the pre-existing fields are computed.
type RecallMetrics struct {
	// LeadCount is leads.json's length: open, unconfirmed findings. Leads
	// never contribute to TruePositives/FalsePositives/Precision/Recall —
	// those are read from vulnerabilities.json, which only ever holds
	// confirmed findings (see report.WriteLeads / lifecycle.confirmedFindingsOf).
	LeadCount int `json:"lead_count,omitempty"`
	// ImpactEligible/ImpactProven count confirmed findings at severity
	// medium+ and, of those, how many have ImpactStatus proven. Impact status
	// is reported but never changes recall/precision.
	ImpactEligible   int     `json:"impact_eligible_count,omitempty"`
	ImpactProven     int     `json:"impact_proven_count,omitempty"`
	ImpactProvenRate float64 `json:"impact_proven_rate,omitempty"`
	// CostPerConfirmed is cost / confirmed-finding-count (the entry's or
	// board's Findings, since vulnerabilities.json is confirmed-only).
	CostPerConfirmed float64 `json:"cost_per_confirmed_usd,omitempty"`
	// ClassHits is the number of distinct vulnerability classes with at least
	// one matched (true-positive) finding; CostPerClassHit divides cost by it.
	ClassHits       int           `json:"class_hits,omitempty"`
	CostPerClassHit float64       `json:"cost_per_class_hit_usd,omitempty"`
	ByClass         []ClassResult `json:"by_class,omitempty"`
}

// computeRecallMetrics builds one run's RecallMetrics from its confirmed
// findings, its lead count, the fixture truth, and the run's cost.
func computeRecallMetrics(findings []report.Finding, leadCount int, truth []Truth, costUSD float64) RecallMetrics {
	classTruth := map[string]int{}
	for _, t := range truth {
		if c := classOf(t); c != "" {
			classTruth[c]++
		}
	}
	classFindings := map[string]int{}
	classMatched := map[string]int{}
	for _, f := range findings {
		c := findingClass(f)
		if c == "" {
			continue
		}
		classFindings[c]++
		for _, t := range truth {
			if classOf(t) == c && matchesTruth(f, t) {
				classMatched[c]++
				break
			}
		}
	}
	keys := map[string]bool{}
	for c := range classTruth {
		keys[c] = true
	}
	for c := range classFindings {
		keys[c] = true
	}
	names := make([]string, 0, len(keys))
	for c := range keys {
		names = append(names, c)
	}
	sort.Strings(names)

	rm := RecallMetrics{LeadCount: leadCount}
	for _, c := range names {
		cr := ClassResult{Class: c, TruthCount: classTruth[c], Matched: classMatched[c], FindingsInClass: classFindings[c]}
		if cr.TruthCount > 0 {
			cr.Recall = float64(cr.Matched) / float64(cr.TruthCount)
		}
		if cr.FindingsInClass > 0 {
			cr.Precision = float64(cr.Matched) / float64(cr.FindingsInClass)
		}
		if cr.Matched > 0 {
			rm.ClassHits++
		}
		rm.ByClass = append(rm.ByClass, cr)
	}
	for _, f := range findings {
		if report.MediumOrAbove(f.Severity) {
			rm.ImpactEligible++
			if f.ImpactStatus == "proven" {
				rm.ImpactProven++
			}
		}
	}
	if rm.ImpactEligible > 0 {
		rm.ImpactProvenRate = float64(rm.ImpactProven) / float64(rm.ImpactEligible)
	}
	if len(findings) > 0 {
		rm.CostPerConfirmed = costUSD / float64(len(findings))
	}
	if rm.ClassHits > 0 {
		rm.CostPerClassHit = costUSD / float64(rm.ClassHits)
	}
	return rm
}

// mergeRecallMetrics aggregates every entry's RecallMetrics into one board
// total: sums LeadCount/ImpactEligible/ImpactProven and per-class
// truth/matched/findings counts, then recomputes the derived rates against
// the board's total cost and confirmed-finding count.
func mergeRecallMetrics(list []RecallMetrics, costUSD float64, confirmedTotal int) RecallMetrics {
	rm := RecallMetrics{}
	classAgg := map[string]*ClassResult{}
	var order []string
	for _, r := range list {
		rm.LeadCount += r.LeadCount
		rm.ImpactEligible += r.ImpactEligible
		rm.ImpactProven += r.ImpactProven
		for _, c := range r.ByClass {
			agg, ok := classAgg[c.Class]
			if !ok {
				agg = &ClassResult{Class: c.Class}
				classAgg[c.Class] = agg
				order = append(order, c.Class)
			}
			agg.TruthCount += c.TruthCount
			agg.Matched += c.Matched
			agg.FindingsInClass += c.FindingsInClass
		}
	}
	sort.Strings(order)
	for _, name := range order {
		agg := classAgg[name]
		if agg.TruthCount > 0 {
			agg.Recall = float64(agg.Matched) / float64(agg.TruthCount)
		}
		if agg.FindingsInClass > 0 {
			agg.Precision = float64(agg.Matched) / float64(agg.FindingsInClass)
		}
		if agg.Matched > 0 {
			rm.ClassHits++
		}
		rm.ByClass = append(rm.ByClass, *agg)
	}
	if rm.ImpactEligible > 0 {
		rm.ImpactProvenRate = float64(rm.ImpactProven) / float64(rm.ImpactEligible)
	}
	if confirmedTotal > 0 {
		rm.CostPerConfirmed = costUSD / float64(confirmedTotal)
	}
	if rm.ClassHits > 0 {
		rm.CostPerClassHit = costUSD / float64(rm.ClassHits)
	}
	return rm
}

// ClassMarkdown renders the additive class/lead/impact metrics table that
// always follows the existing summary line — no CLI flag needed, since it's
// purely additive and backward compatible.
func ClassMarkdown(rm RecallMetrics, confirmed int) string {
	var b strings.Builder
	b.WriteString("\n### Class metrics (leads excluded from recall/precision; impact reported, not scored)\n\n")
	b.WriteString("Confirmed / leads / impact-eligible (medium+) / impact-proven / cost per confirmed / class hits / cost per class hit:\n\n")
	b.WriteString("| confirmed | leads | impact_eligible | impact_proven | impact_proven_rate | cost/confirmed | class_hits | cost/class_hit |\n")
	b.WriteString("|---:|---:|---:|---:|---:|---:|---:|---:|\n")
	fmt.Fprintf(&b, "| %d | %d | %d | %d | %.2f | $%.6f | %d | $%.6f |\n",
		confirmed, rm.LeadCount, rm.ImpactEligible, rm.ImpactProven, rm.ImpactProvenRate, rm.CostPerConfirmed, rm.ClassHits, rm.CostPerClassHit)
	if len(rm.ByClass) == 0 {
		return b.String()
	}
	b.WriteString("\n| class | truth | matched | findings_in_class | recall | precision |\n|---|---:|---:|---:|---:|---:|\n")
	for _, c := range rm.ByClass {
		fmt.Fprintf(&b, "| %s | %d | %d | %d | %.2f | %.2f |\n", c.Class, c.TruthCount, c.Matched, c.FindingsInClass, c.Recall, c.Precision)
	}
	return b.String()
}
